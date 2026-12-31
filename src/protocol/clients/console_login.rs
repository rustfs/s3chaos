// Copyright 2025 RustFS Team
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! Exercise the Console authorization code flow with a fresh browser cookie jar per case.

use crate::protocol::credentials::{ActorCredential, ExternalIdentityCredential};
use anyhow::{Result, anyhow, ensure};
use cookie::Cookie;
use reqwest::{
    Client, Response, StatusCode, Url,
    cookie::{CookieStore, Jar},
    header::{COOKIE, LOCATION},
    redirect,
};
use scraper::{Html, Selector};
use serde::Deserialize;
use std::{sync::Arc, time::Duration};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

const STATE: &str = "rustfs_oidc_state";
const CALLBACK: &str = "/rustfs/admin/auth/v5/oidc/callback/default";

fn client(jar: Arc<Jar>) -> Result<Client> {
    Ok(Client::builder()
        .cookie_provider(jar)
        .redirect(redirect::Policy::none())
        .timeout(Duration::from_secs(15))
        .build()?)
}

// Never include response bodies, cookies or redirect URLs in a failure artifact.
async fn send(
    request: reqwest::RequestBuilder,
    expected: StatusCode,
    step: &str,
) -> Result<Response> {
    let response = request
        .send()
        .await
        .map_err(|_| anyhow!("{step}: transport error"))?;
    ensure!(
        response.status() == expected,
        "{step}: expected {expected}, received {}",
        response.status()
    );
    Ok(response)
}

fn location(response: &Response, step: &str) -> Result<Url> {
    response
        .headers()
        .get(LOCATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| response.url().join(value).ok())
        .ok_or_else(|| anyhow!("{step}: missing or invalid redirect"))
}

fn check_destination(url: &Url, expected: &str, step: &str) -> Result<()> {
    ensure!(
        url.as_str().split('?').next() == Some(expected) && url.fragment().is_none(),
        "{step}: unexpected redirect destination"
    );
    Ok(())
}

fn parameter(url: &Url, name: &str) -> Result<String> {
    let mut values = url.query_pairs().filter(|(key, _)| key == name);
    let (_, value) = values
        .next()
        .ok_or_else(|| anyhow!("missing OIDC {name}"))?;
    ensure!(
        !value.is_empty() && values.next().is_none(),
        "invalid OIDC {name}"
    );
    Ok(value.into_owned())
}

fn check_cookie(response: &Response, expected: &str) -> Result<()> {
    let mut cookies = response
        .headers()
        .get_all(reqwest::header::SET_COOKIE)
        .iter()
        .filter_map(|value| Cookie::parse(value.to_str().ok()?).ok())
        .filter(|cookie| cookie.name() == STATE);
    let cookie = cookies
        .next()
        .ok_or_else(|| anyhow!("missing OIDC state cookie"))?;
    let max_age = cookie.max_age().map(|age| age.whole_seconds());
    ensure!(
        cookies.next().is_none()
            && cookie.value() == expected
            && cookie.path() == Some(CALLBACK)
            && cookie.domain().is_none()
            && cookie.http_only() == Some(true)
            && cookie.same_site() == Some(cookie::SameSite::Lax)
            && cookie.secure().unwrap_or(false) == (response.url().scheme() == "https")
            && if expected.is_empty() {
                max_age == Some(0)
            } else {
                max_age.is_some_and(|s| s > 0)
            },
        "incorrect OIDC state cookie or lifetime"
    );
    Ok(())
}

async fn login_action(mut response: Response, issuer: &str) -> Result<Url> {
    let mut page = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|_| anyhow!("cannot read Keycloak login page"))?
    {
        ensure!(
            page.len() + chunk.len() <= 2 * 1024 * 1024,
            "oversized Keycloak login page"
        );
        page.extend_from_slice(&chunk);
    }
    let document = Html::parse_document(std::str::from_utf8(&page)?);
    let selector = Selector::parse("form#kc-form-login").expect("static selector");
    let action = document
        .select(&selector)
        .next()
        .and_then(|form| form.attr("action"))
        .and_then(|value| response.url().join(value).ok())
        .ok_or_else(|| anyhow!("missing Keycloak login form"))?;
    check_destination(
        &action,
        &format!("{issuer}/login-actions/authenticate"),
        "Keycloak form",
    )?;
    Ok(action)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Session {
    access_key: String,
    secret_key: String,
    session_token: String,
    expiration: String,
}

pub(crate) async fn login(
    endpoint: &str,
    issuer: &str,
    client_id: &str,
    subject: &ExternalIdentityCredential,
    resource_id: &str,
) -> Result<ActorCredential> {
    let jar = Arc::new(Jar::default());
    let browser = client(jar.clone())?;
    let callback = format!("{endpoint}{CALLBACK}");
    let auth = send(
        browser.get(format!(
            "{endpoint}/rustfs/admin/auth/v5/oidc/authorize/default"
        )),
        StatusCode::FOUND,
        "RustFS authorize",
    )
    .await?;
    let authorize = location(&auth, "RustFS authorize")?;
    check_destination(
        &authorize,
        &format!("{issuer}/protocol/openid-connect/auth"),
        "RustFS authorize",
    )?;
    ensure!(
        parameter(&authorize, "client_id")? == client_id
            && parameter(&authorize, "redirect_uri")? == callback,
        "unexpected OIDC client or callback"
    );
    let state = parameter(&authorize, "state")?;
    check_cookie(&auth, &state)?;

    let page = send(
        browser.get(authorize),
        StatusCode::OK,
        "Keycloak login page",
    )
    .await?;
    let action = login_action(page, issuer).await?;
    let login = send(
        browser.post(action).form(&[
            ("username", subject.username.as_str()),
            ("password", subject.password()),
        ]),
        StatusCode::FOUND,
        "Keycloak login",
    )
    .await?;
    let target = location(&login, "Keycloak login")?;
    check_destination(&target, &callback, "Keycloak login")?;
    ensure!(
        parameter(&target, "state")? == state,
        "Keycloak returned different state"
    );
    parameter(&target, "code")?;

    // Rejected callbacks must leave the pending login usable by the initiating browser.
    let other = client(Arc::new(Jar::default()))?;
    send(
        other.get(target.clone()),
        StatusCode::FORBIDDEN,
        "callback without cookie",
    )
    .await?;
    send(
        other
            .get(target.clone())
            .header(COOKIE, format!("{STATE}=different-{state}")),
        StatusCode::FORBIDDEN,
        "callback with mismatched cookie",
    )
    .await?;
    let completed = send(
        browser.get(target.clone()),
        StatusCode::FOUND,
        "RustFS callback",
    )
    .await?;
    check_cookie(&completed, "")?;
    if let Some(header) = jar.cookies(&target) {
        let value = header
            .to_str()
            .map_err(|_| anyhow!("invalid browser cookies"))?;
        ensure!(
            !Cookie::split_parse(value)
                .flatten()
                .any(|cookie| cookie.name() == STATE),
            "browser retained OIDC state after callback"
        );
    }
    let destination = location(&completed, "RustFS callback")?;
    ensure!(
        destination.origin() == target.origin()
            && destination.path().ends_with("/auth/oidc-callback/"),
        "unexpected Console callback destination"
    );
    let session: Session = serde_urlencoded::from_str(destination.fragment().unwrap_or_default())
        .map_err(|_| anyhow!("missing or malformed Console session"))?;
    let expiration = OffsetDateTime::parse(&session.expiration, &Rfc3339)
        .map_err(|_| anyhow!("invalid Console session expiration"))?;
    ensure!(
        expiration > OffsetDateTime::now_utc(),
        "expired Console session"
    );
    ActorCredential::temporary_for_phase(
        "oidc-console",
        session.access_key,
        session.secret_key,
        session.session_token,
        resource_id,
        session.expiration,
        "console-login",
    )
}
