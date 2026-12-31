// Copyright 2026 RustFS Team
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

//! IAM wire operations shared by the protocol and fault adapters.

use super::{RustfsAdminResponse, RustfsAdminTransport};
use http::Method;
#[cfg(test)]
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

pub(crate) const ADMIN_PREFIX: &str = "/rustfs/admin/v5";
#[cfg(test)]
pub(crate) const ACCOUNT_PERMISSIONS_PATH: &str = "/rustfs/admin/v4/account/permissions";
type AdminResult<T> = std::result::Result<T, RustfsAdminError>;

#[cfg(test)]
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct AccountPermissionCheck {
    pub id: String,
    pub action: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bucket: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub auth_type: Option<String>,
}

#[cfg(test)]
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub(crate) struct AccountPermissionDecision {
    pub id: String,
    pub decision: String,
    #[serde(default)]
    pub potential: Option<bool>,
}

#[cfg(test)]
#[derive(Debug, Deserialize)]
struct AccountPermissionsEnvelope {
    results: Vec<AccountPermissionDecision>,
}

#[cfg(test)]
pub(crate) fn console_bucket_settings_permission_checks(
    bucket: &str,
    cors_action: &str,
) -> Vec<AccountPermissionCheck> {
    let s3_bucket_check = |id: &str, action: &str| AccountPermissionCheck {
        id: id.to_string(),
        action: action.to_string(),
        bucket: Some(bucket.to_string()),
        auth_type: Some("REST-HEADER".to_string()),
    };
    vec![
        s3_bucket_check("0", "s3:PutBucketPolicy"),
        s3_bucket_check("1", "s3:DeleteBucketPolicy"),
        s3_bucket_check("2", "s3:PutBucketEncryption"),
        s3_bucket_check("3", cors_action),
        s3_bucket_check("4", "s3:PutBucketTagging"),
        s3_bucket_check("5", "s3:PutBucketVersioning"),
        AccountPermissionCheck {
            id: "6".to_string(),
            action: "admin:SetBucketQuota".to_string(),
            bucket: None,
            auth_type: None,
        },
        s3_bucket_check("7", "s3:PutBucketObjectLockConfiguration"),
    ]
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RustfsAdminError {
    pub code: String,
    pub status: Option<u16>,
    pub request_id: Option<String>,
    pub transient: bool,
}

impl RustfsAdminError {
    pub(crate) fn protocol(code: &str) -> Self {
        Self {
            code: code.to_string(),
            status: None,
            request_id: None,
            transient: false,
        }
    }

    pub(crate) fn is_not_found(&self) -> bool {
        matches!(
            self.code.as_str(),
            "NOT_FOUND" | "NoSuchUser" | "NoSuchGroup" | "NoSuchPolicy" | "NoSuchEntity"
        )
    }
}

impl std::fmt::Display for RustfsAdminError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "admin request failed: code={} status={} request_id={}",
            self.code,
            self.status
                .map(|status| status.to_string())
                .unwrap_or_else(|| "unknown".to_string()),
            self.request_id.as_deref().unwrap_or("unknown")
        )
    }
}
impl std::error::Error for RustfsAdminError {}

pub(crate) async fn checked_admin_request(
    transport: &RustfsAdminTransport,
    method: Method,
    path: &str,
    query: &[(&str, &str)],
    body: Vec<u8>,
    content_type: Option<&str>,
) -> AdminResult<RustfsAdminResponse> {
    if !path.starts_with('/') {
        return Err(RustfsAdminError::protocol("InvalidAdminRequestPath"));
    }
    checked_raw_admin_request(
        transport,
        method,
        &format!("{ADMIN_PREFIX}{path}"),
        query,
        body,
        content_type,
    )
    .await
}

pub(crate) async fn checked_raw_admin_request(
    transport: &RustfsAdminTransport,
    method: Method,
    absolute_path: &str,
    query: &[(&str, &str)],
    body: Vec<u8>,
    content_type: Option<&str>,
) -> AdminResult<RustfsAdminResponse> {
    if !absolute_path.starts_with('/') {
        return Err(RustfsAdminError::protocol("InvalidAdminRequestPath"));
    }
    let response = transport
        .request(method, absolute_path, query, body, content_type)
        .await
        .map_err(|_| RustfsAdminError {
            code: "AdminTransportError".to_string(),
            status: None,
            request_id: None,
            transient: true,
        })?;
    if !(200..300).contains(&response.status) {
        return Err(RustfsAdminError {
            code: admin_error_code(&response.body)
                .unwrap_or_else(|| "AdminRequestFailed".to_string()),
            status: Some(response.status),
            request_id: response.request_id,
            transient: response.status == 408 || response.status == 429 || response.status >= 500,
        });
    }
    Ok(response)
}

#[derive(Debug, Clone)]
pub(crate) struct RustfsIdentityAdminClient {
    transport: RustfsAdminTransport,
}

pub(crate) struct RustfsIdentityInventory {
    pub names: Vec<String>,
    pub response: RustfsAdminResponse,
}

impl RustfsIdentityAdminClient {
    pub(crate) fn from_transport(transport: RustfsAdminTransport) -> Self {
        Self { transport }
    }

    async fn request(
        &self,
        method: Method,
        path: &str,
        query: &[(&str, &str)],
        body: Vec<u8>,
        content_type: Option<&str>,
    ) -> AdminResult<Vec<u8>> {
        Ok(
            checked_admin_request(&self.transport, method, path, query, body, content_type)
                .await?
                .body,
        )
    }

    pub(crate) async fn users_with_prefix(&self, prefix: &str) -> AdminResult<Vec<String>> {
        Ok(self
            .users_inventory()
            .await?
            .names
            .into_iter()
            .filter(|name| name.starts_with(prefix))
            .collect())
    }

    pub(crate) async fn users_inventory(&self) -> AdminResult<RustfsIdentityInventory> {
        self.inventory("users", "InvalidListUsersResponse").await
    }

    pub(crate) async fn inventory(
        &self,
        collection: &str,
        invalid_response: &str,
    ) -> AdminResult<RustfsIdentityInventory> {
        let mut names = std::collections::BTreeSet::new();
        let mut seen = std::collections::BTreeSet::new();
        let mut token = None::<String>;
        let invalid = || RustfsAdminError::protocol(invalid_response);
        loop {
            let mut query = vec![("pageSize", "100")];
            if let Some(token) = &token {
                query.push(("pageToken", token));
            }
            let response = checked_admin_request(
                &self.transport,
                Method::GET,
                &format!("/{collection}"),
                &query,
                Vec::new(),
                None,
            )
            .await?;
            let value: Value = serde_json::from_slice(&response.body).map_err(|_| invalid())?;
            for row in value[collection].as_array().ok_or_else(invalid)? {
                let name = row["name"]
                    .as_str()
                    .and_then(|s| s.strip_prefix(&format!("{collection}/")))
                    .filter(|s| !s.is_empty() && !s.contains('/'))
                    .ok_or_else(invalid)?;
                if !names.insert(name.to_owned()) {
                    return Err(invalid());
                }
            }
            let Some(next) = value.get("nextPageToken") else {
                return Ok(RustfsIdentityInventory {
                    names: names.into_iter().collect(),
                    response,
                });
            };
            let next = next
                .as_str()
                .filter(|s| !s.is_empty())
                .ok_or_else(invalid)?
                .to_owned();
            if !seen.insert(next.clone()) {
                return Err(invalid());
            }
            token = Some(next);
        }
    }

    pub(crate) async fn resource(&self, collection: &str, id: &str) -> AdminResult<Value> {
        let path = resource_path(collection, id)?;
        let bytes = self
            .request(Method::GET, &path, &[], Vec::new(), None)
            .await?;
        let result: Value = serde_json::from_slice(&bytes)
            .map_err(|_| RustfsAdminError::protocol("InvalidResource"))?;
        if result["name"] != format!("{collection}/{id}") {
            return Err(RustfsAdminError::protocol("WrongResource"));
        }
        Ok(result)
    }

    pub(crate) async fn delete(&self, collection: &str, id: &str) -> AdminResult<()> {
        let current = match self.resource(collection, id).await {
            Ok(record) => record,
            Err(error) if error.is_not_found() => return Ok(()),
            Err(error) => return Err(error),
        };
        let path = resource_path(collection, id)?;
        match self
            .request(
                Method::DELETE,
                &path,
                &[("etag", revision(&current)?)],
                Vec::new(),
                None,
            )
            .await
        {
            Ok(_) => Ok(()),
            Err(error) if error.is_not_found() => Ok(()),
            Err(error) => Err(error),
        }
    }

    pub(crate) async fn create_user(&self, access_key: &str, secret_key: &str) -> AdminResult<()> {
        self.request(
            Method::POST,
            "/users",
            &[("userId", access_key)],
            json!({"secretKey":secret_key}).to_string().into_bytes(),
            Some("application/json"),
        )
        .await?;
        Ok(())
    }

    pub(crate) async fn set_user_secret_key(
        &self,
        access_key: &str,
        secret_key: &str,
    ) -> AdminResult<()> {
        let user = self.resource("users", access_key).await?;
        let body = json!({"newSecretKey":secret_key, "etag":revision(&user)?});
        let path = format!("{}:resetSecret", resource_path("users", access_key)?);
        self.request(
            Method::POST,
            &path,
            &[],
            body.to_string().into_bytes(),
            Some("application/json"),
        )
        .await?;
        Ok(())
    }

    pub(crate) async fn remove_user(&self, access_key: &str) -> AdminResult<()> {
        self.delete("users", access_key).await
    }

    pub(crate) async fn policies_with_prefix(&self, prefix: &str) -> AdminResult<Vec<String>> {
        Ok(self
            .policies_inventory()
            .await?
            .names
            .into_iter()
            .filter(|name| name.starts_with(prefix))
            .collect())
    }

    pub(crate) async fn policies_inventory(&self) -> AdminResult<RustfsIdentityInventory> {
        self.inventory("policies", "InvalidListPoliciesResponse")
            .await
    }

    pub(crate) async fn create_policy(&self, name: &str, document: &str) -> AdminResult<()> {
        let document: Value = serde_json::from_str(document)
            .map_err(|_| RustfsAdminError::protocol("InvalidPolicyDocument"))?;
        self.request(
            Method::POST,
            "/policies",
            &[("policyId", name)],
            json!({"document":document}).to_string().into_bytes(),
            Some("application/json"),
        )
        .await?;
        Ok(())
    }

    pub(crate) async fn remove_policy(&self, name: &str) -> AdminResult<()> {
        self.delete("policies", name).await
    }

    pub(crate) async fn attach_policy(
        &self,
        policy: &str,
        principal: &str,
        is_group: bool,
    ) -> AdminResult<()> {
        self.change_policy_attachment("/policyBindings:attach", policy, principal, is_group)
            .await
    }

    pub(crate) async fn detach_policy(
        &self,
        policy: &str,
        principal: &str,
        is_group: bool,
    ) -> AdminResult<()> {
        self.change_policy_attachment("/policyBindings:detach", policy, principal, is_group)
            .await
    }

    async fn user_access_only(&self) -> AdminResult<bool> {
        let raw = self
            .request(Method::GET, "/apiCapabilities", &[], Vec::new(), None)
            .await?;
        let invalid = || RustfsAdminError::protocol("InvalidCapabilities");
        let doc: Value = serde_json::from_slice(&raw).map_err(|_| invalid())?;
        if doc["apiVersion"] != "v5" || doc["name"] != "apiCapabilities" {
            return Err(invalid());
        }
        let methods = doc["methods"].as_array().ok_or_else(invalid)?;
        if doc["features"]
            .as_array()
            .is_some_and(|features| features.iter().any(|f| f == "USER_ACCESS_POLICIES_ONLY"))
        {
            if !methods.iter().any(|m| m == "SetUserAccess") {
                return Err(invalid());
            }
            return Ok(true);
        }
        Ok(false)
    }

    async fn direct_access(&self, principal: &str) -> AdminResult<DirectAccess> {
        let path = resource_path("users", principal)?;
        let raw = self
            .request(Method::GET, &path, &[("view", "DETAIL")], Vec::new(), None)
            .await?;
        DirectAccess::decode(principal, &raw)
    }

    async fn change_policy_attachment(
        &self,
        path: &str,
        policy: &str,
        principal: &str,
        is_group: bool,
    ) -> AdminResult<()> {
        if !is_group && self.user_access_only().await? {
            let mut access = self.direct_access(principal).await?;
            let grant = format!("policies/{policy}");
            match path {
                "/policyBindings:attach" => access.policies.insert(grant),
                "/policyBindings:detach" => access.policies.remove(&grant),
                _ => return Err(RustfsAdminError::protocol("InvalidBindingAction")),
            };
            // A no-op must still pass the server write permission and revision checks.
            let resource = format!("{}:setAccess", resource_path("users", principal)?);
            let body = json!({"policies":access.policies, "etag":access.etag}).to_string();
            let raw = self
                .request(
                    Method::POST,
                    &resource,
                    &[],
                    body.into_bytes(),
                    Some("application/json"),
                )
                .await?;
            let invalid = || RustfsAdminError::protocol("InvalidAccessReceipt");
            let receipt: Value = serde_json::from_slice(&raw).map_err(|_| invalid())?;
            let after = self.direct_access(principal).await?;
            if receipt["name"] != principal_name(principal, false)
                || receipt["accessEtag"] != after.etag
                || access.policies != after.policies
            {
                return Err(invalid());
            }
            return Ok(());
        }
        let binding = self.binding(principal, is_group).await?;
        let body = policy_attachment_body(policy, principal, is_group, revision(&binding)?)?;
        self.request(Method::POST, path, &[], body, Some("application/json"))
            .await?;
        Ok(())
    }

    pub(crate) async fn policy_attached(
        &self,
        policy: &str,
        principal: &str,
        is_group: bool,
    ) -> AdminResult<bool> {
        if !is_group && self.user_access_only().await? {
            return match self.direct_access(principal).await {
                Ok(access) => Ok(access.policies.contains(&format!("policies/{policy}"))),
                Err(error) if error.is_not_found() => Ok(false),
                Err(error) => Err(error),
            };
        }
        let binding = match self.binding(principal, is_group).await {
            Ok(value) => value,
            Err(error) if error.is_not_found() => return Ok(false),
            Err(error) => return Err(error),
        };
        let policies = binding["policies"]
            .as_array()
            .ok_or_else(|| RustfsAdminError::protocol("InvalidPolicyList"))?;
        Ok(policies.iter().any(|p| p == &format!("policies/{policy}")))
    }

    async fn binding(&self, principal: &str, is_group: bool) -> AdminResult<Value> {
        let name = principal_name(principal, is_group);
        let query = json!({"principals":[name]});
        let bytes = self
            .request(
                Method::POST,
                "/policyBindings:search",
                &[],
                query.to_string().into_bytes(),
                Some("application/json"),
            )
            .await?;
        let invalid = || RustfsAdminError::protocol("InvalidPolicyAttachmentReadback");
        let mut result: Value = serde_json::from_slice(&bytes).map_err(|_| invalid())?;
        if result.get("nextPageToken").is_some()
            || result["policyBindings"].as_array().map(Vec::len) != Some(1)
            || result["policyBindings"][0]["principal"] != name
        {
            return Err(invalid());
        }
        Ok(result["policyBindings"][0].take())
    }

    #[cfg(test)]
    pub(crate) async fn query_account_permissions(
        &self,
        checks: &[AccountPermissionCheck],
    ) -> AdminResult<Vec<AccountPermissionDecision>> {
        let body = serde_json::to_vec(&json!({ "checks": checks }))
            .map_err(|_| RustfsAdminError::protocol("EncodeAccountPermissionsRequest"))?;
        let response = checked_raw_admin_request(
            &self.transport,
            Method::POST,
            ACCOUNT_PERMISSIONS_PATH,
            &[],
            body,
            Some("application/json"),
        )
        .await?;
        let envelope: AccountPermissionsEnvelope = serde_json::from_slice(&response.body)
            .map_err(|_| RustfsAdminError::protocol("InvalidAccountPermissionsResponse"))?;
        if envelope.results.len() != checks.len() {
            return Err(RustfsAdminError::protocol(
                "IncompleteAccountPermissionsResponse",
            ));
        }
        Ok(envelope.results)
    }
}

pub(crate) fn resource_path(collection: &str, id: &str) -> AdminResult<String> {
    let invalid = || RustfsAdminError::protocol("InvalidResourceId");
    if id.is_empty()
        || matches!(id, "." | "..")
        || id.contains(['/', '\\'])
        || id.chars().any(char::is_control)
    {
        return Err(invalid());
    }
    let mut url = reqwest::Url::parse("http://localhost/").map_err(|_| invalid())?;
    url.path_segments_mut()
        .map_err(|_| invalid())?
        .push(collection)
        .push(id);
    Ok(url.path().to_owned())
}

pub(crate) fn revision(record: &Value) -> AdminResult<&str> {
    record["etag"]
        .as_str()
        .filter(|tag| !tag.is_empty())
        .ok_or_else(|| RustfsAdminError::protocol("MissingRevision"))
}

struct DirectAccess {
    etag: String,
    policies: std::collections::BTreeSet<String>,
}

impl DirectAccess {
    // Replacing a direct assignment is safe only with the complete list from
    // this exact user's access revision. Never treat a partial view as empty.
    fn decode(principal: &str, raw: &[u8]) -> AdminResult<Self> {
        let invalid = || RustfsAdminError::protocol("IncompleteUserAccess");
        let doc: Value = serde_json::from_slice(raw).map_err(|_| invalid())?;
        if doc["name"] != principal_name(principal, false)
            || doc["accessKey"] != principal
            || doc["policyStatus"]["state"] != "AVAILABLE"
        {
            return Err(invalid());
        }
        let etag = doc["accessEtag"]
            .as_str()
            .filter(|s| !s.is_empty())
            .ok_or_else(invalid)?
            .to_owned();
        let mut policies = std::collections::BTreeSet::new();
        for item in doc["policies"].as_array().ok_or_else(invalid)? {
            let name = item.as_str().ok_or_else(invalid)?;
            if !name
                .strip_prefix("policies/")
                .is_some_and(|id| !id.is_empty() && !id.contains(['/', ',']))
                || !policies.insert(name.to_owned())
            {
                return Err(invalid());
            }
        }
        Ok(Self { etag, policies })
    }
}

fn principal_name(principal: &str, is_group: bool) -> String {
    let collection = if is_group { "groups" } else { "users" };
    format!("{collection}/{principal}")
}

pub(crate) fn policy_attachment_body(
    policy: &str,
    principal: &str,
    is_group: bool,
    etag: &str,
) -> AdminResult<Vec<u8>> {
    serde_json::to_vec(&json!({"policies":[format!("policies/{policy}")],"principal":principal_name(principal,is_group),"etag":etag}))
        .map_err(|_|RustfsAdminError::protocol("EncodePolicyAttachmentRequest"))
}

pub(crate) fn admin_error_code(body: &[u8]) -> Option<String> {
    if let Ok(value) = serde_json::from_slice::<Value>(body)
        && let Some(code) = value
            .pointer("/error/status")
            .or_else(|| value.get("Code"))
            .or_else(|| value.get("code"))
            .and_then(Value::as_str)
    {
        return Some(code.to_string());
    }
    let text = std::str::from_utf8(body).ok()?;
    let start = text.find("<Code>")? + "<Code>".len();
    let end = text[start..].find("</Code>")? + start;
    Some(text[start..end].to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{Router, body::to_bytes, http::StatusCode, routing::any};
    use std::sync::{Arc, Mutex};

    #[test]
    fn direct_access_requires_a_complete_user_bound_revision() {
        let user = json!({"name":"users/a","accessKey":"a","policyStatus":{"state":"AVAILABLE"},
            "accessEtag":"access","etag":"identity","policies":["policies/a","policies/b"]});
        let decode = |doc: &Value| DirectAccess::decode("a", doc.to_string().as_bytes());
        let record = decode(&user).unwrap();
        assert_eq!(record.etag, "access");
        assert_eq!(record.policies.len(), 2);
        for (field, value) in [
            ("policies", json!(null)),
            ("accessEtag", json!(null)),
            ("name", json!("users/b")),
            ("accessKey", json!("b")),
            ("policyStatus", json!({"state":"PARTIAL"})),
            ("policies", json!(["groups/a"])),
            ("policies", json!(["policies/a", "policies/a"])),
        ] {
            let mut bad = user.clone();
            bad[field] = value;
            assert!(decode(&bad).is_err());
        }
    }

    #[tokio::test]
    async fn native_secret_rotation_uses_dedicated_signed_wire_api() {
        let captured = Arc::new(Mutex::new(Vec::new()));
        let requests = captured.clone();
        let app = Router::new().fallback(any(move |request: axum::extract::Request| {
            let requests = requests.clone();
            async move {
                let (parts, body) = request.into_parts();
                let bytes = to_bytes(body, 4096).await.expect("body");
                requests.lock().expect("requests").push((
                    parts.method,
                    parts.uri,
                    parts.headers,
                    if bytes.is_empty() {
                        Value::Null
                    } else {
                        serde_json::from_slice::<Value>(&bytes).expect("json")
                    },
                ));
                (
                    StatusCode::OK,
                    r#"{"name":"users/owned-user","etag":"revision-1"}"#,
                )
            }
        }));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener");
        let endpoint = format!("http://{}", listener.local_addr().expect("address"));
        let server = tokio::spawn(async move { axum::serve(listener, app).await.expect("server") });
        let transport = RustfsAdminTransport::new(
            &endpoint,
            "us-east-1",
            "admin-access",
            "admin-secret",
            None,
            "wire-test",
        )
        .expect("transport");
        let client = RustfsIdentityAdminClient::from_transport(transport);
        client
            .create_user("owned-user", "old-secret")
            .await
            .expect("create");
        client
            .set_user_secret_key("owned-user", "new-secret")
            .await
            .expect("rotation");
        let requests = captured.lock().expect("requests");
        assert_eq!(requests.len(), 3);
        assert_eq!(requests[0].0, Method::POST);
        assert_eq!(requests[0].1.path(), "/rustfs/admin/v5/users");
        assert_eq!(requests[0].1.query(), Some("userId=owned-user"));
        assert_eq!(requests[0].3, json!({ "secretKey": "old-secret" }));
        assert_eq!(requests[1].0, Method::GET);
        assert_eq!(requests[1].1.path(), "/rustfs/admin/v5/users/owned-user");
        let rotation = &requests[2];
        assert_eq!(rotation.0, Method::POST);
        assert_eq!(
            rotation.1.path(),
            "/rustfs/admin/v5/users/owned-user:resetSecret"
        );
        assert_eq!(rotation.1.query(), None);
        assert_eq!(
            rotation.3,
            json!({ "newSecretKey": "new-secret","etag":"revision-1" })
        );
        assert!(
            rotation
                .2
                .get("authorization")
                .expect("signature")
                .to_str()
                .expect("text")
                .starts_with("AWS4-HMAC-SHA256 Credential=admin-access/")
        );
        server.abort();
    }

    #[tokio::test]
    async fn admin_failures_preserve_status_and_drop_response_messages() {
        let app = Router::new().fallback(any(|| async {
            (
                StatusCode::FORBIDDEN,
                "<Error><Code>AccessDenied</Code><Message>private-secret</Message></Error>",
            )
        }));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener");
        let endpoint = format!("http://{}", listener.local_addr().expect("address"));
        let server = tokio::spawn(async move { axum::serve(listener, app).await.expect("server") });
        let transport = RustfsAdminTransport::new(
            &endpoint,
            "us-east-1",
            "admin-access",
            "admin-secret",
            None,
            "wire-test",
        )
        .expect("transport");
        let client = RustfsIdentityAdminClient::from_transport(transport);
        let error = client
            .set_user_secret_key("owned-user", "new-secret")
            .await
            .expect_err("denied");
        assert_eq!(error.code, "AccessDenied");
        assert_eq!(error.status, Some(403));
        assert!(!error.transient);
        assert!(!format!("{error:#}").contains("private-secret"));
        assert!(!format!("{client:?}").contains("admin-secret"));
        server.abort();
    }

    #[tokio::test]
    async fn identity_inventory_keeps_response_receipts_and_exact_local_names() {
        let paths = Arc::new(Mutex::new(Vec::new()));
        let observed = paths.clone();
        let app = Router::new().fallback(any(move |request: axum::extract::Request| {
            let observed = observed.clone();
            async move {
                assert_eq!(request.method(), Method::GET);
                assert!(request.headers().contains_key("authorization"));
                let path = request.uri().path().to_string();
                observed.lock().expect("paths").push(path.clone());
                let body = if path.ends_with("/users") {
                    if request.uri().query().is_some_and(|q|q.contains("pageToken=second")){
                        r#"{"users":[{"name":"users/owned-user-other","status":"DISABLED"}]}"#
                    }else{
                        r#"{"users":[{"name":"users/owned-user","status":"ENABLED"}],"nextPageToken":"second"}"#
                    }
                } else {
                    r#"{"policies":[{"name":"policies/owned-policy","document":{"Version":"2012-10-17"}}]}"#
                };
                (StatusCode::OK, [("x-amz-request-id", "local-pod-request")], body)
            }
        }));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener");
        let endpoint = format!("http://{}", listener.local_addr().expect("address"));
        let server = tokio::spawn(async move { axum::serve(listener, app).await.expect("server") });
        let transport = RustfsAdminTransport::new(
            &endpoint,
            "us-east-1",
            "admin-access",
            "admin-secret",
            None,
            "inventory-test",
        )
        .expect("transport");
        let client = RustfsIdentityAdminClient::from_transport(transport);
        let users = client.users_inventory().await.expect("users");
        assert_eq!(users.names, ["owned-user", "owned-user-other"]);
        assert_eq!(users.response.status, 200);
        assert_eq!(
            users.response.request_id.as_deref(),
            Some("local-pod-request")
        );
        assert_eq!(
            serde_json::from_slice::<Value>(&users.response.body).expect("body")["users"][0]["status"],
            "DISABLED"
        );
        let policies = client.policies_inventory().await.expect("policies");
        assert_eq!(policies.names, ["owned-policy"]);
        assert_eq!(
            *paths.lock().expect("paths"),
            [
                "/rustfs/admin/v5/users",
                "/rustfs/admin/v5/users",
                "/rustfs/admin/v5/policies"
            ]
        );
        server.abort();
    }

    #[tokio::test]
    async fn malformed_successful_inventory_response_does_not_prove_absence() {
        let app = Router::new().fallback(any(|| async { (StatusCode::OK, "[]") }));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener");
        let endpoint = format!("http://{}", listener.local_addr().expect("address"));
        let server = tokio::spawn(async move { axum::serve(listener, app).await.expect("server") });
        let transport = RustfsAdminTransport::new(
            &endpoint,
            "us-east-1",
            "admin-access",
            "admin-secret",
            None,
            "inventory-test",
        )
        .expect("transport");
        let client = RustfsIdentityAdminClient::from_transport(transport);
        let error = client
            .users_inventory()
            .await
            .err()
            .expect("malformed response");
        assert_eq!(error.code, "InvalidListUsersResponse");
        assert!(client.policies_inventory().await.is_err());
        server.abort();
    }

    #[tokio::test]
    async fn console_bucket_settings_permissions_batch_signs_v4_wire_and_classifies_400() {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let observed = seen.clone();
        let app = Router::new().fallback(any(move |request: axum::extract::Request| {
            let observed = observed.clone();
            async move {
                let (parts, body) = request.into_parts();
                let bytes = to_bytes(body, 64 * 1024).await.expect("body");
                let payload: Value = serde_json::from_slice(&bytes).expect("json");
                observed.lock().expect("seen").push((
                    parts.method,
                    parts.uri.path().to_string(),
                    parts.headers,
                    payload.clone(),
                ));
                let checks = payload["checks"].as_array().expect("checks array");
                if checks
                    .iter()
                    .any(|item| item["action"] == "s3:InvalidBucketCORS")
                {
                    return (
                        StatusCode::BAD_REQUEST,
                        "<Error><Code>InvalidRequest</Code><Message>invalid permission action</Message></Error>"
                            .to_string(),
                    );
                }
                let results: Vec<Value> = checks
                    .iter()
                    .map(|item| json!({ "id": item["id"], "decision": "allowed" }))
                    .collect();
                (
                    StatusCode::OK,
                    serde_json::to_string(&json!({ "results": results })).expect("response json"),
                )
            }
        }));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener");
        let endpoint = format!("http://{}", listener.local_addr().expect("address"));
        let server = tokio::spawn(async move { axum::serve(listener, app).await.expect("server") });
        let transport = RustfsAdminTransport::new(
            &endpoint,
            "us-east-1",
            "admin-access",
            "admin-secret",
            None,
            "permissions-wire-test",
        )
        .expect("transport");
        let client = RustfsIdentityAdminClient::from_transport(transport);

        for cors_action in ["s3:PutBucketCORS", "s3:PutBucketCors"] {
            let checks = console_bucket_settings_permission_checks("repro-bucket", cors_action);
            let decisions = client
                .query_account_permissions(&checks)
                .await
                .expect("bucket settings permissions batch");
            assert_eq!(decisions.len(), 8);
            assert!(decisions.iter().all(|item| item.decision == "allowed"));
        }

        let bad_checks =
            console_bucket_settings_permission_checks("repro-bucket", "s3:InvalidBucketCORS");
        let error = client
            .query_account_permissions(&bad_checks)
            .await
            .expect_err("unrecognized action must fail closed");
        assert_eq!(error.code, "InvalidRequest");
        assert_eq!(error.status, Some(400));
        assert!(!error.transient);

        let recorded = seen.lock().expect("seen");
        assert_eq!(recorded.len(), 3);
        assert_eq!(recorded[0].0, Method::POST);
        assert_eq!(recorded[0].1, "/rustfs/admin/v4/account/permissions");
        assert_eq!(recorded[0].3["checks"][3]["action"], "s3:PutBucketCORS");
        assert_eq!(recorded[1].3["checks"][3]["action"], "s3:PutBucketCors");
        assert!(
            recorded[0]
                .2
                .get("authorization")
                .expect("sigv4")
                .to_str()
                .expect("header")
                .starts_with("AWS4-HMAC-SHA256 Credential=admin-access/")
        );
        server.abort();
    }
}
