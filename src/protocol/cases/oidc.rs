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

use anyhow::{Result, anyhow, ensure};
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};

use crate::protocol::{
    authorization::{
        ProtocolActorSource, ProtocolAuthorizationDimensions, ProtocolGrantSource,
        ProtocolPolicyEffect,
    },
    cases::{
        CaseContext, ProtocolCaseExecution,
        authz::{expect_access_denied, expect_eventual_value, expect_ok},
    },
    catalog::{
        OIDC_CONFIG_UPDATE_PRESERVATION, OIDC_CONSOLE_DISTRIBUTED, OIDC_CONSOLE_ISOLATION,
        OIDC_CONSOLE_LOGIN, OIDC_WEB_IDENTITY_BASIC,
    },
    clients::{console_login, web_identity::oidc_parent},
    credentials::{ActorCredential, ExternalIdentityCredential, WebIdentityToken},
    fixture::{
        naming::ProtocolResourceNamer,
        registry::{ResourceKind, ResourceRegistry, ResourceState},
        resources::{create_registered_s3_bucket, transition_external},
    },
    ports::{
        ActorS3ClientFactory, ProtocolBucketPort, ProtocolExternalIdentityPort,
        ProtocolListingPort, ProtocolObjectPort, ProtocolOidcConfigAdminPort,
        ProtocolOidcProviderConfigUpdate, ProtocolPolicyAdminPort, ProtocolWebIdentityRequest,
        ProtocolWebIdentityStsPort,
    },
    reporting::{ProtocolAssertion, ProtocolAssertionClass, ProtocolExchangeSummary},
};

pub(crate) struct OidcCaseServices<'a, A, S, F> {
    pub(crate) namer: &'a ProtocolResourceNamer,
    pub(crate) admin: &'a A,
    pub(crate) admin_s3: &'a S,
    pub(crate) external_identity: &'a dyn ProtocolExternalIdentityPort,
    pub(crate) web_identity_sts: &'a dyn ProtocolWebIdentityStsPort,
    pub(crate) actor_clients: &'a F,
}

pub(crate) async fn run_oidc_case<A, S, F>(
    case_id: &str,
    registry: &mut ResourceRegistry,
    services: OidcCaseServices<'_, A, S, F>,
) -> ProtocolCaseExecution
where
    A: ProtocolPolicyAdminPort + ProtocolOidcConfigAdminPort,
    S: ProtocolBucketPort + ProtocolObjectPort,
    F: ActorS3ClientFactory,
{
    let mut context = oidc_context(case_id);
    let result = if case_id == OIDC_CONFIG_UPDATE_PRESERVATION {
        run_config_update_preservation(case_id, registry, &services, &mut context).await
    } else if matches!(
        case_id,
        OIDC_WEB_IDENTITY_BASIC
            | OIDC_CONSOLE_LOGIN
            | OIDC_CONSOLE_DISTRIBUTED
            | OIDC_CONSOLE_ISOLATION
    ) {
        run_login(case_id, registry, &services, &mut context).await
    } else {
        Err(anyhow!("unsupported OIDC case {case_id}"))
    };
    context.finish(result)
}

fn record_oidc_admin_ok(
    context: &mut CaseContext,
    method: &str,
    operation: &str,
    provider_id: &str,
) {
    let resource = if method == "GET" {
        "/rustfs/admin/v3/oidc/config".to_string()
    } else {
        format!("/rustfs/admin/v3/oidc/config/{provider_id}")
    };
    context.assertions.push(ProtocolAssertion {
        actor_id: "admin".to_string(),
        actor_source: ProtocolActorSource::Admin,
        grant_source: ProtocolGrantSource::AdminCredential,
        policy_effect: ProtocolPolicyEffect::Allow,
        operation: operation.to_string(),
        bucket: provider_id.to_string(),
        object_key: None,
        expected: ProtocolAssertionClass::Ok,
        actual: ProtocolAssertionClass::Ok,
        raw_error_code: None,
        expected_http_status: None,
        http_status: None,
        request_id: None,
        retry_count: 0,
        elapsed_millis: 0,
        phase: context.current_phase.clone(),
        eventual_consistency: None,
        exchange: ProtocolExchangeSummary {
            method: method.to_string(),
            resource,
            allowed_response_headers: BTreeMap::new(),
            status: None,
            s3_error_code: None,
            request_id: None,
            duration_millis: 0,
        },
    });
}

/// Verifies that updating an OIDC provider config without specifying `allowed_groups`,
/// `allowed_groups_claim`, `issuer`, or `hide_from_ui` preserves all four fields intact.
async fn run_config_update_preservation<A, S, F>(
    case_id: &str,
    registry: &mut ResourceRegistry,
    services: &OidcCaseServices<'_, A, S, F>,
    context: &mut CaseContext,
) -> Result<()>
where
    A: ProtocolOidcConfigAdminPort,
{
    let provider_id = services.namer.oidc_provider(case_id, 0)?;
    let provider_handle = registry.plan(
        ResourceKind::OidcProvider,
        &provider_id,
        case_id,
        Vec::new(),
    )?;
    let base_issuer = services
        .external_identity
        .coordinates()
        .issuer
        .trim_end_matches('/')
        .to_string();
    let config_url = format!("{base_issuer}/.well-known/openid-configuration");
    let expected_groups = vec!["platform-admins".to_string(), "storage-ops".to_string()];
    let expected_groups_claim = Some("groups".to_string());
    let expected_issuer = Some(format!("{base_issuer}/preservation-check"));
    let expected_hide_from_ui = Some(true);

    let initial = ProtocolOidcProviderConfigUpdate {
        enabled: true,
        display_name: "S3Chaos OIDC Preservation Initial".to_string(),
        config_url: config_url.clone(),
        client_id: "s3chaos-oidc-preservation-client".to_string(),
        scopes: vec!["openid".to_string(), "profile".to_string()],
        allowed_groups: Some(expected_groups.clone()),
        allowed_groups_claim: expected_groups_claim.clone(),
        issuer: expected_issuer.clone(),
        hide_from_ui: expected_hide_from_ui,
    };

    context.current_phase = "assertion".to_string();
    transition_external(
        registry,
        &provider_handle,
        &format!("create disposable OIDC provider {provider_id}"),
        services
            .admin
            .put_oidc_provider_config(&provider_id, &initial),
    )
    .await?;
    record_oidc_admin_ok(context, "PUT", "put-oidc-config-create", &provider_id);

    let check_result: Result<()> = async {
        let before = services
            .admin
            .get_oidc_config()
            .await
            .map_err(|err| anyhow!("get OIDC config before update failed: {err}"))?;
        let created = before
            .iter()
            .find(|entry| entry.provider_id == provider_id)
            .ok_or_else(|| {
                anyhow!("created OIDC provider {provider_id} missing from GET /oidc/config")
            })?;
        ensure!(
            created.allowed_groups == expected_groups
                && created.allowed_groups_claim == expected_groups_claim
                && created.issuer == expected_issuer
                && created.hide_from_ui == expected_hide_from_ui,
            "initial OIDC provider {provider_id} did not store expected fields: {created:?}"
        );
        record_oidc_admin_ok(
            context,
            "GET",
            "get-oidc-config-before-update",
            &provider_id,
        );

        let partial_update = ProtocolOidcProviderConfigUpdate {
            enabled: true,
            display_name: "S3Chaos OIDC Preservation Updated".to_string(),
            config_url,
            client_id: "s3chaos-oidc-preservation-client".to_string(),
            scopes: vec!["openid".to_string(), "profile".to_string()],
            allowed_groups: None,
            allowed_groups_claim: None,
            issuer: None,
            hide_from_ui: None,
        };
        services
            .admin
            .put_oidc_provider_config(&provider_id, &partial_update)
            .await
            .map_err(|err| {
                anyhow!("partial update of OIDC provider {provider_id} failed: {err}")
            })?;
        record_oidc_admin_ok(
            context,
            "PUT",
            "put-oidc-config-partial-update",
            &provider_id,
        );

        let after = services
            .admin
            .get_oidc_config()
            .await
            .map_err(|err| anyhow!("get OIDC config after update failed: {err}"))?;
        let updated = after
            .iter()
            .find(|entry| entry.provider_id == provider_id)
            .ok_or_else(|| {
                anyhow!("updated OIDC provider {provider_id} missing from GET /oidc/config")
            })?;
        ensure!(
            updated.display_name == "S3Chaos OIDC Preservation Updated",
            "OIDC partial update did not persist display_name: {:?}",
            updated.display_name
        );
        ensure!(
            updated.allowed_groups == expected_groups,
            "OIDC partial update dropped or altered allowed_groups: expected {:?}, got {:?}",
            expected_groups,
            updated.allowed_groups
        );
        ensure!(
            updated.allowed_groups_claim == expected_groups_claim,
            "OIDC partial update dropped or altered allowed_groups_claim: expected {:?}, got {:?}",
            expected_groups_claim,
            updated.allowed_groups_claim
        );
        ensure!(
            updated.issuer == expected_issuer,
            "OIDC partial update dropped or altered issuer: expected {:?}, got {:?}",
            expected_issuer,
            updated.issuer
        );
        ensure!(
            updated.hide_from_ui == expected_hide_from_ui,
            "OIDC partial update dropped or altered hide_from_ui: expected {:?}, got {:?}",
            expected_hide_from_ui,
            updated.hide_from_ui
        );
        record_oidc_admin_ok(context, "GET", "get-oidc-config-after-update", &provider_id);
        Ok(())
    }
    .await;

    registry.transition(&provider_handle.id, ResourceState::CleanupAttempted, None)?;
    let cleanup_result = match services
        .admin
        .delete_oidc_provider_config(&provider_id)
        .await
    {
        Ok(()) => {
            record_oidc_admin_ok(
                context,
                "DELETE",
                "delete-oidc-config-cleanup",
                &provider_id,
            );
            match services.admin.get_oidc_config().await {
                Ok(remaining)
                    if !remaining
                        .iter()
                        .any(|entry| entry.provider_id == provider_id) =>
                {
                    registry.transition(&provider_handle.id, ResourceState::Cleaned, None)?;
                    record_oidc_admin_ok(
                        context,
                        "GET",
                        "get-oidc-config-after-cleanup",
                        &provider_id,
                    );
                    Ok(())
                }
                Ok(_) => {
                    let message = format!(
                        "disposable OIDC provider {provider_id} remained visible after DELETE /oidc/config"
                    );
                    registry.transition(
                        &provider_handle.id,
                        ResourceState::Failed,
                        Some(message.clone()),
                    )?;
                    Err(anyhow!(message))
                }
                Err(err) => {
                    let message = format!(
                        "verify absence of disposable OIDC provider {provider_id} failed: {err}"
                    );
                    registry.transition(
                        &provider_handle.id,
                        ResourceState::Failed,
                        Some(message.clone()),
                    )?;
                    Err(anyhow!(message))
                }
            }
        }
        Err(err) => {
            let message = format!("cleanup disposable OIDC provider {provider_id} failed: {err}");
            registry.transition(
                &provider_handle.id,
                ResourceState::Failed,
                Some(message.clone()),
            )?;
            Err(anyhow!(message))
        }
    };
    check_result?;
    cleanup_result
}

fn oidc_context(case_id: &str) -> CaseContext {
    CaseContext::new(
        case_id,
        ProtocolAuthorizationDimensions {
            actor_source: ProtocolActorSource::WebIdentity,
            grant_source: ProtocolGrantSource::OidcClaim,
            policy_effect: ProtocolPolicyEffect::Allow,
        },
    )
}

enum Login {
    Console(String),
    WebIdentity(WebIdentityToken),
}

struct Fixture {
    bucket: String,
    key: String,
    body: &'static [u8],
    subject: ExternalIdentityCredential,
    issuer: String,
    session_id: String,
    login: Login,
}

impl Fixture {
    async fn exchange(
        &self,
        endpoint: &str,
        sts: &dyn ProtocolWebIdentityStsPort,
    ) -> Result<ActorCredential> {
        match &self.login {
            Login::Console(client_id) => {
                console_login::login(
                    endpoint,
                    &self.issuer,
                    client_id,
                    &self.subject,
                    &self.session_id,
                )
                .await
            }
            Login::WebIdentity(token) => sts
                .assume_role_with_web_identity(
                    &ProtocolWebIdentityRequest {
                        duration_seconds: 900,
                        session_policy: None,
                        token: token.clone(),
                    },
                    &self.session_id,
                )
                .await
                .map_err(|error| anyhow!("AssumeRoleWithWebIdentity failed: {error}")),
        }
    }
    fn record(
        &self,
        registry: &mut ResourceRegistry,
        context: &mut CaseContext,
        result: Result<ActorCredential>,
        actor: Option<&str>,
    ) -> Result<ActorCredential> {
        let mut session = match result {
            Ok(session) => session,
            Err(error) => {
                let message = error.to_string();
                registry.transition(
                    &self.session_id,
                    ResourceState::Failed,
                    Some(message.clone()),
                )?;
                return Err(anyhow!(message));
            }
        };
        registry.transition(&self.session_id, ResourceState::Created, None)?;
        if let Some(actor) = actor {
            session.actor_id = actor.into();
        }
        context.add_actor(session.clone());
        Ok(session)
    }
}

async fn prepare<A, S, F>(
    case_id: &str,
    index: usize,
    registry: &mut ResourceRegistry,
    services: &OidcCaseServices<'_, A, S, F>,
    context: &mut CaseContext,
) -> Result<Fixture>
where
    A: ProtocolPolicyAdminPort,
    S: ProtocolBucketPort + ProtocolObjectPort,
    F: ActorS3ClientFactory,
{
    let body: &[u8] = if index == 0 {
        b"oidc-seed"
    } else {
        b"second-user-seed"
    };
    let bucket = services.namer.bucket(case_id, index)?;
    let bucket_handle = registry.plan(ResourceKind::Bucket, &bucket, case_id, Vec::new())?;
    create_registered_s3_bucket(registry, &bucket_handle, services.admin_s3).await?;

    let prefix = format!("cases/{case_id}/");
    let key = format!("{prefix}seed-object");
    let objects =
        registry.plan_object_prefix(&bucket, &prefix, case_id, vec![bucket_handle.id.clone()])?;
    transition_external(
        registry,
        &objects,
        "seed OIDC target object",
        services.admin_s3.put_object(&bucket, &key, body),
    )
    .await?;

    let policy_name = services.namer.iam_policy(case_id, index)?;
    let policy_handle = registry.plan(
        ResourceKind::IamPolicy,
        &policy_name,
        case_id,
        vec![bucket_handle.id.clone()],
    )?;
    let policy = readonly_policy(&bucket)?;
    transition_external(
        registry,
        &policy_handle,
        "create OIDC claim policy",
        services.admin.create_policy(&policy_name, &policy),
    )
    .await?;

    let username = services.namer.iam_user(case_id, index)?;
    let subject_handle = registry.plan_external_identity_subject(
        &username,
        services.external_identity.coordinates(),
        case_id,
        vec![policy_handle.id.clone()],
    )?;
    let subject = ExternalIdentityCredential::generated(&username, &subject_handle.id)?;
    context.add_forbidden_secret(subject.password().to_string());
    let claims = BTreeMap::from([(
        services.external_identity.policy_claim().to_string(),
        vec![policy_name],
    )]);
    transition_external(
        registry,
        &subject_handle,
        "create Keycloak test subject",
        services.external_identity.create_subject(&subject, &claims),
    )
    .await?;

    context.current_phase = "token-exchange".to_string();
    // Register cleanup before the callback can create a session. Keycloak's
    // default public subject is the realm user ID, scoped to its issuer.
    let issuer = services.external_identity.coordinates().issuer;
    let (parent, login) = if case_id != OIDC_WEB_IDENTITY_BASIC {
        context.current_phase = "console-login".into();
        let identity = services
            .external_identity
            .console_identity(&username)
            .await?;
        (
            oidc_parent(&issuer, &identity.subject_id)?,
            Login::Console(identity.client_id),
        )
    } else {
        let token = services.external_identity.issue_id_token(&subject).await?;
        context.add_forbidden_secret(token.expose().to_string());
        (
            services.web_identity_sts.cleanup_parent(&token)?,
            Login::WebIdentity(token),
        )
    };
    let session_handle = registry.plan_sts_session_for_provider(
        parent,
        "openid",
        case_id,
        vec![subject_handle.id, policy_handle.id],
    )?;
    registry.transition(&session_handle.id, ResourceState::Creating, None)?;
    Ok(Fixture {
        bucket,
        key,
        body,
        subject,
        issuer,
        session_id: session_handle.id,
        login,
    })
}

async fn run_login<A, S, F>(
    case_id: &str,
    registry: &mut ResourceRegistry,
    services: &OidcCaseServices<'_, A, S, F>,
    context: &mut CaseContext,
) -> Result<()>
where
    A: ProtocolPolicyAdminPort,
    S: ProtocolBucketPort + ProtocolObjectPort,
    F: ActorS3ClientFactory,
{
    let backends = if case_id == OIDC_CONSOLE_DISTRIBUTED {
        Some(expected_backends(
            &std::env::var("RUSTFS_PROTOCOL_OIDC_BACKENDS").unwrap_or_default(),
        )?)
    } else {
        None
    };
    let first = prepare(case_id, 0, registry, services, context).await?;
    if case_id == OIDC_CONSOLE_ISOLATION {
        let second = prepare(case_id, 1, registry, services, context).await?;
        let endpoint = &registry.target_fingerprint.endpoint;
        let (left, right) = tokio::join!(
            first.exchange(endpoint, services.web_identity_sts),
            second.exchange(endpoint, services.web_identity_sts)
        );
        // Persist both results even when only one exchange succeeded.
        let left = first.record(registry, context, left, Some("console-first"));
        let right = second.record(registry, context, right, Some("console-second"));
        let (left, right) = (left?, right?);
        ensure!(
            left.access_key() != right.access_key()
                && left.session_token() != right.session_token(),
            "concurrent users received the same session material"
        );
        for (own, peer, session) in [(&first, &second, &left), (&second, &first, &right)] {
            let client = services.actor_clients.for_actor(session).await?;
            check_session(
                context,
                own,
                &peer.bucket,
                &session.actor_id,
                &client,
                services.external_identity,
            )
            .await?;
            expect_access_denied(
                context,
                &session.actor_id,
                "read-other-users-object-denied",
                &peer.bucket,
                Some(&peer.key),
                || client.get_object(&peer.bucket, &peer.key),
            )
            .await?;
        }
        return Ok(());
    }
    let unrelated_bucket = services.namer.bucket(case_id, 1)?;
    let unrelated_bucket_handle =
        registry.plan(ResourceKind::Bucket, &unrelated_bucket, case_id, Vec::new())?;
    create_registered_s3_bucket(registry, &unrelated_bucket_handle, services.admin_s3).await?;

    if backends.is_some() {
        let prefix = format!("cases/{case_id}/");
        let objects = registry.plan_object_prefix(
            &unrelated_bucket,
            &prefix,
            case_id,
            vec![unrelated_bucket_handle.id.clone()],
        )?;
        transition_external(
            registry,
            &objects,
            "seed unrelated object",
            services
                .admin_s3
                .put_object(&unrelated_bucket, &first.key, b"other-user"),
        )
        .await?;
    }

    let result = first
        .exchange(
            &registry.target_fingerprint.endpoint,
            services.web_identity_sts,
        )
        .await;
    let session = first.record(registry, context, result, None)?;
    let client = services.actor_clients.for_actor(&session).await?;
    check_session(
        context,
        &first,
        &unrelated_bucket,
        if case_id == OIDC_WEB_IDENTITY_BASIC {
            "web-identity"
        } else {
            &session.actor_id
        },
        &client,
        services.external_identity,
    )
    .await?;
    if let Some(expected) = backends {
        check_backends(
            context,
            &client,
            &session.actor_id,
            &first.bucket,
            &first.key,
            first.body,
            &expected,
        )
        .await?;
        check_backend_permissions(
            context,
            &client,
            services.admin_s3,
            &session.actor_id,
            &first,
            &unrelated_bucket,
            &expected,
        )
        .await?;
    }
    Ok(())
}

fn expected_backends(value: &str) -> Result<BTreeSet<String>> {
    let mut names = BTreeSet::new();
    for name in value.split(',').map(str::trim) {
        ensure!(
            (1..=63).contains(&name.len())
                && name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
                && names.insert(name.to_owned()),
            "set RUSTFS_PROTOCOL_OIDC_BACKENDS to distinct nonempty backend names"
        );
    }
    ensure!(
        (2..=32).contains(&names.len()),
        "RUSTFS_PROTOCOL_OIDC_BACKENDS requires 2 to 32 backends"
    );
    Ok(names)
}

async fn check_backends(
    context: &mut CaseContext,
    client: &impl ProtocolObjectPort,
    actor: &str,
    bucket: &str,
    key: &str,
    body: &[u8],
    expected: &BTreeSet<String>,
) -> Result<()> {
    context.current_phase = "distributed-reads".into();
    let mut missing = expected.clone();
    // Allow other traffic to interleave with round-robin reads. Never retry a failed read here.
    for _ in 0..expected.len() * 4 {
        let (received, node) = expect_ok(
            context,
            actor,
            "get-object-on-oidc-backend",
            bucket,
            Some(key),
            || client.get_object_with_backend(bucket, key),
        )
        .await?;
        ensure!(
            received == body,
            "unexpected OIDC object content on backend"
        );
        let node = node.ok_or_else(|| anyhow!("missing X-S3Chaos-Backend response header"))?;
        ensure!(
            expected.contains(&node),
            "unexpected X-S3Chaos-Backend response header"
        );
        // Record only validated names, never arbitrary header content.
        if let Some(assertion) = context.assertions.last_mut() {
            assertion
                .exchange
                .allowed_response_headers
                .insert("x-s3chaos-backend".into(), node.clone());
        }
        missing.remove(&node);
        if missing.is_empty() {
            return Ok(());
        }
    }
    Err(anyhow!(
        "OIDC reads did not reach required backends: {}",
        missing.into_iter().collect::<Vec<_>>().join(",")
    ))
}

fn require_listing(keys: &[String], expected: &str) -> Result<()> {
    ensure!(
        keys.len() == 1 && keys[0] == expected,
        "OIDC session listed an unexpected object inventory"
    );
    Ok(())
}

async fn check_backend_permissions(
    context: &mut CaseContext,
    session: &(impl ProtocolListingPort + ProtocolObjectPort),
    admin: &impl ProtocolObjectPort,
    actor: &str,
    fixture: &Fixture,
    peer: &str,
    expected: &BTreeSet<String>,
) -> Result<()> {
    use crate::protocol::cases::authz::expect_error_class;
    use crate::protocol::reporting::ProtocolAssertionClass;

    let Fixture {
        bucket, key, body, ..
    } = fixture;
    let denied = format!("cases/{}/denied-write", context.case_id);
    context.current_phase = "distributed-authorization".into();
    // Complete one operation on every backend before advancing. Interleaving
    // different checks on a round-robin proxy can miss the same node forever.
    for operation in [
        "list-own",
        "put-readonly",
        "delete-readonly",
        "get-peer",
        "list-peer",
        "get-denied-write-as-admin",
        "get-preserved-object-as-admin",
    ] {
        let mut missing = expected.clone();
        for _ in 0..expected.len() * 4 {
            match operation {
                "list-own" => {
                    let keys = expect_ok(context, actor, operation, bucket, None, || {
                        session.list_objects(bucket)
                    })
                    .await?;
                    require_listing(&keys, key)?;
                }
                "put-readonly" => {
                    expect_access_denied(context, actor, operation, bucket, Some(&denied), || {
                        session.put_object(bucket, &denied, b"denied")
                    })
                    .await?
                }
                "delete-readonly" => {
                    expect_access_denied(context, actor, operation, bucket, Some(key), || {
                        session.delete_object(bucket, key)
                    })
                    .await?
                }
                "get-peer" => {
                    expect_access_denied(context, actor, operation, peer, Some(key), || {
                        session.get_object(peer, key)
                    })
                    .await?
                }
                "list-peer" => {
                    expect_access_denied(context, actor, operation, peer, None, || {
                        session.list_objects(peer)
                    })
                    .await?
                }
                "get-denied-write-as-admin" => {
                    expect_error_class(
                        context,
                        "admin",
                        operation,
                        bucket,
                        Some(&denied),
                        ProtocolAssertionClass::NoSuchKey,
                        || async { admin.get_object(bucket, &denied).await.map(|_| ()) },
                    )
                    .await?
                }
                "get-preserved-object-as-admin" => {
                    let bytes = expect_ok(context, "admin", operation, bucket, Some(key), || {
                        admin.get_object(bucket, key)
                    })
                    .await?;
                    ensure!(bytes == *body, "read-only session changed the object");
                }
                _ => unreachable!(),
            }
            let node = context
                .last_backend
                .take()
                .filter(|name| expected.contains(name))
                .ok_or_else(|| anyhow!("{operation} missing or unexpected X-S3Chaos-Backend"))?;
            let assertion = context
                .assertions
                .last_mut()
                .ok_or_else(|| anyhow!("missing {operation} evidence"))?;
            assertion
                .exchange
                .allowed_response_headers
                .insert("x-s3chaos-backend".into(), node.clone());
            missing.remove(&node);
            if missing.is_empty() {
                break;
            }
        }
        ensure!(missing.is_empty(), "{operation} not checked on {missing:?}");
    }
    Ok(())
}

async fn check_session(
    context: &mut CaseContext,
    fixture: &Fixture,
    unrelated_bucket: &str,
    actor: &str,
    session_s3: &(impl ProtocolListingPort + ProtocolObjectPort),
    external: &dyn ProtocolExternalIdentityPort,
) -> Result<()> {
    let Fixture { bucket, key, .. } = fixture;
    context.current_phase = "propagation".to_string();
    let keys = expect_eventual_value(
        context,
        actor,
        "list-bucket-with-oidc-policy-claim",
        bucket,
        None,
        || session_s3.list_objects(bucket),
    )
    .await?;
    require_listing(&keys, key)?;
    let received = expect_eventual_value(
        context,
        actor,
        "get-object-with-oidc-policy-claim",
        bucket,
        Some(key),
        || async { session_s3.get_object(bucket, key).await },
    )
    .await?;
    ensure!(
        received == fixture.body,
        "OIDC session read unexpected object content"
    );

    context.current_phase = "assertion".to_string();
    let denied_key = format!("cases/{}/denied-write", context.case_id);
    expect_access_denied(
        context,
        actor,
        "put-object-denied-by-oidc-readonly-policy",
        bucket,
        Some(&denied_key),
        || async { session_s3.put_object(bucket, &denied_key, b"denied").await },
    )
    .await?;
    expect_access_denied(
        context,
        actor,
        "list-unrelated-bucket-denied",
        unrelated_bucket,
        None,
        || async { session_s3.list_objects(unrelated_bucket).await },
    )
    .await?;
    ensure!(
        external.subject_exists(&fixture.subject.username).await?,
        "Keycloak test subject disappeared before cleanup"
    );
    Ok(())
}

fn readonly_policy(bucket: &str) -> Result<String> {
    Ok(serde_json::to_string(&json!({
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": ["s3:ListBucket"],
                "Resource": [format!("arn:aws:s3:::{bucket}")]
            },
            {
                "Effect": "Allow",
                "Action": ["s3:GetObject"],
                "Resource": [format!("arn:aws:s3:::{bucket}/*")]
            }
        ]
    }))?)
}

#[cfg(test)]
mod tests {
    use super::{OidcCaseServices, run_oidc_case};
    use crate::protocol::{
        catalog::{OIDC_CONFIG_UPDATE_PRESERVATION, OIDC_CONSOLE_LOGIN, OIDC_WEB_IDENTITY_BASIC},
        credentials::{ActorCredential, ExternalIdentityCredential, WebIdentityToken},
        fixture::{
            cleanup::cleanup_registered_resources,
            naming::ProtocolResourceNamer,
            registry::{ResourceKind, ResourceRegistry, ResourceState},
        },
        ports::{
            ActorS3ClientFactory, ExclusiveBucketOwnership, ProtocolAdminCleanupPort,
            ProtocolAdminError, ProtocolBucketPort, ProtocolExternalIdentityCoordinates,
            ProtocolExternalIdentityError, ProtocolExternalIdentityPort,
            ProtocolExternalIdentityProviderInfo, ProtocolListObjectsResult, ProtocolListingPort,
            ProtocolObjectPort, ProtocolOidcConfigAdminPort, ProtocolOidcProviderConfig,
            ProtocolOidcProviderConfigUpdate, ProtocolPolicyAdminPort, ProtocolS3CleanupPort,
            ProtocolS3Error, ProtocolStsError, ProtocolWebIdentityRequest,
            ProtocolWebIdentityStsPort,
        },
        reporting::ProtocolCaseStatus,
        suite_plan::TargetFingerprint,
    };
    use async_trait::async_trait;
    use std::{
        collections::{BTreeMap, BTreeSet},
        sync::{Arc, Mutex},
    };

    #[derive(Default)]
    struct State {
        buckets: BTreeMap<String, BTreeMap<String, Vec<u8>>>,
        backends: std::collections::VecDeque<Option<String>>,
        allow_peer_read: bool,
        policies: BTreeSet<String>,
        subjects: BTreeSet<String>,
        oidc_providers: BTreeMap<String, ProtocolOidcProviderConfig>,
        drop_oidc_preserved_field: Option<&'static str>,
        fail_oidc_delete_once: bool,
        keep_oidc_provider_after_delete_once: bool,
        fail_oidc_create_after_persist: bool,
    }

    #[derive(Clone, Default)]
    struct FakeAdmin {
        state: Arc<Mutex<State>>,
    }

    #[derive(Clone)]
    struct FakeS3 {
        state: Arc<Mutex<State>>,
        actor: Option<usize>,
    }

    #[derive(Clone)]
    struct FakeExternalIdentity {
        issuer: String,
        state: Arc<Mutex<State>>,
    }

    #[derive(Clone, Default)]
    struct FakeWebIdentitySts;

    #[derive(Clone)]
    struct FakeActorClients {
        state: Arc<Mutex<State>>,
    }

    #[async_trait]
    impl ProtocolPolicyAdminPort for FakeAdmin {
        async fn policies_with_prefix(
            &self,
            prefix: &str,
        ) -> std::result::Result<Vec<String>, ProtocolAdminError> {
            Ok(self
                .state
                .lock()
                .expect("state")
                .policies
                .iter()
                .filter(|name| name.starts_with(prefix))
                .cloned()
                .collect())
        }
        async fn create_policy(
            &self,
            name: &str,
            _document: &str,
        ) -> std::result::Result<(), ProtocolAdminError> {
            self.state
                .lock()
                .expect("state")
                .policies
                .insert(name.to_string());
            Ok(())
        }

        async fn remove_policy(&self, name: &str) -> Result<(), ProtocolAdminError> {
            self.state.lock().expect("state").policies.remove(name);
            Ok(())
        }

        async fn attach_policy(
            &self,
            _policy: &str,
            _principal: &str,
            _is_group: bool,
        ) -> Result<(), ProtocolAdminError> {
            Ok(())
        }
        async fn detach_policy(
            &self,
            _policy: &str,
            _principal: &str,
            _is_group: bool,
        ) -> Result<(), ProtocolAdminError> {
            Ok(())
        }
        async fn policy_attached(
            &self,
            _policy: &str,
            _principal: &str,
            _is_group: bool,
        ) -> Result<bool, ProtocolAdminError> {
            Ok(false)
        }
    }

    #[async_trait]
    impl ProtocolOidcConfigAdminPort for FakeAdmin {
        async fn get_oidc_config(
            &self,
        ) -> std::result::Result<Vec<ProtocolOidcProviderConfig>, ProtocolAdminError> {
            Ok(self
                .state
                .lock()
                .expect("state")
                .oidc_providers
                .values()
                .cloned()
                .collect())
        }

        async fn put_oidc_provider_config(
            &self,
            provider_id: &str,
            update: &ProtocolOidcProviderConfigUpdate,
        ) -> std::result::Result<(), ProtocolAdminError> {
            let mut state = self.state.lock().expect("state");
            let existing = state.oidc_providers.get(provider_id).cloned();
            let drop_field = state.drop_oidc_preserved_field;
            let allowed_groups = match (&update.allowed_groups, existing.as_ref()) {
                (Some(groups), _) => groups.clone(),
                (None, Some(prev)) if drop_field != Some("allowed_groups") => {
                    prev.allowed_groups.clone()
                }
                _ => Vec::new(),
            };
            let allowed_groups_claim = match (&update.allowed_groups_claim, existing.as_ref()) {
                (Some(claim), _) => Some(claim.clone()),
                (None, Some(prev)) if drop_field != Some("allowed_groups_claim") => {
                    prev.allowed_groups_claim.clone()
                }
                _ => None,
            };
            let issuer = match (&update.issuer, existing.as_ref()) {
                (Some(issuer), _) => Some(issuer.clone()),
                (None, Some(prev)) if drop_field != Some("issuer") => prev.issuer.clone(),
                _ => None,
            };
            let hide_from_ui = match (update.hide_from_ui, existing.as_ref()) {
                (Some(hide), _) => Some(hide),
                (None, Some(prev)) if drop_field != Some("hide_from_ui") => prev.hide_from_ui,
                _ => None,
            };
            state.oidc_providers.insert(
                provider_id.to_string(),
                ProtocolOidcProviderConfig {
                    provider_id: provider_id.to_string(),
                    enabled: update.enabled,
                    display_name: update.display_name.clone(),
                    config_url: update.config_url.clone(),
                    client_id: update.client_id.clone(),
                    allowed_groups,
                    allowed_groups_claim,
                    issuer,
                    hide_from_ui,
                },
            );
            if state.fail_oidc_create_after_persist {
                state.fail_oidc_create_after_persist = false;
                return Err(ProtocolAdminError::transport("Timeout"));
            }
            Ok(())
        }

        async fn delete_oidc_provider_config(
            &self,
            provider_id: &str,
        ) -> std::result::Result<(), ProtocolAdminError> {
            let mut state = self.state.lock().expect("state");
            if state.fail_oidc_delete_once {
                state.fail_oidc_delete_once = false;
                return Err(ProtocolAdminError::service("InternalError", 500, None));
            }
            if state.keep_oidc_provider_after_delete_once {
                state.keep_oidc_provider_after_delete_once = false;
                return Ok(());
            }
            state.oidc_providers.remove(provider_id);
            Ok(())
        }
    }

    #[async_trait]
    impl ProtocolAdminCleanupPort for FakeAdmin {
        async fn users_with_prefix(
            &self,
            _prefix: &str,
        ) -> std::result::Result<Vec<String>, ProtocolAdminError> {
            Ok(Vec::new())
        }
        async fn remove_user(
            &self,
            _access_key: &str,
        ) -> std::result::Result<(), ProtocolAdminError> {
            Ok(())
        }
        async fn groups_with_prefix(
            &self,
            _prefix: &str,
        ) -> std::result::Result<Vec<String>, ProtocolAdminError> {
            Ok(Vec::new())
        }
        async fn group_contains_member(
            &self,
            _group: &str,
            _member: &str,
        ) -> std::result::Result<bool, ProtocolAdminError> {
            Ok(false)
        }
        async fn update_group_members(
            &self,
            _group: &str,
            _members: &[String],
            _remove: bool,
        ) -> std::result::Result<(), ProtocolAdminError> {
            Ok(())
        }
        async fn remove_group(&self, _group: &str) -> std::result::Result<(), ProtocolAdminError> {
            Ok(())
        }
        async fn policies_with_prefix(
            &self,
            prefix: &str,
        ) -> std::result::Result<Vec<String>, ProtocolAdminError> {
            ProtocolPolicyAdminPort::policies_with_prefix(self, prefix).await
        }
        async fn remove_policy(&self, name: &str) -> std::result::Result<(), ProtocolAdminError> {
            ProtocolPolicyAdminPort::remove_policy(self, name).await
        }
        async fn detach_policy(
            &self,
            policy: &str,
            principal: &str,
            is_group: bool,
        ) -> std::result::Result<(), ProtocolAdminError> {
            ProtocolPolicyAdminPort::detach_policy(self, policy, principal, is_group).await
        }
        async fn policy_attached(
            &self,
            policy: &str,
            principal: &str,
            is_group: bool,
        ) -> std::result::Result<bool, ProtocolAdminError> {
            ProtocolPolicyAdminPort::policy_attached(self, policy, principal, is_group).await
        }
        async fn revoke_sts_sessions_for_provider(
            &self,
            _parent_access_key: &str,
            _provider: &str,
        ) -> std::result::Result<(), ProtocolAdminError> {
            Ok(())
        }
        async fn sts_sessions_with_parent_for_provider(
            &self,
            _parent_access_key: &str,
            _provider: &str,
        ) -> std::result::Result<Vec<String>, ProtocolAdminError> {
            Ok(Vec::new())
        }
        async fn oidc_provider_exists(
            &self,
            provider_id: &str,
        ) -> std::result::Result<bool, ProtocolAdminError> {
            Ok(self
                .state
                .lock()
                .expect("state")
                .oidc_providers
                .contains_key(provider_id))
        }
        async fn delete_oidc_provider_config(
            &self,
            provider_id: &str,
        ) -> std::result::Result<(), ProtocolAdminError> {
            ProtocolOidcConfigAdminPort::delete_oidc_provider_config(self, provider_id).await
        }
    }

    #[async_trait]
    impl ProtocolS3CleanupPort for FakeS3 {
        async fn cleanup_head_bucket(&self, _bucket: &str) -> Result<(), ProtocolS3Error> {
            unreachable!()
        }
        async fn cleanup_bucket_names(
            &self,
            _prefix: &str,
        ) -> Result<Vec<String>, ProtocolS3Error> {
            unreachable!()
        }
        async fn cleanup_exclusive_bucket(
            &self,
            _ownership: ExclusiveBucketOwnership<'_>,
            _include_versions: bool,
        ) -> Result<(), ProtocolS3Error> {
            unreachable!()
        }
        async fn cleanup_object_prefix(
            &self,
            _bucket: &str,
            _prefix: &str,
            _include_versions: bool,
        ) -> Result<(), ProtocolS3Error> {
            unreachable!()
        }
        async fn cleanup_object_prefix_exists(
            &self,
            _bucket: &str,
            _prefix: &str,
            _include_versions: bool,
        ) -> Result<bool, ProtocolS3Error> {
            unreachable!()
        }
        async fn cleanup_abort_multipart_upload(
            &self,
            _bucket: &str,
            _key: &str,
            _upload_id: &str,
        ) -> Result<(), ProtocolS3Error> {
            unreachable!()
        }
        async fn cleanup_multipart_upload_exists(
            &self,
            _bucket: &str,
            _key: &str,
            _upload_id: &str,
        ) -> Result<bool, ProtocolS3Error> {
            unreachable!()
        }
        async fn cleanup_delete_bucket_policy(&self, _bucket: &str) -> Result<(), ProtocolS3Error> {
            unreachable!()
        }
        async fn cleanup_bucket_policy_exists(
            &self,
            _bucket: &str,
        ) -> Result<bool, ProtocolS3Error> {
            unreachable!()
        }
        async fn cleanup_delete_public_access_block(
            &self,
            _bucket: &str,
        ) -> Result<(), ProtocolS3Error> {
            unreachable!()
        }
        async fn cleanup_public_access_block_exists(
            &self,
            _bucket: &str,
        ) -> Result<bool, ProtocolS3Error> {
            unreachable!()
        }
    }

    impl FakeS3 {
        async fn list_buckets_with_prefix(
            &self,
            prefix: &str,
        ) -> std::result::Result<Vec<String>, ProtocolS3Error> {
            Ok(self
                .state
                .lock()
                .expect("state")
                .buckets
                .keys()
                .filter(|bucket| bucket.starts_with(prefix))
                .cloned()
                .collect())
        }

        async fn create_bucket(&self, bucket: &str) -> std::result::Result<(), ProtocolS3Error> {
            let mut state = self.state.lock().expect("state");
            state.buckets.insert(bucket.to_string(), BTreeMap::new());
            Ok(())
        }

        async fn delete_bucket(&self, bucket: &str) -> std::result::Result<(), ProtocolS3Error> {
            self.state.lock().expect("state").buckets.remove(bucket);
            Ok(())
        }

        async fn list_objects(
            &self,
            bucket: &str,
        ) -> std::result::Result<Vec<String>, ProtocolS3Error> {
            let state = self.state.lock().expect("state");
            if self
                .actor
                .is_some_and(|index| !bucket.ends_with(&format!("-{index}")))
            {
                return Err(access_denied());
            }
            Ok(state
                .buckets
                .get(bucket)
                .map(|objects| objects.keys().cloned().collect())
                .unwrap_or_default())
        }

        async fn put_object(
            &self,
            bucket: &str,
            key: &str,
            body: &[u8],
        ) -> std::result::Result<(), ProtocolS3Error> {
            if self.actor.is_some() {
                return Err(access_denied());
            }
            self.state
                .lock()
                .expect("state")
                .buckets
                .get_mut(bucket)
                .expect("bucket")
                .insert(key.to_string(), body.to_vec());
            Ok(())
        }

        async fn get_object(
            &self,
            bucket: &str,
            key: &str,
        ) -> std::result::Result<Vec<u8>, ProtocolS3Error> {
            let state = self.state.lock().expect("state");
            if !state.allow_peer_read
                && self
                    .actor
                    .is_some_and(|index| !bucket.ends_with(&format!("-{index}")))
            {
                return Err(access_denied());
            }
            state
                .buckets
                .get(bucket)
                .and_then(|objects| objects.get(key))
                .cloned()
                .ok_or_else(|| ProtocolS3Error {
                    code: "NoSuchKey".to_string(),
                    status: Some(404),
                    request_id: None,
                })
        }

        async fn delete_object(
            &self,
            bucket: &str,
            key: &str,
        ) -> std::result::Result<(), ProtocolS3Error> {
            if let Some(objects) = self.state.lock().expect("state").buckets.get_mut(bucket) {
                objects.remove(key);
            }
            Ok(())
        }
    }

    #[async_trait]
    impl ProtocolBucketPort for FakeS3 {
        async fn list_buckets_with_prefix(
            &self,
            prefix: &str,
        ) -> Result<Vec<String>, ProtocolS3Error> {
            FakeS3::list_buckets_with_prefix(self, prefix).await
        }
        async fn create_bucket(&self, bucket: &str) -> Result<(), ProtocolS3Error> {
            FakeS3::create_bucket(self, bucket).await
        }
        async fn delete_bucket(&self, bucket: &str) -> Result<(), ProtocolS3Error> {
            FakeS3::delete_bucket(self, bucket).await
        }
        async fn head_bucket(&self, bucket: &str) -> Result<(), ProtocolS3Error> {
            self.state
                .lock()
                .expect("state")
                .buckets
                .contains_key(bucket)
                .then_some(())
                .ok_or_else(|| ProtocolS3Error {
                    code: "NoSuchBucket".to_string(),
                    status: Some(404),
                    request_id: None,
                })
        }
    }

    #[async_trait]
    impl ProtocolListingPort for FakeS3 {
        async fn list_objects(&self, bucket: &str) -> Result<Vec<String>, ProtocolS3Error> {
            FakeS3::list_objects(self, bucket).await
        }
        async fn list_objects_v2_summary(
            &self,
            bucket: &str,
        ) -> Result<ProtocolListObjectsResult, ProtocolS3Error> {
            let keys = FakeS3::list_objects(self, bucket).await?;
            Ok(ProtocolListObjectsResult {
                key_count: keys.len(),
                keys,
            })
        }
    }

    #[async_trait]
    impl ProtocolObjectPort for FakeS3 {
        async fn put_object(
            &self,
            bucket: &str,
            key: &str,
            body: &[u8],
        ) -> Result<(), ProtocolS3Error> {
            FakeS3::put_object(self, bucket, key, body).await
        }
        async fn get_object(&self, bucket: &str, key: &str) -> Result<Vec<u8>, ProtocolS3Error> {
            FakeS3::get_object(self, bucket, key).await
        }
        async fn get_object_with_backend(
            &self,
            bucket: &str,
            key: &str,
        ) -> Result<(Vec<u8>, Option<String>), ProtocolS3Error> {
            let body = self.get_object(bucket, key).await?;
            let node = self
                .state
                .lock()
                .unwrap()
                .backends
                .pop_front()
                .expect("read budget exceeded");
            Ok((body, node))
        }
        async fn delete_object(&self, bucket: &str, key: &str) -> Result<(), ProtocolS3Error> {
            FakeS3::delete_object(self, bucket, key).await
        }
        async fn copy_object(
            &self,
            bucket: &str,
            source_key: &str,
            destination_key: &str,
        ) -> Result<(), ProtocolS3Error> {
            let body = FakeS3::get_object(self, bucket, source_key).await?;
            FakeS3::put_object(self, bucket, destination_key, &body).await
        }
        async fn delete_objects(
            &self,
            bucket: &str,
            keys: &[String],
        ) -> Result<Vec<String>, ProtocolS3Error> {
            for key in keys {
                FakeS3::delete_object(self, bucket, key).await?;
            }
            Ok(Vec::new())
        }
    }

    #[async_trait]
    impl ProtocolExternalIdentityPort for FakeExternalIdentity {
        fn coordinates(&self) -> ProtocolExternalIdentityCoordinates {
            ProtocolExternalIdentityCoordinates {
                provider: "keycloak".to_string(),
                profile: "keycloak-ci".to_string(),
                issuer: self.issuer.clone(),
                subject_namespace: "https://idp.example/admin/realms/ci/users".to_string(),
            }
        }

        fn policy_claim(&self) -> &str {
            "policy"
        }

        async fn provider_info(
            &self,
        ) -> std::result::Result<ProtocolExternalIdentityProviderInfo, ProtocolExternalIdentityError>
        {
            Ok(ProtocolExternalIdentityProviderInfo {
                provider: "keycloak".to_string(),
                profile: "keycloak-ci".to_string(),
                issuer: self.issuer.clone(),
                policy_claim: "policy".to_string(),
            })
        }

        async fn create_subject(
            &self,
            credential: &ExternalIdentityCredential,
            claims: &BTreeMap<String, Vec<String>>,
        ) -> std::result::Result<(), ProtocolExternalIdentityError> {
            if !claims.contains_key("policy") {
                return Err(ProtocolExternalIdentityError::protocol(
                    "MissingPolicyClaim",
                ));
            }
            self.state
                .lock()
                .expect("state")
                .subjects
                .insert(credential.username.clone());
            Ok(())
        }

        async fn console_identity(
            &self,
            username: &str,
        ) -> Result<crate::protocol::ports::ConsoleIdentity, ProtocolExternalIdentityError>
        {
            assert!(self.subject_exists(username).await?);
            Ok(crate::protocol::ports::ConsoleIdentity {
                subject_id: if username.ends_with("-1") {
                    "test-id-2"
                } else {
                    "test-id"
                }
                .into(),
                client_id: "rustfs".into(),
            })
        }

        async fn issue_id_token(
            &self,
            _credential: &ExternalIdentityCredential,
        ) -> std::result::Result<WebIdentityToken, ProtocolExternalIdentityError> {
            WebIdentityToken::new("header.payload.signature")
                .map_err(|_| ProtocolExternalIdentityError::protocol("InvalidToken"))
        }

        async fn subject_exists(
            &self,
            username: &str,
        ) -> std::result::Result<bool, ProtocolExternalIdentityError> {
            Ok(self
                .state
                .lock()
                .expect("state")
                .subjects
                .contains(username))
        }

        async fn delete_subject(
            &self,
            username: &str,
        ) -> std::result::Result<(), ProtocolExternalIdentityError> {
            self.state.lock().expect("state").subjects.remove(username);
            Ok(())
        }
    }

    #[async_trait]
    impl ProtocolWebIdentityStsPort for FakeWebIdentitySts {
        fn cleanup_parent(
            &self,
            _token: &WebIdentityToken,
        ) -> std::result::Result<String, ProtocolStsError> {
            Ok("virtual-openid-parent".to_string())
        }

        async fn assume_role_with_web_identity(
            &self,
            _request: &ProtocolWebIdentityRequest,
            source_resource_id: &str,
        ) -> std::result::Result<ActorCredential, ProtocolStsError> {
            ActorCredential::temporary_for_phase(
                "web-identity-session",
                "temporary-access",
                "temporary-secret",
                "temporary-token",
                source_resource_id,
                "2099-01-01T00:00:00Z",
                "sts-assume-role-with-web-identity",
            )
            .map_err(|_| ProtocolStsError {
                code: "InvalidCredentials".to_string(),
                status: None,
                request_id: None,
            })
        }
    }

    #[async_trait]
    impl ActorS3ClientFactory for FakeActorClients {
        type Client = FakeS3;

        async fn for_actor(&self, credential: &ActorCredential) -> anyhow::Result<Self::Client> {
            if credential.creation_phase == "console-login" {
                anyhow::ensure!(
                    matches!(credential.access_key(), "console-key" | "console-key-2")
                        && credential.secret_key() == "console-secret"
                        && matches!(
                            credential.session_token(),
                            Some("console-token" | "console-token-2")
                        ),
                    "unusable Console credentials"
                );
            }
            Ok(FakeS3 {
                state: self.state.clone(),
                actor: Some(usize::from(credential.access_key() == "console-key-2")),
            })
        }
    }

    fn access_denied() -> ProtocolS3Error {
        ProtocolS3Error {
            code: "AccessDenied".to_string(),
            status: Some(403),
            request_id: None,
        }
    }

    #[tokio::test]
    async fn basic_case_records_external_cleanup_coordinates_and_authorization_boundaries() {
        let state = Arc::new(Mutex::new(State::default()));
        let admin = FakeAdmin {
            state: state.clone(),
        };
        let admin_s3 = FakeS3 {
            state: state.clone(),
            actor: None,
        };
        let external_identity = FakeExternalIdentity {
            issuer: "https://idp.example/realms/ci".into(),
            state: state.clone(),
        };
        let actor_clients = FakeActorClients { state };
        let namer = ProtocolResourceNamer::new("s3c", "s3chaos", "run").expect("namer");
        let fingerprint = TargetFingerprint::new(
            "http://127.0.0.1:9000",
            "us-east-1",
            "deployment",
            None,
            None,
        )
        .expect("fingerprint");
        let dir = tempfile::tempdir().expect("tempdir");
        let mut registry =
            ResourceRegistry::create(dir.path(), "run", fingerprint).expect("registry");

        let execution = run_oidc_case(
            OIDC_WEB_IDENTITY_BASIC,
            &mut registry,
            OidcCaseServices {
                namer: &namer,
                admin: &admin,
                admin_s3: &admin_s3,
                external_identity: &external_identity,
                web_identity_sts: &FakeWebIdentitySts,
                actor_clients: &actor_clients,
            },
        )
        .await;

        assert_eq!(execution.report.status, ProtocolCaseStatus::Passed);
        assert_eq!(execution.report.assertions.len(), 4);
        assert!(!execution.forbidden_secrets.is_empty());
        let subject = registry
            .resources
            .iter()
            .find(|resource| resource.kind == ResourceKind::ExternalIdentitySubject)
            .expect("external subject");
        let external_identity = subject.external_identity.as_ref().expect("coordinates");
        assert_eq!(external_identity.profile, "keycloak-ci");
        assert_eq!(external_identity.issuer, "https://idp.example/realms/ci");
        let session = registry
            .resources
            .iter()
            .find(|resource| resource.kind == ResourceKind::StsSession)
            .expect("STS session");
        assert_eq!(session.principal.as_deref(), Some("virtual-openid-parent"));
        assert_eq!(session.identity_provider.as_deref(), Some("openid"));
    }

    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Scenario {
        Success,
        MissingCookie,
        MissingClear,
        AcceptMissing,
        AcceptMismatch,
        BadCredentials,
        WrongDestination,
        UntrustedForm,
        WrongState,
        SharedSession,
        PeerRead,
        SecondLoginFails,
    }

    async fn console_case(case_id: &str, scenario: Scenario) -> super::ProtocolCaseExecution {
        use axum::{
            Router,
            http::{
                HeaderMap, StatusCode,
                header::{COOKIE, LOCATION, SET_COOKIE},
            },
            response::IntoResponse,
            routing::{get, post},
        };
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let issuer = format!("{origin}/realm");
        let redirect = serde_urlencoded::to_string([(
            "redirect_uri",
            format!("{origin}/rustfs/admin/auth/v5/oidc/callback/default"),
        )])
        .unwrap();
        let authorize = format!(
            "{issuer}/protocol/openid-connect/auth?state=test-state&client_id=rustfs&{redirect}"
        );
        let form_issuer = if scenario == Scenario::UntrustedForm {
            "https://example.invalid"
        } else {
            &issuer
        };
        let form = format!(
            r#"<form id="kc-form-login" action="{form_issuer}/login-actions/authenticate?a=1&amp;b=2"></form>"#
        );
        let state = if scenario == Scenario::WrongState {
            "other"
        } else {
            "test-state"
        };
        let target = format!(
            "{origin}/rustfs/admin/auth/v5/oidc/callback/default?state={state}&code=test-code"
        );
        let start = move || async move {
            let mut reply = (StatusCode::FOUND, [(LOCATION, authorize)]).into_response();
            if scenario != Scenario::MissingCookie {
                reply.headers_mut().insert(SET_COOKIE, concat!(
                    "rustfs_oidc_state=test-state; Path=/rustfs/admin/auth/v5/oidc/callback/default;",
                    " Max-Age=300; HttpOnly; SameSite=Lax"
                ).parse().unwrap());
            }
            reply
        };
        let submit =
            move |uri: http::Uri,
                  headers: HeaderMap,
                  axum::Form(data): axum::Form<BTreeMap<String, String>>| async move {
                assert_eq!(uri.query(), Some("a=1&b=2"));
                assert_eq!(headers[COOKIE], "kc=fixture");
                assert!(!data["username"].is_empty() && !data["password"].is_empty());
                let second = data["username"].ends_with("-1");
                if second && scenario == Scenario::SecondLoginFails {
                    return StatusCode::OK.into_response();
                }
                let target = if second && scenario != Scenario::SharedSession {
                    format!("{target}-2")
                } else {
                    target
                };
                (StatusCode::FOUND, [(LOCATION, target)]).into_response()
            };
        let callback = move |uri: http::Uri, headers: HeaderMap| async move {
            let accepted = match headers.get(COOKIE) {
                None => scenario == Scenario::AcceptMissing,
                Some(cookie) => {
                    cookie == "rustfs_oidc_state=test-state" || scenario == Scenario::AcceptMismatch
                }
            };
            if !accepted {
                return StatusCode::FORBIDDEN.into_response();
            }
            let second = uri.query().unwrap().ends_with("-2");
            let token = if second {
                "console-token-2"
            } else {
                "console-token"
            };
            let key = if second {
                "console-key-2"
            } else if scenario == Scenario::BadCredentials {
                "invalid"
            } else {
                "console-key"
            };
            let prefix = if scenario == Scenario::WrongDestination {
                "https://example.invalid"
            } else {
                ""
            };
            let location = format!(
                "{prefix}/rustfs/console/auth/oidc-callback/#accessKey={key}&secretKey=console-secret&sessionToken={token}&expiration=2099-01-01T00%3A00%3A00Z"
            );
            let mut reply = (StatusCode::FOUND, [(LOCATION, location)]).into_response();
            if scenario != Scenario::MissingClear {
                reply.headers_mut().insert(
                    SET_COOKIE,
                    concat!(
                        "rustfs_oidc_state=; Path=/rustfs/admin/auth/v5/oidc/callback/default;",
                        " Max-Age=0; HttpOnly; SameSite=Lax"
                    )
                    .parse()
                    .unwrap(),
                );
            }
            reply
        };
        let app = Router::new()
            .route("/rustfs/admin/auth/v5/oidc/authorize/default", get(start))
            .route(
                "/realm/protocol/openid-connect/auth",
                get(move || async move { ([(SET_COOKIE, "kc=fixture; Path=/realm")], form) }),
            )
            .route("/realm/login-actions/authenticate", post(submit))
            .route("/rustfs/admin/auth/v5/oidc/callback/default", get(callback));
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let state = Arc::new(Mutex::new(State::default()));
        let dir = tempfile::tempdir().unwrap();
        let fingerprint =
            TargetFingerprint::new(origin, "us-east-1", "deployment", None, None).unwrap();
        let mut registry = ResourceRegistry::create(dir.path(), "run", fingerprint).unwrap();
        state.lock().unwrap().allow_peer_read = scenario == Scenario::PeerRead;
        let execution = run_oidc_case(
            case_id,
            &mut registry,
            OidcCaseServices {
                namer: &ProtocolResourceNamer::new("s3c", "s3chaos", "run").unwrap(),
                admin: &FakeAdmin {
                    state: state.clone(),
                },
                admin_s3: &FakeS3 {
                    state: state.clone(),
                    actor: None,
                },
                external_identity: &FakeExternalIdentity {
                    state: state.clone(),
                    issuer: issuer.clone(),
                },
                web_identity_sts: &FakeWebIdentitySts,
                actor_clients: &FakeActorClients { state },
            },
        )
        .await;
        server.abort();
        if case_id == super::OIDC_CONSOLE_ISOLATION {
            let sessions: Vec<_> = registry
                .resources
                .iter()
                .filter(|r| r.kind == ResourceKind::StsSession)
                .collect();
            assert_eq!(sessions.len(), 2);
            assert_ne!(sessions[0].principal, sessions[1].principal);
            if scenario == Scenario::SecondLoginFails {
                assert_eq!(sessions[0].state, super::ResourceState::Created);
                assert_eq!(sessions[1].state, super::ResourceState::Failed);
            }
        }
        let parent = super::oidc_parent(&issuer, "test-id").unwrap();
        assert!(
            registry.resources.iter().any(
                |r| r.kind == ResourceKind::StsSession && r.principal.as_ref() == Some(&parent)
            )
        );
        let report = serde_json::to_string(&execution.report).unwrap();
        for sensitive in [
            "test-state",
            "test-code",
            "console-key",
            "console-secret",
            "console-token",
        ] {
            assert!(!report.contains(sensitive));
        }
        execution
    }

    #[tokio::test]
    async fn console_login_requires_browser_binding_and_usable_scoped_session() {
        let result = console_case(OIDC_CONSOLE_LOGIN, Scenario::Success).await;
        assert_eq!(
            result.report.status,
            ProtocolCaseStatus::Passed,
            "{:?}",
            result.report.failure
        );
        assert_eq!(result.report.assertions.len(), 4);
        assert_eq!(result.report.actors[0].creation_phase, "console-login");
        for (scenario, expected) in [
            (Scenario::MissingCookie, "missing OIDC state cookie"),
            (Scenario::MissingClear, "missing OIDC state cookie"),
            (Scenario::AcceptMissing, "callback without cookie"),
            (Scenario::AcceptMismatch, "callback with mismatched cookie"),
            (Scenario::BadCredentials, "unusable Console credentials"),
            (
                Scenario::WrongDestination,
                "unexpected Console callback destination",
            ),
            (
                Scenario::UntrustedForm,
                "Keycloak form: unexpected redirect destination",
            ),
            (Scenario::WrongState, "Keycloak returned different state"),
        ] {
            let result = console_case(OIDC_CONSOLE_LOGIN, scenario).await;
            assert_eq!(
                result.report.status,
                ProtocolCaseStatus::Failed,
                "{scenario:?}"
            );
            assert!(
                result.report.failure.as_deref().unwrap().contains(expected),
                "{scenario:?}: {:?}",
                result.report.failure
            );
        }
    }

    #[tokio::test]
    async fn concurrent_logins_require_distinct_scoped_sessions() {
        let ok = console_case(super::OIDC_CONSOLE_ISOLATION, Scenario::Success).await;
        assert_eq!(
            ok.report.status,
            ProtocolCaseStatus::Passed,
            "{:?}",
            ok.report.failure
        );
        assert_eq!(ok.report.actors.len(), 2);
        assert_eq!(ok.report.assertions.len(), 10);
        for (scenario, reason) in [
            (Scenario::SharedSession, "same session"),
            (Scenario::PeerRead, "unexpectedly succeeded"),
            (Scenario::SecondLoginFails, "Keycloak login"),
        ] {
            let result = console_case(super::OIDC_CONSOLE_ISOLATION, scenario).await;
            assert_eq!(result.report.status, ProtocolCaseStatus::Failed);
            assert!(result.report.failure.unwrap().contains(reason));
        }
    }

    #[test]
    fn listing_requires_one_owned_key() {
        assert!(super::require_listing(&["own".into()], "own").is_ok());
        for keys in [
            vec![],
            vec!["other".into()],
            vec!["own".into(), "own".into()],
        ] {
            assert!(super::require_listing(&keys, "own").is_err());
        }
    }

    #[tokio::test]
    async fn distributed_reads_require_every_expected_backend() {
        for value in ["", "only", "a,a", "a,b,", "a,invalid/path"] {
            assert!(super::expected_backends(value).is_err());
        }
        let expected = super::expected_backends("a, b").unwrap();
        for (nodes, body, reason) in [
            (vec![Some("a"), Some("a"), Some("b")], "ok", None),
            (vec![Some("a"); 8], "ok", Some("required backends: b")),
            (vec![Some("unknown")], "ok", Some("unexpected X-S3Chaos")),
            (vec![None], "ok", Some("missing X-S3Chaos")),
            (vec![Some("a")], "wrong", Some("unexpected OIDC object")),
        ] {
            let state = Arc::new(Mutex::new(State::default()));
            let client = FakeS3 {
                state: state.clone(),
                actor: None,
            };
            client.create_bucket("bucket").await.unwrap();
            client
                .put_object("bucket", "key", body.as_bytes())
                .await
                .unwrap();
            state.lock().unwrap().backends = nodes
                .into_iter()
                .map(|node| node.map(String::from))
                .collect();
            let mut context = super::oidc_context(super::OIDC_CONSOLE_DISTRIBUTED);
            let result = super::check_backends(
                &mut context,
                &client,
                "actor",
                "bucket",
                "key",
                b"ok",
                &expected,
            )
            .await;
            if let Some(reason) = reason {
                assert!(result.unwrap_err().to_string().contains(reason));
            } else {
                result.unwrap();
                assert_eq!(context.assertions.len(), 3);
                assert_eq!(
                    context.assertions[2].exchange.allowed_response_headers["x-s3chaos-backend"],
                    "b"
                );
            }
        }
    }

    #[tokio::test]
    async fn oidc_config_update_preservation_passes_and_detects_each_dropped_field() {
        for drop_field in [
            None,
            Some("allowed_groups"),
            Some("allowed_groups_claim"),
            Some("issuer"),
            Some("hide_from_ui"),
        ] {
            let state = Arc::new(Mutex::new(State {
                drop_oidc_preserved_field: drop_field,
                ..State::default()
            }));
            let admin = FakeAdmin {
                state: state.clone(),
            };
            let admin_s3 = FakeS3 {
                state: state.clone(),
                actor: None,
            };
            let external_identity = FakeExternalIdentity {
                issuer: "https://idp.example/realms/ci".to_string(),
                state: state.clone(),
            };
            let actor_clients = FakeActorClients {
                state: state.clone(),
            };
            let namer = ProtocolResourceNamer::new("s3c", "s3chaos", "run").expect("namer");
            let fingerprint = TargetFingerprint::new(
                "http://127.0.0.1:9000",
                "us-east-1",
                "deployment",
                None,
                None,
            )
            .expect("fingerprint");
            let dir = tempfile::tempdir().expect("tempdir");
            let mut registry =
                ResourceRegistry::create(dir.path(), "run", fingerprint).expect("registry");
            registry
                .bind_case(OIDC_CONFIG_UPDATE_PRESERVATION, "default")
                .expect("bind OIDC preservation contract");

            let execution = run_oidc_case(
                OIDC_CONFIG_UPDATE_PRESERVATION,
                &mut registry,
                OidcCaseServices {
                    namer: &namer,
                    admin: &admin,
                    admin_s3: &admin_s3,
                    external_identity: &external_identity,
                    web_identity_sts: &FakeWebIdentitySts,
                    actor_clients: &actor_clients,
                },
            )
            .await;

            assert_eq!(
                registry.resources.len(),
                1,
                "disposable OIDC provider must be registered in ResourceRegistry"
            );
            assert_eq!(registry.resources[0].kind, ResourceKind::OidcProvider);
            assert_eq!(registry.resources[0].state, ResourceState::Cleaned);
            assert!(
                registry.pending_cleanup().next().is_none(),
                "successful inline cleanup must mark registered OIDC provider cleaned"
            );

            assert!(
                state.lock().expect("state").oidc_providers.is_empty(),
                "disposable OIDC provider must always be deleted even after failure ({drop_field:?})"
            );
            match drop_field {
                None => {
                    assert_eq!(
                        execution.report.status,
                        ProtocolCaseStatus::Passed,
                        "{:?}",
                        execution.report.failure
                    );
                    assert_eq!(execution.report.assertions.len(), 6);
                    for assertion in &execution.report.assertions {
                        assert_eq!(
                            assertion.expected_http_status, None,
                            "admin port does not observe wire status; must not invent expected_http_status for {}",
                            assertion.operation
                        );
                        assert_eq!(
                            assertion.http_status, None,
                            "admin port does not observe wire status; must not invent http_status for {}",
                            assertion.operation
                        );
                        assert_eq!(
                            assertion.exchange.status, None,
                            "admin port does not observe wire status; must not invent exchange.status for {}",
                            assertion.operation
                        );
                        if assertion.exchange.method == "GET" {
                            assert_eq!(assertion.exchange.resource, "/rustfs/admin/v3/oidc/config");
                        } else {
                            assert_eq!(
                                assertion.exchange.resource,
                                format!("/rustfs/admin/v3/oidc/config/{}", assertion.bucket)
                            );
                        }
                    }
                }
                Some(field) => {
                    assert_eq!(
                        execution.report.status,
                        ProtocolCaseStatus::Failed,
                        "dropping {field} must fail OIDC preservation case"
                    );
                    assert!(
                        execution
                            .report
                            .failure
                            .as_deref()
                            .is_some_and(|message| message.contains(field)),
                        "failure for dropped {field} should name field: {:?}",
                        execution.report.failure
                    );
                }
            }
        }
    }

    #[tokio::test]
    async fn oidc_config_update_preservation_recovers_via_durable_registry_cleanup() {
        for (fail_delete_once, fail_create_after_persist) in [(true, false), (false, true)] {
            let state = Arc::new(Mutex::new(State {
                fail_oidc_delete_once: fail_delete_once,
                fail_oidc_create_after_persist: fail_create_after_persist,
                ..State::default()
            }));
            let admin = FakeAdmin {
                state: state.clone(),
            };
            let admin_s3 = FakeS3 {
                state: state.clone(),
                actor: None,
            };
            let external_identity = FakeExternalIdentity {
                issuer: "https://idp.example/realms/ci".to_string(),
                state: state.clone(),
            };
            let actor_clients = FakeActorClients {
                state: state.clone(),
            };
            let namer = ProtocolResourceNamer::new("s3c", "s3chaos", "run").expect("namer");
            let fingerprint = TargetFingerprint::new(
                "http://127.0.0.1:9000",
                "us-east-1",
                "deployment",
                None,
                None,
            )
            .expect("fingerprint");
            let dir = tempfile::tempdir().expect("tempdir");
            let mut registry =
                ResourceRegistry::create(dir.path(), "run", fingerprint).expect("registry");
            registry
                .bind_case(OIDC_CONFIG_UPDATE_PRESERVATION, "default")
                .expect("bind OIDC preservation contract");

            let execution = run_oidc_case(
                OIDC_CONFIG_UPDATE_PRESERVATION,
                &mut registry,
                OidcCaseServices {
                    namer: &namer,
                    admin: &admin,
                    admin_s3: &admin_s3,
                    external_identity: &external_identity,
                    web_identity_sts: &FakeWebIdentitySts,
                    actor_clients: &actor_clients,
                },
            )
            .await;

            assert_eq!(execution.report.status, ProtocolCaseStatus::Failed);
            assert!(
                !state.lock().expect("state").oidc_providers.is_empty(),
                "simulated inline failure should leave the disposable provider on the target"
            );

            let mut reloaded = ResourceRegistry::load(dir.path()).expect("reload registry");
            assert_eq!(reloaded.resources.len(), 1);
            assert_eq!(reloaded.resources[0].kind, ResourceKind::OidcProvider);
            assert_eq!(reloaded.resources[0].state, ResourceState::Failed);
            assert_eq!(reloaded.pending_cleanup().count(), 1);

            let cleanup_report =
                cleanup_registered_resources(&mut reloaded, &admin, &admin_s3).await;
            assert!(cleanup_report.succeeded, "{cleanup_report:?}");
            assert!(
                state.lock().expect("state").oidc_providers.is_empty(),
                "durable registry cleanup must delete leftover disposable OIDC provider"
            );
            assert!(reloaded.pending_cleanup().next().is_none());
            assert_eq!(reloaded.resources[0].state, ResourceState::Cleaned);
        }
    }

    #[tokio::test]
    async fn oidc_config_update_preservation_rejects_unverified_delete_and_leaves_cleanup_pending()
    {
        let state = Arc::new(Mutex::new(State {
            keep_oidc_provider_after_delete_once: true,
            ..State::default()
        }));
        let admin = FakeAdmin {
            state: state.clone(),
        };
        let admin_s3 = FakeS3 {
            state: state.clone(),
            actor: None,
        };
        let external_identity = FakeExternalIdentity {
            issuer: "https://idp.example/realms/ci".to_string(),
            state: state.clone(),
        };
        let actor_clients = FakeActorClients {
            state: state.clone(),
        };
        let namer = ProtocolResourceNamer::new("s3c", "qa.team", "run").expect("namer");
        let fingerprint = TargetFingerprint::new(
            "http://127.0.0.1:9000",
            "us-east-1",
            "deployment",
            None,
            None,
        )
        .expect("fingerprint");
        let dir = tempfile::tempdir().expect("tempdir");
        let mut registry =
            ResourceRegistry::create(dir.path(), "run", fingerprint).expect("registry");
        registry
            .bind_case(OIDC_CONFIG_UPDATE_PRESERVATION, "default")
            .expect("bind OIDC preservation contract");

        let execution = run_oidc_case(
            OIDC_CONFIG_UPDATE_PRESERVATION,
            &mut registry,
            OidcCaseServices {
                namer: &namer,
                admin: &admin,
                admin_s3: &admin_s3,
                external_identity: &external_identity,
                web_identity_sts: &FakeWebIdentitySts,
                actor_clients: &actor_clients,
            },
        )
        .await;

        assert_eq!(execution.report.status, ProtocolCaseStatus::Failed);
        assert!(
            execution
                .report
                .failure
                .as_deref()
                .is_some_and(|message| message.contains("remained visible after DELETE")),
            "expected post-delete visibility failure, got: {:?}",
            execution.report.failure
        );
        let provider_id = &registry.resources[0].name;
        assert!(
            provider_id
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-')),
            "OIDC provider ID from dotted identity prefix must only use [A-Za-z0-9_-]: {provider_id}"
        );
        assert!(
            state
                .lock()
                .expect("state")
                .oidc_providers
                .contains_key(provider_id),
            "provider should still exist after fake no-op delete"
        );

        let mut reloaded = ResourceRegistry::load(dir.path()).expect("reload registry");
        assert_eq!(reloaded.resources[0].state, ResourceState::Failed);
        assert_eq!(reloaded.pending_cleanup().count(), 1);

        let cleanup_report = cleanup_registered_resources(&mut reloaded, &admin, &admin_s3).await;
        assert!(cleanup_report.succeeded, "{cleanup_report:?}");
        assert!(state.lock().expect("state").oidc_providers.is_empty());
        assert!(reloaded.pending_cleanup().next().is_none());
        assert_eq!(reloaded.resources[0].state, ResourceState::Cleaned);
    }
}
