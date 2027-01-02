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

use crate::rustfs::RustfsAdminTransport;
use crate::rustfs::identity_admin::{
    RustfsAdminError, RustfsIdentityAdminClient, checked_admin_request, checked_raw_admin_request,
    resource_path, revision,
};
use anyhow::{Context, Result};
use http::Method;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::protocol::credentials::{ActorCredential, AdminCredentials};
use crate::protocol::ports::{
    ProtocolAdminCleanupPort, ProtocolAdminError, ProtocolAdminServerPort, ProtocolGroupAdminPort,
    ProtocolIdentityAdminPort, ProtocolOidcConfigAdminPort, ProtocolOidcProviderConfig,
    ProtocolOidcProviderConfigUpdate, ProtocolPolicyAdminPort, ProtocolServerInfo,
    ProtocolSessionAdminPort,
};

type AdminResult<T> = std::result::Result<T, ProtocolAdminError>;
const OIDC_CONFIG_PATH: &str = "/rustfs/admin/v3/oidc/config";

#[derive(Debug, Clone)]
pub struct RustfsAdminClient {
    transport: RustfsAdminTransport,
    identity: RustfsIdentityAdminClient,
}

#[derive(Debug, Deserialize)]
struct ServerInfoEnvelope {
    info: ServerInfoPayload,
}

#[derive(Debug, Deserialize)]
struct ServerInfoPayload {
    #[serde(rename = "deploymentID")]
    deployment_id: Option<String>,
    mode: Option<String>,
    region: Option<String>,
}

#[derive(Debug, Deserialize)]
struct OidcConfigEnvelope {
    providers: Vec<ProtocolOidcProviderConfig>,
}

impl RustfsAdminClient {
    pub(crate) fn for_data_endpoint(
        data: &str,
        region: &str,
        credentials: AdminCredentials,
    ) -> Result<Self> {
        let endpoint = match std::env::var("S3CHAOS_RUSTFS_ADMIN_ENDPOINT") {
            Ok(value) => value,
            Err(std::env::VarError::NotPresent) => {
                let mut url = reqwest::Url::parse(data)?;
                anyhow::ensure!(
                    url.port() == Some(9000),
                    "set S3CHAOS_RUSTFS_ADMIN_ENDPOINT for a nonstandard S3 endpoint"
                );
                url.set_port(Some(9001))
                    .map_err(|_| anyhow::anyhow!("invalid management port"))?;
                url.to_string()
            }
            Err(err) => return Err(err.into()),
        };
        Self::new(endpoint, region, credentials)
    }

    pub fn new(
        endpoint: impl Into<String>,
        region: impl Into<String>,
        credentials: AdminCredentials,
    ) -> Result<Self> {
        let endpoint = endpoint.into().trim_end_matches('/').to_string();
        let region = region.into();
        reqwest::Url::parse(&endpoint)
            .with_context(|| format!("parse RustFS admin endpoint {endpoint}"))?;
        let transport = RustfsAdminTransport::new(
            &endpoint,
            &region,
            credentials.access_key(),
            credentials.secret_key(),
            credentials.session_token(),
            "s3chaos-protocol-admin-env",
        )?;
        Ok(Self {
            identity: RustfsIdentityAdminClient::from_transport(transport.clone()),
            transport,
        })
    }

    pub async fn server_info(&self) -> AdminResult<ProtocolServerInfo> {
        let response = self
            .request(
                Method::GET,
                "/cluster",
                &[("view", "DETAIL")],
                Vec::new(),
                None,
            )
            .await?;
        let envelope: ServerInfoEnvelope = serde_json::from_slice(&response)
            .map_err(|_| ProtocolAdminError::protocol("InvalidServerInfoResponse"))?;
        let deployment_id = envelope
            .info
            .deployment_id
            .filter(|value| !value.trim().is_empty())
            .ok_or_else(|| ProtocolAdminError::protocol("MissingDeploymentId"))?;
        Ok(ProtocolServerInfo {
            deployment_id,
            mode: envelope.info.mode,
            region: envelope.info.region,
        })
    }

    pub async fn users_with_prefix(&self, prefix: &str) -> AdminResult<Vec<String>> {
        self.identity
            .users_with_prefix(prefix)
            .await
            .map_err(Into::into)
    }

    pub async fn create_user(&self, credential: &ActorCredential) -> AdminResult<()> {
        self.identity
            .create_user(credential.access_key(), credential.secret_key())
            .await
            .map_err(Into::into)
    }

    pub async fn remove_user(&self, access_key: &str) -> AdminResult<()> {
        self.identity
            .remove_user(access_key)
            .await
            .map_err(Into::into)
    }

    pub async fn revoke_sts_sessions_for_provider(
        &self,
        parent_access_key: &str,
        provider: &str,
    ) -> AdminResult<()> {
        if !matches!(provider, "builtin" | "ldap" | "openid") {
            return Err(ProtocolAdminError::protocol("InvalidIdentityProvider"));
        }
        let body = json!({"provider":provider,"parent":parent_access_key});
        let bytes = self
            .request(
                Method::POST,
                "/accessKeys:revokeSessions",
                &[],
                body.to_string().into_bytes(),
                Some("application/json"),
            )
            .await?;
        let invalid = || ProtocolAdminError::protocol("InvalidRevocationReceipt");
        let value: Value = serde_json::from_slice(&bytes).map_err(|_| invalid())?;
        value["revokedCount"]
            .as_str()
            .and_then(|s| s.parse::<u64>().ok())
            .ok_or_else(invalid)?;
        Ok(())
    }

    pub async fn policy_attached(
        &self,
        policy: &str,
        principal: &str,
        is_group: bool,
    ) -> AdminResult<bool> {
        self.identity
            .policy_attached(policy, principal, is_group)
            .await
            .map_err(Into::into)
    }

    pub async fn group_contains_member(&self, group: &str, member: &str) -> AdminResult<bool> {
        let record = match self
            .identity
            .resource("groups", group)
            .await
            .map_err(ProtocolAdminError::from)
        {
            Ok(record) => record,
            Err(err) if err.is_not_found() => return Ok(false),
            Err(err) => return Err(err),
        };
        let members = record["members"]
            .as_array()
            .ok_or_else(|| ProtocolAdminError::protocol("InvalidGroupMembershipReadback"))?;
        let expected = format!("users/{member}");
        Ok(members.iter().any(|item| item == &expected))
    }

    pub async fn sts_sessions_with_parent_for_provider(
        &self,
        parent_access_key: &str,
        provider: &str,
    ) -> AdminResult<Vec<String>> {
        if !matches!(provider, "builtin" | "ldap" | "openid") {
            return Err(ProtocolAdminError::protocol("InvalidIdentityProvider"));
        }
        let mut tokens = std::collections::BTreeSet::new();
        let mut token = None::<String>;
        let mut sessions = std::collections::BTreeSet::new();
        let invalid = || ProtocolAdminError::protocol("InvalidListStsSessionsResponse");
        loop {
            let mut query = vec![("provider", provider), ("parent", parent_access_key)];
            if let Some(token) = &token {
                query.push(("pageToken", token));
            }
            let bytes = self
                .request(Method::GET, "/accessKeys", &query, Vec::new(), None)
                .await?;
            let value: Value = serde_json::from_slice(&bytes).map_err(|_| invalid())?;
            for row in value["accessKeys"].as_array().ok_or_else(invalid)? {
                if row["provider"] != provider || row["parent"] != parent_access_key {
                    return Err(invalid());
                }
                match row["kind"].as_str() {
                    Some("SERVICE_ACCOUNT") => continue,
                    Some("STS") => {}
                    _ => return Err(invalid()),
                }
                let key = row["name"]
                    .as_str()
                    .and_then(|n| n.strip_prefix("accessKeys/"))
                    .filter(|s| !s.is_empty())
                    .ok_or_else(invalid)?;
                if !sessions.insert(key.to_owned()) {
                    return Err(invalid());
                }
            }
            let Some(next) = value.get("nextPageToken") else {
                return Ok(sessions.into_iter().collect());
            };
            let next = next
                .as_str()
                .filter(|n| !n.is_empty())
                .ok_or_else(invalid)?
                .to_owned();
            if !tokens.insert(next.clone()) {
                return Err(invalid());
            }
            token = Some(next);
        }
    }

    pub async fn policies_with_prefix(&self, prefix: &str) -> AdminResult<Vec<String>> {
        self.identity
            .policies_with_prefix(prefix)
            .await
            .map_err(Into::into)
    }

    pub async fn groups_with_prefix(&self, prefix: &str) -> AdminResult<Vec<String>> {
        Ok(self
            .identity
            .inventory("groups", "InvalidListGroupsResponse")
            .await?
            .names
            .into_iter()
            .filter(|name| name.starts_with(prefix))
            .collect())
    }

    pub async fn create_policy(&self, name: &str, document: &str) -> AdminResult<()> {
        self.identity
            .create_policy(name, document)
            .await
            .map_err(Into::into)
    }

    pub async fn remove_policy(&self, name: &str) -> AdminResult<()> {
        self.identity.remove_policy(name).await.map_err(Into::into)
    }

    pub async fn attach_policy(
        &self,
        policy: &str,
        principal: &str,
        is_group: bool,
    ) -> AdminResult<()> {
        self.identity
            .attach_policy(policy, principal, is_group)
            .await
            .map_err(Into::into)
    }

    pub async fn detach_policy(
        &self,
        policy: &str,
        principal: &str,
        is_group: bool,
    ) -> AdminResult<()> {
        self.identity
            .detach_policy(policy, principal, is_group)
            .await
            .map_err(Into::into)
    }

    pub async fn update_group_members(
        &self,
        group: &str,
        members: &[String],
        remove: bool,
    ) -> AdminResult<()> {
        let names: Vec<_> = members.iter().map(|id| format!("users/{id}")).collect();
        let mut body = json!({"members":names});
        let (path, query) = match self
            .identity
            .resource("groups", group)
            .await
            .map_err(ProtocolAdminError::from)
        {
            Ok(record) => {
                body["etag"] = json!(revision(&record)?);
                let action = if remove {
                    "removeMembers"
                } else {
                    "addMembers"
                };
                (
                    format!("{}:{action}", resource_path("groups", group)?),
                    Vec::new(),
                )
            }
            Err(err) if !remove && err.is_not_found() => {
                ("/groups".to_owned(), vec![("groupId", group)])
            }
            Err(err) => return Err(err),
        };
        self.request(
            Method::POST,
            &path,
            &query,
            body.to_string().into_bytes(),
            Some("application/json"),
        )
        .await?;
        Ok(())
    }

    pub async fn remove_group(&self, group: &str) -> AdminResult<()> {
        self.identity
            .delete("groups", group)
            .await
            .map_err(Into::into)
    }

    fn oidc_provider_path(provider_id: &str) -> AdminResult<String> {
        let invalid = || ProtocolAdminError::protocol("InvalidOidcProviderUrl");
        if provider_id.trim().is_empty()
            || matches!(provider_id, "." | "..")
            || provider_id.contains(['/', '\\'])
            || provider_id.chars().any(char::is_control)
        {
            return Err(invalid());
        }
        let mut url = reqwest::Url::parse(&format!("http://localhost{OIDC_CONFIG_PATH}/"))
            .map_err(|_| invalid())?;
        url.path_segments_mut()
            .map_err(|_| invalid())?
            .pop_if_empty()
            .push(provider_id);
        Ok(url.path().to_string())
    }

    pub async fn get_oidc_config(&self) -> AdminResult<Vec<ProtocolOidcProviderConfig>> {
        let response = self
            .raw_request(Method::GET, OIDC_CONFIG_PATH, &[], Vec::new(), None)
            .await?;
        let envelope: OidcConfigEnvelope = serde_json::from_slice(&response)
            .map_err(|_| ProtocolAdminError::protocol("InvalidOidcConfigResponse"))?;
        if envelope
            .providers
            .iter()
            .any(|provider| provider.provider_id.trim().is_empty())
        {
            return Err(ProtocolAdminError::protocol("InvalidOidcConfigResponse"));
        }
        Ok(envelope.providers)
    }

    pub async fn put_oidc_provider_config(
        &self,
        provider_id: &str,
        update: &ProtocolOidcProviderConfigUpdate,
    ) -> AdminResult<()> {
        let path = Self::oidc_provider_path(provider_id)?;
        let body = serde_json::to_vec(update)
            .map_err(|_| ProtocolAdminError::protocol("EncodeOidcProviderConfigUpdate"))?;
        self.raw_request(Method::PUT, &path, &[], body, Some("application/json"))
            .await?;
        Ok(())
    }

    pub async fn delete_oidc_provider_config(&self, provider_id: &str) -> AdminResult<()> {
        let path = Self::oidc_provider_path(provider_id)?;
        match self
            .raw_request(Method::DELETE, &path, &[], Vec::new(), None)
            .await
        {
            Ok(_) => Ok(()),
            Err(error) if error.is_not_found() || error.status == Some(404) => Ok(()),
            Err(error) if error.status == Some(400) && error.code == "InvalidRequest" => {
                match self.get_oidc_config().await {
                    Ok(providers)
                        if !providers
                            .iter()
                            .any(|provider| provider.provider_id == provider_id) =>
                    {
                        Ok(())
                    }
                    Ok(_) | Err(_) => Err(error),
                }
            }
            Err(error) => Err(error),
        }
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
                .await
                .map_err(ProtocolAdminError::from)?
                .body,
        )
    }

    async fn raw_request(
        &self,
        method: Method,
        absolute_path: &str,
        query: &[(&str, &str)],
        body: Vec<u8>,
        content_type: Option<&str>,
    ) -> AdminResult<Vec<u8>> {
        Ok(checked_raw_admin_request(
            &self.transport,
            method,
            absolute_path,
            query,
            body,
            content_type,
        )
        .await
        .map_err(ProtocolAdminError::from)?
        .body)
    }
}

impl From<RustfsAdminError> for ProtocolAdminError {
    fn from(error: RustfsAdminError) -> Self {
        match error.status {
            Some(status) => Self::service(error.code, status, error.request_id),
            None if error.transient => Self::transport(error.code),
            None => Self::protocol(error.code),
        }
    }
}

#[async_trait::async_trait]
impl ProtocolAdminServerPort for RustfsAdminClient {
    async fn server_info(&self) -> AdminResult<ProtocolServerInfo> {
        RustfsAdminClient::server_info(self).await
    }
}

#[async_trait::async_trait]
impl ProtocolIdentityAdminPort for RustfsAdminClient {
    async fn users_with_prefix(&self, prefix: &str) -> AdminResult<Vec<String>> {
        RustfsAdminClient::users_with_prefix(self, prefix).await
    }

    async fn create_user(&self, credential: &ActorCredential) -> AdminResult<()> {
        RustfsAdminClient::create_user(self, credential).await
    }

    async fn remove_user(&self, access_key: &str) -> AdminResult<()> {
        RustfsAdminClient::remove_user(self, access_key).await
    }
}

#[async_trait::async_trait]
impl ProtocolSessionAdminPort for RustfsAdminClient {
    async fn revoke_sts_sessions_for_provider(
        &self,
        parent_access_key: &str,
        provider: &str,
    ) -> AdminResult<()> {
        RustfsAdminClient::revoke_sts_sessions_for_provider(self, parent_access_key, provider).await
    }

    async fn sts_sessions_with_parent_for_provider(
        &self,
        parent_access_key: &str,
        provider: &str,
    ) -> AdminResult<Vec<String>> {
        RustfsAdminClient::sts_sessions_with_parent_for_provider(self, parent_access_key, provider)
            .await
    }
}

#[async_trait::async_trait]
impl ProtocolPolicyAdminPort for RustfsAdminClient {
    async fn policy_attached(
        &self,
        policy: &str,
        principal: &str,
        is_group: bool,
    ) -> AdminResult<bool> {
        RustfsAdminClient::policy_attached(self, policy, principal, is_group).await
    }

    async fn policies_with_prefix(&self, prefix: &str) -> AdminResult<Vec<String>> {
        RustfsAdminClient::policies_with_prefix(self, prefix).await
    }

    async fn create_policy(&self, name: &str, document: &str) -> AdminResult<()> {
        RustfsAdminClient::create_policy(self, name, document).await
    }

    async fn remove_policy(&self, name: &str) -> AdminResult<()> {
        RustfsAdminClient::remove_policy(self, name).await
    }

    async fn attach_policy(
        &self,
        policy: &str,
        principal: &str,
        is_group: bool,
    ) -> AdminResult<()> {
        RustfsAdminClient::attach_policy(self, policy, principal, is_group).await
    }

    async fn detach_policy(
        &self,
        policy: &str,
        principal: &str,
        is_group: bool,
    ) -> AdminResult<()> {
        RustfsAdminClient::detach_policy(self, policy, principal, is_group).await
    }
}

#[async_trait::async_trait]
impl ProtocolGroupAdminPort for RustfsAdminClient {
    async fn groups_with_prefix(&self, prefix: &str) -> AdminResult<Vec<String>> {
        RustfsAdminClient::groups_with_prefix(self, prefix).await
    }

    async fn group_contains_member(&self, group: &str, member: &str) -> AdminResult<bool> {
        RustfsAdminClient::group_contains_member(self, group, member).await
    }

    async fn update_group_members(
        &self,
        group: &str,
        members: &[String],
        remove: bool,
    ) -> AdminResult<()> {
        RustfsAdminClient::update_group_members(self, group, members, remove).await
    }

    async fn remove_group(&self, group: &str) -> AdminResult<()> {
        RustfsAdminClient::remove_group(self, group).await
    }
}

#[async_trait::async_trait]
impl ProtocolOidcConfigAdminPort for RustfsAdminClient {
    async fn get_oidc_config(&self) -> AdminResult<Vec<ProtocolOidcProviderConfig>> {
        RustfsAdminClient::get_oidc_config(self).await
    }

    async fn put_oidc_provider_config(
        &self,
        provider_id: &str,
        update: &ProtocolOidcProviderConfigUpdate,
    ) -> AdminResult<()> {
        RustfsAdminClient::put_oidc_provider_config(self, provider_id, update).await
    }

    async fn delete_oidc_provider_config(&self, provider_id: &str) -> AdminResult<()> {
        RustfsAdminClient::delete_oidc_provider_config(self, provider_id).await
    }
}

#[async_trait::async_trait]
impl ProtocolAdminCleanupPort for RustfsAdminClient {
    async fn users_with_prefix(&self, prefix: &str) -> AdminResult<Vec<String>> {
        ProtocolIdentityAdminPort::users_with_prefix(self, prefix).await
    }

    async fn remove_user(&self, access_key: &str) -> AdminResult<()> {
        ProtocolIdentityAdminPort::remove_user(self, access_key).await
    }

    async fn groups_with_prefix(&self, prefix: &str) -> AdminResult<Vec<String>> {
        ProtocolGroupAdminPort::groups_with_prefix(self, prefix).await
    }

    async fn group_contains_member(&self, group: &str, member: &str) -> AdminResult<bool> {
        ProtocolGroupAdminPort::group_contains_member(self, group, member).await
    }

    async fn update_group_members(
        &self,
        group: &str,
        members: &[String],
        remove: bool,
    ) -> AdminResult<()> {
        ProtocolGroupAdminPort::update_group_members(self, group, members, remove).await
    }

    async fn remove_group(&self, group: &str) -> AdminResult<()> {
        ProtocolGroupAdminPort::remove_group(self, group).await
    }

    async fn policies_with_prefix(&self, prefix: &str) -> AdminResult<Vec<String>> {
        ProtocolPolicyAdminPort::policies_with_prefix(self, prefix).await
    }

    async fn remove_policy(&self, name: &str) -> AdminResult<()> {
        ProtocolPolicyAdminPort::remove_policy(self, name).await
    }

    async fn detach_policy(
        &self,
        policy: &str,
        principal: &str,
        is_group: bool,
    ) -> AdminResult<()> {
        ProtocolPolicyAdminPort::detach_policy(self, policy, principal, is_group).await
    }

    async fn policy_attached(
        &self,
        policy: &str,
        principal: &str,
        is_group: bool,
    ) -> AdminResult<bool> {
        ProtocolPolicyAdminPort::policy_attached(self, policy, principal, is_group).await
    }

    async fn revoke_sts_sessions_for_provider(
        &self,
        parent_access_key: &str,
        provider: &str,
    ) -> AdminResult<()> {
        ProtocolSessionAdminPort::revoke_sts_sessions_for_provider(
            self,
            parent_access_key,
            provider,
        )
        .await
    }

    async fn sts_sessions_with_parent_for_provider(
        &self,
        parent_access_key: &str,
        provider: &str,
    ) -> AdminResult<Vec<String>> {
        ProtocolSessionAdminPort::sts_sessions_with_parent_for_provider(
            self,
            parent_access_key,
            provider,
        )
        .await
    }

    async fn oidc_provider_exists(&self, provider_id: &str) -> AdminResult<bool> {
        Ok(ProtocolOidcConfigAdminPort::get_oidc_config(self)
            .await?
            .iter()
            .any(|provider| provider.provider_id == provider_id))
    }

    async fn delete_oidc_provider_config(&self, provider_id: &str) -> AdminResult<()> {
        ProtocolOidcConfigAdminPort::delete_oidc_provider_config(self, provider_id).await
    }
}

#[cfg(test)]
mod tests {
    use crate::rustfs::identity_admin::{
        admin_error_code as protocol_error_code, policy_attachment_body,
    };

    #[test]
    fn extracts_only_structured_admin_error_code() {
        assert_eq!(
            protocol_error_code(b"<Error><Code>NoSuchUser</Code><Message>secret</Message></Error>"),
            Some("NoSuchUser".to_string())
        );
        assert_eq!(
            protocol_error_code(br#"{"code":"NoSuchGroup","message":"secret"}"#),
            Some("NoSuchGroup".to_string())
        );
        assert_eq!(protocol_error_code(b"plain 404 page"), None);
    }

    #[test]
    fn policy_attachment_body_uses_exactly_one_principal_kind() {
        let user: serde_json::Value = serde_json::from_slice(
            &policy_attachment_body("readonly", "alice", false, "v1").expect("user body"),
        )
        .expect("user json");
        assert_eq!(user["principal"], "users/alice");
        assert_eq!(user["etag"], "v1");
        assert_eq!(user["policies"][0], "policies/readonly");
        assert!(user.get("group").is_none());

        let group: serde_json::Value = serde_json::from_slice(
            &policy_attachment_body("readonly", "ops", true, "v2").expect("group body"),
        )
        .expect("group json");
        assert_eq!(group["principal"], "groups/ops");
        assert_eq!(group["etag"], "v2");
        assert!(group.get("user").is_none());
    }

    #[test]
    fn oidc_provider_path_encodes_single_segment_and_rejects_traversal_or_blank_ids() {
        assert_eq!(
            super::RustfsAdminClient::oidc_provider_path("temp-provider")
                .expect("valid provider id"),
            "/rustfs/admin/v3/oidc/config/temp-provider"
        );
        assert_eq!(
            super::RustfsAdminClient::oidc_provider_path("provider one?two#three")
                .expect("encoded single segment"),
            "/rustfs/admin/v3/oidc/config/provider%20one%3Ftwo%23three"
        );
        for invalid_id in ["", "   ", ".", "..", "a/b", r"a\b", "bad\0id", "bad\nid"] {
            let err = super::RustfsAdminClient::oidc_provider_path(invalid_id)
                .expect_err("traversal or blank provider id must fail");
            assert_eq!(err.code, "InvalidOidcProviderUrl", "id={invalid_id:?}");
        }
    }

    #[test]
    fn oidc_partial_update_omits_optional_preserved_fields_from_json() {
        let update = crate::protocol::ports::ProtocolOidcProviderConfigUpdate {
            enabled: true,
            display_name: "Updated Name".to_string(),
            config_url: "https://idp.example/.well-known/openid-configuration".to_string(),
            client_id: "rustfs-console".to_string(),
            scopes: vec!["openid".to_string(), "profile".to_string()],
            allowed_groups: None,
            allowed_groups_claim: None,
            issuer: None,
            hide_from_ui: None,
        };
        let encoded: serde_json::Value =
            serde_json::to_value(&update).expect("serialize partial oidc update");
        assert_eq!(encoded["display_name"], "Updated Name");
        for omitted in [
            "allowed_groups",
            "allowed_groups_claim",
            "issuer",
            "hide_from_ui",
        ] {
            assert!(
                encoded.get(omitted).is_none(),
                "partial update must omit {omitted} so server preservation is exercised"
            );
        }
    }

    #[tokio::test]
    async fn delete_oidc_provider_config_treats_400_invalid_request_as_absent_only_when_confirmed()
    {
        use super::RustfsAdminClient;
        use crate::protocol::{
            credentials::{AdminCredentials, SecretString},
            ports::ProtocolOidcProviderConfigUpdate,
        };
        use axum::{
            Router,
            body::to_bytes,
            extract::{Path as AxumPath, Request},
            http::{HeaderMap, Method, StatusCode},
            response::IntoResponse,
            routing::{get, put},
        };
        use sha2::{Digest, Sha256};
        use std::{
            collections::BTreeMap,
            sync::{
                Arc, Mutex,
                atomic::{AtomicU8, Ordering},
            },
        };

        type CapturedRequest = (Method, String, Option<String>, HeaderMap, Vec<u8>);

        // 0 = absent in GET (400 on DELETE), 1 = still present in GET (400 on DELETE),
        // 2 = GET returns 500, 3 = GET returns {}, 4 = GET returns empty body,
        // 5 = GET returns blank provider_id, 10 = stateful PUT/GET/DELETE fixture
        let mode = Arc::new(AtomicU8::new(10));
        let stored: Arc<Mutex<BTreeMap<String, serde_json::Value>>> =
            Arc::new(Mutex::new(BTreeMap::new()));
        let captured: Arc<Mutex<Vec<CapturedRequest>>> = Arc::new(Mutex::new(Vec::new()));

        let put_stored = stored.clone();
        let put_captured = captured.clone();
        let delete_mode = mode.clone();
        let delete_stored = stored.clone();
        let delete_captured = captured.clone();
        let get_mode = mode.clone();
        let get_stored = stored.clone();
        let get_captured = captured.clone();

        let app = Router::new()
            .route(
                "/rustfs/admin/v3/oidc/config/{id}",
                put(move |AxumPath(id): AxumPath<String>, request: Request| {
                    let put_stored = put_stored.clone();
                    let put_captured = put_captured.clone();
                    async move {
                        let (parts, body) = request.into_parts();
                        let bytes = to_bytes(body, 64 * 1024).await.expect("read PUT body");
                        put_captured.lock().expect("captured").push((
                            parts.method,
                            parts.uri.path().to_string(),
                            parts.uri.query().map(str::to_string),
                            parts.headers,
                            bytes.to_vec(),
                        ));
                        let payload: serde_json::Value =
                            serde_json::from_slice(&bytes).expect("valid PUT JSON");
                        let mut guard = put_stored.lock().expect("stored");
                        let prev = guard.get(&id).cloned().unwrap_or_else(|| serde_json::json!({}));
                        let mut merged = serde_json::json!({
                            "provider_id": id,
                            "enabled": payload["enabled"],
                            "display_name": payload["display_name"],
                            "config_url": payload["config_url"],
                            "client_id": payload["client_id"],
                            "scopes": payload["scopes"],
                            "allowed_groups": payload
                                .get("allowed_groups")
                                .cloned()
                                .or_else(|| prev.get("allowed_groups").cloned())
                                .unwrap_or_else(|| serde_json::json!([])),
                        });
                        for field in ["allowed_groups_claim", "issuer", "hide_from_ui"] {
                            if let Some(value) =
                                payload.get(field).cloned().or_else(|| prev.get(field).cloned())
                            {
                                merged[field] = value;
                            }
                        }
                        guard.insert(id, merged);
                        (StatusCode::OK, r#"{"restart_required":false}"#).into_response()
                    }
                })
                .delete(move |AxumPath(id): AxumPath<String>, request: Request| {
                    let current = delete_mode.load(Ordering::SeqCst);
                    let delete_stored = delete_stored.clone();
                    let delete_captured = delete_captured.clone();
                    async move {
                        let (parts, body) = request.into_parts();
                        let bytes = to_bytes(body, 4096).await.expect("read DELETE body");
                        delete_captured.lock().expect("captured").push((
                            parts.method,
                            parts.uri.path().to_string(),
                            parts.uri.query().map(str::to_string),
                            parts.headers,
                            bytes.to_vec(),
                        ));
                        if current == 10 {
                            let removed = delete_stored.lock().expect("stored").remove(&id);
                            if removed.is_some() {
                                return StatusCode::NO_CONTENT.into_response();
                            }
                        }
                        (
                            StatusCode::BAD_REQUEST,
                            r#"{"code":"InvalidRequest","message":"OIDC provider not found"}"#,
                        )
                            .into_response()
                    }
                }),
            )
            .route(
                "/rustfs/admin/v3/oidc/config",
                get(move |request: Request| {
                    let current = get_mode.load(Ordering::SeqCst);
                    let get_stored = get_stored.clone();
                    let get_captured = get_captured.clone();
                    async move {
                        let (parts, body) = request.into_parts();
                        let bytes = to_bytes(body, 4096).await.expect("read GET body");
                        get_captured.lock().expect("captured").push((
                            parts.method,
                            parts.uri.path().to_string(),
                            parts.uri.query().map(str::to_string),
                            parts.headers,
                            bytes.to_vec(),
                        ));
                        match current {
                            10 => {
                                let providers: Vec<_> = get_stored
                                    .lock()
                                    .expect("stored")
                                    .values()
                                    .cloned()
                                    .collect();
                                (
                                    StatusCode::OK,
                                    serde_json::json!({ "providers": providers }).to_string(),
                                )
                                    .into_response()
                            }
                            0 => (StatusCode::OK, r#"{"providers":[]}"#).into_response(),
                            1 => (
                                StatusCode::OK,
                                r#"{"providers":[{"provider_id":"temp-provider","enabled":true,"display_name":"Temp","config_url":"https://idp.example/.well-known/openid-configuration","client_id":"cid"}]}"#,
                            )
                                .into_response(),
                            3 => (StatusCode::OK, r#"{}"#).into_response(),
                            4 => (StatusCode::OK, "").into_response(),
                            5 => (
                                StatusCode::OK,
                                r#"{"providers":[{"provider_id":"   ","enabled":true}]}"#,
                            )
                                .into_response(),
                            _ => (
                                StatusCode::INTERNAL_SERVER_ERROR,
                                r#"{"code":"InternalError","message":"boom"}"#,
                            )
                                .into_response(),
                        }
                    }
                }),
            );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind test listener");
        let addr = listener.local_addr().expect("local addr");
        let server = tokio::spawn(async move {
            axum::serve(listener, app).await.expect("serve axum");
        });

        let client = RustfsAdminClient::new(
            format!("http://{addr}"),
            "us-east-1",
            AdminCredentials {
                access_key: SecretString::new("test-access").expect("ak"),
                secret_key: SecretString::new("test-secret").expect("sk"),
                session_token: None,
            },
        )
        .expect("admin client");

        let assert_signed_wire = |entry: &CapturedRequest,
                                  expected_method: Method,
                                  expected_path: &str,
                                  expect_json_content_type: bool| {
            assert_eq!(entry.0, expected_method);
            assert_eq!(entry.1, expected_path);
            assert_eq!(entry.2, None);
            let expected_sha = hex::encode(Sha256::digest(&entry.4));
            assert_eq!(
                entry
                    .3
                    .get("x-amz-content-sha256")
                    .and_then(|v| v.to_str().ok()),
                Some(expected_sha.as_str())
            );
            let auth = entry
                .3
                .get("authorization")
                .and_then(|v| v.to_str().ok())
                .expect("SigV4 authorization header");
            assert!(
                auth.starts_with("AWS4-HMAC-SHA256 Credential=test-access/"),
                "unexpected authorization header: {auth}"
            );
            assert!(
                auth.contains("x-amz-content-sha256"),
                "authorization header must sign x-amz-content-sha256: {auth}"
            );
            if expect_json_content_type {
                assert_eq!(
                    entry
                        .3
                        .get(axum::http::header::CONTENT_TYPE)
                        .and_then(|v| v.to_str().ok()),
                    Some("application/json")
                );
            }
        };

        // Stateful transport + signed request verification across PUT (initial & partial),
        // GET readback, DELETE, and deletion readback for both a legal RustFS mutable provider ID
        // and a percent-encoded single-segment provider ID.
        for (provider_id, expected_path) in [
            (
                "temp-provider_01",
                "/rustfs/admin/v3/oidc/config/temp-provider_01",
            ),
            (
                "provider one?two#three",
                "/rustfs/admin/v3/oidc/config/provider%20one%3Ftwo%23three",
            ),
        ] {
            captured.lock().expect("captured").clear();
            let initial = ProtocolOidcProviderConfigUpdate {
                enabled: true,
                display_name: "Initial OIDC".to_string(),
                config_url: "https://idp.example/.well-known/openid-configuration".to_string(),
                client_id: "rustfs-console".to_string(),
                scopes: vec!["openid".to_string(), "profile".to_string()],
                allowed_groups: Some(vec!["platform-admins".to_string()]),
                allowed_groups_claim: Some("groups".to_string()),
                issuer: Some("https://idp.example/issuer".to_string()),
                hide_from_ui: Some(true),
            };
            client
                .put_oidc_provider_config(provider_id, &initial)
                .await
                .expect("initial signed PUT must succeed");

            let created = client
                .get_oidc_config()
                .await
                .expect("GET readback after initial PUT");
            assert_eq!(created.len(), 1);
            assert_eq!(created[0].provider_id, provider_id);
            assert_eq!(created[0].display_name, "Initial OIDC");
            assert_eq!(
                created[0].allowed_groups,
                vec!["platform-admins".to_string()]
            );
            assert_eq!(created[0].allowed_groups_claim.as_deref(), Some("groups"));
            assert_eq!(
                created[0].issuer.as_deref(),
                Some("https://idp.example/issuer")
            );
            assert_eq!(created[0].hide_from_ui, Some(true));

            let partial = ProtocolOidcProviderConfigUpdate {
                enabled: true,
                display_name: "Updated OIDC".to_string(),
                config_url: "https://idp.example/.well-known/openid-configuration".to_string(),
                client_id: "rustfs-console".to_string(),
                scopes: vec!["openid".to_string(), "profile".to_string()],
                allowed_groups: None,
                allowed_groups_claim: None,
                issuer: None,
                hide_from_ui: None,
            };
            client
                .put_oidc_provider_config(provider_id, &partial)
                .await
                .expect("partial signed PUT must succeed");

            let updated = client
                .get_oidc_config()
                .await
                .expect("GET readback after partial PUT");
            assert_eq!(updated.len(), 1);
            assert_eq!(updated[0].provider_id, provider_id);
            assert_eq!(updated[0].display_name, "Updated OIDC");
            assert_eq!(
                updated[0].allowed_groups,
                vec!["platform-admins".to_string()]
            );
            assert_eq!(updated[0].allowed_groups_claim.as_deref(), Some("groups"));
            assert_eq!(
                updated[0].issuer.as_deref(),
                Some("https://idp.example/issuer")
            );
            assert_eq!(updated[0].hide_from_ui, Some(true));

            client
                .delete_oidc_provider_config(provider_id)
                .await
                .expect("signed DELETE must succeed");

            let after_delete = client
                .get_oidc_config()
                .await
                .expect("deletion readback via GET");
            assert!(
                after_delete.is_empty(),
                "provider {provider_id:?} must be absent after DELETE"
            );

            let requests = captured.lock().expect("captured");
            assert_eq!(requests.len(), 6);
            assert_signed_wire(&requests[0], Method::PUT, expected_path, true);
            assert_signed_wire(
                &requests[1],
                Method::GET,
                "/rustfs/admin/v3/oidc/config",
                false,
            );
            assert_signed_wire(&requests[2], Method::PUT, expected_path, true);
            assert_signed_wire(
                &requests[3],
                Method::GET,
                "/rustfs/admin/v3/oidc/config",
                false,
            );
            assert_signed_wire(&requests[4], Method::DELETE, expected_path, false);
            assert_signed_wire(
                &requests[5],
                Method::GET,
                "/rustfs/admin/v3/oidc/config",
                false,
            );

            let initial_wire: serde_json::Value =
                serde_json::from_slice(&requests[0].4).expect("initial PUT wire JSON");
            assert_eq!(initial_wire["display_name"], "Initial OIDC");
            assert_eq!(
                initial_wire["allowed_groups"],
                serde_json::json!(["platform-admins"])
            );
            assert_eq!(initial_wire["allowed_groups_claim"], "groups");
            assert_eq!(initial_wire["issuer"], "https://idp.example/issuer");
            assert_eq!(initial_wire["hide_from_ui"], true);

            let partial_wire: serde_json::Value =
                serde_json::from_slice(&requests[2].4).expect("partial PUT wire JSON");
            assert_eq!(partial_wire["display_name"], "Updated OIDC");
            for omitted in [
                "allowed_groups",
                "allowed_groups_claim",
                "issuer",
                "hide_from_ui",
            ] {
                assert!(
                    partial_wire.get(omitted).is_none(),
                    "partial PUT wire body must omit {omitted}"
                );
            }
            assert!(requests[4].4.is_empty());
        }

        // Case 1: 400 InvalidRequest + GET confirms absent with explicit {"providers":[]} -> Ok(())
        mode.store(0, Ordering::SeqCst);
        assert!(
            client
                .get_oidc_config()
                .await
                .expect("empty providers list must be valid")
                .is_empty()
        );
        client
            .delete_oidc_provider_config("temp-provider")
            .await
            .expect("400 InvalidRequest with confirmed absence must succeed");

        // Case 2: 400 InvalidRequest + GET still shows provider -> original 400 InvalidRequest error
        mode.store(1, Ordering::SeqCst);
        let still_present = client
            .delete_oidc_provider_config("temp-provider")
            .await
            .expect_err("400 InvalidRequest while provider still exists must fail");
        assert_eq!(still_present.status, Some(400));
        assert_eq!(still_present.code, "InvalidRequest");

        // Case 3: 400 InvalidRequest + GET lookup fails -> preserve original 400 InvalidRequest error
        mode.store(2, Ordering::SeqCst);
        let lookup_failed = client
            .delete_oidc_provider_config("temp-provider")
            .await
            .expect_err("400 InvalidRequest when GET lookup fails must preserve original error");
        assert_eq!(lookup_failed.status, Some(400));
        assert_eq!(lookup_failed.code, "InvalidRequest");

        // Cases 4-6: malformed 200 GET responses ({}, empty body, blank provider_id) must fail
        // get_oidc_config and must NOT confirm absence on 400 InvalidRequest.
        for malformed_mode in [3, 4, 5] {
            mode.store(malformed_mode, Ordering::SeqCst);
            let bad_get = client
                .get_oidc_config()
                .await
                .expect_err("malformed GET /oidc/config must fail");
            assert_eq!(bad_get.code, "InvalidOidcConfigResponse");

            let bad_delete = client
                .delete_oidc_provider_config("temp-provider")
                .await
                .expect_err("400 InvalidRequest with malformed GET must not assume absent");
            assert_eq!(bad_delete.status, Some(400));
            assert_eq!(bad_delete.code, "InvalidRequest");
        }

        server.abort();
    }
}
