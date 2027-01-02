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
    RustfsAdminError, RustfsIdentityAdminClient, checked_admin_request, resource_path, revision,
};
use anyhow::{Context, Result};
use http::Method;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::protocol::credentials::{ActorCredential, AdminCredentials};
use crate::protocol::ports::{
    ProtocolAdminCleanupPort, ProtocolAdminError, ProtocolAdminServerPort, ProtocolGroupAdminPort,
    ProtocolIdentityAdminPort, ProtocolPolicyAdminPort, ProtocolServerInfo,
    ProtocolSessionAdminPort,
};

type AdminResult<T> = std::result::Result<T, ProtocolAdminError>;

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
        Self::new_with_tls(endpoint, region, credentials, None, &[])
    }

    pub fn new_with_tls(
        endpoint: impl Into<String>,
        region: impl Into<String>,
        credentials: AdminCredentials,
        ca_cert_pem: Option<&[u8]>,
        resolve_overrides: &[(&str, std::net::SocketAddr)],
    ) -> Result<Self> {
        let endpoint = endpoint.into().trim_end_matches('/').to_string();
        let region = region.into();
        reqwest::Url::parse(&endpoint)
            .with_context(|| format!("parse RustFS admin endpoint {endpoint}"))?;
        let transport = RustfsAdminTransport::new_with_tls(
            &endpoint,
            &region,
            credentials.access_key(),
            credentials.secret_key(),
            credentials.session_token(),
            "s3chaos-protocol-admin-env",
            ca_cert_pem,
            resolve_overrides,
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
}
