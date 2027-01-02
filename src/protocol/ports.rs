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

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, fmt};

use crate::protocol::credentials::{ActorCredential, ExternalIdentityCredential, WebIdentityToken};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProtocolServerInfo {
    pub deployment_id: String,
    pub mode: Option<String>,
    pub region: Option<String>,
}

pub(crate) const MISSING_S3_ERROR_CODE: &str = "MissingS3ErrorCode";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ProtocolS3Error {
    pub code: String,
    pub status: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
}

impl ProtocolS3Error {
    /// HeadBucket can return HTTP 404 without an S3 error body.
    pub fn is_head_bucket_not_found(&self) -> bool {
        self.status == Some(404)
            && matches!(
                self.code.as_str(),
                "NotFound" | "NoSuchBucket" | "404" | MISSING_S3_ERROR_CODE
            )
    }

    pub fn is_access_denied(&self) -> bool {
        matches!(self.code.as_str(), "AccessDenied" | "Forbidden")
    }

    pub fn is_transient(&self) -> bool {
        self.status
            .is_some_and(|status| status == 408 || status == 429 || status >= 500)
            || matches!(
                self.code.as_str(),
                "Timeout"
                    | "DispatchFailure"
                    | "ResponseError"
                    | "InternalError"
                    | "RequestTimeout"
                    | "ServiceUnavailable"
                    | "SlowDown"
            )
    }
}

impl fmt::Display for ProtocolS3Error {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "S3 request failed: code={} status={} request_id={}",
            self.code,
            self.status
                .map(|status| status.to_string())
                .unwrap_or_else(|| "unknown".to_string()),
            self.request_id.as_deref().unwrap_or("unknown")
        )
    }
}

impl std::error::Error for ProtocolS3Error {}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ProtocolAdminError {
    pub code: String,
    pub status: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
    pub transient: bool,
}

impl ProtocolAdminError {
    pub fn service(code: impl Into<String>, status: u16, request_id: Option<String>) -> Self {
        Self {
            code: code.into(),
            status: Some(status),
            request_id,
            transient: status == 408 || status == 429 || status >= 500,
        }
    }

    pub fn transport(code: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            status: None,
            request_id: None,
            transient: true,
        }
    }

    pub fn protocol(code: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            status: None,
            request_id: None,
            transient: false,
        }
    }

    pub fn is_not_found(&self) -> bool {
        matches!(
            self.code.as_str(),
            "NOT_FOUND" | "NoSuchUser" | "NoSuchGroup" | "NoSuchPolicy" | "NoSuchEntity"
        )
    }

    pub fn is_transient(&self) -> bool {
        self.transient
    }
}

impl fmt::Display for ProtocolAdminError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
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

impl std::error::Error for ProtocolAdminError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProtocolObjectVersion {
    pub key: String,
    pub version_id: String,
    pub delete_marker: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProtocolListObjectsResult {
    pub keys: Vec<String>,
    pub key_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProtocolListObjectsPage {
    pub keys: Vec<String>,
    pub common_prefixes: Vec<String>,
    pub key_count: Option<i32>,
    pub is_truncated: Option<bool>,
    pub next_continuation_token: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProtocolCompletedPart {
    pub part_number: i32,
    pub etag: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProtocolWritePrecondition {
    /// `If-None-Match: *` — succeed only when no object exists at the target key.
    IfNoneMatchAny,
    /// `If-Match: <etag>` — succeed only when the target object's current ETag matches.
    IfMatch(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProtocolTimestamp {
    pub epoch_secs: i64,
    pub subsec_nanos: u32,
}

impl ProtocolTimestamp {
    pub const fn from_secs_and_nanos(epoch_secs: i64, subsec_nanos: u32) -> Self {
        Self {
            epoch_secs,
            subsec_nanos,
        }
    }

    pub const fn saturating_add_secs(self, delta_secs: i64) -> Self {
        Self {
            epoch_secs: self.epoch_secs.saturating_add(delta_secs),
            subsec_nanos: self.subsec_nanos,
        }
    }

    pub const fn saturating_sub_secs(self, delta_secs: i64) -> Self {
        Self {
            epoch_secs: self.epoch_secs.saturating_sub(delta_secs),
            subsec_nanos: self.subsec_nanos,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProtocolObjectMetadata {
    pub etag: String,
    pub last_modified: ProtocolTimestamp,
    pub size: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProtocolDeleteObjectEntry {
    pub key: String,
    pub etag: Option<String>,
    pub last_modified: Option<ProtocolTimestamp>,
    pub size: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProtocolDeleteObjectError {
    pub key: String,
    pub code: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProtocolDeleteObjectsResult {
    pub deleted: Vec<String>,
    pub errors: Vec<ProtocolDeleteObjectError>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProtocolPartReadResult {
    pub status: u16,
    pub content_length: i64,
    pub content_range: Option<String>,
    pub parts_count: Option<i32>,
    pub body: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProtocolOidcProviderConfig {
    pub provider_id: String,
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub display_name: String,
    #[serde(default)]
    pub config_url: String,
    #[serde(default)]
    pub client_id: String,
    #[serde(default)]
    pub allowed_groups: Vec<String>,
    #[serde(default)]
    pub allowed_groups_claim: Option<String>,
    #[serde(default)]
    pub issuer: Option<String>,
    #[serde(default)]
    pub hide_from_ui: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ProtocolOidcProviderConfigUpdate {
    pub enabled: bool,
    pub display_name: String,
    pub config_url: String,
    pub client_id: String,
    pub scopes: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub allowed_groups: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub allowed_groups_claim: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub issuer: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hide_from_ui: Option<bool>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProtocolChecksumAlgorithm {
    Crc32,
    Sha256,
}

impl ProtocolChecksumAlgorithm {
    pub const fn header_name(self) -> &'static str {
        match self {
            Self::Crc32 => "x-amz-checksum-crc32",
            Self::Sha256 => "x-amz-checksum-sha256",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BucketSubresource {
    Accelerate,
    RequestPayment,
    Logging,
    Notification,
}

impl BucketSubresource {
    pub const fn query_key(self) -> &'static str {
        match self {
            Self::Accelerate => "accelerate",
            Self::RequestPayment => "requestPayment",
            Self::Logging => "logging",
            Self::Notification => "notification",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProtocolS3Response<T> {
    pub value: T,
    pub status: u16,
    pub request_id: Option<String>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ProtocolBucketNotifications {
    pub event_bridge: bool,
    pub other_destinations: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProtocolPublicAccessBlock {
    pub block_public_acls: bool,
    pub ignore_public_acls: bool,
    pub block_public_policy: bool,
    pub restrict_public_buckets: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProtocolAssumeRoleRequest {
    pub duration_seconds: u32,
    pub session_policy: Option<String>,
}

#[derive(Debug, Clone)]
pub struct ProtocolWebIdentityRequest {
    pub duration_seconds: u32,
    pub session_policy: Option<String>,
    pub token: WebIdentityToken,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProtocolStsError {
    pub code: String,
    pub status: Option<u16>,
    pub request_id: Option<String>,
}

impl fmt::Display for ProtocolStsError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "STS request failed: code={} status={} request_id={}",
            self.code,
            self.status
                .map(|status| status.to_string())
                .unwrap_or_else(|| "unknown".to_string()),
            self.request_id.as_deref().unwrap_or("unknown")
        )
    }
}

impl std::error::Error for ProtocolStsError {}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ProtocolExternalIdentityError {
    pub code: String,
    pub status: Option<u16>,
    pub transient: bool,
}

impl ProtocolExternalIdentityError {
    pub fn service(code: impl Into<String>, status: u16) -> Self {
        Self {
            code: code.into(),
            status: Some(status),
            transient: status == 408 || status == 429 || status >= 500,
        }
    }

    pub fn transport(code: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            status: None,
            transient: true,
        }
    }

    pub fn protocol(code: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            status: None,
            transient: false,
        }
    }

    pub fn is_transient(&self) -> bool {
        self.transient
    }
}

impl fmt::Display for ProtocolExternalIdentityError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "external identity request failed: code={} status={}",
            self.code,
            self.status
                .map(|status| status.to_string())
                .unwrap_or_else(|| "unknown".to_string())
        )
    }
}

impl std::error::Error for ProtocolExternalIdentityError {}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ProtocolExternalIdentityProviderInfo {
    pub provider: String,
    pub profile: String,
    pub issuer: String,
    pub policy_claim: String,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ProtocolExternalIdentityCoordinates {
    pub provider: String,
    pub profile: String,
    pub issuer: String,
    pub subject_namespace: String,
}

#[async_trait]
pub trait ProtocolStsPort: Send + Sync {
    async fn assume_role(
        &self,
        parent: &ActorCredential,
        request: &ProtocolAssumeRoleRequest,
        source_resource_id: &str,
    ) -> std::result::Result<ActorCredential, ProtocolStsError>;
}

#[async_trait]
pub trait ProtocolWebIdentityStsPort: Send + Sync {
    fn cleanup_parent(
        &self,
        token: &WebIdentityToken,
    ) -> std::result::Result<String, ProtocolStsError>;

    async fn assume_role_with_web_identity(
        &self,
        request: &ProtocolWebIdentityRequest,
        source_resource_id: &str,
    ) -> std::result::Result<ActorCredential, ProtocolStsError>;
}

/// Public Keycloak subject and client used by the authorization code flow.
pub struct ConsoleIdentity {
    pub subject_id: String,
    pub client_id: String,
}

#[async_trait]
pub trait ProtocolExternalIdentityPort: Send + Sync {
    fn coordinates(&self) -> ProtocolExternalIdentityCoordinates;
    fn policy_claim(&self) -> &str;

    async fn provider_info(
        &self,
    ) -> std::result::Result<ProtocolExternalIdentityProviderInfo, ProtocolExternalIdentityError>;
    async fn create_subject(
        &self,
        credential: &ExternalIdentityCredential,
        claims: &BTreeMap<String, Vec<String>>,
    ) -> std::result::Result<(), ProtocolExternalIdentityError>;
    async fn console_identity(
        &self,
        _username: &str,
    ) -> Result<ConsoleIdentity, ProtocolExternalIdentityError> {
        Err(ProtocolExternalIdentityError::protocol(
            "UnsupportedConsoleLogin",
        ))
    }
    async fn issue_id_token(
        &self,
        credential: &ExternalIdentityCredential,
    ) -> std::result::Result<WebIdentityToken, ProtocolExternalIdentityError>;
    async fn subject_exists(
        &self,
        username: &str,
    ) -> std::result::Result<bool, ProtocolExternalIdentityError>;
    async fn delete_subject(
        &self,
        username: &str,
    ) -> std::result::Result<(), ProtocolExternalIdentityError>;
}

/// Bucket lifecycle operations used by protocol cases and fixtures.
#[async_trait]
pub trait ProtocolBucketPort: Send + Sync {
    async fn list_buckets_with_prefix(
        &self,
        prefix: &str,
    ) -> std::result::Result<Vec<String>, ProtocolS3Error>;
    async fn create_bucket(&self, bucket: &str) -> Result<(), ProtocolS3Error>;
    async fn delete_bucket(&self, bucket: &str) -> Result<(), ProtocolS3Error>;
    async fn head_bucket(&self, bucket: &str) -> Result<(), ProtocolS3Error>;
}

/// Object data-plane operations. Listing is intentionally a separate role.
#[async_trait]
pub trait ProtocolObjectPort: Send + Sync {
    async fn put_object(&self, bucket: &str, key: &str, body: &[u8])
    -> Result<(), ProtocolS3Error>;
    async fn get_object(&self, bucket: &str, key: &str) -> Result<Vec<u8>, ProtocolS3Error>;
    /// Only a trusted load balancer can attest which backend returned these bytes.
    async fn get_object_with_backend(
        &self,
        bucket: &str,
        key: &str,
    ) -> Result<(Vec<u8>, Option<String>), ProtocolS3Error> {
        self.get_object(bucket, key).await.map(|body| (body, None))
    }
    async fn delete_object(&self, bucket: &str, key: &str) -> Result<(), ProtocolS3Error>;
    async fn copy_object(
        &self,
        bucket: &str,
        source_key: &str,
        destination_key: &str,
    ) -> Result<(), ProtocolS3Error>;
    async fn delete_objects(
        &self,
        bucket: &str,
        keys: &[String],
    ) -> Result<Vec<String>, ProtocolS3Error>;
}

#[async_trait]
pub trait ProtocolListingPort: Send + Sync {
    async fn list_objects(&self, bucket: &str) -> Result<Vec<String>, ProtocolS3Error>;
    async fn list_objects_v2_summary(
        &self,
        bucket: &str,
    ) -> Result<ProtocolListObjectsResult, ProtocolS3Error>;
}

#[async_trait]
pub trait ProtocolMultipartPort: Send + Sync {
    async fn create_multipart_upload(
        &self,
        bucket: &str,
        key: &str,
    ) -> Result<String, ProtocolS3Error>;
    async fn upload_part(
        &self,
        bucket: &str,
        key: &str,
        upload_id: &str,
        part_number: i32,
        body: &[u8],
    ) -> Result<String, ProtocolS3Error>;
    async fn complete_multipart_upload(
        &self,
        bucket: &str,
        key: &str,
        upload_id: &str,
        parts: &[ProtocolCompletedPart],
    ) -> Result<(), ProtocolS3Error>;
    async fn abort_multipart_upload(
        &self,
        bucket: &str,
        key: &str,
        upload_id: &str,
    ) -> Result<(), ProtocolS3Error>;
    async fn list_multipart_uploads(
        &self,
        bucket: &str,
        key: &str,
    ) -> Result<Vec<String>, ProtocolS3Error>;
}

#[async_trait]
pub trait ProtocolVersioningPort: Send + Sync {
    async fn put_bucket_versioning(
        &self,
        bucket: &str,
        enabled: bool,
    ) -> Result<(), ProtocolS3Error>;
    async fn get_object_version(
        &self,
        bucket: &str,
        key: &str,
        version_id: &str,
    ) -> Result<Vec<u8>, ProtocolS3Error>;
    async fn list_object_versions(
        &self,
        bucket: &str,
    ) -> Result<Vec<ProtocolObjectVersion>, ProtocolS3Error>;
    async fn delete_object_version(
        &self,
        bucket: &str,
        key: &str,
        version_id: &str,
    ) -> Result<(), ProtocolS3Error>;
}

#[async_trait]
pub trait ProtocolBucketConfigPort: Send + Sync {
    async fn put_public_access_block(
        &self,
        bucket: &str,
        configuration: ProtocolPublicAccessBlock,
    ) -> Result<(), ProtocolS3Error>;
    async fn get_public_access_block(
        &self,
        bucket: &str,
    ) -> Result<ProtocolPublicAccessBlock, ProtocolS3Error>;
    async fn delete_public_access_block(&self, bucket: &str) -> Result<(), ProtocolS3Error>;
}

/// Targeted compatibility regression probes covering listing pagination, conditional writes (`If-None-Match` /
/// `If-Match`), declared multipart checksum enforcement (`rustfs/backlog#3434`), and
/// bucket subresource `DELETE` (`rustfs/backlog#3473`).
#[async_trait]
pub trait ProtocolCompatibilityRegressionPort: Send + Sync {
    async fn list_objects_v2_page(
        &self,
        bucket: &str,
        prefix: &str,
        delimiter: &str,
        max_keys: i32,
        continuation_token: Option<&str>,
    ) -> Result<ProtocolS3Response<ProtocolListObjectsPage>, ProtocolS3Error>;

    async fn put_object_conditional(
        &self,
        bucket: &str,
        key: &str,
        body: &[u8],
        precondition: &ProtocolWritePrecondition,
    ) -> Result<String, ProtocolS3Error>;

    async fn complete_multipart_upload_conditional(
        &self,
        bucket: &str,
        key: &str,
        upload_id: &str,
        parts: &[ProtocolCompletedPart],
        precondition: &ProtocolWritePrecondition,
    ) -> Result<String, ProtocolS3Error>;

    async fn create_multipart_upload_with_checksum(
        &self,
        bucket: &str,
        key: &str,
        algorithm: ProtocolChecksumAlgorithm,
    ) -> Result<String, ProtocolS3Error>;

    /// Sends a raw SigV4 `UploadPart` request with explicit checksum header control so tests can
    /// omit `x-amz-checksum-*` completely or supply a mismatched algorithm/digest without SDK
    /// auto-checksum injection.
    async fn upload_part_with_explicit_checksum(
        &self,
        bucket: &str,
        key: &str,
        upload_id: &str,
        part_number: i32,
        body: &[u8],
        checksum: Option<(ProtocolChecksumAlgorithm, &str)>,
    ) -> Result<String, ProtocolS3Error>;

    async fn enable_bucket_logging(
        &self,
        bucket: &str,
        target: &str,
        prefix: &str,
    ) -> Result<ProtocolS3Response<()>, ProtocolS3Error>;
    async fn get_bucket_logging(
        &self,
        bucket: &str,
    ) -> Result<ProtocolS3Response<Option<(String, String)>>, ProtocolS3Error>;
    async fn enable_bucket_event_bridge(
        &self,
        bucket: &str,
    ) -> Result<ProtocolS3Response<()>, ProtocolS3Error>;
    async fn get_bucket_notifications(
        &self,
        bucket: &str,
    ) -> Result<ProtocolS3Response<ProtocolBucketNotifications>, ProtocolS3Error>;

    /// Sends a signed DELETE and requires HTTP 204 for success.
    async fn delete_bucket_subresource(
        &self,
        bucket: &str,
        subresource: BucketSubresource,
    ) -> Result<ProtocolS3Response<()>, ProtocolS3Error>;

    async fn head_object_metadata(
        &self,
        bucket: &str,
        key: &str,
    ) -> Result<ProtocolObjectMetadata, ProtocolS3Error>;

    async fn delete_objects_conditional(
        &self,
        bucket: &str,
        entries: &[ProtocolDeleteObjectEntry],
    ) -> Result<ProtocolDeleteObjectsResult, ProtocolS3Error>;

    async fn head_object_part(
        &self,
        bucket: &str,
        key: &str,
        part_number: i32,
    ) -> Result<ProtocolPartReadResult, ProtocolS3Error>;

    async fn get_object_part(
        &self,
        bucket: &str,
        key: &str,
        part_number: i32,
    ) -> Result<ProtocolPartReadResult, ProtocolS3Error>;
}

#[async_trait]
pub trait ProtocolAuthorizationPort: Send + Sync {
    async fn put_bucket_policy(&self, bucket: &str, policy: &str) -> Result<(), ProtocolS3Error>;
    async fn get_bucket_policy(&self, bucket: &str) -> Result<String, ProtocolS3Error>;
    async fn delete_bucket_policy(&self, bucket: &str) -> Result<(), ProtocolS3Error>;
}

/// Proof that whole-bucket cleanup is allowed for a registry-owned bucket.
///
/// The constructor is crate-private so shared-bucket cleanup callers cannot accidentally pass a
/// plain bucket name to a destructive whole-bucket operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExclusiveBucketOwnership<'a> {
    bucket: &'a str,
}

impl<'a> ExclusiveBucketOwnership<'a> {
    pub(crate) fn registry_owned(bucket: &'a str) -> Self {
        Self { bucket }
    }

    pub fn bucket(self) -> &'a str {
        self.bucket
    }
}

/// Cleanup-only S3 boundary. Shared resources are addressed by exact prefix or upload ID, while
/// whole-bucket deletion requires [`ExclusiveBucketOwnership`].
#[async_trait]
pub trait ProtocolS3CleanupPort: Send + Sync {
    async fn cleanup_head_bucket(&self, bucket: &str) -> Result<(), ProtocolS3Error>;
    async fn cleanup_bucket_names(&self, prefix: &str) -> Result<Vec<String>, ProtocolS3Error>;
    async fn cleanup_exclusive_bucket(
        &self,
        ownership: ExclusiveBucketOwnership<'_>,
        include_versions: bool,
    ) -> Result<(), ProtocolS3Error>;
    async fn cleanup_object_prefix(
        &self,
        bucket: &str,
        prefix: &str,
        include_versions: bool,
    ) -> Result<(), ProtocolS3Error>;
    async fn cleanup_object_prefix_exists(
        &self,
        bucket: &str,
        prefix: &str,
        include_versions: bool,
    ) -> Result<bool, ProtocolS3Error>;
    async fn cleanup_abort_multipart_upload(
        &self,
        bucket: &str,
        key: &str,
        upload_id: &str,
    ) -> Result<(), ProtocolS3Error>;
    async fn cleanup_multipart_upload_exists(
        &self,
        bucket: &str,
        key: &str,
        upload_id: &str,
    ) -> Result<bool, ProtocolS3Error>;
    async fn cleanup_delete_bucket_policy(&self, bucket: &str) -> Result<(), ProtocolS3Error>;
    async fn cleanup_bucket_policy_exists(&self, bucket: &str) -> Result<bool, ProtocolS3Error>;
    async fn cleanup_delete_public_access_block(&self, bucket: &str)
    -> Result<(), ProtocolS3Error>;
    async fn cleanup_public_access_block_exists(
        &self,
        bucket: &str,
    ) -> Result<bool, ProtocolS3Error>;
}

#[async_trait]
pub trait ProtocolAdminServerPort: Send + Sync {
    async fn server_info(&self) -> std::result::Result<ProtocolServerInfo, ProtocolAdminError>;
}

#[async_trait]
pub trait ProtocolIdentityAdminPort: Send + Sync {
    async fn users_with_prefix(
        &self,
        prefix: &str,
    ) -> std::result::Result<Vec<String>, ProtocolAdminError>;
    async fn create_user(
        &self,
        credential: &ActorCredential,
    ) -> std::result::Result<(), ProtocolAdminError>;
    async fn remove_user(&self, access_key: &str) -> std::result::Result<(), ProtocolAdminError>;
}

#[async_trait]
pub trait ProtocolGroupAdminPort: Send + Sync {
    async fn groups_with_prefix(
        &self,
        prefix: &str,
    ) -> std::result::Result<Vec<String>, ProtocolAdminError>;
    async fn group_contains_member(
        &self,
        group: &str,
        member: &str,
    ) -> std::result::Result<bool, ProtocolAdminError>;
    async fn update_group_members(
        &self,
        group: &str,
        members: &[String],
        remove: bool,
    ) -> std::result::Result<(), ProtocolAdminError>;
    async fn remove_group(&self, group: &str) -> std::result::Result<(), ProtocolAdminError>;
}

#[async_trait]
pub trait ProtocolPolicyAdminPort: Send + Sync {
    async fn policies_with_prefix(
        &self,
        prefix: &str,
    ) -> std::result::Result<Vec<String>, ProtocolAdminError>;
    async fn create_policy(
        &self,
        name: &str,
        document: &str,
    ) -> std::result::Result<(), ProtocolAdminError>;
    async fn remove_policy(&self, name: &str) -> std::result::Result<(), ProtocolAdminError>;
    async fn attach_policy(
        &self,
        policy: &str,
        principal: &str,
        is_group: bool,
    ) -> std::result::Result<(), ProtocolAdminError>;
    async fn detach_policy(
        &self,
        policy: &str,
        principal: &str,
        is_group: bool,
    ) -> std::result::Result<(), ProtocolAdminError>;
    async fn policy_attached(
        &self,
        policy: &str,
        principal: &str,
        is_group: bool,
    ) -> std::result::Result<bool, ProtocolAdminError>;
}

#[async_trait]
pub trait ProtocolSessionAdminPort: Send + Sync {
    async fn revoke_sts_sessions_for_provider(
        &self,
        parent_access_key: &str,
        provider: &str,
    ) -> std::result::Result<(), ProtocolAdminError>;
    async fn sts_sessions_with_parent_for_provider(
        &self,
        parent_access_key: &str,
        provider: &str,
    ) -> std::result::Result<Vec<String>, ProtocolAdminError>;
}

#[async_trait]
pub trait ProtocolOidcConfigAdminPort: Send + Sync {
    async fn get_oidc_config(
        &self,
    ) -> std::result::Result<Vec<ProtocolOidcProviderConfig>, ProtocolAdminError>;
    async fn put_oidc_provider_config(
        &self,
        provider_id: &str,
        update: &ProtocolOidcProviderConfigUpdate,
    ) -> std::result::Result<(), ProtocolAdminError>;
    async fn delete_oidc_provider_config(
        &self,
        provider_id: &str,
    ) -> std::result::Result<(), ProtocolAdminError>;
}

/// Cleanup-only admin boundary. It is intentionally independent from case roles so a cleanup fake
/// never has to implement unrelated create or authorization operations.
#[async_trait]
pub trait ProtocolAdminCleanupPort: Send + Sync {
    async fn users_with_prefix(
        &self,
        prefix: &str,
    ) -> std::result::Result<Vec<String>, ProtocolAdminError>;
    async fn remove_user(&self, access_key: &str) -> std::result::Result<(), ProtocolAdminError>;
    async fn groups_with_prefix(
        &self,
        prefix: &str,
    ) -> std::result::Result<Vec<String>, ProtocolAdminError>;
    async fn group_contains_member(
        &self,
        group: &str,
        member: &str,
    ) -> std::result::Result<bool, ProtocolAdminError>;
    async fn update_group_members(
        &self,
        group: &str,
        members: &[String],
        remove: bool,
    ) -> std::result::Result<(), ProtocolAdminError>;
    async fn remove_group(&self, group: &str) -> std::result::Result<(), ProtocolAdminError>;
    async fn policies_with_prefix(
        &self,
        prefix: &str,
    ) -> std::result::Result<Vec<String>, ProtocolAdminError>;
    async fn remove_policy(&self, name: &str) -> std::result::Result<(), ProtocolAdminError>;
    async fn detach_policy(
        &self,
        policy: &str,
        principal: &str,
        is_group: bool,
    ) -> std::result::Result<(), ProtocolAdminError>;
    async fn policy_attached(
        &self,
        policy: &str,
        principal: &str,
        is_group: bool,
    ) -> std::result::Result<bool, ProtocolAdminError>;
    async fn revoke_sts_sessions_for_provider(
        &self,
        parent_access_key: &str,
        provider: &str,
    ) -> std::result::Result<(), ProtocolAdminError>;
    async fn sts_sessions_with_parent_for_provider(
        &self,
        parent_access_key: &str,
        provider: &str,
    ) -> std::result::Result<Vec<String>, ProtocolAdminError>;
    async fn oidc_provider_exists(
        &self,
        provider_id: &str,
    ) -> std::result::Result<bool, ProtocolAdminError>;
    async fn delete_oidc_provider_config(
        &self,
        provider_id: &str,
    ) -> std::result::Result<(), ProtocolAdminError>;
}

/// Role bundle used only at the case dispatch boundary. Individual cases immediately narrow this
/// bundle to the roles declared in their own signatures.
pub trait ProtocolAdminCasePorts:
    ProtocolIdentityAdminPort
    + ProtocolGroupAdminPort
    + ProtocolPolicyAdminPort
    + ProtocolSessionAdminPort
    + ProtocolOidcConfigAdminPort
{
}

impl<T> ProtocolAdminCasePorts for T where
    T: ProtocolIdentityAdminPort
        + ProtocolGroupAdminPort
        + ProtocolPolicyAdminPort
        + ProtocolSessionAdminPort
        + ProtocolOidcConfigAdminPort
{
}

/// Role bundle used only at the case dispatch boundary. Domain cases immediately narrow this
/// bundle to the roles declared in their own signatures.
pub trait ProtocolS3CasePorts:
    ProtocolBucketPort
    + ProtocolObjectPort
    + ProtocolListingPort
    + ProtocolMultipartPort
    + ProtocolVersioningPort
    + ProtocolBucketConfigPort
    + ProtocolCompatibilityRegressionPort
    + ProtocolAuthorizationPort
{
}

/// Roles shared by native compatibility cases. Authorization is excluded because these cases run
/// with the administrative actor and do not exercise bucket-policy behavior.
pub trait ProtocolS3CompatibilityPorts:
    ProtocolBucketPort
    + ProtocolObjectPort
    + ProtocolListingPort
    + ProtocolMultipartPort
    + ProtocolVersioningPort
    + ProtocolBucketConfigPort
    + ProtocolCompatibilityRegressionPort
{
}

/// S3 capabilities exercised by preflight. Multipart is deliberately excluded because the probe
/// does not create uploads.
pub trait ProtocolS3PreflightPorts:
    ProtocolBucketPort
    + ProtocolObjectPort
    + ProtocolListingPort
    + ProtocolVersioningPort
    + ProtocolBucketConfigPort
    + ProtocolAuthorizationPort
    + ProtocolS3CleanupPort
{
}

impl<T> ProtocolS3PreflightPorts for T where
    T: ProtocolBucketPort
        + ProtocolObjectPort
        + ProtocolListingPort
        + ProtocolVersioningPort
        + ProtocolBucketConfigPort
        + ProtocolAuthorizationPort
        + ProtocolS3CleanupPort
{
}

impl<T> ProtocolS3CompatibilityPorts for T where
    T: ProtocolBucketPort
        + ProtocolObjectPort
        + ProtocolListingPort
        + ProtocolMultipartPort
        + ProtocolVersioningPort
        + ProtocolBucketConfigPort
        + ProtocolCompatibilityRegressionPort
{
}

impl<T> ProtocolS3CasePorts for T where
    T: ProtocolBucketPort
        + ProtocolObjectPort
        + ProtocolListingPort
        + ProtocolMultipartPort
        + ProtocolVersioningPort
        + ProtocolBucketConfigPort
        + ProtocolCompatibilityRegressionPort
        + ProtocolAuthorizationPort
{
}

pub trait ProtocolAdminRuntimePorts: ProtocolAdminServerPort + ProtocolAdminCasePorts {}

impl<T> ProtocolAdminRuntimePorts for T where T: ProtocolAdminServerPort + ProtocolAdminCasePorts {}

/// Wire-level request shape applied to every request a client sends. Cases use it to reproduce
/// client behaviors that plain SDK calls never emit, such as the Console's
/// `X-Rustfs-Force-Delete: true` header on DeleteObject (rustfs/rustfs#7649).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProtocolRequestShape {
    /// Extra headers, keyed by lowercase name, added before the request is signed so they are
    /// part of the SigV4 signed-header set exactly like a first-party client would send them.
    pub extra_headers: BTreeMap<String, String>,
}

/// Headers the signer or transport own. Overriding them would not change the request shape
/// under test; it would forge or break the request, so they are rejected up front.
const RESERVED_REQUEST_SHAPE_HEADERS: &[&str] = &[
    "amz-sdk-invocation-id",
    "amz-sdk-request",
    "authorization",
    "content-encoding",
    "content-length",
    "content-md5",
    "content-type",
    "expect",
    "host",
    "transfer-encoding",
    "x-amz-content-sha256",
    "x-amz-date",
    "x-amz-decoded-content-length",
    "x-amz-security-token",
    "x-amz-trailer",
];

impl ProtocolRequestShape {
    pub fn with_header(name: &str, value: &str) -> anyhow::Result<Self> {
        let mut shape = Self::default();
        shape
            .extra_headers
            .insert(name.to_ascii_lowercase(), value.to_string());
        shape.validate()?;
        Ok(shape)
    }

    pub fn validate(&self) -> anyhow::Result<()> {
        for (name, value) in &self.extra_headers {
            anyhow::ensure!(
                !name.is_empty() && name == &name.to_ascii_lowercase(),
                "request shape header name {name:?} must be non-empty lowercase"
            );
            anyhow::ensure!(
                !RESERVED_REQUEST_SHAPE_HEADERS.contains(&name.as_str())
                    && !name.starts_with("x-amz-checksum-"),
                "request shape header {name:?} is owned by the signer or transport"
            );
            http::HeaderName::from_bytes(name.as_bytes())
                .map_err(|_| anyhow::anyhow!("request shape header name {name:?} is invalid"))?;
            let parsed = http::HeaderValue::from_str(value).map_err(|_| {
                anyhow::anyhow!("request shape header {name:?} has an invalid value")
            })?;
            anyhow::ensure!(
                parsed.to_str().is_ok() && !value.is_empty(),
                "request shape header {name:?} value must be non-empty visible ASCII"
            );
        }
        Ok(())
    }
}

#[async_trait]
pub trait ActorS3ClientFactory: Send + Sync {
    type Client: ProtocolListingPort + ProtocolObjectPort;

    async fn for_actor(&self, credential: &ActorCredential) -> anyhow::Result<Self::Client>;

    /// Client for `credential` that sends `shape` on every request. The default refuses so a
    /// factory that never learned about request shapes fails the case instead of silently
    /// running it with a plain client.
    async fn for_actor_with_shape(
        &self,
        credential: &ActorCredential,
        shape: &ProtocolRequestShape,
    ) -> anyhow::Result<Self::Client> {
        let _ = (credential, shape);
        anyhow::bail!("this S3 client factory does not support per-case request shapes")
    }

    /// Client for the administrative credentials that sends `shape` on every request.
    async fn for_admin_with_shape(
        &self,
        shape: &ProtocolRequestShape,
    ) -> anyhow::Result<Self::Client> {
        let _ = shape;
        anyhow::bail!("this S3 client factory does not support per-case request shapes")
    }
}

#[cfg(test)]
mod tests {
    use super::ProtocolRequestShape;

    #[test]
    fn request_shape_accepts_vendor_headers_and_rejects_signer_owned_ones() {
        let shape = ProtocolRequestShape::with_header("X-Rustfs-Force-Delete", "true")
            .expect("vendor header");
        assert_eq!(
            shape
                .extra_headers
                .get("x-rustfs-force-delete")
                .map(String::as_str),
            Some("true")
        );
        for name in [
            "authorization",
            "host",
            "x-amz-date",
            "x-amz-content-sha256",
            "x-amz-security-token",
            "x-amz-checksum-crc32",
            "content-encoding",
            "x-amz-decoded-content-length",
            "x-amz-trailer",
            "expect",
            "amz-sdk-invocation-id",
            "amz-sdk-request",
        ] {
            assert!(
                ProtocolRequestShape::with_header(name, "value").is_err(),
                "{name} must be rejected"
            );
        }
        assert!(ProtocolRequestShape::with_header("", "true").is_err());
        assert!(ProtocolRequestShape::with_header("x-rustfs-force-delete", "").is_err());
        assert!(ProtocolRequestShape::with_header("x-rustfs force", "true").is_err());
        assert!(ProtocolRequestShape::with_header("x-rustfs-force-delete", "a\nb").is_err());
    }
}
