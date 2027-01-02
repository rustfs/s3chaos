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

//! Dedicated AWS S3 Express One Zone (Directory Bucket) HTTP/SigV4 client.
//!
//! Keeps general-purpose path-style S3 traffic in `clients/s3.rs` untouched while
//! supporting virtual-host zonal endpoints, regional control endpoints, custom
//! transport endpoint + `Host` header override for Spot/port-forward clusters,
//! `CreateSession` auto-refresh and session-storm concurrency, native offset
//! append with mid-stream TCP reset / post-commit response-drop hooks, native
//! `RenameObject`, `ListObjectsV2`, conditional single/batch delete, multipart
//! uploads, CRC64-NVME verification, and strict token/secret redaction.

use anyhow::{Context, Result, ensure};
use aws_credential_types::Credentials;
use aws_sigv4::{
    http_request::{
        PayloadChecksumKind, PercentEncodingMode, SignableBody, SignableRequest, SigningSettings,
        sign,
    },
    sign::v4,
};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64_STANDARD};
use http::{Method, Request};
use rustls::pki_types::ServerName;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    io::{BufRead, Read, Write},
    net::{Shutdown, TcpStream as StdTcpStream},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use time::format_description::well_known::Rfc3339;
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    sync::{Mutex, RwLock},
};

use crate::rustfs::SecretString;

pub const S3_EXPRESS_SERVICE_NAME: &str = "s3express";
pub const S3_EXPRESS_STORAGE_CLASS: &str = "EXPRESS_ONEZONE";
pub const DEFAULT_SESSION_TTL_SECS: u64 = 300;
pub const DEFAULT_SESSION_REFRESH_LEAD_SECS: u64 = 30;
pub const MAX_EXPRESS_APPEND_PARTS: usize = 10_000;
pub const MAX_CLIENT_TOKEN_LEN: usize = 64;

const CRC64_NVME_POLY_REFLECTED: u64 = 0x9a6c_9329_ac4b_c9b5;
const MAX_FAULT_STATUS_LINE_BYTES: u64 = 8192;
// A flush may only have queued the prefix locally. Give the server a chance
// to read it before the abortive close. Only the server trace proves delivery.
const MID_STREAM_RESET_GRACE: Duration = Duration::from_millis(200);

/// Computes CRC64-NVME (NVM Express NVM Command Set Specification) over `bytes`.
pub fn crc64nvme(bytes: &[u8]) -> u64 {
    crc64nvme_update(0, bytes)
}

/// Incrementally updates a CRC64-NVME checksum with `bytes`.
pub fn crc64nvme_update(current: u64, bytes: &[u8]) -> u64 {
    let mut crc = !current;
    for &byte in bytes {
        crc ^= u64::from(byte);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (CRC64_NVME_POLY_REFLECTED & mask);
        }
    }
    !crc
}

/// Combines two CRC64-NVME values where `crc2` covers `len2` bytes immediately
/// following the data covered by `crc1`.
pub fn crc64nvme_combine(crc1: u64, crc2: u64, mut len2: u64) -> u64 {
    if len2 == 0 {
        return crc1;
    }
    let mut odd = [0u64; 64];
    let mut even = [0u64; 64];
    odd[0] = CRC64_NVME_POLY_REFLECTED;
    let mut row = 1u64;
    for slot in odd.iter_mut().skip(1) {
        *slot = row;
        row <<= 1;
    }
    gf2_matrix_square(&mut even, &odd);
    gf2_matrix_square(&mut odd, &even);

    let mut combined = crc1;
    while len2 != 0 {
        gf2_matrix_square(&mut even, &odd);
        if (len2 & 1) != 0 {
            combined = gf2_matrix_times(&even, combined);
        }
        len2 >>= 1;
        if len2 == 0 {
            break;
        }
        gf2_matrix_square(&mut odd, &even);
        if (len2 & 1) != 0 {
            combined = gf2_matrix_times(&odd, combined);
        }
        len2 >>= 1;
    }
    combined ^ crc2
}

fn gf2_matrix_times(mat: &[u64; 64], mut vec: u64) -> u64 {
    let mut sum = 0u64;
    let mut idx = 0usize;
    while vec != 0 {
        if (vec & 1) != 0 {
            sum ^= mat[idx];
        }
        vec >>= 1;
        idx += 1;
    }
    sum
}

fn gf2_matrix_square(square: &mut [u64; 64], mat: &[u64; 64]) {
    for (index, slot) in square.iter_mut().enumerate() {
        *slot = gf2_matrix_times(mat, mat[index]);
    }
}

/// Encodes a CRC64-NVME value in the S3 standard big-endian Base64 header format.
pub fn crc64nvme_base64(bytes: &[u8]) -> String {
    crc64nvme_u64_to_base64(crc64nvme(bytes))
}

pub fn crc64nvme_u64_to_base64(value: u64) -> String {
    BASE64_STANDARD.encode(value.to_be_bytes())
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// Validates a directory bucket name (`<base>--<az-id>--x-s3`) per AWS S3
/// Express One Zone and RustFS `naming.rs` rules and returns the parsed
/// Availability Zone ID.
pub fn parse_directory_bucket_zone(bucket: &str) -> Result<String> {
    const RESERVED_PREFIXES: &[&str] = &["xn--", "sthree-", "amzn-s3-demo-"];
    ensure!(
        (3..=63).contains(&bucket.len()),
        "directory bucket name length must be 3..=63, got {}",
        bucket.len()
    );
    ensure!(
        bucket
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-'),
        "directory bucket name {bucket:?} contains invalid characters"
    );
    let starts_and_ends_alnum = |s: &str| {
        let bytes = s.as_bytes();
        !bytes.is_empty()
            && (bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit())
            && (bytes[bytes.len() - 1].is_ascii_lowercase()
                || bytes[bytes.len() - 1].is_ascii_digit())
    };
    ensure!(
        starts_and_ends_alnum(bucket),
        "directory bucket name {bucket:?} must start and end with a lowercase letter or digit"
    );
    for prefix in RESERVED_PREFIXES {
        ensure!(
            !bucket.starts_with(prefix),
            "directory bucket name {bucket:?} must not start with reserved prefix {prefix:?}"
        );
    }
    let without_suffix = bucket
        .strip_suffix("--x-s3")
        .with_context(|| format!("directory bucket {bucket:?} must end with --x-s3"))?;
    let (base, az_id) = without_suffix
        .rsplit_once("--")
        .with_context(|| format!("directory bucket {bucket:?} must contain --<az-id>--x-s3"))?;
    ensure!(
        !base.is_empty()
            && !az_id.is_empty()
            && !base.contains("--")
            && !az_id.contains("--")
            && starts_and_ends_alnum(base)
            && starts_and_ends_alnum(az_id)
            && az_id.len() >= 3,
        "directory bucket {bucket:?} has an invalid base or availability zone id"
    );
    Ok(az_id.to_string())
}

/// Validates `x-amz-client-token` per S3 Express RenameObject specification:
/// 1..=64 printable ASCII characters in 33..=126 (`!`..=`~`).
pub fn validate_client_token(token: &str) -> Result<()> {
    ensure!(
        (1..=MAX_CLIENT_TOKEN_LEN).contains(&token.len()),
        "x-amz-client-token must be 1..={MAX_CLIENT_TOKEN_LEN} bytes, got {}",
        token.len()
    );
    ensure!(
        token.bytes().all(|byte| (33..=126).contains(&byte)),
        "x-amz-client-token must contain only visible ASCII characters (33..=126)"
    );
    Ok(())
}

/// Redacts all S3 Express session tokens, SigV4 credentials/signatures, XML
/// credential elements, presigned query tokens, and caller-supplied secrets
/// case-insensitively across all occurrences before text is emitted to logs,
/// error messages, or artifacts.
pub fn redact_express_sensitive_material(input: &str, extra_secrets: &[&str]) -> String {
    let mut output = input.to_string();
    for secret in extra_secrets {
        if !secret.is_empty() {
            output = output.replace(secret, "[REDACTED]");
        }
    }
    for tag in ["SecretAccessKey", "SessionToken", "AccessKeyId"] {
        output = redact_xml_tag_values_ci(&output, tag);
    }
    for header in [
        "x-amz-s3session-token",
        "x-amz-security-token",
        "authorization",
    ] {
        output = redact_header_lines_ci(&output, header);
    }
    for query_key in [
        "x-amz-s3session-token",
        "x-amz-security-token",
        "x-amz-signature",
        "x-amz-credential",
    ] {
        output = redact_query_param_ci(&output, query_key);
    }
    output
}

fn find_ascii_ci(haystack: &str, needle_lower: &str) -> Option<usize> {
    let h = haystack.as_bytes();
    let n = needle_lower.as_bytes();
    if n.is_empty() || n.len() > h.len() {
        return None;
    }
    h.windows(n.len())
        .position(|window| window.eq_ignore_ascii_case(n))
}

fn redact_xml_tag_values_ci(input: &str, tag: &str) -> String {
    let open_prefix = format!("<{}", tag.to_ascii_lowercase());
    let close_lower = format!("</{}>", tag.to_ascii_lowercase());
    let mut result = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(start) = find_ascii_ci(rest, &open_prefix) {
        let after_name = &rest[start + open_prefix.len()..];
        let Some(first) = after_name.as_bytes().first().copied() else {
            break;
        };
        if !matches!(first, b'>' | b' ' | b'\t' | b'\r' | b'\n') {
            result.push_str(&rest[..start + open_prefix.len()]);
            rest = after_name;
            continue;
        }
        let Some(gt_rel) = after_name.find('>') else {
            result.push_str(&rest[..start + open_prefix.len()]);
            result.push_str("[REDACTED]");
            return result;
        };
        let value_start = start + open_prefix.len() + gt_rel + 1;
        result.push_str(&rest[..value_start]);
        let after_open = &rest[value_start..];
        if let Some(end) = find_ascii_ci(after_open, &close_lower) {
            result.push_str("[REDACTED]");
            result.push_str(&after_open[end..end + close_lower.len()]);
            rest = &after_open[end + close_lower.len()..];
        } else {
            result.push_str("[REDACTED]");
            return result;
        }
    }
    result.push_str(rest);
    result
}

fn redact_header_lines_ci(input: &str, header_name_lower: &str) -> String {
    let needle = format!("{header_name_lower}:");
    let mut out = Vec::new();
    for line in input.lines() {
        if let Some(idx) = find_ascii_ci(line, &needle) {
            let prefix = &line[..idx + needle.len()];
            out.push(format!("{prefix} [REDACTED]"));
        } else {
            out.push(line.to_string());
        }
    }
    let joined = out.join("\n");
    if input.ends_with('\n') && !joined.ends_with('\n') {
        format!("{joined}\n")
    } else {
        joined
    }
}

fn redact_query_param_ci(input: &str, param_name_lower: &str) -> String {
    let needle = format!("{param_name_lower}=");
    let mut result = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(idx) = find_ascii_ci(rest, &needle) {
        let value_start = idx + needle.len();
        result.push_str(&rest[..value_start]);
        let after = &rest[value_start..];
        let end = after
            .find(['&', ' ', '\r', '\n', '"', '\'', '>'])
            .unwrap_or(after.len());
        result.push_str("[REDACTED]");
        rest = &after[end..];
    }
    result.push_str(rest);
    result
}

#[derive(Clone)]
pub struct ExpressCredentials {
    access_key: SecretString,
    secret_key: SecretString,
    session_token: Option<SecretString>,
}

impl ExpressCredentials {
    pub fn new(
        access_key: impl Into<String>,
        secret_key: impl Into<String>,
        session_token: Option<String>,
    ) -> Result<Self> {
        let session_token = session_token
            .filter(|value| !value.is_empty())
            .map(SecretString::new)
            .transpose()?;
        Ok(Self {
            access_key: SecretString::new(access_key)?,
            secret_key: SecretString::new(secret_key)?,
            session_token,
        })
    }

    pub(crate) fn access_key(&self) -> &str {
        self.access_key.expose()
    }

    pub(crate) fn secret_key(&self) -> &str {
        self.secret_key.expose()
    }

    pub(crate) fn session_token(&self) -> Option<&str> {
        self.session_token.as_ref().map(SecretString::expose)
    }

    pub fn secret_values(&self) -> Vec<&str> {
        let mut values = vec![self.access_key(), self.secret_key()];
        if let Some(token) = self.session_token() {
            values.push(token);
        }
        values
    }
}

impl fmt::Debug for ExpressCredentials {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ExpressCredentials")
            .field("access_key", &"[REDACTED]")
            .field("secret_key", &"[REDACTED]")
            .field(
                "session_token",
                &self.session_token.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ExpressSessionMode {
    ReadWrite,
    ReadOnly,
}

impl ExpressSessionMode {
    pub const fn as_header_value(self) -> &'static str {
        match self {
            Self::ReadWrite => "ReadWrite",
            Self::ReadOnly => "ReadOnly",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExpressSseConfig {
    pub algorithm: ExpressSseAlgorithm,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kms_key_id: Option<String>,
    #[serde(default)]
    pub bucket_key_enabled: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ExpressSseAlgorithm {
    SseS3,
    SseKms,
}

impl ExpressSseAlgorithm {
    pub const fn header_value(self) -> &'static str {
        match self {
            Self::SseS3 => "AES256",
            Self::SseKms => "aws:kms",
        }
    }
}

impl ExpressSseConfig {
    pub fn sse_s3() -> Self {
        Self {
            algorithm: ExpressSseAlgorithm::SseS3,
            kms_key_id: None,
            bucket_key_enabled: false,
        }
    }

    pub fn sse_kms(kms_key_id: impl Into<String>, bucket_key_enabled: bool) -> Result<Self> {
        let kms_key_id = kms_key_id.into().trim().to_owned();
        let lower = kms_key_id.to_ascii_lowercase();
        ensure!(
            !lower.is_empty()
                && lower != "aws/s3"
                && !lower.starts_with("alias/")
                && !lower.contains(":alias/"),
            "S3 Express SSE-KMS requires a customer-managed key ID or ARN"
        );
        Ok(Self {
            algorithm: ExpressSseAlgorithm::SseKms,
            kms_key_id: Some(kms_key_id),
            bucket_key_enabled,
        })
    }

    fn headers(&self) -> Vec<(&'static str, String)> {
        let mut headers = vec![(
            "x-amz-server-side-encryption",
            self.algorithm.header_value().to_string(),
        )];
        if self.algorithm == ExpressSseAlgorithm::SseKms {
            if let Some(key_id) = &self.kms_key_id {
                headers.push((
                    "x-amz-server-side-encryption-aws-kms-key-id",
                    key_id.clone(),
                ));
            }
            if self.bucket_key_enabled {
                headers.push((
                    "x-amz-server-side-encryption-bucket-key-enabled",
                    "true".to_string(),
                ));
            }
        }
        headers
    }
}

#[derive(Clone)]
pub struct ExpressSessionCredentials {
    pub bucket: String,
    pub mode: Option<ExpressSessionMode>,
    pub expiration: String,
    pub issued_at_ms: u64,
    pub expires_at_ms: u64,
    pub sse: Option<ExpressSseConfig>,
    access_key: SecretString,
    secret_key: SecretString,
    session_token: SecretString,
}

impl ExpressSessionCredentials {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        bucket: impl Into<String>,
        mode: Option<ExpressSessionMode>,
        access_key: impl Into<String>,
        secret_key: impl Into<String>,
        session_token: impl Into<String>,
        expiration: impl Into<String>,
        issued_at_ms: u64,
        expires_at_ms: u64,
        sse: Option<ExpressSseConfig>,
    ) -> Result<Self> {
        Ok(Self {
            bucket: bucket.into(),
            mode,
            expiration: expiration.into(),
            issued_at_ms,
            expires_at_ms,
            sse,
            access_key: SecretString::new(access_key)?,
            secret_key: SecretString::new(secret_key)?,
            session_token: SecretString::new(session_token)?,
        })
    }

    pub fn is_expired_or_within_lead(&self, now_ms: u64, lead_ms: u64) -> bool {
        now_ms.saturating_add(lead_ms) >= self.expires_at_ms
    }

    pub fn is_expired(&self, now_ms: u64) -> bool {
        now_ms >= self.expires_at_ms
    }

    pub(crate) fn access_key(&self) -> &str {
        self.access_key.expose()
    }

    pub(crate) fn secret_key(&self) -> &str {
        self.secret_key.expose()
    }

    pub(crate) fn session_token(&self) -> &str {
        self.session_token.expose()
    }

    pub fn secret_values(&self) -> Vec<&str> {
        vec![self.access_key(), self.secret_key(), self.session_token()]
    }

    pub fn redacted_artifact(&self) -> ExpressSessionArtifact {
        ExpressSessionArtifact {
            bucket: self.bucket.clone(),
            mode: self.mode,
            expiration: self.expiration.clone(),
            issued_at_ms: self.issued_at_ms,
            expires_at_ms: self.expires_at_ms,
            access_key_sha256: sha256_hex(self.access_key().as_bytes()),
            session_token_sha256: sha256_hex(self.session_token().as_bytes()),
            redacted: true,
        }
    }
}

impl fmt::Debug for ExpressSessionCredentials {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ExpressSessionCredentials")
            .field("bucket", &self.bucket)
            .field("mode", &self.mode)
            .field("expiration", &self.expiration)
            .field("issued_at_ms", &self.issued_at_ms)
            .field("expires_at_ms", &self.expires_at_ms)
            .field("access_key", &"[REDACTED]")
            .field("secret_key", &"[REDACTED]")
            .field("session_token", &"[REDACTED]")
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExpressSessionArtifact {
    pub bucket: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<ExpressSessionMode>,
    pub expiration: String,
    pub issued_at_ms: u64,
    pub expires_at_ms: u64,
    pub access_key_sha256: String,
    pub session_token_sha256: String,
    pub redacted: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExpressEndpointConfig {
    pub scheme: String,
    pub region: String,
    pub zone_id: String,
    pub domain: String,
    /// Optional TCP/HTTP(S) transport endpoint (e.g., Spot node IP:port or
    /// local port-forward). Requests connect here while signing and sending the
    /// exact virtual-host or regional-control `Host` header.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transport_endpoint: Option<String>,
    /// Allows sending a request for a bucket whose suffix does not match
    /// `zone_id` when explicitly testing cross-AZ rejection.
    #[serde(default)]
    pub allow_zone_mismatch_for_negative_test: bool,
}

impl ExpressEndpointConfig {
    pub fn new(
        scheme: impl Into<String>,
        region: impl Into<String>,
        zone_id: impl Into<String>,
        domain: impl Into<String>,
    ) -> Result<Self> {
        let config = Self {
            scheme: scheme.into(),
            region: region.into(),
            zone_id: zone_id.into(),
            domain: domain.into(),
            transport_endpoint: None,
            allow_zone_mismatch_for_negative_test: false,
        };
        config.validate()?;
        Ok(config)
    }

    pub fn with_transport_override(mut self, endpoint: impl Into<String>) -> Result<Self> {
        let endpoint = endpoint.into().trim_end_matches('/').to_string();
        let parsed = reqwest::Url::parse(&endpoint)
            .with_context(|| format!("parse Express transport endpoint {endpoint:?}"))?;
        ensure!(
            matches!(parsed.scheme(), "http" | "https")
                && parsed.username().is_empty()
                && parsed.password().is_none()
                && parsed.query().is_none()
                && parsed.fragment().is_none(),
            "Express transport endpoint must be a clean HTTP(S) origin without credentials, query, or fragment"
        );
        self.transport_endpoint = Some(endpoint);
        Ok(self)
    }

    pub fn validate(&self) -> Result<()> {
        ensure!(
            matches!(self.scheme.as_str(), "http" | "https"),
            "Express endpoint scheme must be http or https, got {:?}",
            self.scheme
        );
        for (field, value) in [
            ("region", self.region.as_str()),
            ("zone_id", self.zone_id.as_str()),
            ("domain", self.domain.as_str()),
        ] {
            ensure!(
                !value.trim().is_empty()
                    && value.bytes().all(|byte| {
                        byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b':')
                    }),
                "Express endpoint {field} {value:?} is invalid"
            );
        }
        Ok(())
    }

    pub fn zonal_host(&self, bucket: &str) -> Result<String> {
        let bucket_az = parse_directory_bucket_zone(bucket)?;
        if !self.allow_zone_mismatch_for_negative_test {
            ensure!(
                bucket_az == self.zone_id,
                "directory bucket {bucket:?} AZ {bucket_az:?} disagrees with endpoint zone_id {:?}",
                self.zone_id
            );
        }
        Ok(format!(
            "{bucket}.s3express-{}.{}.{}",
            self.zone_id, self.region, self.domain
        ))
    }

    pub fn regional_control_host(&self) -> String {
        format!("s3express-control.{}.{}", self.region, self.domain)
    }

    pub fn resolve_zonal_request(
        &self,
        bucket: &str,
        object_path: &str,
        query: Option<&str>,
    ) -> Result<ResolvedExpressTarget> {
        let host = self.zonal_host(bucket)?;
        let normalized_path = normalize_request_path(object_path);
        let canonical_url = build_url(&self.scheme, &host, &normalized_path, query);
        let transport_url = match &self.transport_endpoint {
            Some(base) => build_origin_url(base, &normalized_path, query),
            None => canonical_url.clone(),
        };
        Ok(ResolvedExpressTarget {
            canonical_host: host,
            canonical_url,
            transport_url,
            path_and_query: match query {
                Some(q) if !q.is_empty() => format!("{normalized_path}?{q}"),
                _ => normalized_path,
            },
        })
    }

    pub fn resolve_control_request(
        &self,
        path: &str,
        query: Option<&str>,
    ) -> Result<ResolvedExpressTarget> {
        let host = self.regional_control_host();
        let normalized_path = normalize_request_path(path);
        let canonical_url = build_url(&self.scheme, &host, &normalized_path, query);
        let transport_url = match &self.transport_endpoint {
            Some(base) => build_origin_url(base, &normalized_path, query),
            None => canonical_url.clone(),
        };
        Ok(ResolvedExpressTarget {
            canonical_host: host,
            canonical_url,
            transport_url,
            path_and_query: match query {
                Some(q) if !q.is_empty() => format!("{normalized_path}?{q}"),
                _ => normalized_path,
            },
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedExpressTarget {
    pub canonical_host: String,
    pub canonical_url: String,
    pub transport_url: String,
    pub path_and_query: String,
}

impl ResolvedExpressTarget {
    fn stream_transport(
        &self,
    ) -> Result<(String, u16, Option<ServerName<'static>>), ExpressApiError> {
        let url = reqwest::Url::parse(&self.transport_url)
            .map_err(|error| local_express_error("InvalidTransportUrl", error.to_string()))?;
        if !matches!(url.scheme(), "http" | "https") {
            return Err(local_express_error(
                "UnsupportedFaultTransport",
                format!(
                    "raw stream fault hook requires http:// or https://, got {}://",
                    url.scheme()
                ),
            ));
        }
        let host = url
            .host_str()
            .ok_or_else(|| local_express_error("MissingHost", "transport URL lacks host".into()))?
            .trim_matches(['[', ']'])
            .to_string();
        // Match reqwest: TLS authenticates the transport endpoint. The canonical
        // Express host remains in the signed Host header even with a port forward.
        let server_name = if url.scheme() == "https" {
            Some(ServerName::try_from(host.clone()).map_err(|error| {
                local_express_error("InvalidTlsServerName", format!("{host}: {error}"))
            })?)
        } else {
            None
        };
        Ok((host, url.port_or_known_default().unwrap_or(80), server_name))
    }
}

fn normalize_request_path(path: &str) -> String {
    if path.is_empty() {
        "/".to_string()
    } else if path.starts_with('/') {
        path.to_string()
    } else {
        format!("/{path}")
    }
}

fn build_url(scheme: &str, host: &str, path: &str, query: Option<&str>) -> String {
    match query {
        Some(q) if !q.is_empty() => format!("{scheme}://{host}{path}?{q}"),
        _ => format!("{scheme}://{host}{path}"),
    }
}

fn build_origin_url(base: &str, path: &str, query: Option<&str>) -> String {
    let base = base.trim_end_matches('/');
    match query {
        Some(q) if !q.is_empty() => format!("{base}{path}?{q}"),
        _ => format!("{base}{path}"),
    }
}

/// Percent-encodes an S3 key path segment by segment while preserving `/`.
pub fn encode_s3_key_path(key: &str) -> String {
    let mut encoded = String::with_capacity(key.len() + 1);
    encoded.push('/');
    for byte in key.as_bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' | b'/' => {
                encoded.push(*byte as char);
            }
            other => {
                encoded.push_str(&format!("%{:02X}", other));
            }
        }
    }
    encoded
}

/// Fault-injection hook for streaming Express `PutObject` / append requests.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "kebab-case")]
pub enum ExpressStreamFaultHook {
    #[default]
    None,
    /// Abort the TCP connection with `SO_LINGER(1, 0)` RST after flushing
    /// HTTP headers and `after_bytes` of payload body (strictly mid-stream).
    MidStreamTcpReset { after_bytes: usize },
    /// Flush the full HTTP request, wait until the server starts sending
    /// response bytes (commit occurred), then drop the response without
    /// delivering an ACK to the client caller.
    PostCommitResponseDrop,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExpressApiError {
    pub code: String,
    pub message: String,
    pub status: Option<u16>,
    pub request_id: Option<String>,
}

impl ExpressApiError {
    /// A revocation probe needs an explicit S3 denial of a previously valid
    /// session. Expiration, transport failures and bare status codes are inconclusive.
    pub fn is_session_denial(&self) -> bool {
        matches!(
            (self.status, self.code.as_str()),
            (Some(403), "AccessDenied" | "InvalidAccessKeyId") | (Some(400), "InvalidToken")
        )
    }
}

impl fmt::Display for ExpressApiError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "S3 Express error code={} status={:?} request_id={:?}: {}",
            self.code, self.status, self.request_id, self.message
        )
    }
}

impl std::error::Error for ExpressApiError {}

#[derive(Debug, Clone, Default)]
pub struct ExpressPutOptions {
    pub write_offset_bytes: Option<u64>,
    pub if_match: Option<String>,
    pub if_none_match: Option<String>,
    pub compute_crc64nvme: bool,
    pub explicit_crc64nvme: Option<String>,
    pub sse: Option<ExpressSseConfig>,
    pub stream_fault: ExpressStreamFaultHook,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExpressPutObjectOutput {
    pub status: u16,
    /// Raw opaque ETag string from server; never parsed to infer part count.
    pub etag: Option<String>,
    pub object_size: Option<u64>,
    pub checksum_crc64nvme: Option<String>,
    pub request_id: Option<String>,
    pub stream_fault_outcome: Option<ExpressStreamFaultOutcome>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "kebab-case")]
pub enum ExpressStreamFaultOutcome {
    MidStreamTcpResetSent { bytes_sent: usize },
    PostCommitResponseDropped { server_status_peeked: Option<u16> },
}

#[derive(Debug, Clone, Default)]
pub struct ExpressRenameOptions {
    pub source_key: String,
    pub include_leading_slash: bool,
    pub client_token: Option<String>,
    pub dest_if_match: Option<String>,
    pub dest_if_none_match: Option<String>,
    pub dest_if_modified_since: Option<String>,
    pub dest_if_unmodified_since: Option<String>,
    pub source_if_match: Option<String>,
    pub source_if_none_match: Option<String>,
    pub source_if_modified_since: Option<String>,
    pub source_if_unmodified_since: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExpressRenameOutput {
    pub status: u16,
    pub request_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExpressGetObjectOutput {
    pub status: u16,
    pub body: Vec<u8>,
    pub sha256: String,
    pub crc64nvme: String,
    pub etag: Option<String>,
    pub content_length: u64,
    pub last_modified: Option<String>,
    pub content_range: Option<String>,
    pub sse_algorithm: Option<String>,
    pub kms_key_id: Option<String>,
    pub request_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExpressHeadObjectOutput {
    pub status: u16,
    pub etag: Option<String>,
    pub content_length: u64,
    pub last_modified: Option<String>,
    pub checksum_crc64nvme: Option<String>,
    pub storage_class: Option<String>,
    pub sse_algorithm: Option<String>,
    pub kms_key_id: Option<String>,
    pub request_id: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct ExpressListOptions {
    pub prefix: Option<String>,
    pub delimiter: Option<String>,
    pub max_keys: Option<u32>,
    pub continuation_token: Option<String>,
    pub start_after: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExpressListPage {
    pub status: u16,
    pub keys: Vec<String>,
    pub common_prefixes: Vec<String>,
    pub is_truncated: bool,
    pub next_continuation_token: Option<String>,
    pub key_count: usize,
    pub request_id: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct ExpressDeleteCondition {
    pub if_match: Option<String>,
    pub if_match_last_modified_time: Option<String>,
    pub if_match_size: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExpressBatchDeleteEntry {
    pub key: String,
    pub etag: Option<String>,
    pub last_modified_time: Option<String>,
    pub size: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExpressBatchDeleteError {
    pub key: String,
    pub code: String,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExpressBatchDeleteOutput {
    pub status: u16,
    pub deleted_keys: Vec<String>,
    pub errors: Vec<ExpressBatchDeleteError>,
    pub request_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExpressCompletedPart {
    pub part_number: u32,
    pub etag: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checksum_crc64nvme: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct ExpressCompleteMpuOptions {
    pub if_match: Option<String>,
    pub if_none_match: Option<String>,
    pub mp_object_size: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExpressCompleteMpuOutput {
    pub status: u16,
    pub etag: Option<String>,
    pub checksum_crc64nvme: Option<String>,
    pub location: Option<String>,
    pub request_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExpressMultipartUploadSummary {
    pub key: String,
    pub upload_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExpressListDirectoryBucketsOutput {
    pub status: u16,
    pub buckets: Vec<String>,
    pub continuation_token: Option<String>,
    pub request_id: Option<String>,
}

#[derive(Clone)]
pub struct S3ExpressClient {
    endpoint: ExpressEndpointConfig,
    iam_credentials: ExpressCredentials,
    http: reqwest::Client,
    request_timeout: Duration,
}

impl fmt::Debug for S3ExpressClient {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("S3ExpressClient")
            .field("endpoint", &self.endpoint)
            .field("iam_credentials", &self.iam_credentials)
            .field("request_timeout", &self.request_timeout)
            .finish()
    }
}

impl S3ExpressClient {
    pub fn new(
        endpoint: ExpressEndpointConfig,
        iam_credentials: ExpressCredentials,
        request_timeout: Duration,
    ) -> Result<Self> {
        let ca_pem = match std::env::var("RUSTFS_EXPRESS_CA_CERT") {
            Ok(ca_path) if !ca_path.trim().is_empty() => Some(
                std::fs::read(ca_path.trim())
                    .with_context(|| format!("read RUSTFS_EXPRESS_CA_CERT {}", ca_path.trim()))?,
            ),
            _ => None,
        };
        Self::new_with_tls(
            endpoint,
            iam_credentials,
            request_timeout,
            ca_pem.as_deref(),
            &[],
        )
    }

    pub fn new_with_tls(
        endpoint: ExpressEndpointConfig,
        iam_credentials: ExpressCredentials,
        request_timeout: Duration,
        ca_cert_pem: Option<&[u8]>,
        resolve_overrides: &[(&str, std::net::SocketAddr)],
    ) -> Result<Self> {
        endpoint.validate()?;
        ensure!(
            request_timeout > Duration::ZERO,
            "S3 Express client timeout must be positive"
        );
        let mut http_builder = reqwest::Client::builder().timeout(request_timeout);
        if let Some(pem) = ca_cert_pem {
            let cert = reqwest::Certificate::from_pem(pem)
                .context("parse S3 Express custom CA PEM certificate")?;
            http_builder = http_builder.add_root_certificate(cert);
        }
        if !resolve_overrides.is_empty() {
            http_builder = http_builder.no_proxy();
            for &(domain, addr) in resolve_overrides {
                http_builder = http_builder.resolve(domain, addr);
            }
        }
        let http = http_builder
            .build()
            .context("build S3 Express HTTP client")?;
        Ok(Self {
            endpoint,
            iam_credentials,
            http,
            request_timeout,
        })
    }

    pub fn endpoint(&self) -> &ExpressEndpointConfig {
        &self.endpoint
    }

    /// Regional control-plane `CreateBucket` for an S3 Express directory bucket.
    pub async fn create_directory_bucket(
        &self,
        bucket: &str,
        tags: &BTreeMap<String, String>,
    ) -> Result<u16, ExpressApiError> {
        let az_id = parse_directory_bucket_zone(bucket)
            .map_err(|error| local_express_error("InvalidBucketName", error.to_string()))?;
        let target = self
            .endpoint
            .resolve_control_request(&format!("/{bucket}"), None)
            .map_err(|error| local_express_error("InvalidEndpoint", error.to_string()))?;
        let mut tags_xml = String::new();
        if !tags.is_empty() {
            tags_xml.push_str("<Tags>");
            for (k, v) in tags {
                tags_xml.push_str(&format!(
                    "<Tag><Key>{}</Key><Value>{}</Value></Tag>",
                    xml_escape(k),
                    xml_escape(v)
                ));
            }
            tags_xml.push_str("</Tags>");
        }
        let body = format!(
            "<CreateBucketConfiguration xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"><Location><Type>AvailabilityZone</Type><Name>{}</Name></Location><Bucket><DataRedundancy>SingleAvailabilityZone</DataRedundancy><Type>Directory</Type></Bucket>{}</CreateBucketConfiguration>",
            xml_escape(&az_id),
            tags_xml
        );
        let response = self
            .send_signed_request(
                Method::PUT,
                &target,
                &[("content-type", "application/xml".to_string())],
                body.into_bytes(),
                AuthMaterial::Iam(&self.iam_credentials),
            )
            .await?;
        Ok(response.status)
    }

    /// Set the directory bucket default before issuing a matching zonal session.
    pub async fn put_bucket_encryption(
        &self,
        bucket: &str,
        sse: &ExpressSseConfig,
    ) -> Result<u16, ExpressApiError> {
        parse_directory_bucket_zone(bucket)
            .map_err(|error| local_express_error("InvalidBucketName", error.to_string()))?;
        let target = self
            .endpoint
            .resolve_control_request(&format!("/{bucket}"), Some("encryption"))
            .map_err(|error| local_express_error("InvalidEndpoint", error.to_string()))?;
        let key = match (sse.algorithm, sse.kms_key_id.as_deref()) {
            (ExpressSseAlgorithm::SseS3, None) => String::new(),
            (ExpressSseAlgorithm::SseKms, Some(key)) if sse.bucket_key_enabled => {
                format!("<KMSMasterKeyID>{}</KMSMasterKeyID>", xml_escape(key))
            }
            _ => return Err(local_express_error(
                "InvalidArgument",
                "directory SSE-S3 forbids a KMS key and SSE-KMS requires a key and BucketKeyEnabled=true".into(),
            )),
        };
        let body = format!(
            "<ServerSideEncryptionConfiguration xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"><Rule>\
             <ApplyServerSideEncryptionByDefault><SSEAlgorithm>{}</SSEAlgorithm>{key}</ApplyServerSideEncryptionByDefault>\
             <BucketKeyEnabled>{}</BucketKeyEnabled></Rule></ServerSideEncryptionConfiguration>",
            sse.algorithm.header_value(),
            sse.bucket_key_enabled,
        ).into_bytes();
        let headers = [
            ("content-type", "application/xml".to_string()),
            ("x-amz-sdk-checksum-algorithm", "SHA256".to_string()),
            (
                "x-amz-checksum-sha256",
                BASE64_STANDARD.encode(Sha256::digest(&body)),
            ),
        ];
        let response = self
            .send_signed_request(
                Method::PUT,
                &target,
                &headers,
                body,
                AuthMaterial::Iam(&self.iam_credentials),
            )
            .await?;
        Ok(response.status)
    }

    /// Regional control-plane `DeleteBucket` for an S3 Express directory bucket.
    pub async fn delete_directory_bucket(&self, bucket: &str) -> Result<u16, ExpressApiError> {
        parse_directory_bucket_zone(bucket)
            .map_err(|error| local_express_error("InvalidBucketName", error.to_string()))?;
        let target = self
            .endpoint
            .resolve_control_request(&format!("/{bucket}"), None)
            .map_err(|error| local_express_error("InvalidEndpoint", error.to_string()))?;
        let response = self
            .send_signed_request(
                Method::DELETE,
                &target,
                &[],
                Vec::new(),
                AuthMaterial::Iam(&self.iam_credentials),
            )
            .await?;
        Ok(response.status)
    }

    /// Regional control-plane `ListDirectoryBuckets`.
    pub async fn list_directory_buckets(
        &self,
        max_directory_buckets: Option<u32>,
        continuation_token: Option<&str>,
    ) -> Result<ExpressListDirectoryBucketsOutput, ExpressApiError> {
        let mut pairs = Vec::new();
        if let Some(max) = max_directory_buckets {
            pairs.push(("max-directory-buckets", max.to_string()));
        }
        if let Some(token) = continuation_token {
            pairs.push(("continuation-token", token.to_string()));
        }
        let query = encode_query_pairs(&pairs);
        let target = self
            .endpoint
            .resolve_control_request("/", query.as_deref())
            .map_err(|error| local_express_error("InvalidEndpoint", error.to_string()))?;
        let response = self
            .send_signed_request(
                Method::GET,
                &target,
                &[],
                Vec::new(),
                AuthMaterial::Iam(&self.iam_credentials),
            )
            .await?;
        let buckets = extract_all_xml_tags(&response.body, "Name");
        let next_token = extract_xml_tag(&response.body, "ContinuationToken");
        Ok(ExpressListDirectoryBucketsOutput {
            status: response.status,
            buckets,
            continuation_token: next_token,
            request_id: response.request_id,
        })
    }

    /// Zonal `HeadBucket` using caller IAM credentials.
    pub async fn head_bucket(&self, bucket: &str) -> Result<u16, ExpressApiError> {
        let target = self
            .endpoint
            .resolve_zonal_request(bucket, "/", None)
            .map_err(|error| local_express_error("InvalidEndpoint", error.to_string()))?;
        let response = self
            .send_signed_request(
                Method::HEAD,
                &target,
                &[],
                Vec::new(),
                AuthMaterial::Iam(&self.iam_credentials),
            )
            .await?;
        Ok(response.status)
    }

    /// Zonal `CreateSession` (`GET /?session`), signed with caller IAM credentials.
    pub async fn create_session(
        &self,
        bucket: &str,
        mode: Option<ExpressSessionMode>,
        sse: Option<&ExpressSseConfig>,
    ) -> Result<ExpressSessionCredentials, ExpressApiError> {
        let target = self
            .endpoint
            .resolve_zonal_request(bucket, "/", Some("session"))
            .map_err(|error| local_express_error("InvalidEndpoint", error.to_string()))?;
        let mut headers = Vec::new();
        if let Some(mode) = mode {
            headers.push((
                "x-amz-create-session-mode",
                mode.as_header_value().to_string(),
            ));
        }
        if let Some(sse) = sse {
            headers.extend(sse.headers());
        }
        let issued_at_ms = now_ms();
        let response = self
            .send_signed_request(
                Method::GET,
                &target,
                &headers,
                Vec::new(),
                AuthMaterial::Iam(&self.iam_credentials),
            )
            .await?;
        parse_create_session_xml(bucket, mode, sse.cloned(), issued_at_ms, &response.body)
            .map_err(|error| local_express_error("InvalidCreateSessionResponse", error.to_string()))
    }

    /// Zonal `PutObject` with optional `x-amz-write-offset-bytes` and optional
    /// mid-stream TCP reset / post-commit response-drop fault hooks.
    pub async fn put_object(
        &self,
        bucket: &str,
        key: &str,
        body: Vec<u8>,
        session: &ExpressSessionCredentials,
        options: &ExpressPutOptions,
    ) -> Result<ExpressPutObjectOutput, ExpressApiError> {
        let path = encode_s3_key_path(key);
        let target = self
            .endpoint
            .resolve_zonal_request(bucket, &path, None)
            .map_err(|error| local_express_error("InvalidEndpoint", error.to_string()))?;
        let mut headers = Vec::new();
        if let Some(offset) = options.write_offset_bytes {
            headers.push(("x-amz-write-offset-bytes", offset.to_string()));
        }
        if let Some(etag) = &options.if_match {
            headers.push(("if-match", etag.clone()));
        }
        if let Some(etag) = &options.if_none_match {
            headers.push(("if-none-match", etag.clone()));
        }
        if let Some(explicit) = &options.explicit_crc64nvme {
            headers.push(("x-amz-checksum-algorithm", "CRC64NVME".to_string()));
            headers.push(("x-amz-checksum-crc64nvme", explicit.clone()));
        } else if options.compute_crc64nvme {
            headers.push(("x-amz-checksum-algorithm", "CRC64NVME".to_string()));
            headers.push(("x-amz-checksum-crc64nvme", crc64nvme_base64(&body)));
        }
        if let Some(sse) = &options.sse {
            headers.extend(sse.headers());
        }
        if options.stream_fault != ExpressStreamFaultHook::None {
            let outcome = tokio::time::timeout(
                self.request_timeout,
                self.send_raw_tcp_with_fault(
                    Method::PUT,
                    &target,
                    &headers,
                    body,
                    AuthMaterial::Session(session),
                    options.stream_fault,
                ),
            )
            .await
            .map_err(|_| {
                local_express_error("Timeout", "stream fault request timed out".into())
            })??;
            return Ok(ExpressPutObjectOutput {
                status: 0,
                etag: None,
                object_size: None,
                checksum_crc64nvme: None,
                request_id: None,
                stream_fault_outcome: Some(outcome),
            });
        }
        let response = self
            .send_signed_request(
                Method::PUT,
                &target,
                &headers,
                body,
                AuthMaterial::Session(session),
            )
            .await?;
        let object_size = response
            .headers
            .get("x-amz-object-size")
            .and_then(|v| v.parse::<u64>().ok());
        Ok(ExpressPutObjectOutput {
            status: response.status,
            etag: response.headers.get("etag").cloned(),
            object_size,
            checksum_crc64nvme: response.headers.get("x-amz-checksum-crc64nvme").cloned(),
            request_id: response.request_id,
            stream_fault_outcome: None,
        })
    }

    /// Zonal native `RenameObject` (`PUT /<dest>?renameObject`).
    pub async fn rename_object(
        &self,
        bucket: &str,
        destination_key: &str,
        session: &ExpressSessionCredentials,
        options: &ExpressRenameOptions,
    ) -> Result<ExpressRenameOutput, ExpressApiError> {
        if destination_key.ends_with('/') || options.source_key.ends_with('/') {
            return Err(local_express_error(
                "InvalidArgument",
                "RenameObject rejects trailing slash directory keys".to_string(),
            ));
        }
        if let Some(token) = &options.client_token {
            validate_client_token(token)
                .map_err(|error| local_express_error("InvalidArgument", error.to_string()))?;
        }
        let path = encode_s3_key_path(destination_key);
        let target = self
            .endpoint
            .resolve_zonal_request(bucket, &path, Some("renameObject"))
            .map_err(|error| local_express_error("InvalidEndpoint", error.to_string()))?;
        let encoded_source = encode_s3_key_path(&options.source_key);
        let rename_source = if options.include_leading_slash {
            encoded_source
        } else {
            encoded_source.trim_start_matches('/').to_string()
        };
        let mut headers = vec![("x-amz-rename-source", rename_source)];
        if let Some(token) = &options.client_token {
            headers.push(("x-amz-client-token", token.clone()));
        }
        if let Some(v) = &options.dest_if_match {
            headers.push(("if-match", v.clone()));
        }
        if let Some(v) = &options.dest_if_none_match {
            headers.push(("if-none-match", v.clone()));
        }
        if let Some(v) = &options.dest_if_modified_since {
            headers.push(("if-modified-since", v.clone()));
        }
        if let Some(v) = &options.dest_if_unmodified_since {
            headers.push(("if-unmodified-since", v.clone()));
        }
        if let Some(v) = &options.source_if_match {
            headers.push(("x-amz-rename-source-if-match", v.clone()));
        }
        if let Some(v) = &options.source_if_none_match {
            headers.push(("x-amz-rename-source-if-none-match", v.clone()));
        }
        if let Some(v) = &options.source_if_modified_since {
            headers.push(("x-amz-rename-source-if-modified-since", v.clone()));
        }
        if let Some(v) = &options.source_if_unmodified_since {
            headers.push(("x-amz-rename-source-if-unmodified-since", v.clone()));
        }
        let response = self
            .send_signed_request(
                Method::PUT,
                &target,
                &headers,
                Vec::new(),
                AuthMaterial::Session(session),
            )
            .await?;
        Ok(ExpressRenameOutput {
            status: response.status,
            request_id: response.request_id,
        })
    }

    /// Zonal `GetObject` (full read or cross-segment byte `Range`).
    pub async fn get_object(
        &self,
        bucket: &str,
        key: &str,
        session: &ExpressSessionCredentials,
        range: Option<(u64, u64)>,
    ) -> Result<ExpressGetObjectOutput, ExpressApiError> {
        let path = encode_s3_key_path(key);
        let target = self
            .endpoint
            .resolve_zonal_request(bucket, &path, None)
            .map_err(|error| local_express_error("InvalidEndpoint", error.to_string()))?;
        let mut headers = vec![("x-amz-checksum-mode", "ENABLED".to_string())];
        if let Some((start, end)) = range {
            headers.push(("range", format!("bytes={start}-{end}")));
        }
        let response = self
            .send_signed_request(
                Method::GET,
                &target,
                &headers,
                Vec::new(),
                AuthMaterial::Session(session),
            )
            .await?;
        let sha256 = sha256_hex(&response.body);
        let crc64 = crc64nvme_base64(&response.body);
        let content_length = response
            .headers
            .get("content-length")
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(response.body.len() as u64);
        Ok(ExpressGetObjectOutput {
            status: response.status,
            body: response.body,
            sha256,
            crc64nvme: crc64,
            etag: response.headers.get("etag").cloned(),
            content_length,
            last_modified: response.headers.get("last-modified").cloned(),
            content_range: response.headers.get("content-range").cloned(),
            sse_algorithm: response
                .headers
                .get("x-amz-server-side-encryption")
                .cloned(),
            kms_key_id: response
                .headers
                .get("x-amz-server-side-encryption-aws-kms-key-id")
                .cloned(),
            request_id: response.request_id,
        })
    }

    /// Zonal `HeadObject`.
    pub async fn head_object(
        &self,
        bucket: &str,
        key: &str,
        session: &ExpressSessionCredentials,
    ) -> Result<ExpressHeadObjectOutput, ExpressApiError> {
        let path = encode_s3_key_path(key);
        let target = self
            .endpoint
            .resolve_zonal_request(bucket, &path, None)
            .map_err(|error| local_express_error("InvalidEndpoint", error.to_string()))?;
        let response = self
            .send_signed_request(
                Method::HEAD,
                &target,
                &[("x-amz-checksum-mode", "ENABLED".to_string())],
                Vec::new(),
                AuthMaterial::Session(session),
            )
            .await?;
        let content_length = response
            .headers
            .get("content-length")
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(0);
        Ok(ExpressHeadObjectOutput {
            status: response.status,
            etag: response.headers.get("etag").cloned(),
            content_length,
            last_modified: response.headers.get("last-modified").cloned(),
            checksum_crc64nvme: response.headers.get("x-amz-checksum-crc64nvme").cloned(),
            storage_class: response.headers.get("x-amz-storage-class").cloned(),
            sse_algorithm: response
                .headers
                .get("x-amz-server-side-encryption")
                .cloned(),
            kms_key_id: response
                .headers
                .get("x-amz-server-side-encryption-aws-kms-key-id")
                .cloned(),
            request_id: response.request_id,
        })
    }

    /// Zonal `ListObjectsV2` enforcing S3 Express directory bucket rules
    /// (`delimiter=/` only, non-empty `prefix` ends with `/`, no `start-after`).
    pub async fn list_objects_v2(
        &self,
        bucket: &str,
        session: &ExpressSessionCredentials,
        options: &ExpressListOptions,
    ) -> Result<ExpressListPage, ExpressApiError> {
        if options.start_after.is_some() {
            return Err(local_express_error(
                "InvalidArgument",
                "S3 Express directory bucket ListObjectsV2 does not support StartAfter".to_string(),
            ));
        }
        if let Some(delim) = &options.delimiter
            && delim != "/"
        {
            return Err(local_express_error(
                "InvalidArgument",
                format!("S3 Express directory bucket delimiter must be '/', got {delim:?}"),
            ));
        }
        if let Some(prefix) = &options.prefix
            && !prefix.is_empty()
            && options.delimiter.as_deref() == Some("/")
            && !prefix.ends_with('/')
        {
            return Err(local_express_error(
                "InvalidArgument",
                format!("directory bucket prefix {prefix:?} with delimiter '/' must end with '/'"),
            ));
        }
        let mut pairs = vec![("list-type", "2".to_string())];
        if let Some(token) = &options.continuation_token {
            pairs.push(("continuation-token", token.clone()));
        }
        if let Some(delimiter) = &options.delimiter {
            pairs.push(("delimiter", delimiter.clone()));
        }
        if let Some(max_keys) = options.max_keys {
            pairs.push(("max-keys", max_keys.to_string()));
        }
        if let Some(prefix) = &options.prefix {
            pairs.push(("prefix", prefix.clone()));
        }
        pairs.sort_by(|a, b| a.0.cmp(b.0));
        let query = encode_query_pairs(&pairs);
        let target = self
            .endpoint
            .resolve_zonal_request(bucket, "/", query.as_deref())
            .map_err(|error| local_express_error("InvalidEndpoint", error.to_string()))?;
        let response = self
            .send_signed_request(
                Method::GET,
                &target,
                &[],
                Vec::new(),
                AuthMaterial::Session(session),
            )
            .await?;
        let keys = extract_all_xml_tags(&response.body, "Key");
        let common_prefixes = extract_common_prefixes(&response.body);
        let is_truncated = extract_xml_tag(&response.body, "IsTruncated")
            .is_some_and(|v| v.eq_ignore_ascii_case("true"));
        let next_continuation_token = extract_xml_tag(&response.body, "NextContinuationToken");
        let key_count = extract_xml_tag(&response.body, "KeyCount")
            .and_then(|v| v.parse::<usize>().ok())
            .unwrap_or(keys.len());
        Ok(ExpressListPage {
            status: response.status,
            keys,
            common_prefixes,
            is_truncated,
            next_continuation_token,
            key_count,
            request_id: response.request_id,
        })
    }

    /// Zonal conditional `DeleteObject`.
    pub async fn delete_object(
        &self,
        bucket: &str,
        key: &str,
        session: &ExpressSessionCredentials,
        condition: &ExpressDeleteCondition,
    ) -> Result<u16, ExpressApiError> {
        let path = encode_s3_key_path(key);
        let target = self
            .endpoint
            .resolve_zonal_request(bucket, &path, None)
            .map_err(|error| local_express_error("InvalidEndpoint", error.to_string()))?;
        let mut headers = Vec::new();
        if let Some(etag) = &condition.if_match {
            headers.push(("if-match", etag.clone()));
        }
        if let Some(lmt) = &condition.if_match_last_modified_time {
            headers.push(("x-amz-if-match-last-modified-time", lmt.clone()));
        }
        if let Some(size) = condition.if_match_size {
            headers.push(("x-amz-if-match-size", size.to_string()));
        }
        let response = self
            .send_signed_request(
                Method::DELETE,
                &target,
                &headers,
                Vec::new(),
                AuthMaterial::Session(session),
            )
            .await?;
        Ok(response.status)
    }

    /// Zonal conditional batch `DeleteObjects` (`POST /?delete`), preserving
    /// per-entry `<Deleted>` and `<Error>` results independently.
    pub async fn delete_objects(
        &self,
        bucket: &str,
        entries: &[ExpressBatchDeleteEntry],
        quiet: bool,
        session: &ExpressSessionCredentials,
    ) -> Result<ExpressBatchDeleteOutput, ExpressApiError> {
        let mut xml = String::from("<Delete xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">");
        if quiet {
            xml.push_str("<Quiet>true</Quiet>");
        }
        for entry in entries {
            xml.push_str("<Object><Key>");
            xml.push_str(&xml_escape(&entry.key));
            xml.push_str("</Key>");
            if let Some(etag) = &entry.etag {
                xml.push_str(&format!("<ETag>{}</ETag>", xml_escape(etag)));
            }
            if let Some(lmt) = &entry.last_modified_time {
                xml.push_str(&format!(
                    "<LastModifiedTime>{}</LastModifiedTime>",
                    xml_escape(lmt)
                ));
            }
            if let Some(size) = entry.size {
                xml.push_str(&format!("<Size>{size}</Size>"));
            }
            xml.push_str("</Object>");
        }
        xml.push_str("</Delete>");
        let body = xml.into_bytes();
        let checksum = crc64nvme_base64(&body);
        let target = self
            .endpoint
            .resolve_zonal_request(bucket, "/", Some("delete"))
            .map_err(|error| local_express_error("InvalidEndpoint", error.to_string()))?;
        let response = self
            .send_signed_request(
                Method::POST,
                &target,
                &[
                    ("content-type", "application/xml".to_string()),
                    ("x-amz-checksum-crc64nvme", checksum),
                ],
                body,
                AuthMaterial::Session(session),
            )
            .await?;
        let (deleted_keys, errors) = parse_delete_objects_response(&response.body);
        Ok(ExpressBatchDeleteOutput {
            status: response.status,
            deleted_keys,
            errors,
            request_id: response.request_id,
        })
    }

    /// Zonal `CreateMultipartUpload`.
    pub async fn create_multipart_upload(
        &self,
        bucket: &str,
        key: &str,
        session: &ExpressSessionCredentials,
        sse: Option<&ExpressSseConfig>,
    ) -> Result<String, ExpressApiError> {
        let path = encode_s3_key_path(key);
        let target = self
            .endpoint
            .resolve_zonal_request(bucket, &path, Some("uploads"))
            .map_err(|error| local_express_error("InvalidEndpoint", error.to_string()))?;
        let mut headers = vec![("x-amz-checksum-algorithm", "CRC64NVME".to_string())];
        if let Some(sse) = sse {
            headers.extend(sse.headers());
        }
        let response = self
            .send_signed_request(
                Method::POST,
                &target,
                &headers,
                Vec::new(),
                AuthMaterial::Session(session),
            )
            .await?;
        extract_xml_tag(&response.body, "UploadId")
            .filter(|id| !id.trim().is_empty())
            .ok_or_else(|| {
                local_express_error(
                    "MissingUploadId",
                    "CreateMultipartUpload response lacked UploadId".to_string(),
                )
            })
    }

    /// Zonal `UploadPart`.
    pub async fn upload_part(
        &self,
        bucket: &str,
        key: &str,
        upload_id: &str,
        part_number: u32,
        body: Vec<u8>,
        session: &ExpressSessionCredentials,
    ) -> Result<ExpressCompletedPart, ExpressApiError> {
        if part_number == 0 || part_number as usize > MAX_EXPRESS_APPEND_PARTS {
            return Err(local_express_error(
                "InvalidPartNumber",
                format!("part_number must be 1..={MAX_EXPRESS_APPEND_PARTS}, got {part_number}"),
            ));
        }
        let path = encode_s3_key_path(key);
        let query = encode_query_pairs(&[
            ("partNumber", part_number.to_string()),
            ("uploadId", upload_id.to_string()),
        ]);
        let target = self
            .endpoint
            .resolve_zonal_request(bucket, &path, query.as_deref())
            .map_err(|error| local_express_error("InvalidEndpoint", error.to_string()))?;
        let checksum = crc64nvme_base64(&body);
        let response = self
            .send_signed_request(
                Method::PUT,
                &target,
                &[
                    ("x-amz-checksum-algorithm", "CRC64NVME".to_string()),
                    ("x-amz-checksum-crc64nvme", checksum.clone()),
                ],
                body,
                AuthMaterial::Session(session),
            )
            .await?;
        let etag = response
            .headers
            .get("etag")
            .cloned()
            .filter(|v| !v.trim().is_empty())
            .ok_or_else(|| {
                local_express_error("MissingPartEtag", "UploadPart returned no ETag".to_string())
            })?;
        Ok(ExpressCompletedPart {
            part_number,
            etag,
            checksum_crc64nvme: response
                .headers
                .get("x-amz-checksum-crc64nvme")
                .cloned()
                .or(Some(checksum)),
        })
    }

    /// Zonal `CompleteMultipartUpload` with HTTP-200 embedded `<Error>` detection.
    pub async fn complete_multipart_upload(
        &self,
        bucket: &str,
        key: &str,
        upload_id: &str,
        parts: &[ExpressCompletedPart],
        session: &ExpressSessionCredentials,
        options: &ExpressCompleteMpuOptions,
    ) -> Result<ExpressCompleteMpuOutput, ExpressApiError> {
        let path = encode_s3_key_path(key);
        let query = encode_query_pairs(&[("uploadId", upload_id.to_string())]);
        let target = self
            .endpoint
            .resolve_zonal_request(bucket, &path, query.as_deref())
            .map_err(|error| local_express_error("InvalidEndpoint", error.to_string()))?;
        let mut xml = String::from(
            "<CompleteMultipartUpload xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">",
        );
        for part in parts {
            xml.push_str(&format!(
                "<Part><PartNumber>{}</PartNumber><ETag>{}</ETag>",
                part.part_number,
                xml_escape(&part.etag)
            ));
            if let Some(crc) = &part.checksum_crc64nvme {
                xml.push_str(&format!(
                    "<ChecksumCRC64NVME>{}</ChecksumCRC64NVME>",
                    xml_escape(crc)
                ));
            }
            xml.push_str("</Part>");
        }
        xml.push_str("</CompleteMultipartUpload>");
        let mut headers = vec![("content-type", "application/xml".to_string())];
        if let Some(etag) = &options.if_match {
            headers.push(("if-match", etag.clone()));
        }
        if let Some(etag) = &options.if_none_match {
            headers.push(("if-none-match", etag.clone()));
        }
        if let Some(size) = options.mp_object_size {
            headers.push(("x-amz-mp-object-size", size.to_string()));
        }
        let response = self
            .send_signed_request(
                Method::POST,
                &target,
                &headers,
                xml.into_bytes(),
                AuthMaterial::Session(session),
            )
            .await?;
        // S3 CompleteMultipartUpload may return HTTP 200 with an embedded <Error> XML body.
        if let Some(error) =
            detect_embedded_xml_error(&response.body, response.status, response.request_id.clone())
        {
            return Err(error);
        }
        Ok(ExpressCompleteMpuOutput {
            status: response.status,
            etag: extract_xml_tag(&response.body, "ETag")
                .or_else(|| response.headers.get("etag").cloned()),
            checksum_crc64nvme: extract_xml_tag(&response.body, "ChecksumCRC64NVME")
                .or_else(|| response.headers.get("x-amz-checksum-crc64nvme").cloned()),
            location: extract_xml_tag(&response.body, "Location"),
            request_id: response.request_id,
        })
    }

    /// Zonal `AbortMultipartUpload`.
    pub async fn abort_multipart_upload(
        &self,
        bucket: &str,
        key: &str,
        upload_id: &str,
        session: &ExpressSessionCredentials,
    ) -> Result<u16, ExpressApiError> {
        let path = encode_s3_key_path(key);
        let query = encode_query_pairs(&[("uploadId", upload_id.to_string())]);
        let target = self
            .endpoint
            .resolve_zonal_request(bucket, &path, query.as_deref())
            .map_err(|error| local_express_error("InvalidEndpoint", error.to_string()))?;
        let response = self
            .send_signed_request(
                Method::DELETE,
                &target,
                &[],
                Vec::new(),
                AuthMaterial::Session(session),
            )
            .await?;
        Ok(response.status)
    }

    /// Zonal `ListMultipartUploads`.
    pub async fn list_multipart_uploads(
        &self,
        bucket: &str,
        prefix: Option<&str>,
        session: &ExpressSessionCredentials,
    ) -> Result<Vec<ExpressMultipartUploadSummary>, ExpressApiError> {
        let mut pairs = vec![("uploads", String::new())];
        if let Some(prefix) = prefix {
            pairs.push(("prefix", prefix.to_string()));
        }
        let query = encode_query_pairs(&pairs);
        let target = self
            .endpoint
            .resolve_zonal_request(bucket, "/", query.as_deref())
            .map_err(|error| local_express_error("InvalidEndpoint", error.to_string()))?;
        let response = self
            .send_signed_request(
                Method::GET,
                &target,
                &[],
                Vec::new(),
                AuthMaterial::Session(session),
            )
            .await?;
        Ok(parse_multipart_uploads(&response.body))
    }

    async fn send_signed_request(
        &self,
        method: Method,
        target: &ResolvedExpressTarget,
        extra_headers: &[(&str, String)],
        body: Vec<u8>,
        auth: AuthMaterial<'_>,
    ) -> Result<RawExpressHttpResponse, ExpressApiError> {
        let request = self.build_signed_http_request(method, target, extra_headers, body, auth)?;
        let (parts, body) = request.into_parts();
        let response = self
            .http
            .request(parts.method, &target.transport_url)
            .headers(parts.headers)
            .body(body)
            .send()
            .await
            .map_err(|error| {
                let code = if error.is_timeout() {
                    "Timeout"
                } else {
                    "DispatchFailure"
                };
                local_express_error(
                    code,
                    redact_express_sensitive_material(&error.to_string(), &auth.secret_values()),
                )
            })?;
        let status = response.status().as_u16();
        let mut headers = BTreeMap::new();
        for (name, value) in response.headers() {
            if let Ok(v) = value.to_str() {
                headers.insert(name.as_str().to_ascii_lowercase(), v.to_string());
            }
        }
        let request_id = headers.get("x-amz-request-id").cloned();
        let response_body = response
            .bytes()
            .await
            .map_err(|error| {
                local_express_error(
                    "ResponseBodyError",
                    redact_express_sensitive_material(&error.to_string(), &auth.secret_values()),
                )
            })?
            .to_vec();
        if !(200..300).contains(&status) {
            let code = extract_xml_tag(&response_body, "Code")
                .filter(|v| !v.trim().is_empty())
                .unwrap_or_else(|| format!("Http{status}"));
            let message = extract_xml_tag(&response_body, "Message")
                .unwrap_or_else(|| String::from_utf8_lossy(&response_body).into_owned());
            return Err(ExpressApiError {
                code,
                message: redact_express_sensitive_material(&message, &auth.secret_values()),
                status: Some(status),
                request_id,
            });
        }
        Ok(RawExpressHttpResponse {
            status,
            headers,
            body: response_body,
            request_id,
        })
    }

    async fn send_raw_tcp_with_fault(
        &self,
        method: Method,
        target: &ResolvedExpressTarget,
        extra_headers: &[(&str, String)],
        body: Vec<u8>,
        auth: AuthMaterial<'_>,
        hook: ExpressStreamFaultHook,
    ) -> Result<ExpressStreamFaultOutcome, ExpressApiError> {
        if !cfg!(unix) {
            return Err(local_express_error(
                "UnsupportedFaultTransport",
                "abortive TCP close is unsupported on this platform".into(),
            ));
        }
        let (host, port, server_name) = target.stream_transport()?;
        let request =
            self.build_signed_http_request(method, target, extra_headers, body.clone(), auth)?;
        let (parts, signed_body) = request.into_parts();

        let mut head = format!(
            "{} {} HTTP/1.1\r\n",
            parts.method.as_str(),
            target.path_and_query
        );
        let mut has_content_length = false;
        for (name, value) in &parts.headers {
            if name.as_str().eq_ignore_ascii_case("content-length") {
                has_content_length = true;
            }
            if let Ok(val) = value.to_str() {
                head.push_str(&format!("{}: {}\r\n", name.as_str(), val));
            }
        }
        if !has_content_length {
            head.push_str(&format!("content-length: {}\r\n", signed_body.len()));
        }
        head.push_str("connection: close\r\n\r\n");

        let mut stream = TcpStream::connect((host.as_str(), port))
            .await
            .map_err(|error| local_express_error("ConnectFailure", error.to_string()))?;
        let _ = stream.set_nodelay(true);
        if let Some(server_name) = server_name {
            let socket = stream
                .into_std()
                .map_err(|error| local_express_error("TlsInitFailure", error.to_string()))?;
            socket
                .set_nonblocking(false)
                .map_err(|error| local_express_error("TlsInitFailure", error.to_string()))?;
            let mut guard =
                TlsFaultGuard(Some(socket.try_clone().map_err(|error| {
                    local_express_error("TlsInitFailure", error.to_string())
                })?));
            let result = tokio::task::spawn_blocking(move || {
                send_raw_tls_with_fault_blocking(
                    socket,
                    server_name,
                    head.into_bytes(),
                    signed_body,
                    hook,
                )
            })
            .await
            .map_err(|error| local_express_error("TlsFaultTaskJoinError", error.to_string()))?;
            guard.0 = None;
            return result;
        }

        match hook {
            ExpressStreamFaultHook::None => Err(local_express_error(
                "InvalidFaultHook",
                "expected active stream fault hook".into(),
            )),
            ExpressStreamFaultHook::MidStreamTcpReset { after_bytes } => {
                let prefix_len = after_bytes.min(signed_body.len().saturating_sub(1));
                stream
                    .write_all(head.as_bytes())
                    .await
                    .map_err(|error| local_express_error("WriteFailure", error.to_string()))?;
                if prefix_len > 0 {
                    stream
                        .write_all(&signed_body[..prefix_len])
                        .await
                        .map_err(|error| local_express_error("WriteFailure", error.to_string()))?;
                }
                stream
                    .flush()
                    .await
                    .map_err(|error| local_express_error("FlushFailure", error.to_string()))?;
                tokio::time::sleep(MID_STREAM_RESET_GRACE).await;
                set_abortive_tcp_rst(&stream)?;
                drop(stream);
                Ok(ExpressStreamFaultOutcome::MidStreamTcpResetSent {
                    bytes_sent: prefix_len,
                })
            }
            ExpressStreamFaultHook::PostCommitResponseDrop => {
                stream
                    .write_all(head.as_bytes())
                    .await
                    .map_err(|error| local_express_error("WriteFailure", error.to_string()))?;
                stream
                    .write_all(&signed_body)
                    .await
                    .map_err(|error| local_express_error("WriteFailure", error.to_string()))?;
                stream
                    .flush()
                    .await
                    .map_err(|error| local_express_error("FlushFailure", error.to_string()))?;
                let result = read_commit_status(&mut stream).await;
                set_abortive_tcp_rst(&stream)?;
                drop(stream);
                result
            }
        }
    }

    pub(crate) fn build_signed_http_request(
        &self,
        method: Method,
        target: &ResolvedExpressTarget,
        extra_headers: &[(&str, String)],
        body: Vec<u8>,
        auth: AuthMaterial<'_>,
    ) -> Result<Request<Vec<u8>>, ExpressApiError> {
        let mut builder = Request::builder()
            .method(method)
            .uri(&target.canonical_url)
            .header("host", &target.canonical_host);
        for (name, value) in extra_headers {
            builder = builder.header(*name, value.as_str());
        }
        let identity = match auth {
            AuthMaterial::Iam(creds) => {
                if let Some(token) = creds.session_token() {
                    builder = builder.header("x-amz-security-token", token);
                }
                Credentials::new(
                    creds.access_key(),
                    creds.secret_key(),
                    None,
                    None,
                    "s3chaos-express-iam",
                )
                .into()
            }
            AuthMaterial::Session(session) => {
                builder = builder.header("x-amz-s3session-token", session.session_token());
                Credentials::new(
                    session.access_key(),
                    session.secret_key(),
                    None,
                    None,
                    "s3chaos-express-session",
                )
                .into()
            }
        };
        let mut request = builder
            .body(body)
            .map_err(|error| local_express_error("BuildRequestError", error.to_string()))?;
        let mut settings = SigningSettings::default();
        settings.payload_checksum_kind = PayloadChecksumKind::XAmzSha256;
        settings.percent_encoding_mode = PercentEncodingMode::Single;
        let params = v4::SigningParams::builder()
            .identity(&identity)
            .region(&self.endpoint.region)
            .name(S3_EXPRESS_SERVICE_NAME)
            .time(SystemTime::now())
            .settings(settings)
            .build()
            .map_err(|error| local_express_error("SigningParamsError", error.to_string()))?
            .into();
        let headers = request
            .headers()
            .iter()
            .filter_map(|(name, value)| value.to_str().ok().map(|val| (name.as_str(), val)))
            .collect::<Vec<_>>();
        let signable = SignableRequest::new(
            request.method().as_str(),
            request.uri().to_string(),
            headers.into_iter(),
            SignableBody::Bytes(request.body()),
        )
        .map_err(|error| local_express_error("SignableRequestError", error.to_string()))?;
        let (instructions, _) = sign(signable, &params)
            .map_err(|error| local_express_error("SignError", error.to_string()))?
            .into_parts();
        instructions.apply_to_request_http1x(&mut request);
        Ok(request)
    }
}

#[derive(Clone, Copy)]
pub(crate) enum AuthMaterial<'a> {
    Iam(&'a ExpressCredentials),
    Session(&'a ExpressSessionCredentials),
}

impl AuthMaterial<'_> {
    fn secret_values(&self) -> Vec<&str> {
        match self {
            Self::Iam(creds) => creds.secret_values(),
            Self::Session(session) => vec![
                session.access_key(),
                session.secret_key(),
                session.session_token(),
            ],
        }
    }
}

struct RawExpressHttpResponse {
    status: u16,
    headers: BTreeMap<String, String>,
    body: Vec<u8>,
    request_id: Option<String>,
}

/// Auto-refreshing session cache for a single S3 Express directory bucket.
pub struct ExpressSessionManager {
    client: S3ExpressClient,
    bucket: String,
    mode: ExpressSessionMode,
    sse: Option<ExpressSseConfig>,
    refresh_lead: Duration,
    cached: RwLock<Option<ExpressSessionCredentials>>,
    refresh_lock: Mutex<()>,
    issuance_count: AtomicU64,
    refresh_failures: AtomicU64,
}

impl fmt::Debug for ExpressSessionManager {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ExpressSessionManager")
            .field("bucket", &self.bucket)
            .field("mode", &self.mode)
            .field("refresh_lead", &self.refresh_lead)
            .field(
                "issuance_count",
                &self.issuance_count.load(Ordering::Relaxed),
            )
            .field(
                "refresh_failures",
                &self.refresh_failures.load(Ordering::Relaxed),
            )
            .finish()
    }
}

impl ExpressSessionManager {
    pub fn new(
        client: S3ExpressClient,
        bucket: impl Into<String>,
        mode: ExpressSessionMode,
        sse: Option<ExpressSseConfig>,
        refresh_lead: Duration,
    ) -> Result<Self> {
        let bucket = bucket.into();
        parse_directory_bucket_zone(&bucket)?;
        Ok(Self {
            client,
            bucket,
            mode,
            sse,
            refresh_lead,
            cached: RwLock::new(None),
            refresh_lock: Mutex::new(()),
            issuance_count: AtomicU64::new(0),
            refresh_failures: AtomicU64::new(0),
        })
    }

    pub async fn session(&self) -> Result<ExpressSessionCredentials, ExpressApiError> {
        let now = now_ms();
        let lead_ms = u64::try_from(self.refresh_lead.as_millis()).unwrap_or(30_000);
        if let Some(current) = self.cached.read().await.as_ref()
            && !current.is_expired_or_within_lead(now, lead_ms)
        {
            return Ok(current.clone());
        }
        let _guard = self.refresh_lock.lock().await;
        let now = now_ms();
        if let Some(current) = self.cached.read().await.as_ref()
            && !current.is_expired_or_within_lead(now, lead_ms)
        {
            return Ok(current.clone());
        }
        self.refresh_locked().await
    }

    pub async fn force_refresh(&self) -> Result<ExpressSessionCredentials, ExpressApiError> {
        let _guard = self.refresh_lock.lock().await;
        self.refresh_locked().await
    }

    async fn refresh_locked(&self) -> Result<ExpressSessionCredentials, ExpressApiError> {
        match self
            .client
            .create_session(&self.bucket, Some(self.mode), self.sse.as_ref())
            .await
        {
            Ok(session) => {
                self.issuance_count.fetch_add(1, Ordering::Relaxed);
                *self.cached.write().await = Some(session.clone());
                Ok(session)
            }
            Err(error) => {
                self.refresh_failures.fetch_add(1, Ordering::Relaxed);
                Err(error)
            }
        }
    }

    pub fn issuance_count(&self) -> u64 {
        self.issuance_count.load(Ordering::Relaxed)
    }

    pub fn refresh_failures(&self) -> u64 {
        self.refresh_failures.load(Ordering::Relaxed)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionStormConfig {
    pub client_count: usize,
    pub ttl_seconds: u64,
    pub total_duration_seconds: u64,
    pub refresh_lead_seconds: u64,
    pub probe_interval_ms: u64,
}

impl SessionStormConfig {
    /// Certification profile matching `FAULT_TEST_PLAN.md` CHAOS-03:
    /// 64 clients across 2x 5-minute TTLs (>= 12 minutes).
    pub fn certification_default() -> Self {
        Self {
            client_count: 64,
            ttl_seconds: DEFAULT_SESSION_TTL_SECS,
            total_duration_seconds: 720,
            refresh_lead_seconds: DEFAULT_SESSION_REFRESH_LEAD_SECS,
            probe_interval_ms: 1_000,
        }
    }

    /// Compact smoke profile for fast local / Spot smoke verification while
    /// still exercising 64 concurrent clients and 2 TTL crossings.
    pub fn smoke(client_count: usize, ttl_seconds: u64, total_duration_seconds: u64) -> Self {
        Self {
            client_count,
            ttl_seconds,
            total_duration_seconds,
            refresh_lead_seconds: (ttl_seconds / 5).max(1),
            probe_interval_ms: 100,
        }
    }

    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.client_count > 0 && self.client_count <= 512,
            "session storm client_count must be 1..=512, got {}",
            self.client_count
        );
        ensure!(
            self.ttl_seconds > 0,
            "session storm ttl_seconds must be positive"
        );
        ensure!(
            self.total_duration_seconds >= self.ttl_seconds.saturating_mul(2),
            "session storm total_duration_seconds ({}) must span at least 2x ttl_seconds ({})",
            self.total_duration_seconds,
            self.ttl_seconds
        );
        ensure!(
            self.probe_interval_ms > 0,
            "session storm probe_interval_ms must be positive"
        );
        Ok(())
    }

    pub fn is_certification_grade(&self) -> bool {
        self.client_count >= 64
            && self.ttl_seconds >= DEFAULT_SESSION_TTL_SECS
            && self.total_duration_seconds >= 720
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionStormSummary {
    pub client_count: usize,
    pub total_issuances: u64,
    pub peak_issuance_per_second: u64,
    pub total_retries: u64,
    pub healthy_renewals: u64,
    pub failed_issuances: u64,
    pub data_plane_probes: u64,
    pub data_plane_failures: u64,
    pub elapsed_ms: u64,
}

/// Runs concurrent `CreateSession` storm workers against an Express endpoint to
/// collect peak issuance throughput, retry counts, natural TTL-based renewal
/// health (never bypassing TTL via periodic `force_refresh`), and authenticated
/// data-plane probe results.
pub async fn run_session_storm(
    client: S3ExpressClient,
    bucket: &str,
    probe_key: &str,
    mode: ExpressSessionMode,
    sse: Option<ExpressSseConfig>,
    config: &SessionStormConfig,
    secret_tracker: Option<Arc<Mutex<BTreeSet<String>>>>,
) -> Result<SessionStormSummary> {
    config.validate()?;
    let started = Instant::now();
    let deadline = started + Duration::from_secs(config.total_duration_seconds);
    let bucket = bucket.to_string();
    let probe_key = probe_key.to_string();
    let total_issuances = Arc::new(AtomicU64::new(0));
    let total_retries = Arc::new(AtomicU64::new(0));
    let healthy_renewals = Arc::new(AtomicU64::new(0));
    let failed_issuances = Arc::new(AtomicU64::new(0));
    let data_plane_probes = Arc::new(AtomicU64::new(0));
    let data_plane_failures = Arc::new(AtomicU64::new(0));
    let per_second_buckets = Arc::new(Mutex::new(BTreeMap::<u64, u64>::new()));

    // The suite deadline can drop the storm while requests are in flight.
    // Own the futures here so cancellation stops every worker before teardown.
    let mut workers = Vec::with_capacity(config.client_count);
    for _worker_idx in 0..config.client_count {
        let client = client.clone();
        let bucket = bucket.clone();
        let probe_key = probe_key.clone();
        let sse = sse.clone();
        let total_issuances = Arc::clone(&total_issuances);
        let total_retries = Arc::clone(&total_retries);
        let healthy_renewals = Arc::clone(&healthy_renewals);
        let failed_issuances = Arc::clone(&failed_issuances);
        let data_plane_probes = Arc::clone(&data_plane_probes);
        let data_plane_failures = Arc::clone(&data_plane_failures);
        let per_second_buckets = Arc::clone(&per_second_buckets);
        let secret_tracker = secret_tracker.clone();
        let probe_interval = Duration::from_millis(config.probe_interval_ms);
        let refresh_lead = Duration::from_secs(config.refresh_lead_seconds);

        workers.push(async move {
            let manager = ExpressSessionManager::new(
                client.clone(),
                bucket.clone(),
                mode,
                sse,
                refresh_lead,
            )?;
            let mut prev_issuances = 0u64;
            while Instant::now() < deadline {
                match manager.session().await {
                    Ok(session) => {
                        if let Some(tracker) = &secret_tracker {
                            let mut guard = tracker.lock().await;
                            for secret in session.secret_values() {
                                guard.insert(secret.to_string());
                            }
                        }
                        let now_issuances = manager.issuance_count();
                        if now_issuances > prev_issuances {
                            let delta = now_issuances - prev_issuances;
                            total_issuances.fetch_add(delta, Ordering::Relaxed);
                            if prev_issuances > 0 {
                                healthy_renewals.fetch_add(delta, Ordering::Relaxed);
                            }
                            let sec = started.elapsed().as_secs();
                            let mut buckets = per_second_buckets.lock().await;
                            *buckets.entry(sec).or_insert(0) += delta;
                            prev_issuances = now_issuances;
                        }
                        data_plane_probes.fetch_add(1, Ordering::Relaxed);
                        if client
                            .head_object(&bucket, &probe_key, &session)
                            .await
                            .is_err()
                        {
                            data_plane_failures.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                    Err(_) => {
                        failed_issuances.fetch_add(1, Ordering::Relaxed);
                        total_retries.fetch_add(1, Ordering::Relaxed);
                    }
                }
                tokio::time::sleep(probe_interval).await;
            }
            Ok::<(), anyhow::Error>(())
        });
    }

    futures::future::try_join_all(workers).await?;

    let peak_issuance_per_second = per_second_buckets
        .lock()
        .await
        .values()
        .copied()
        .max()
        .unwrap_or(0);

    Ok(SessionStormSummary {
        client_count: config.client_count,
        total_issuances: total_issuances.load(Ordering::Relaxed),
        peak_issuance_per_second,
        total_retries: total_retries.load(Ordering::Relaxed),
        healthy_renewals: healthy_renewals.load(Ordering::Relaxed),
        failed_issuances: failed_issuances.load(Ordering::Relaxed),
        data_plane_probes: data_plane_probes.load(Ordering::Relaxed),
        data_plane_failures: data_plane_failures.load(Ordering::Relaxed),
        elapsed_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
    })
}

fn parse_create_session_xml(
    bucket: &str,
    mode: Option<ExpressSessionMode>,
    sse: Option<ExpressSseConfig>,
    issued_at_ms: u64,
    body: &[u8],
) -> Result<ExpressSessionCredentials> {
    let access_key = extract_xml_tag(body, "AccessKeyId")
        .filter(|v| !v.trim().is_empty())
        .context("CreateSession XML missing AccessKeyId")?;
    let secret_key = extract_xml_tag(body, "SecretAccessKey")
        .filter(|v| !v.trim().is_empty())
        .context("CreateSession XML missing SecretAccessKey")?;
    let session_token = extract_xml_tag(body, "SessionToken")
        .filter(|v| !v.trim().is_empty())
        .context("CreateSession XML missing SessionToken")?;
    let expiration = extract_xml_tag(body, "Expiration")
        .filter(|v| !v.trim().is_empty())
        .context("CreateSession XML missing Expiration")?;
    let expires_at_ms = parse_rfc3339_ms(&expiration)
        .unwrap_or_else(|_| issued_at_ms.saturating_add(DEFAULT_SESSION_TTL_SECS * 1_000));
    ExpressSessionCredentials::new(
        bucket,
        mode,
        access_key,
        secret_key,
        session_token,
        expiration,
        issued_at_ms,
        expires_at_ms,
        sse,
    )
}

fn parse_rfc3339_ms(raw: &str) -> Result<u64> {
    let dt = time::OffsetDateTime::parse(raw.trim(), &Rfc3339)
        .with_context(|| format!("parse RFC3339 timestamp {raw:?}"))?;
    let nanos = dt.unix_timestamp_nanos();
    ensure!(nanos >= 0, "negative timestamp {raw:?}");
    Ok((nanos / 1_000_000) as u64)
}

fn detect_embedded_xml_error(
    body: &[u8],
    status: u16,
    request_id: Option<String>,
) -> Option<ExpressApiError> {
    let text = String::from_utf8_lossy(body);
    if !contains_xml_open_tag(&text, "Error") {
        return None;
    }
    let code = extract_xml_tag(body, "Code").unwrap_or_else(|| "InternalError".to_string());
    let message =
        extract_xml_tag(body, "Message").unwrap_or_else(|| "embedded XML error in HTTP 200".into());
    Some(ExpressApiError {
        code,
        message: redact_express_sensitive_material(&message, &[]),
        status: Some(status),
        request_id,
    })
}

fn find_xml_open_tag_value_start(text: &str, tag: &str) -> Option<usize> {
    let prefix = format!("<{tag}");
    let mut offset = 0usize;
    while let Some(rel) = text[offset..].find(&prefix) {
        let start = offset + rel;
        let after = &text[start + prefix.len()..];
        let next = after.as_bytes().first().copied()?;
        if next == b'>' {
            return Some(start + prefix.len() + 1);
        }
        if matches!(next, b' ' | b'\t' | b'\r' | b'\n') {
            if let Some(gt) = after.find('>') {
                return Some(start + prefix.len() + gt + 1);
            }
            return None;
        }
        offset = start + prefix.len();
    }
    None
}

fn contains_xml_open_tag(text: &str, tag: &str) -> bool {
    find_xml_open_tag_value_start(text, tag).is_some()
}

fn parse_delete_objects_response(body: &[u8]) -> (Vec<String>, Vec<ExpressBatchDeleteError>) {
    let text = String::from_utf8_lossy(body);
    let mut deleted = Vec::new();
    for block in extract_xml_blocks(&text, "Deleted") {
        if let Some(key) = extract_xml_tag(block.as_bytes(), "Key") {
            deleted.push(key);
        }
    }
    let mut errors = Vec::new();
    for block in extract_xml_blocks(&text, "Error") {
        let key = extract_xml_tag(block.as_bytes(), "Key").unwrap_or_default();
        let code = extract_xml_tag(block.as_bytes(), "Code")
            .unwrap_or_else(|| "DeleteObjectsError".to_string());
        let message = extract_xml_tag(block.as_bytes(), "Message").unwrap_or_default();
        errors.push(ExpressBatchDeleteError { key, code, message });
    }
    (deleted, errors)
}

fn parse_multipart_uploads(body: &[u8]) -> Vec<ExpressMultipartUploadSummary> {
    let text = String::from_utf8_lossy(body);
    extract_xml_blocks(&text, "Upload")
        .into_iter()
        .filter_map(|block| {
            let key = extract_xml_tag(block.as_bytes(), "Key")?;
            let upload_id = extract_xml_tag(block.as_bytes(), "UploadId")?;
            Some(ExpressMultipartUploadSummary { key, upload_id })
        })
        .collect()
}

fn extract_common_prefixes(body: &[u8]) -> Vec<String> {
    let text = String::from_utf8_lossy(body);
    extract_xml_blocks(&text, "CommonPrefixes")
        .into_iter()
        .filter_map(|block| extract_xml_tag(block.as_bytes(), "Prefix"))
        .collect()
}

fn extract_xml_tag(body: &[u8], tag: &str) -> Option<String> {
    let text = std::str::from_utf8(body).ok()?;
    let start = find_xml_open_tag_value_start(text, tag)?;
    let close = format!("</{tag}>");
    let end = text[start..].find(&close)?;
    Some(xml_unescape(&text[start..start + end]))
}

fn extract_all_xml_tags(body: &[u8], tag: &str) -> Vec<String> {
    let Ok(text) = std::str::from_utf8(body) else {
        return Vec::new();
    };
    let close = format!("</{tag}>");
    let mut results = Vec::new();
    let mut rest = text;
    while let Some(value_start) = find_xml_open_tag_value_start(rest, tag) {
        let after = &rest[value_start..];
        let Some(end) = after.find(&close) else {
            break;
        };
        results.push(xml_unescape(&after[..end]));
        rest = &after[end + close.len()..];
    }
    results
}

fn extract_xml_blocks<'a>(text: &'a str, tag: &str) -> Vec<&'a str> {
    let close = format!("</{tag}>");
    let mut results = Vec::new();
    let mut rest = text;
    while let Some(content_start) = find_xml_open_tag_value_start(rest, tag) {
        let after = &rest[content_start..];
        let Some(end) = after.find(&close) else {
            break;
        };
        results.push(&after[..end]);
        rest = &after[end + close.len()..];
    }
    results
}

fn xml_escape(input: &str) -> String {
    input
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

fn xml_unescape(input: &str) -> String {
    input
        .replace("&apos;", "'")
        .replace("&quot;", "\"")
        .replace("&gt;", ">")
        .replace("&lt;", "<")
        .replace("&amp;", "&")
}

fn percent_encode_rfc3986(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for byte in input.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

fn encode_query_pairs(pairs: &[(&str, String)]) -> Option<String> {
    if pairs.is_empty() {
        return None;
    }
    let encoded = pairs
        .iter()
        .map(|(k, v)| {
            let enc_k = percent_encode_rfc3986(k);
            if v.is_empty() {
                enc_k
            } else {
                format!("{enc_k}={}", percent_encode_rfc3986(v))
            }
        })
        .collect::<Vec<_>>()
        .join("&");
    Some(encoded)
}

// Dropping a spawn_blocking handle cannot cancel a TLS read. Shut down the
// socket on cancellation, but preserve the requested abortive close on success.
struct TlsFaultGuard(Option<StdTcpStream>);

impl Drop for TlsFaultGuard {
    fn drop(&mut self) {
        if let Some(socket) = &self.0 {
            let _ = socket.shutdown(Shutdown::Both);
        }
    }
}

fn send_raw_tls_with_fault_blocking(
    socket: StdTcpStream,
    server_name: ServerName<'static>,
    head: Vec<u8>,
    signed_body: Vec<u8>,
    hook: ExpressStreamFaultHook,
) -> Result<ExpressStreamFaultOutcome, ExpressApiError> {
    use rustls::pki_types::{CertificateDer, pem::PemObject};
    let _ = rustls::crypto::ring::default_provider().install_default();

    let mut roots = rustls::RootCertStore::empty();
    let mut candidate_ca_paths = Vec::new();
    if let Ok(path) = std::env::var("RUSTFS_EXPRESS_CA_CERT")
        && !path.trim().is_empty()
    {
        candidate_ca_paths.push(path);
    }
    if let Ok(path) = std::env::var("SSL_CERT_FILE")
        && !path.trim().is_empty()
    {
        candidate_ca_paths.push(path);
    }
    for sys_path in [
        "/etc/ssl/certs/ca-certificates.crt",
        "/etc/pki/tls/certs/ca-bundle.crt",
        "/etc/ssl/cert.pem",
    ] {
        candidate_ca_paths.push(sys_path.to_string());
    }
    for ca_path in candidate_ca_paths {
        if let Ok(iter) = CertificateDer::pem_file_iter(&ca_path) {
            for cert in iter.flatten() {
                let _ = roots.add(cert);
            }
        }
    }
    if roots.is_empty() {
        return Err(local_express_error(
            "MissingTlsRootCerts",
            "no PEM CA certificates found for TLS stream fault hook; set RUSTFS_EXPRESS_CA_CERT or SSL_CERT_FILE"
                .to_string(),
        ));
    }

    let tls_config = Arc::new(
        rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth(),
    );
    let conn = rustls::ClientConnection::new(tls_config, server_name)
        .map_err(|error| local_express_error("TlsInitFailure", error.to_string()))?;
    let mut tls = rustls::StreamOwned::new(conn, socket);
    match hook {
        ExpressStreamFaultHook::None => Err(local_express_error(
            "InvalidFaultHook",
            "expected active stream fault hook".into(),
        )),
        ExpressStreamFaultHook::MidStreamTcpReset { after_bytes } => {
            let prefix_len = after_bytes.min(signed_body.len().saturating_sub(1));
            tls.write_all(&head)
                .map_err(|error| local_express_error("WriteFailure", error.to_string()))?;
            if prefix_len > 0 {
                tls.write_all(&signed_body[..prefix_len])
                    .map_err(|error| local_express_error("WriteFailure", error.to_string()))?;
            }
            tls.flush()
                .map_err(|error| local_express_error("FlushFailure", error.to_string()))?;
            std::thread::sleep(MID_STREAM_RESET_GRACE);
            set_abortive_tcp_rst(&tls.sock)?;
            drop(tls);
            Ok(ExpressStreamFaultOutcome::MidStreamTcpResetSent {
                bytes_sent: prefix_len,
            })
        }
        ExpressStreamFaultHook::PostCommitResponseDrop => {
            tls.write_all(&head)
                .map_err(|error| local_express_error("WriteFailure", error.to_string()))?;
            tls.write_all(&signed_body)
                .map_err(|error| local_express_error("WriteFailure", error.to_string()))?;
            tls.flush()
                .map_err(|error| local_express_error("FlushFailure", error.to_string()))?;
            let result = read_commit_status_blocking(&mut tls);
            set_abortive_tcp_rst(&tls.sock)?;
            drop(tls);
            result
        }
    }
}

async fn read_commit_status(
    reader: impl tokio::io::AsyncRead + Unpin,
) -> Result<ExpressStreamFaultOutcome, ExpressApiError> {
    let mut line = Vec::new();
    tokio::io::BufReader::new(reader.take(MAX_FAULT_STATUS_LINE_BYTES))
        .read_until(b'\n', &mut line)
        .await
        .map_err(|error| local_express_error("ReadFailure", error.to_string()))?;
    confirm_commit_status(&line)
}

fn read_commit_status_blocking(
    reader: impl Read,
) -> Result<ExpressStreamFaultOutcome, ExpressApiError> {
    let mut line = Vec::new();
    std::io::BufReader::new(reader.take(MAX_FAULT_STATUS_LINE_BYTES))
        .read_until(b'\n', &mut line)
        .map_err(|error| local_express_error("ReadFailure", error.to_string()))?;
    confirm_commit_status(&line)
}

fn confirm_commit_status(line: &[u8]) -> Result<ExpressStreamFaultOutcome, ExpressApiError> {
    // EOF or the size limit can stop read_until immediately after a "200" prefix.
    let confirmed = line.strip_suffix(b"\r\n").is_some_and(|status| {
        let mut parts = status.split(|byte| *byte == b' ');
        matches!(parts.next(), Some(b"HTTP/1.0" | b"HTTP/1.1")) && parts.next() == Some(b"200")
    });
    if !confirmed {
        return Err(local_express_error(
            "PostCommitDropUnconfirmed",
            "expected a complete HTTP 200 status line before response drop".into(),
        ));
    }
    Ok(ExpressStreamFaultOutcome::PostCommitResponseDropped {
        server_status_peeked: Some(200),
    })
}

#[cfg(unix)]
fn set_abortive_tcp_rst(stream: &impl std::os::fd::AsRawFd) -> Result<(), ExpressApiError> {
    let linger = libc::linger {
        l_onoff: 1,
        l_linger: 0,
    };
    // SAFETY: The borrowed descriptor remains live for the call and the
    // initialized linger value has the exact size supplied to setsockopt.
    let result = unsafe {
        libc::setsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_LINGER,
            (&raw const linger).cast::<libc::c_void>(),
            std::mem::size_of::<libc::linger>() as libc::socklen_t,
        )
    };
    if result != 0 {
        return Err(local_express_error(
            "TcpResetFailure",
            format!(
                "setting SO_LINGER failed: {}",
                std::io::Error::last_os_error()
            ),
        ));
    }
    Ok(())
}

#[cfg(not(unix))]
fn set_abortive_tcp_rst<T>(_stream: &T) -> Result<(), ExpressApiError> {
    Err(local_express_error(
        "UnsupportedFaultTransport",
        "abortive TCP close is unsupported on this platform".into(),
    ))
}

fn local_express_error(code: &str, message: String) -> ExpressApiError {
    ExpressApiError {
        code: code.to_string(),
        message,
        status: None,
        request_id: None,
    }
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis() as u64)
        .unwrap_or_default()
}

pub fn ensure_no_leaked_secrets(payload: &str, secrets: &[&str]) -> Result<()> {
    for secret in secrets {
        ensure!(
            secret.is_empty() || !payload.contains(secret),
            "artifact or log payload leaked raw credential/session material"
        );
    }
    for header in [
        "x-amz-s3session-token:",
        "x-amz-security-token:",
        "authorization:",
    ] {
        for line in payload.lines() {
            let mut offset = 0usize;
            while let Some(rel) = find_ascii_ci(&line[offset..], header) {
                let start = offset + rel + header.len();
                let val = line[start..].trim();
                ensure!(
                    val == "[REDACTED]",
                    "unredacted credential header {header} present in payload"
                );
                offset = start;
            }
        }
    }
    for tag in ["SecretAccessKey", "SessionToken"] {
        let open_prefix = format!("<{}", tag.to_ascii_lowercase());
        let close_lower = format!("</{}>", tag.to_ascii_lowercase());
        let mut rest = payload;
        while let Some(start) = find_ascii_ci(rest, &open_prefix) {
            let after_name = &rest[start + open_prefix.len()..];
            let Some(first) = after_name.as_bytes().first().copied() else {
                break;
            };
            if !matches!(first, b'>' | b' ' | b'\t' | b'\r' | b'\n') {
                rest = after_name;
                continue;
            }
            let gt = after_name
                .find('>')
                .with_context(|| format!("malformed unredacted XML <{tag} tag in payload"))?;
            let after_open = &after_name[gt + 1..];
            let end = find_ascii_ci(after_open, &close_lower)
                .with_context(|| format!("unclosed XML <{tag}> tag in payload"))?;
            ensure!(
                after_open[..end].trim() == "[REDACTED]",
                "unredacted XML <{tag}> value present in payload"
            );
            rest = &after_open[end + close_lower.len()..];
        }
    }
    for query_key in [
        "x-amz-s3session-token=",
        "x-amz-security-token=",
        "x-amz-signature=",
        "x-amz-credential=",
    ] {
        let mut rest = payload;
        while let Some(idx) = find_ascii_ci(rest, query_key) {
            let after = &rest[idx + query_key.len()..];
            let end = after
                .find(['&', ' ', '\r', '\n', '"', '\'', '>'])
                .unwrap_or(after.len());
            ensure!(
                &after[..end] == "[REDACTED]",
                "unredacted query credential {query_key} present in payload"
            );
            rest = &after[end..];
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[test]
    fn crc64nvme_matches_official_nvme_and_aws_test_vectors_and_combines() {
        assert_eq!(crc64nvme(b""), 0);
        assert_eq!(crc64nvme_base64(b""), "AAAAAAAAAAA=");
        assert_eq!(crc64nvme(b"123456789"), 0xae8b_1486_0a79_9888);
        assert_eq!(crc64nvme_base64(b"123456789"), "rosUhgp5mIg=");

        let part1 = b"alpha-segment-001";
        let part2 = b"beta-segment-002-extended";
        let mut whole = Vec::new();
        whole.extend_from_slice(part1);
        whole.extend_from_slice(part2);
        let combined = crc64nvme_combine(crc64nvme(part1), crc64nvme(part2), part2.len() as u64);
        assert_eq!(combined, crc64nvme(&whole));
    }

    #[test]
    fn virtual_host_zonal_and_regional_control_endpoints_preserve_spot_host_override() {
        let endpoint = ExpressEndpointConfig::new("https", "us-east-1", "use1-az4", "rustfs.local")
            .unwrap()
            .with_transport_override("http://10.0.1.11:9000")
            .unwrap();
        let zonal = endpoint
            .resolve_zonal_request("logs--use1-az4--x-s3", "/dir/file.bin", None)
            .unwrap();
        assert_eq!(
            zonal.canonical_host,
            "logs--use1-az4--x-s3.s3express-use1-az4.us-east-1.rustfs.local"
        );
        assert_eq!(
            zonal.canonical_url,
            "https://logs--use1-az4--x-s3.s3express-use1-az4.us-east-1.rustfs.local/dir/file.bin"
        );
        assert_eq!(zonal.transport_url, "http://10.0.1.11:9000/dir/file.bin");

        let control = endpoint
            .resolve_control_request("/logs--use1-az4--x-s3", None)
            .unwrap();
        assert_eq!(
            control.canonical_host,
            "s3express-control.us-east-1.rustfs.local"
        );
        assert_eq!(
            control.transport_url,
            "http://10.0.1.11:9000/logs--use1-az4--x-s3"
        );

        assert!(
            endpoint
                .resolve_zonal_request("wrong--use1-az5--x-s3", "/a", None)
                .is_err()
        );
    }

    #[test]
    fn directory_kms_requires_a_customer_managed_key_id_or_arn() {
        for invalid in [
            " ",
            " aws/S3 ",
            " Alias/key ",
            "arn:aws:kms:us-east-1:123456789012:ALIAS/key",
            "arn:aws:kms:us-east-1:123456789012:alias/aws/s3",
        ] {
            assert!(ExpressSseConfig::sse_kms(invalid, true).is_err());
        }
        for valid in ["key-id", "arn:aws:kms:us-east-1:123456789012:key/key-id"] {
            let sse = ExpressSseConfig::sse_kms(format!("  {valid} "), true).unwrap();
            assert_eq!(sse.kms_key_id.as_deref(), Some(valid));
        }
    }

    #[tokio::test]
    async fn put_bucket_encryption_signs_one_regional_rule_with_iam_and_checksum() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = ExpressEndpointConfig::new("http", "us-east-1", "use1-az4", "rustfs.local")
            .unwrap()
            .with_transport_override(format!("http://{}", listener.local_addr().unwrap()))
            .unwrap();
        let client = S3ExpressClient {
            endpoint,
            iam_credentials: ExpressCredentials::new("AKIAADMIN", "secret-admin", None).unwrap(),
            http: reqwest::Client::builder()
                .no_proxy()
                .timeout(Duration::from_secs(5))
                .build()
                .unwrap(),
            request_timeout: Duration::from_secs(5),
        };
        let server = tokio::spawn(async move {
            for (algorithm, key, bucket_key) in [
                ("AES256", "", false),
                (
                    "aws:kms",
                    "<KMSMasterKeyID>key&amp;id</KMSMasterKeyID>",
                    true,
                ),
            ] {
                let (socket, _) = listener.accept().await.unwrap();
                let mut reader = tokio::io::BufReader::new(socket);
                let mut line = String::new();
                reader.read_line(&mut line).await.unwrap();
                assert_eq!(line, "PUT /app--use1-az4--x-s3?encryption HTTP/1.1\r\n");
                let mut headers = BTreeMap::new();
                loop {
                    line.clear();
                    assert!(reader.read_line(&mut line).await.unwrap() > 0);
                    if line == "\r\n" {
                        break;
                    }
                    let (name, value) = line.split_once(':').unwrap();
                    headers.insert(name.to_ascii_lowercase(), value.trim().to_string());
                }
                assert_eq!(headers["host"], "s3express-control.us-east-1.rustfs.local");
                assert_eq!(headers["content-type"], "application/xml");
                assert!(!headers.contains_key("x-amz-s3session-token"));
                assert!(headers["authorization"].contains("Credential=AKIAADMIN/"));
                assert!(headers["authorization"].contains("/us-east-1/s3express/aws4_request"));
                assert!(headers["authorization"].contains("x-amz-checksum-sha256"));
                let mut body = vec![0; headers["content-length"].parse().unwrap()];
                reader.read_exact(&mut body).await.unwrap();
                assert_eq!(headers["x-amz-sdk-checksum-algorithm"], "SHA256");
                assert_eq!(
                    headers["x-amz-checksum-sha256"],
                    BASE64_STANDARD.encode(Sha256::digest(&body))
                );
                assert_eq!(headers["x-amz-content-sha256"], sha256_hex(&body));
                let xml = String::from_utf8(body).unwrap();
                assert_eq!(xml.matches("<Rule>").count(), 1);
                assert!(xml.contains(&format!(
                    "<ApplyServerSideEncryptionByDefault><SSEAlgorithm>{algorithm}</SSEAlgorithm>{key}</ApplyServerSideEncryptionByDefault><BucketKeyEnabled>{bucket_key}</BucketKeyEnabled>"
                )));
                reader
                    .get_mut()
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    .await
                    .unwrap();
            }
        });
        let bucket = "app--use1-az4--x-s3";
        let invalid = ExpressSseConfig::sse_kms("key-id", false).unwrap();
        assert_eq!(
            client
                .put_bucket_encryption(bucket, &invalid)
                .await
                .unwrap_err()
                .code,
            "InvalidArgument"
        );
        for sse in [
            ExpressSseConfig::sse_s3(),
            ExpressSseConfig::sse_kms("key&id", true).unwrap(),
        ] {
            assert_eq!(
                client.put_bucket_encryption(bucket, &sse).await.unwrap(),
                200
            );
        }
        server.await.unwrap();
    }

    #[test]
    fn https_fault_uses_transport_tls_name_and_canonical_signed_host() {
        for (origin, expected_host, expected_port) in [
            ("https://test-proxy.local", "test-proxy.local", 443),
            ("https://127.0.0.1:9443", "127.0.0.1", 9443),
            ("https://[::1]:9443", "::1", 9443),
        ] {
            let endpoint =
                ExpressEndpointConfig::new("https", "us-east-1", "use1-az4", "rustfs.local")
                    .unwrap()
                    .with_transport_override(origin)
                    .unwrap();
            let target = endpoint
                .resolve_zonal_request("app--use1-az4--x-s3", "/obj", None)
                .unwrap();
            let (host, port, tls_name) = target.stream_transport().unwrap();
            assert_eq!(host, expected_host);
            assert_eq!(port, expected_port);
            assert_eq!(tls_name, Some(ServerName::try_from(expected_host).unwrap()));

            let iam = ExpressCredentials::new("AKIAADMIN", "secret-admin", None).unwrap();
            let client = S3ExpressClient::new(endpoint, iam, Duration::from_secs(5)).unwrap();
            let signed = client
                .build_signed_http_request(
                    Method::PUT,
                    &target,
                    &[],
                    Vec::new(),
                    AuthMaterial::Iam(&client.iam_credentials),
                )
                .unwrap();
            assert_eq!(
                signed.headers()["host"],
                "app--use1-az4--x-s3.s3express-use1-az4.us-east-1.rustfs.local"
            );
            assert!(
                signed.headers()["authorization"]
                    .to_str()
                    .unwrap()
                    .contains("SignedHeaders=host")
            );
        }
    }

    #[test]
    fn signed_express_request_uses_s3express_service_virtual_host_and_session_header() {
        let endpoint = ExpressEndpointConfig::new("http", "us-east-1", "use1-az4", "rustfs.local")
            .unwrap()
            .with_transport_override("http://127.0.0.1:9000")
            .unwrap();
        let iam = ExpressCredentials::new("AKIAEXAMPLEROOT", "super-secret-iam-key", None).unwrap();
        let client = S3ExpressClient::new(endpoint.clone(), iam, Duration::from_secs(5)).unwrap();
        let session = ExpressSessionCredentials::new(
            "app--use1-az4--x-s3",
            Some(ExpressSessionMode::ReadWrite),
            "ASIAEXPRESSKEY",
            "express-session-secret",
            "opaque-express-session-token-xyz",
            "2099-01-01T00:05:00Z",
            1_000,
            9_999_999_999_000,
            None,
        )
        .unwrap();
        let target = endpoint
            .resolve_zonal_request("app--use1-az4--x-s3", "/obj", None)
            .unwrap();
        let signed = client
            .build_signed_http_request(
                Method::PUT,
                &target,
                &[("x-amz-write-offset-bytes", "0".to_string())],
                b"hello".to_vec(),
                AuthMaterial::Session(&session),
            )
            .unwrap();
        assert_eq!(
            signed.headers().get("host").unwrap().to_str().unwrap(),
            "app--use1-az4--x-s3.s3express-use1-az4.us-east-1.rustfs.local"
        );
        assert_eq!(
            signed
                .headers()
                .get("x-amz-s3session-token")
                .unwrap()
                .to_str()
                .unwrap(),
            "opaque-express-session-token-xyz"
        );
        let authz = signed
            .headers()
            .get("authorization")
            .unwrap()
            .to_str()
            .unwrap();
        assert!(authz.contains("/us-east-1/s3express/aws4_request"));
        assert!(authz.contains("x-amz-s3session-token"));
        assert!(authz.contains("x-amz-write-offset-bytes"));
    }

    #[test]
    fn credentials_and_session_material_are_strictly_redacted() {
        let iam = ExpressCredentials::new(
            "AKIASECRETACCESS",
            "TOP_SECRET_IAM_KEY",
            Some("STS_SECRET_TOKEN".to_string()),
        )
        .unwrap();
        let session = ExpressSessionCredentials::new(
            "app--use1-az4--x-s3",
            Some(ExpressSessionMode::ReadOnly),
            "ASIATEMPKEY",
            "TEMP_SESSION_SECRET",
            "EXPRESS_SESSION_TOKEN_SECRET",
            "2099-01-01T00:05:00Z",
            100,
            200,
            None,
        )
        .unwrap();
        let iam_dbg = format!("{iam:?}");
        let sess_dbg = format!("{session:?}");
        let artifact = serde_json::to_string(&session.redacted_artifact()).unwrap();
        for secret in [
            "AKIASECRETACCESS",
            "TOP_SECRET_IAM_KEY",
            "STS_SECRET_TOKEN",
            "ASIATEMPKEY",
            "TEMP_SESSION_SECRET",
            "EXPRESS_SESSION_TOKEN_SECRET",
        ] {
            assert!(!iam_dbg.contains(secret));
            assert!(!sess_dbg.contains(secret));
            assert!(!artifact.contains(secret));
        }

        let raw_log = "x-amz-s3session-token: EXPRESS_SESSION_TOKEN_SECRET\n\
                       Authorization: AWS4-HMAC-SHA256 Credential=ASIATEMPKEY/2026/us-east-1/s3express/aws4_request\n\
                       <SecretAccessKey>TEMP_SESSION_SECRET</SecretAccessKey>\n\
                       https://host/obj?X-Amz-Signature=deadbeef&X-Amz-S3session-Token=tok123\n";
        let redacted = redact_express_sensitive_material(
            raw_log,
            &["EXPRESS_SESSION_TOKEN_SECRET", "TEMP_SESSION_SECRET"],
        );
        ensure_no_leaked_secrets(
            &redacted,
            &[
                "EXPRESS_SESSION_TOKEN_SECRET",
                "TEMP_SESSION_SECRET",
                "deadbeef",
                "tok123",
            ],
        )
        .unwrap();
        assert!(redacted.contains("[REDACTED]"));
    }

    #[test]
    fn client_token_and_directory_list_constraints_fail_closed() {
        assert!(validate_client_token("tok-123_~").is_ok());
        assert!(validate_client_token("").is_err());
        assert!(validate_client_token(&"a".repeat(65)).is_err());
        assert!(validate_client_token("bad space").is_err());
        assert!(validate_client_token("bad\nline").is_err());
    }

    #[test]
    fn revocation_requires_an_explicit_session_denial() {
        for (status, code, expected) in [
            (Some(403), "AccessDenied", true),
            (Some(403), "InvalidAccessKeyId", true),
            (Some(400), "InvalidToken", true),
            (Some(400), "ExpiredToken", false),
            (Some(403), "Http403", false),
            (Some(403), "SignatureDoesNotMatch", false),
            (Some(404), "NoSuchKey", false),
            (Some(500), "AccessDenied", false),
            (Some(503), "ServiceUnavailable", false),
            (None, "Timeout", false),
            (None, "DispatchFailure", false),
        ] {
            let error = ExpressApiError {
                status,
                code: code.to_string(),
                message: String::new(),
                request_id: None,
            };
            assert_eq!(error.is_session_denial(), expected, "{error}");
        }
    }

    #[tokio::test]
    async fn dropping_session_storm_cancels_all_in_flight_workers_before_teardown() {
        use tokio::io::{AsyncBufReadExt, BufReader};

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = ExpressEndpointConfig::new("http", "us-east-1", "use1-az4", "rustfs.local")
            .unwrap()
            .with_transport_override(format!("http://{}", listener.local_addr().unwrap()))
            .unwrap();
        let client = S3ExpressClient {
            endpoint,
            iam_credentials: ExpressCredentials::new("AKIAADMIN", "secret-admin", None).unwrap(),
            http: reqwest::Client::builder().no_proxy().build().unwrap(),
            request_timeout: Duration::from_secs(30),
        };
        let tracker = Arc::new(Mutex::new(BTreeSet::new()));
        let config = SessionStormConfig::smoke(2, 30, 60);
        let mut storm = Box::pin(run_session_storm(
            client,
            "data--use1-az4--x-s3",
            "probe",
            ExpressSessionMode::ReadWrite,
            None,
            &config,
            Some(Arc::clone(&tracker)),
        ));

        // Hold both CreateSession responses open until the storm is dropped,
        // exactly as a suite deadline would cancel the parent future.
        let mut sockets = Vec::new();
        let receive_requests = async {
            for _ in 0..config.client_count {
                let (socket, _) = listener.accept().await.unwrap();
                let mut reader = BufReader::new(socket);
                let mut line = String::new();
                reader.read_line(&mut line).await.unwrap();
                assert!(line.starts_with("GET /?session "));
                sockets.push(reader);
            }
        };
        tokio::select! {
            result = &mut storm => panic!("storm ended before cancellation: {result:?}"),
            result = tokio::time::timeout(Duration::from_secs(5), receive_requests) => {
                result.expect("both session workers must issue requests concurrently");
            }
        }
        drop(storm);
        assert_eq!(Arc::strong_count(&tracker), 1, "detached storm worker");
        drop(sockets);
    }

    #[cfg(unix)]
    #[test]
    fn abortive_tcp_reset_reports_setsockopt_failure() {
        let non_socket = tempfile::tempfile().unwrap();
        let error = set_abortive_tcp_rst(&non_socket).unwrap_err();
        assert_eq!(error.code, "TcpResetFailure");
        assert!(error.message.contains("SO_LINGER"));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn mid_stream_tcp_reset_delivers_a_partial_body_before_aborting() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = ExpressEndpointConfig::new("http", "us-east-1", "use1-az4", "rustfs.local")
            .unwrap()
            .with_transport_override(format!("http://{}", listener.local_addr().unwrap()))
            .unwrap();
        let target = endpoint
            .resolve_zonal_request("data--use1-az4--x-s3", "/obj", None)
            .unwrap();
        let iam = ExpressCredentials::new("AKIAADMIN", "secret-admin", None).unwrap();
        let client = S3ExpressClient::new(endpoint, iam, Duration::from_secs(5)).unwrap();
        let send = client.send_raw_tcp_with_fault(
            Method::PUT,
            &target,
            &[],
            vec![0x22; 2048],
            AuthMaterial::Iam(&client.iam_credentials),
            ExpressStreamFaultHook::MidStreamTcpReset { after_bytes: 512 },
        );
        let receive = async {
            let (socket, _) = listener.accept().await.unwrap();
            let mut reader = tokio::io::BufReader::new(socket);
            let mut line = String::new();
            let mut declared = None;
            loop {
                line.clear();
                assert!(reader.read_line(&mut line).await.unwrap() > 0);
                if line == "\r\n" {
                    break;
                }
                if let Some(value) = line.strip_prefix("content-length: ") {
                    declared = Some(value.trim().parse::<usize>().unwrap());
                }
            }
            assert_eq!(declared, Some(2048));
            let mut prefix = [0; 512];
            reader.read_exact(&mut prefix).await.unwrap();
            assert_eq!(prefix, [0x22; 512]);
            let error = reader.read_u8().await.unwrap_err();
            assert_eq!(error.kind(), std::io::ErrorKind::ConnectionReset);
        };
        let start = tokio::time::Instant::now();
        let (outcome, ()) = tokio::time::timeout(Duration::from_secs(5), async {
            tokio::join!(send, receive)
        })
        .await
        .expect("reset and peer read must complete");
        assert!(start.elapsed() >= MID_STREAM_RESET_GRACE);
        assert_eq!(
            outcome.unwrap(),
            ExpressStreamFaultOutcome::MidStreamTcpResetSent { bytes_sent: 512 }
        );
    }

    #[tokio::test]
    async fn live_local_mock_exercises_session_append_reset_drop_rename_and_mpu() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let requests = if cfg!(unix) { 6 } else { 4 };
            for _ in 0..requests {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 8192];
                    let Ok(n) = sock.read(&mut buf).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    let req = String::from_utf8_lossy(&buf[..n]).into_owned();
                    let first_line = req.lines().next().unwrap_or_default();
                    let response = if first_line.contains("?session") {
                        let body = "<CreateSessionResult><Credentials>\
                            <AccessKeyId>ASIATEST123</AccessKeyId>\
                            <SecretAccessKey>secret123</SecretAccessKey>\
                            <SessionToken>token123</SessionToken>\
                            <Expiration>2099-01-01T00:05:00Z</Expiration>\
                            </Credentials></CreateSessionResult>";
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        )
                    } else if first_line.starts_with("PUT /obj ") {
                        // Simulate slow body read so mid-stream reset hits before completion,
                        // or return 200 for post-commit drop / normal put.
                        let content_len = req
                            .lines()
                            .find_map(|line| {
                                let (k, v) = line.split_once(':')?;
                                k.eq_ignore_ascii_case("content-length")
                                    .then(|| v.trim().parse::<usize>().ok())
                                    .flatten()
                            })
                            .unwrap_or(0);
                        let header_end = req.find("\r\n\r\n").map(|i| i + 4).unwrap_or(n);
                        let mut body_read = n.saturating_sub(header_end);
                        while body_read < content_len {
                            match sock.read(&mut buf).await {
                                Ok(0) | Err(_) => return,
                                Ok(more) => body_read += more,
                            }
                        }
                        "HTTP/1.1 200 OK\r\nETag: \"opaque-etag-1\"\r\nx-amz-object-size: 16\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string()
                    } else if first_line.contains("?renameObject") {
                        "HTTP/1.1 200 OK\r\nx-amz-request-id: req-rename-1\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string()
                    } else if first_line.starts_with("POST /mpu-fail?uploadId=") {
                        let body = "<Error><Code>InternalError</Code><Message>embedded fail</Message></Error>";
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        )
                    } else {
                        "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                            .to_string()
                    };
                    let _ = sock.write_all(response.as_bytes()).await;
                    let _ = sock.flush().await;
                });
            }
        });

        let endpoint = ExpressEndpointConfig::new("http", "us-east-1", "use1-az4", "rustfs.local")
            .unwrap()
            .with_transport_override(format!("http://{addr}"))
            .unwrap();
        let iam = ExpressCredentials::new("AKIAADMIN", "secret-admin", None).unwrap();
        let client = S3ExpressClient::new(endpoint, iam, Duration::from_secs(5)).unwrap();

        let session = client
            .create_session(
                "data--use1-az4--x-s3",
                Some(ExpressSessionMode::ReadWrite),
                None,
            )
            .await
            .unwrap();
        assert_eq!(session.mode, Some(ExpressSessionMode::ReadWrite));

        let normal = client
            .put_object(
                "data--use1-az4--x-s3",
                "obj",
                b"0123456789abcdef".to_vec(),
                &session,
                &ExpressPutOptions {
                    write_offset_bytes: Some(0),
                    compute_crc64nvme: true,
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(normal.status, 200);
        assert_eq!(normal.object_size, Some(16));

        let reset = client
            .put_object(
                "data--use1-az4--x-s3",
                "obj",
                b"0123456789abcdef".to_vec(),
                &session,
                &ExpressPutOptions {
                    write_offset_bytes: Some(16),
                    stream_fault: ExpressStreamFaultHook::MidStreamTcpReset { after_bytes: 5 },
                    ..Default::default()
                },
            )
            .await;
        if cfg!(unix) {
            assert_eq!(
                reset.unwrap().stream_fault_outcome,
                Some(ExpressStreamFaultOutcome::MidStreamTcpResetSent { bytes_sent: 5 })
            );
        } else {
            assert_eq!(reset.unwrap_err().code, "UnsupportedFaultTransport");
        }

        let drop_resp = client
            .put_object(
                "data--use1-az4--x-s3",
                "obj",
                b"0123456789abcdef".to_vec(),
                &session,
                &ExpressPutOptions {
                    write_offset_bytes: Some(16),
                    stream_fault: ExpressStreamFaultHook::PostCommitResponseDrop,
                    ..Default::default()
                },
            )
            .await;
        if cfg!(unix) {
            assert_eq!(
                drop_resp.unwrap().stream_fault_outcome,
                Some(ExpressStreamFaultOutcome::PostCommitResponseDropped {
                    server_status_peeked: Some(200)
                })
            );
        } else {
            assert_eq!(drop_resp.unwrap_err().code, "UnsupportedFaultTransport");
        }

        let rename = client
            .rename_object(
                "data--use1-az4--x-s3",
                "dst",
                &session,
                &ExpressRenameOptions {
                    source_key: "obj".to_string(),
                    client_token: Some("tok-001".to_string()),
                    dest_if_none_match: Some("*".to_string()),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(rename.status, 200);

        let embedded_err = client
            .complete_multipart_upload(
                "data--use1-az4--x-s3",
                "mpu-fail",
                "up-1",
                &[ExpressCompletedPart {
                    part_number: 1,
                    etag: "\"e1\"".to_string(),
                    checksum_crc64nvme: None,
                }],
                &session,
                &ExpressCompleteMpuOptions::default(),
            )
            .await
            .expect_err("HTTP 200 embedded XML error must fail");
        assert_eq!(embedded_err.code, "InternalError");

        let _ = server.await;
    }

    #[test]
    fn rfc3986_query_encoding_naming_xml_and_ci_redaction_rules_hold() {
        // RFC 3986 query encoding: space -> %20, '+' -> %2B, valueless subresources omit '='.
        let encoded = encode_query_pairs(&[
            ("uploads", String::new()),
            ("prefix", "dir a+b/".to_string()),
        ])
        .unwrap();
        assert_eq!(encoded, "uploads&prefix=dir%20a%2Bb%2F");

        // RustFS naming.rs rejections.
        for bad in [
            "xn--app--use1-az4--x-s3",
            "sthree-app--use1-az4--x-s3",
            "amzn-s3-demo-app--use1-az4--x-s3",
            "a--b--use1-az4--x-s3",
            "app--use1-az4---x-s3",
            "app--az--x-s3",
            "-app--use1-az4--x-s3",
        ] {
            assert!(
                parse_directory_bucket_zone(bad).is_err(),
                "expected invalid directory bucket {bad:?} to be rejected"
            );
        }
        assert_eq!(
            parse_directory_bucket_zone("app-1--use1-az4--x-s3").unwrap(),
            "use1-az4"
        );

        // XML <Error xmlns="..."> attribute-aware detection.
        let xml_with_xmlns =
            br#"<Error xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Code>SlowDown</Code><Message>retry</Message></Error>"#;
        let err = detect_embedded_xml_error(xml_with_xmlns, 200, None).unwrap();
        assert_eq!(err.code, "SlowDown");
        assert_eq!(err.message, "retry");

        // Case-insensitive & all-occurrence leak detection + redaction.
        let multi_line = "X-Amz-S3Session-Token: [REDACTED]\nX-Amz-S3Session-Token: RAW_LEAK_2\n";
        assert!(ensure_no_leaked_secrets(multi_line, &[]).is_err());
        let redacted = redact_express_sensitive_material(multi_line, &["RAW_LEAK_2"]);
        ensure_no_leaked_secrets(&redacted, &["RAW_LEAK_2"]).unwrap();

        let xml_leak = "<SessionToken xmlns=\"urn:x\">RAW_XML_TOK</SessionToken>";
        assert!(ensure_no_leaked_secrets(xml_leak, &[]).is_err());
        let xml_redacted = redact_express_sensitive_material(xml_leak, &[]);
        ensure_no_leaked_secrets(&xml_redacted, &["RAW_XML_TOK"]).unwrap();
    }

    #[tokio::test]
    async fn post_commit_response_drop_reads_a_bounded_complete_status_on_both_transports() {
        let response = b"HTTP/1.1 200 OK\r\nX-Header: value\r\n\r\n";
        let expected = ExpressStreamFaultOutcome::PostCommitResponseDropped {
            server_status_peeked: Some(200),
        };
        for split in [1, 10, 12, 16] {
            let (first, rest) = response.split_at(split);
            assert_eq!(
                read_commit_status_blocking(Read::chain(first, rest)).unwrap(),
                expected
            );
            assert_eq!(
                read_commit_status(AsyncReadExt::chain(first, rest))
                    .await
                    .unwrap(),
                expected
            );
        }

        let overlong = format!(
            "HTTP/1.1 200 {}\r\n",
            "x".repeat(MAX_FAULT_STATUS_LINE_BYTES as usize)
        );
        for invalid in [
            b"HTTP/1.1 200".as_slice(),
            b"HTTP/1.1 200 OK\r",
            b"HTTP/1.1 2000 OK\r\n",
            b"HTTP/1.1 500 Error\r\n",
            overlong.as_bytes(),
        ] {
            assert_eq!(
                read_commit_status_blocking(invalid).unwrap_err().code,
                "PostCommitDropUnconfirmed"
            );
            assert_eq!(
                read_commit_status(invalid).await.unwrap_err().code,
                "PostCommitDropUnconfirmed"
            );
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn post_commit_response_drop_rejects_non_200_eof_and_slow_fragments() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            // 1st connection: read request then close with clean EOF (server never committed).
            if let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = [0u8; 4096];
                let _ = sock.read(&mut buf).await;
                drop(sock);
            }
            // 2nd connection: HTTP 500 error (server rejected).
            if let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = [0u8; 4096];
                let _ = sock.read(&mut buf).await;
                let _ = sock
                    .write_all(b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\n\r\n")
                    .await;
            }
            // Each fragment arrives within the timeout, the whole line does not.
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 4096];
            assert!(sock.read(&mut buf).await.unwrap() > 0);
            for part in [b"HTTP/1.1 2".as_slice(), b"0", b"0", b" OK\r\n"] {
                if sock.write_all(part).await.is_err() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        });

        let endpoint = ExpressEndpointConfig::new("http", "us-east-1", "use1-az4", "rustfs.local")
            .unwrap()
            .with_transport_override(format!("http://{addr}"))
            .unwrap();
        let iam = ExpressCredentials::new("AKIAADMIN", "secret-admin", None).unwrap();
        let mut client = S3ExpressClient::new(endpoint, iam, Duration::from_secs(5)).unwrap();
        let session = ExpressSessionCredentials::new(
            "data--use1-az4--x-s3",
            None,
            "ASIATEST",
            "secret",
            "tok",
            "2099-01-01T00:05:00Z",
            1,
            u64::MAX,
            None,
        )
        .unwrap();
        assert_eq!(session.mode, None);

        let eof_err = client
            .put_object(
                "data--use1-az4--x-s3",
                "obj",
                b"payload".to_vec(),
                &session,
                &ExpressPutOptions {
                    stream_fault: ExpressStreamFaultHook::PostCommitResponseDrop,
                    ..Default::default()
                },
            )
            .await
            .expect_err("EOF before 200 must fail PostCommitResponseDrop");
        assert_eq!(eof_err.code, "PostCommitDropUnconfirmed");

        let http500_err = client
            .put_object(
                "data--use1-az4--x-s3",
                "obj",
                b"payload".to_vec(),
                &session,
                &ExpressPutOptions {
                    stream_fault: ExpressStreamFaultHook::PostCommitResponseDrop,
                    ..Default::default()
                },
            )
            .await
            .expect_err("HTTP 500 must fail PostCommitResponseDrop");
        assert_eq!(http500_err.code, "PostCommitDropUnconfirmed");

        client.request_timeout = Duration::from_millis(250);
        let slow_err = client
            .put_object(
                "data--use1-az4--x-s3",
                "obj",
                b"payload".to_vec(),
                &session,
                &ExpressPutOptions {
                    stream_fault: ExpressStreamFaultHook::PostCommitResponseDrop,
                    ..Default::default()
                },
            )
            .await
            .expect_err("slow fragments must not reset the request deadline");
        assert_eq!(slow_err.code, "Timeout");
        server.await.unwrap();
    }
}
