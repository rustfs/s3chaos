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

//! Shared signed RustFS admin transport plus narrow runtime facts. Product
//! workflows own mutation policy; this module only provides HTTP mechanics.

use crate::fault::recovery_health::{
    SIGNAL_AUDIT_DEGRADED, SIGNAL_CUTOVER_WRITE_FENCE_ACTIVE, SIGNAL_DIRTY_JOURNAL_INVALIDATED,
    SIGNAL_KMS_DEGRADED, SIGNAL_SCANNER_RECOVERY_STATE, SubsystemLivenessObservation,
    is_unhealthy_scanner_cycle_recovery_state, looks_like_prometheus_text,
};
use anyhow::{Context, Result, bail, ensure};
use aws_credential_types::Credentials;
use aws_sigv4::http_request::{SignableBody, SignableRequest, SigningSettings, sign};
use aws_sigv4::sign::v4;
use http::{Method, Request};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::time::{Duration, Instant, SystemTime};

pub(crate) mod identity_admin;

#[derive(Clone)]
pub struct SecretString(String);

impl SecretString {
    pub(crate) fn new(value: impl Into<String>) -> Result<Self> {
        let value = value.into();
        ensure!(!value.is_empty(), "secret value must not be empty");
        Ok(Self(value))
    }

    pub(crate) fn expose(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for SecretString {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("[REDACTED]")
    }
}

const ADMIN_INFO_PATH: &str = "/rustfs/admin/v5/cluster";
const ADMIN_MRF_SUMMARY_PATH: &str = "/rustfs/admin/v5/healResponsibilities";
const ADMIN_BACKGROUND_HEAL_PATH: &str = "/rustfs/admin/v5/backgroundHeal";
const ADMIN_REPLICATION_METRICS_PATH: &str = "/rustfs/admin/v5/replicationMetrics";
const PROMETHEUS_METRICS_PATH: &str = "/metrics";
const ADMIN_SCANNER_PATH: &str = "/rustfs/admin/v5/scanner";
const ADMIN_POOL_MAINTENANCE_PATH: &str = "/rustfs/admin/v5/poolMaintenance";
const ADMIN_KMS_PATH: &str = "/rustfs/admin/v5/kms";
const ADMIN_AUDIT_TARGETS_PATH: &str = "/rustfs/admin/v5/auditTargets";
const MAX_MRF_SUMMARY_PAGES: usize = 8;
const MAX_ADMIN_PROBE_TIMEOUT: Duration = Duration::from_secs(15);

#[derive(Clone)]
pub(crate) struct RustfsAdminTransport {
    endpoint: String,
    region: String,
    access_key: String,
    secret_key: String,
    session_token: Option<String>,
    source: &'static str,
    http: reqwest::Client,
}

pub(crate) struct RustfsAdminResponse {
    pub status: u16,
    pub request_id: Option<String>,
    pub body: Vec<u8>,
}

impl std::fmt::Debug for RustfsAdminTransport {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("RustfsAdminTransport")
            .field("endpoint", &self.endpoint)
            .field("region", &self.region)
            .field("access_key", &"[REDACTED]")
            .field("secret_key", &"[REDACTED]")
            .field(
                "session_token",
                &self.session_token.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

impl RustfsAdminTransport {
    pub(crate) fn new(
        endpoint: &str,
        region: &str,
        access_key: &str,
        secret_key: &str,
        session_token: Option<&str>,
        source: &'static str,
    ) -> Result<Self> {
        let endpoint = endpoint.trim_end_matches('/').to_string();
        let parsed = reqwest::Url::parse(&endpoint)
            .with_context(|| format!("parse RustFS admin endpoint {endpoint}"))?;
        ensure!(
            matches!(parsed.scheme(), "http" | "https")
                && parsed.username().is_empty()
                && parsed.password().is_none()
                && parsed.path() == "/"
                && parsed.query().is_none()
                && parsed.fragment().is_none(),
            "RustFS admin endpoint must be an HTTP(S) origin without credentials, query, or fragment"
        );
        ensure!(
            !region.trim().is_empty(),
            "RustFS admin region must not be empty"
        );
        ensure!(
            !access_key.is_empty() && !secret_key.is_empty(),
            "RustFS admin credentials must not be empty"
        );
        Ok(Self {
            endpoint,
            region: region.to_string(),
            access_key: access_key.to_string(),
            secret_key: secret_key.to_string(),
            session_token: session_token.map(str::to_string),
            source,
            http: reqwest::Client::builder()
                .timeout(Duration::from_secs(15))
                .build()
                .context("build RustFS admin HTTP client")?,
        })
    }

    pub(crate) fn with_timeout(mut self, timeout: Duration) -> Result<Self> {
        self.http = reqwest::Client::builder()
            .timeout(timeout)
            .build()
            .context("build bounded RustFS admin HTTP client")?;
        Ok(self)
    }

    pub(crate) async fn request(
        &self,
        method: Method,
        path: &str,
        query: &[(&str, &str)],
        body: Vec<u8>,
        content_type: Option<&str>,
    ) -> Result<RustfsAdminResponse> {
        ensure!(
            path.starts_with('/'),
            "RustFS admin request path must be absolute"
        );
        let mut url = reqwest::Url::parse(&self.endpoint).context("parse RustFS admin endpoint")?;
        url.set_path(path);
        url.set_query(None);
        if !query.is_empty() {
            url.query_pairs_mut().extend_pairs(query.iter().copied());
        }
        let payload_sha256 = hex::encode(Sha256::digest(&body));
        let mut request = Request::builder()
            .method(method.clone())
            .uri(url.as_str())
            .header("x-amz-content-sha256", payload_sha256);
        if let Some(content_type) = content_type {
            request = request.header(http::header::CONTENT_TYPE, content_type);
        }
        let mut request = request.body(body).context("build RustFS admin request")?;
        sign_request(
            &mut request,
            &self.region,
            &self.access_key,
            &self.secret_key,
            self.session_token.as_deref(),
            self.source,
        )?;
        let (parts, body) = request.into_parts();
        let response = self
            .http
            .request(method, url)
            .headers(parts.headers)
            .body(body)
            .send()
            .await
            .context("send RustFS admin request")?;
        let status = response.status().as_u16();
        let request_id = ["x-amz-request-id", "x-request-id"]
            .into_iter()
            .find_map(|name| {
                response
                    .headers()
                    .get(name)
                    .and_then(|value| value.to_str().ok())
                    .map(str::trim)
                    .filter(|value| !value.is_empty())
                    .map(str::to_string)
            });
        let body = response
            .bytes()
            .await
            .context("read RustFS admin response")?
            .to_vec();
        Ok(RustfsAdminResponse {
            status,
            request_id,
            body,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct RustfsErasureLayout {
    pub deployment_id: String,
    pub standard_parity: usize,
    pub total_sets: Vec<usize>,
    pub drives_per_set: Vec<usize>,
    pub online_drives: usize,
    pub offline_drives: usize,
    pub unknown_drives: usize,
    pub servers: Vec<RustfsServerLayout>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct RustfsServerLayout {
    pub endpoint: String,
    pub drives: Vec<RustfsDriveLayout>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct RustfsDriveLayout {
    #[serde(skip)]
    pub slot_digest: Option<String>,
    pub uuid: String,
    pub path: String,
    pub state: String,
    pub pool_index: i32,
    pub set_index: i32,
}

#[derive(Debug, Deserialize)]
struct ServerInfoEnvelope {
    info: ServerInfoPayload,
}

#[derive(Debug, Deserialize)]
struct ServerInfoPayload {
    #[serde(rename = "deploymentID")]
    deployment_id: Option<String>,
    backend: Option<ServerInfoBackend>,
    servers: Option<Vec<ServerInfoServer>>,
}

#[derive(Debug, Deserialize)]
struct ServerInfoBackend {
    #[serde(rename = "standardSCParity")]
    standard_sc_parity: Option<usize>,
    #[serde(rename = "totalSets")]
    total_sets: Vec<usize>,
    #[serde(rename = "totalDrivesPerSet")]
    drives_per_set: Vec<usize>,
    #[serde(rename = "onlineDisks")]
    online_drives: usize,
    #[serde(rename = "offlineDisks")]
    offline_drives: usize,
    #[serde(rename = "unknownDisks", default)]
    unknown_drives: usize,
}

#[derive(Debug, Deserialize)]
struct ServerInfoServer {
    endpoint: String,
    #[serde(rename = "drives")]
    drives: Vec<ServerInfoDrive>,
}

#[derive(Debug, Deserialize)]
struct ServerInfoDrive {
    #[serde(default)]
    endpoint: String,
    uuid: String,
    #[serde(default)]
    path: String,
    state: String,
    pool_index: i32,
    set_index: i32,
}

pub(crate) async fn read_erasure_layout(
    endpoint: &str,
    region: &str,
    access_key: &str,
    secret_key: &str,
) -> Result<RustfsErasureLayout> {
    read_erasure_layout_bounded(
        endpoint,
        region,
        access_key,
        secret_key,
        MAX_ADMIN_PROBE_TIMEOUT,
    )
    .await
}

pub(crate) async fn read_erasure_layout_bounded(
    endpoint: &str,
    region: &str,
    access_key: &str,
    secret_key: &str,
    timeout: Duration,
) -> Result<RustfsErasureLayout> {
    ensure!(
        !timeout.is_zero(),
        "RustFS runtime info deadline elapsed before request started"
    );
    let response = RustfsAdminTransport::new(
        endpoint,
        region,
        access_key,
        secret_key,
        None,
        "s3chaos-rustfs-runtime-info",
    )?
    .with_timeout(timeout.min(MAX_ADMIN_PROBE_TIMEOUT))?
    .request(
        Method::GET,
        ADMIN_INFO_PATH,
        &[("view", "DETAIL")],
        Vec::new(),
        None,
    )
    .await?;
    if !(200..300).contains(&response.status) {
        bail!(
            "RustFS runtime info request failed: status={} request_id={request_id}",
            response.status,
            request_id = response.request_id.as_deref().unwrap_or("unknown")
        );
    }
    parse_erasure_layout(&response.body)
}

#[derive(Debug)]
pub(crate) enum ProbeValue<T> {
    Observed(T),
    Unsupported,
    Unmounted,
    Failed(String),
}

#[derive(Debug)]
pub(crate) enum ClusterMrfOutcome {
    AdminV5(SubsystemLivenessObservation),
    PrometheusComplete(SubsystemLivenessObservation),
    PrometheusNeedsPodScrapes(Option<SubsystemLivenessObservation>),
}

#[derive(Debug)]
pub(crate) struct ClusterSubsystemLiveness {
    pub mrf: ClusterMrfOutcome,
    pub root_recovery_pending: ProbeValue<bool>,
    pub replication_startup_resync_pending: ProbeValue<bool>,
}

#[derive(Debug)]
pub(crate) struct PodNodeLocalLiveness {
    pub pod_name: String,
    pub scanner_detail: ProbeValue<(String, Option<bool>)>,
    pub kms_degraded: ProbeValue<bool>,
    pub cutover_write_fence_active: ProbeValue<bool>,
    pub audit_degraded: ProbeValue<bool>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct MrfSummaryCursorProbe {
    #[serde(default)]
    next_cursor: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct BackgroundHealV5Envelope {
    state: String,
    partial: bool,
    coverage: LatchCoverageV5,
    #[serde(default, alias = "root_recovery_pending")]
    root_recovery_pending: Option<bool>,
}

#[derive(Debug, Deserialize)]
struct LatchCoverageV5 {
    expected: String,
    responded: String,
    unknown: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ReplicationMetricsV5Envelope {
    name: String,
    #[serde(default)]
    partial: bool,
    #[serde(default, alias = "startup_resync_coverage")]
    coverage: Option<LatchCoverageV5>,
    #[serde(default, alias = "startup_resync_pending")]
    startup_resync_pending: Option<bool>,
}

#[derive(Debug, Deserialize)]
struct ScannerDetailV5Envelope {
    enabled: bool,
    cycle_recovery: ScannerCycleRecoveryV5,
    #[serde(default, alias = "dirtyJournalInvalidated")]
    dirty_journal_invalidated: Option<bool>,
}

#[derive(Debug, Deserialize)]
struct ScannerCycleRecoveryV5 {
    state: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PoolMaintenanceV5Envelope {
    pending_commit: bool,
}

#[derive(Debug, Deserialize)]
struct KmsV5Envelope {
    state: String,
    #[serde(default)]
    healthy: Option<bool>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct AuditTargetsV5Envelope {
    audit_targets: Vec<AuditTargetRowV5>,
    #[serde(default)]
    module_status: Option<AuditModuleStatusV5>,
}

#[derive(Debug, Deserialize)]
struct AuditTargetRowV5 {
    state: String,
    enabled: bool,
}

#[derive(Debug, Deserialize)]
struct AuditModuleStatusV5 {
    state: String,
}

fn remaining_request_budget(deadline: Instant) -> Result<Duration> {
    let remaining = deadline.saturating_duration_since(Instant::now());
    ensure!(
        !remaining.is_zero(),
        "recovery deadline elapsed before admin probe request"
    );
    Ok(remaining.min(MAX_ADMIN_PROBE_TIMEOUT))
}

fn build_deadline_transport(
    endpoint: &str,
    region: &str,
    credentials: (&str, &str),
    deadline: Instant,
    source: &'static str,
) -> Result<RustfsAdminTransport> {
    let timeout = remaining_request_budget(deadline)?;
    RustfsAdminTransport::new(endpoint, region, credentials.0, credentials.1, None, source)?
        .with_timeout(timeout)
}

fn evaluate_prometheus_mrf(
    metrics_text: &str,
    required_servers: &[String],
    required_pods: &[String],
) -> SubsystemLivenessObservation {
    let by_servers =
        SubsystemLivenessObservation::from_mrf_prometheus_metrics(metrics_text, required_servers);
    if by_servers
        .mrf_observation_error
        .as_deref()
        .is_some_and(|err| err.starts_with("unexpected "))
        && !required_pods.is_empty()
        && required_pods.len() >= required_servers.len()
    {
        let by_pods =
            SubsystemLivenessObservation::from_mrf_prometheus_metrics(metrics_text, required_pods);
        if by_pods.mrf_observation_error.is_none() {
            return by_pods;
        }
    }
    by_servers
}

fn classify_admin_prometheus_outcome(
    observation: SubsystemLivenessObservation,
    required_count: usize,
) -> ClusterMrfOutcome {
    if observation.lacks_multi_node_mrf_coverage(required_count) {
        ClusterMrfOutcome::PrometheusNeedsPodScrapes(Some(observation))
    } else {
        ClusterMrfOutcome::PrometheusComplete(observation)
    }
}

async fn probe_mrf_on_admin(
    endpoint: &str,
    region: &str,
    credentials: (&str, &str),
    required_servers: &[String],
    required_pods: &[String],
    deadline: Instant,
) -> ClusterMrfOutcome {
    let error_obs = |message: String| SubsystemLivenessObservation {
        mrf_checkpoint_readable: None,
        mrf_observation_error: Some(message),
        ..SubsystemLivenessObservation::default()
    };
    let required_count = required_servers.len().max(required_pods.len());

    let first_transport = match build_deadline_transport(
        endpoint,
        region,
        credentials,
        deadline,
        "s3chaos-rustfs-mrf-liveness",
    ) {
        Ok(client) => client,
        Err(error) => return ClusterMrfOutcome::AdminV5(error_obs(format!("{error:#}"))),
    };

    let first = match first_transport
        .request(
            Method::GET,
            ADMIN_MRF_SUMMARY_PATH,
            &[("view", "SUMMARY")],
            Vec::new(),
            None,
        )
        .await
    {
        Ok(response) => response,
        Err(error) => {
            return ClusterMrfOutcome::AdminV5(error_obs(format!(
                "RustFS Admin V5 MRF summary request failed: {error:#}"
            )));
        }
    };

    if (200..300).contains(&first.status) {
        let trimmed = first
            .body
            .iter()
            .position(|byte| !byte.is_ascii_whitespace())
            .map(|idx| &first.body[idx..])
            .unwrap_or(&[]);
        if trimmed.starts_with(b"{") {
            let mut pages = vec![first.body];
            let mut visited_cursors = BTreeSet::new();
            loop {
                let cursor = match serde_json::from_slice::<MrfSummaryCursorProbe>(
                    pages.last().map_or(&[], Vec::as_slice),
                ) {
                    Ok(probe) => probe.next_cursor,
                    Err(_) => None,
                };
                let Some(cursor) = cursor else {
                    break;
                };
                if !visited_cursors.insert(cursor.clone()) || pages.len() >= MAX_MRF_SUMMARY_PAGES {
                    return ClusterMrfOutcome::AdminV5(error_obs(
                        "RustFS Admin V5 MRF summary pagination exceeded page bound or repeated a cursor"
                            .to_string(),
                    ));
                }
                let page_transport = match build_deadline_transport(
                    endpoint,
                    region,
                    credentials,
                    deadline,
                    "s3chaos-rustfs-mrf-liveness",
                ) {
                    Ok(client) => client,
                    Err(error) => {
                        return ClusterMrfOutcome::AdminV5(error_obs(format!("{error:#}")));
                    }
                };
                match page_transport
                    .request(
                        Method::GET,
                        ADMIN_MRF_SUMMARY_PATH,
                        &[("view", "SUMMARY"), ("cursor", cursor.as_str())],
                        Vec::new(),
                        None,
                    )
                    .await
                {
                    Ok(next) if (200..300).contains(&next.status) => pages.push(next.body),
                    Ok(next) => {
                        return ClusterMrfOutcome::AdminV5(error_obs(format!(
                            "RustFS Admin V5 MRF summary continuation failed: status={} request_id={}",
                            next.status,
                            next.request_id.as_deref().unwrap_or("unknown")
                        )));
                    }
                    Err(error) => {
                        return ClusterMrfOutcome::AdminV5(error_obs(format!(
                            "RustFS Admin V5 MRF summary continuation failed: {error:#}"
                        )));
                    }
                }
            }
            let page_slices = pages.iter().map(Vec::as_slice).collect::<Vec<_>>();
            let required = if !required_servers.is_empty() {
                required_servers
            } else {
                required_pods
            };
            return ClusterMrfOutcome::AdminV5(
                SubsystemLivenessObservation::from_v5_mrf_summary_pages(&page_slices, required),
            );
        }
        return match std::str::from_utf8(&first.body) {
            Ok(text) => classify_admin_prometheus_outcome(
                evaluate_prometheus_mrf(text, required_servers, required_pods),
                required_count,
            ),
            Err(error) => ClusterMrfOutcome::PrometheusComplete(error_obs(format!(
                "RustFS MRF metrics body is not valid UTF-8: {error}"
            ))),
        };
    }

    if first.status != 404 {
        return ClusterMrfOutcome::AdminV5(error_obs(format!(
            "RustFS Admin V5 MRF summary failed: status={} request_id={}",
            first.status,
            first.request_id.as_deref().unwrap_or("unknown")
        )));
    }

    let metrics_transport = match build_deadline_transport(
        endpoint,
        region,
        credentials,
        deadline,
        "s3chaos-rustfs-metrics-liveness",
    ) {
        Ok(client) => client,
        Err(error) => {
            return ClusterMrfOutcome::PrometheusComplete(error_obs(format!("{error:#}")));
        }
    };

    match metrics_transport
        .request(Method::GET, PROMETHEUS_METRICS_PATH, &[], Vec::new(), None)
        .await
    {
        Ok(metrics) if (200..300).contains(&metrics.status) => {
            match std::str::from_utf8(&metrics.body) {
                Ok(text) if looks_like_prometheus_text(text) => classify_admin_prometheus_outcome(
                    evaluate_prometheus_mrf(text, required_servers, required_pods),
                    required_count,
                ),
                Ok(_) => ClusterMrfOutcome::PrometheusNeedsPodScrapes(None),
                Err(error) => ClusterMrfOutcome::PrometheusComplete(error_obs(format!(
                    "RustFS Prometheus metrics body is not valid UTF-8: {error}"
                ))),
            }
        }
        Ok(metrics) if metrics.status == 404 => ClusterMrfOutcome::PrometheusNeedsPodScrapes(None),
        Ok(metrics) => ClusterMrfOutcome::PrometheusComplete(error_obs(format!(
            "RustFS Prometheus metrics request failed: status={}",
            metrics.status
        ))),
        Err(error) => ClusterMrfOutcome::PrometheusComplete(error_obs(format!(
            "RustFS Prometheus metrics request failed: {error:#}"
        ))),
    }
}

fn verify_v5_latch_coverage(
    endpoint_label: &str,
    partial: bool,
    coverage: &LatchCoverageV5,
    expected_node_count: usize,
) -> std::result::Result<(), String> {
    let expected = coverage.expected.parse::<usize>().map_err(|_| {
        format!(
            "invalid {endpoint_label} coverage.expected {:?}",
            coverage.expected
        )
    })?;
    let responded = coverage.responded.parse::<usize>().map_err(|_| {
        format!(
            "invalid {endpoint_label} coverage.responded {:?}",
            coverage.responded
        )
    })?;
    let unknown = coverage.unknown.parse::<usize>().map_err(|_| {
        format!(
            "invalid {endpoint_label} coverage.unknown {:?}",
            coverage.unknown
        )
    })?;
    if partial
        || unknown != 0
        || responded != expected
        || (expected_node_count > 0 && expected != expected_node_count)
    {
        return Err(format!(
            "{endpoint_label} cluster coverage incomplete (expected={expected} responded={responded} unknown={unknown} baseline_nodes={expected_node_count} partial={partial})"
        ));
    }
    Ok(())
}

fn interpret_background_heal_v5(body: &[u8], expected_node_count: usize) -> ProbeValue<bool> {
    let parsed: BackgroundHealV5Envelope = match serde_json::from_slice(body) {
        Ok(body) => body,
        Err(error) => {
            return ProbeValue::Failed(format!("decode Admin V5 backgroundHeal: {error}"));
        }
    };
    if let Err(error) = verify_v5_latch_coverage(
        "backgroundHeal",
        parsed.partial,
        &parsed.coverage,
        expected_node_count,
    ) {
        return ProbeValue::Failed(error);
    }
    match parsed.state.as_str() {
        "DISABLED" | "IDLE" | "ACTIVE" => match parsed.root_recovery_pending {
            Some(pending) => ProbeValue::Observed(pending),
            None => ProbeValue::Unsupported,
        },
        "UNINITIALIZED" | "DEGRADED" => {
            if parsed.root_recovery_pending == Some(true) {
                ProbeValue::Observed(true)
            } else {
                ProbeValue::Failed(format!(
                    "Admin V5 backgroundHeal reported unhealthy state {:?}",
                    parsed.state
                ))
            }
        }
        other => ProbeValue::Failed(format!(
            "unexpected Admin V5 backgroundHeal state {other:?}"
        )),
    }
}

async fn probe_background_heal_v5(
    transport: &RustfsAdminTransport,
    expected_node_count: usize,
) -> ProbeValue<bool> {
    match transport
        .request(
            Method::GET,
            ADMIN_BACKGROUND_HEAL_PATH,
            &[],
            Vec::new(),
            None,
        )
        .await
    {
        Ok(resp) if (200..300).contains(&resp.status) => {
            interpret_background_heal_v5(&resp.body, expected_node_count)
        }
        Ok(resp) if matches!(resp.status, 404 | 501) => ProbeValue::Unmounted,
        Ok(resp) if matches!(resp.status, 401 | 403) => ProbeValue::Failed(format!(
            "Admin V5 backgroundHeal probe unauthorized (status={})",
            resp.status
        )),
        Ok(resp) => ProbeValue::Failed(format!(
            "Admin V5 backgroundHeal probe unavailable (status={})",
            resp.status
        )),
        Err(error) => {
            ProbeValue::Failed(format!("Admin V5 backgroundHeal request failed: {error:#}"))
        }
    }
}

fn interpret_replication_metrics_v5(body: &[u8], expected_node_count: usize) -> ProbeValue<bool> {
    let parsed: ReplicationMetricsV5Envelope = match serde_json::from_slice(body) {
        Ok(parsed) => parsed,
        Err(error) => {
            return ProbeValue::Failed(format!("decode Admin V5 replicationMetrics: {error}"));
        }
    };
    if parsed.name != "replicationMetrics" {
        return ProbeValue::Failed(format!(
            "unexpected Admin V5 replicationMetrics resource name {:?}",
            parsed.name
        ));
    }
    match parsed.startup_resync_pending {
        None => ProbeValue::Unsupported,
        Some(true) => ProbeValue::Observed(true),
        Some(false) => {
            if let Some(coverage) = &parsed.coverage {
                match verify_v5_latch_coverage(
                    "replicationMetrics",
                    parsed.partial,
                    coverage,
                    expected_node_count,
                ) {
                    Ok(()) => ProbeValue::Observed(false),
                    Err(error) => ProbeValue::Failed(error),
                }
            } else if expected_node_count <= 1 && !parsed.partial {
                ProbeValue::Observed(false)
            } else {
                ProbeValue::Failed(format!(
                    "Admin V5 replicationMetrics startupResyncPending=false lacks verified coverage across {expected_node_count} required nodes"
                ))
            }
        }
    }
}

async fn probe_replication_metrics_v5(
    transport: &RustfsAdminTransport,
    expected_node_count: usize,
) -> ProbeValue<bool> {
    match transport
        .request(
            Method::GET,
            ADMIN_REPLICATION_METRICS_PATH,
            &[],
            Vec::new(),
            None,
        )
        .await
    {
        Ok(resp) if (200..300).contains(&resp.status) => {
            interpret_replication_metrics_v5(&resp.body, expected_node_count)
        }
        Ok(resp) if matches!(resp.status, 404 | 501) => ProbeValue::Unmounted,
        Ok(resp) if matches!(resp.status, 401 | 403) => ProbeValue::Failed(format!(
            "Admin V5 replicationMetrics probe unauthorized (status={})",
            resp.status
        )),
        Ok(resp) => ProbeValue::Failed(format!(
            "Admin V5 replicationMetrics probe unavailable (status={})",
            resp.status
        )),
        Err(error) => ProbeValue::Failed(format!(
            "Admin V5 replicationMetrics request failed: {error:#}"
        )),
    }
}

async fn probe_scanner_detail_v5(
    transport: &RustfsAdminTransport,
    pod_name: &str,
) -> ProbeValue<(String, Option<bool>)> {
    match transport
        .request(
            Method::GET,
            ADMIN_SCANNER_PATH,
            &[("view", "DETAIL")],
            Vec::new(),
            None,
        )
        .await
    {
        Ok(resp) if (200..300).contains(&resp.status) => {
            match serde_json::from_slice::<ScannerDetailV5Envelope>(&resp.body) {
                Ok(scanner) => {
                    let cycle_state = if !scanner.enabled {
                        "disabled".to_string()
                    } else {
                        scanner.cycle_recovery.state.trim().to_string()
                    };
                    if cycle_state.is_empty() {
                        return ProbeValue::Failed(format!(
                            "Pod {pod_name} scanner detail returned empty cycle_recovery.state"
                        ));
                    }
                    ProbeValue::Observed((cycle_state, scanner.dirty_journal_invalidated))
                }
                Err(error) => ProbeValue::Failed(format!(
                    "Pod {pod_name} decode Admin V5 scanner detail: {error}"
                )),
            }
        }
        Ok(resp) if matches!(resp.status, 404 | 501) => ProbeValue::Unmounted,
        Ok(resp) if matches!(resp.status, 401 | 403) => ProbeValue::Failed(format!(
            "Pod {pod_name} scanner detail probe unauthorized (status={})",
            resp.status
        )),
        Ok(resp) => ProbeValue::Failed(format!(
            "Pod {pod_name} scanner detail probe failed (status={})",
            resp.status
        )),
        Err(error) => ProbeValue::Failed(format!(
            "Pod {pod_name} scanner detail request failed: {error:#}"
        )),
    }
}

async fn probe_pool_maintenance_v5(
    transport: &RustfsAdminTransport,
    pod_name: &str,
) -> ProbeValue<bool> {
    match transport
        .request(
            Method::GET,
            ADMIN_POOL_MAINTENANCE_PATH,
            &[],
            Vec::new(),
            None,
        )
        .await
    {
        Ok(resp) if (200..300).contains(&resp.status) => {
            match serde_json::from_slice::<PoolMaintenanceV5Envelope>(&resp.body) {
                Ok(maintenance) => ProbeValue::Observed(maintenance.pending_commit),
                Err(error) => ProbeValue::Failed(format!(
                    "Pod {pod_name} decode Admin V5 poolMaintenance: {error}"
                )),
            }
        }
        Ok(resp) if matches!(resp.status, 404 | 501) => ProbeValue::Unmounted,
        Ok(resp) if matches!(resp.status, 401 | 403) => ProbeValue::Failed(format!(
            "Pod {pod_name} poolMaintenance probe unauthorized (status={})",
            resp.status
        )),
        Ok(resp) => ProbeValue::Failed(format!(
            "Pod {pod_name} poolMaintenance probe failed (status={})",
            resp.status
        )),
        Err(error) => ProbeValue::Failed(format!(
            "Pod {pod_name} poolMaintenance request failed: {error:#}"
        )),
    }
}

async fn probe_kms_v5(transport: &RustfsAdminTransport, pod_name: &str) -> ProbeValue<bool> {
    match transport
        .request(Method::GET, ADMIN_KMS_PATH, &[], Vec::new(), None)
        .await
    {
        Ok(resp) if (200..300).contains(&resp.status) => {
            match serde_json::from_slice::<KmsV5Envelope>(&resp.body) {
                Ok(kms) => ProbeValue::Observed(
                    kms.state.eq_ignore_ascii_case("ERROR") || kms.healthy == Some(false),
                ),
                Err(error) => {
                    ProbeValue::Failed(format!("Pod {pod_name} decode Admin V5 kms: {error}"))
                }
            }
        }
        Ok(resp) if matches!(resp.status, 404 | 501) => ProbeValue::Unmounted,
        Ok(resp) if matches!(resp.status, 401 | 403) => ProbeValue::Failed(format!(
            "Pod {pod_name} KMS probe unauthorized (status={})",
            resp.status
        )),
        Ok(resp) => ProbeValue::Failed(format!(
            "Pod {pod_name} KMS probe failed (status={})",
            resp.status
        )),
        Err(error) => ProbeValue::Failed(format!("Pod {pod_name} KMS request failed: {error:#}")),
    }
}

async fn probe_audit_targets_v5(
    transport: &RustfsAdminTransport,
    pod_name: &str,
) -> ProbeValue<bool> {
    match transport
        .request(
            Method::GET,
            ADMIN_AUDIT_TARGETS_PATH,
            &[("includeModuleState", "true")],
            Vec::new(),
            None,
        )
        .await
    {
        Ok(resp) if (200..300).contains(&resp.status) => {
            match serde_json::from_slice::<AuditTargetsV5Envelope>(&resp.body) {
                Ok(audit) => {
                    if let Some(module_status) = &audit.module_status
                        && matches!(
                            module_status.state.as_str(),
                            "PERMISSION_DENIED" | "UNAVAILABLE"
                        )
                    {
                        return ProbeValue::Failed(format!(
                            "Pod {pod_name} audit moduleStatus is {}",
                            module_status.state
                        ));
                    }
                    let degraded = audit
                        .audit_targets
                        .iter()
                        .any(|target| target.enabled && target.state.eq_ignore_ascii_case("ERROR"));
                    ProbeValue::Observed(degraded)
                }
                Err(error) => ProbeValue::Failed(format!(
                    "Pod {pod_name} decode Admin V5 auditTargets: {error}"
                )),
            }
        }
        Ok(resp) if matches!(resp.status, 404 | 501) => ProbeValue::Unmounted,
        Ok(resp) if matches!(resp.status, 401 | 403) => ProbeValue::Failed(format!(
            "Pod {pod_name} auditTargets probe unauthorized (status={})",
            resp.status
        )),
        Ok(resp) => ProbeValue::Failed(format!(
            "Pod {pod_name} auditTargets probe failed (status={})",
            resp.status
        )),
        Err(error) => ProbeValue::Failed(format!(
            "Pod {pod_name} auditTargets request failed: {error:#}"
        )),
    }
}

pub(crate) async fn read_cluster_subsystem_liveness(
    endpoint: &str,
    region: &str,
    credentials: (&str, &str),
    required_servers: &[String],
    required_pods: &[String],
    deadline: Instant,
) -> ClusterSubsystemLiveness {
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return ClusterSubsystemLiveness {
            mrf: ClusterMrfOutcome::AdminV5(SubsystemLivenessObservation {
                mrf_checkpoint_readable: None,
                mrf_observation_error: Some(
                    "recovery deadline elapsed before cluster subsystem liveness probe".to_string(),
                ),
                ..SubsystemLivenessObservation::default()
            }),
            root_recovery_pending: ProbeValue::Failed(
                "recovery deadline elapsed before backgroundHeal probe".to_string(),
            ),
            replication_startup_resync_pending: ProbeValue::Failed(
                "recovery deadline elapsed before replicationMetrics probe".to_string(),
            ),
        };
    }

    let transport = match build_deadline_transport(
        endpoint,
        region,
        credentials,
        deadline,
        "s3chaos-rustfs-subsystem-liveness",
    ) {
        Ok(client) => client,
        Err(error) => {
            let msg = format!("construct RustFS subsystem liveness transport: {error:#}");
            return ClusterSubsystemLiveness {
                mrf: ClusterMrfOutcome::AdminV5(SubsystemLivenessObservation {
                    mrf_checkpoint_readable: None,
                    mrf_observation_error: Some(msg.clone()),
                    ..SubsystemLivenessObservation::default()
                }),
                root_recovery_pending: ProbeValue::Failed(msg.clone()),
                replication_startup_resync_pending: ProbeValue::Failed(msg),
            };
        }
    };

    let expected_nodes = required_servers.len().max(required_pods.len());
    match tokio::time::timeout(remaining, async {
        tokio::join!(
            probe_mrf_on_admin(
                endpoint,
                region,
                credentials,
                required_servers,
                required_pods,
                deadline
            ),
            probe_background_heal_v5(&transport, expected_nodes),
            probe_replication_metrics_v5(&transport, expected_nodes),
        )
    })
    .await
    {
        Ok((mrf, root_recovery_pending, replication_startup_resync_pending)) => {
            ClusterSubsystemLiveness {
                mrf,
                root_recovery_pending,
                replication_startup_resync_pending,
            }
        }
        Err(_) => ClusterSubsystemLiveness {
            mrf: ClusterMrfOutcome::AdminV5(SubsystemLivenessObservation {
                mrf_checkpoint_readable: None,
                mrf_observation_error: Some(
                    "cluster subsystem liveness probe timed out at recovery deadline".to_string(),
                ),
                ..SubsystemLivenessObservation::default()
            }),
            root_recovery_pending: ProbeValue::Failed(
                "backgroundHeal probe timed out at recovery deadline".to_string(),
            ),
            replication_startup_resync_pending: ProbeValue::Failed(
                "replicationMetrics probe timed out at recovery deadline".to_string(),
            ),
        },
    }
}

pub(crate) async fn read_pod_node_local_liveness(
    pod_name: &str,
    pod_admin_endpoint: &str,
    region: &str,
    credentials: (&str, &str),
    deadline: Instant,
) -> PodNodeLocalLiveness {
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        let msg = format!("Pod {pod_name} node-local liveness probe deadline elapsed");
        return PodNodeLocalLiveness {
            pod_name: pod_name.to_string(),
            scanner_detail: ProbeValue::Failed(msg.clone()),
            kms_degraded: ProbeValue::Failed(msg.clone()),
            cutover_write_fence_active: ProbeValue::Failed(msg.clone()),
            audit_degraded: ProbeValue::Failed(msg),
        };
    }

    let transport = match build_deadline_transport(
        pod_admin_endpoint,
        region,
        credentials,
        deadline,
        "s3chaos-rustfs-pod-liveness",
    ) {
        Ok(client) => client,
        Err(error) => {
            let msg = format!("Pod {pod_name} build admin transport failed: {error:#}");
            return PodNodeLocalLiveness {
                pod_name: pod_name.to_string(),
                scanner_detail: ProbeValue::Failed(msg.clone()),
                kms_degraded: ProbeValue::Failed(msg.clone()),
                cutover_write_fence_active: ProbeValue::Failed(msg.clone()),
                audit_degraded: ProbeValue::Failed(msg),
            };
        }
    };

    match tokio::time::timeout(remaining, async {
        tokio::join!(
            probe_scanner_detail_v5(&transport, pod_name),
            probe_kms_v5(&transport, pod_name),
            probe_pool_maintenance_v5(&transport, pod_name),
            probe_audit_targets_v5(&transport, pod_name),
        )
    })
    .await
    {
        Ok((scanner_detail, kms_degraded, cutover_write_fence_active, audit_degraded)) => {
            PodNodeLocalLiveness {
                pod_name: pod_name.to_string(),
                scanner_detail,
                kms_degraded,
                cutover_write_fence_active,
                audit_degraded,
            }
        }
        Err(_) => {
            let msg =
                format!("Pod {pod_name} node-local liveness probe timed out at recovery deadline");
            PodNodeLocalLiveness {
                pod_name: pod_name.to_string(),
                scanner_detail: ProbeValue::Failed(msg.clone()),
                kms_degraded: ProbeValue::Failed(msg.clone()),
                cutover_write_fence_active: ProbeValue::Failed(msg.clone()),
                audit_degraded: ProbeValue::Failed(msg),
            }
        }
    }
}

pub(crate) fn aggregate_v5_pod_liveness(
    observation: &mut SubsystemLivenessObservation,
    pod_reports: Vec<PodNodeLocalLiveness>,
    expected_pod_count: usize,
    failed_signals: &mut BTreeSet<&'static str>,
) {
    let mut errors = BTreeSet::new();
    for existing in observation.observation_errors.drain(..) {
        errors.insert(existing);
    }

    if expected_pod_count == 0 || pod_reports.len() != expected_pod_count {
        errors.insert(format!(
            "incomplete per-Pod Admin V5 liveness coverage ({}/{} Pods probed)",
            pod_reports.len(),
            expected_pod_count
        ));
        failed_signals.extend([
            SIGNAL_SCANNER_RECOVERY_STATE,
            SIGNAL_DIRTY_JOURNAL_INVALIDATED,
            SIGNAL_KMS_DEGRADED,
            SIGNAL_CUTOVER_WRITE_FENCE_ACTIVE,
            SIGNAL_AUDIT_DEGRADED,
        ]);
    }

    let mut scanner_states = Vec::new();
    let mut dirty_flags = Vec::new();
    let mut kms_flags = Vec::new();
    let mut fence_flags = Vec::new();
    let mut audit_flags = Vec::new();

    for report in pod_reports {
        let pod = report.pod_name;
        match report.scanner_detail {
            ProbeValue::Observed((state, dirty)) => {
                scanner_states.push((pod.clone(), state));
                if let Some(flag) = dirty {
                    dirty_flags.push(flag);
                }
            }
            ProbeValue::Unsupported => {
                errors.insert(format!(
                    "Pod {pod} required Admin V5 scanner?view=DETAIL cycle_recovery state unsupported"
                ));
                failed_signals.insert(SIGNAL_SCANNER_RECOVERY_STATE);
            }
            ProbeValue::Unmounted => {
                errors.insert(format!(
                    "Pod {pod} required Admin V5 scanner?view=DETAIL endpoint unavailable"
                ));
                failed_signals.insert(SIGNAL_SCANNER_RECOVERY_STATE);
                failed_signals.insert(SIGNAL_DIRTY_JOURNAL_INVALIDATED);
            }
            ProbeValue::Failed(err) => {
                errors.insert(err);
                failed_signals.insert(SIGNAL_SCANNER_RECOVERY_STATE);
                failed_signals.insert(SIGNAL_DIRTY_JOURNAL_INVALIDATED);
            }
        }
        match report.kms_degraded {
            ProbeValue::Observed(flag) => kms_flags.push(flag),
            ProbeValue::Unsupported | ProbeValue::Unmounted => {
                errors.insert(format!(
                    "Pod {pod} required Admin V5 kms endpoint unavailable"
                ));
                failed_signals.insert(SIGNAL_KMS_DEGRADED);
            }
            ProbeValue::Failed(err) => {
                errors.insert(err);
                failed_signals.insert(SIGNAL_KMS_DEGRADED);
            }
        }
        match report.cutover_write_fence_active {
            ProbeValue::Observed(flag) => fence_flags.push(flag),
            ProbeValue::Unsupported | ProbeValue::Unmounted => {
                errors.insert(format!(
                    "Pod {pod} required Admin V5 poolMaintenance endpoint unavailable"
                ));
                failed_signals.insert(SIGNAL_CUTOVER_WRITE_FENCE_ACTIVE);
            }
            ProbeValue::Failed(err) => {
                errors.insert(err);
                failed_signals.insert(SIGNAL_CUTOVER_WRITE_FENCE_ACTIVE);
            }
        }
        match report.audit_degraded {
            ProbeValue::Observed(flag) => audit_flags.push(flag),
            ProbeValue::Unsupported | ProbeValue::Unmounted => {
                errors.insert(format!(
                    "Pod {pod} required Admin V5 auditTargets endpoint unavailable"
                ));
                failed_signals.insert(SIGNAL_AUDIT_DEGRADED);
            }
            ProbeValue::Failed(err) => {
                errors.insert(err);
                failed_signals.insert(SIGNAL_AUDIT_DEGRADED);
            }
        }
    }

    let complete = expected_pod_count > 0;
    if let Some((_, unhealthy)) = scanner_states
        .iter()
        .find(|(_, state)| is_unhealthy_scanner_cycle_recovery_state(state))
    {
        observation.scanner_recovery_state = Some(unhealthy.clone());
    } else if complete && scanner_states.len() == expected_pod_count {
        let all_disabled = scanner_states
            .iter()
            .all(|(_, state)| state.eq_ignore_ascii_case("disabled"));
        observation.scanner_recovery_state =
            Some(if all_disabled { "disabled" } else { "healthy" }.to_string());
    }

    if dirty_flags.iter().any(|flag| *flag) {
        observation.dirty_journal_invalidated = Some(true);
    } else if complete && dirty_flags.len() == expected_pod_count {
        observation.dirty_journal_invalidated = Some(false);
    } else if !dirty_flags.is_empty() {
        errors.insert(format!(
            "incomplete per-Pod Admin V5 dirty_journal_invalidated coverage ({}/{} Pods reported)",
            dirty_flags.len(),
            expected_pod_count
        ));
        failed_signals.insert(SIGNAL_DIRTY_JOURNAL_INVALIDATED);
    }

    if kms_flags.iter().any(|flag| *flag) {
        observation.kms_degraded = Some(true);
    } else if complete && kms_flags.len() == expected_pod_count {
        observation.kms_degraded = Some(false);
    }

    if fence_flags.iter().any(|flag| *flag) {
        observation.cutover_write_fence_active = Some(true);
    } else if complete && fence_flags.len() == expected_pod_count {
        observation.cutover_write_fence_active = Some(false);
    }

    if audit_flags.iter().any(|flag| *flag) {
        observation.audit_degraded = Some(true);
    } else if complete && audit_flags.len() == expected_pod_count {
        observation.audit_degraded = Some(false);
    }

    observation.observation_errors = errors.into_iter().collect();
}

fn sign_request(
    request: &mut Request<Vec<u8>>,
    region: &str,
    access_key: &str,
    secret_key: &str,
    session_token: Option<&str>,
    source: &'static str,
) -> Result<()> {
    let identity = Credentials::new(
        access_key,
        secret_key,
        session_token.map(str::to_string),
        None,
        source,
    )
    .into();
    let params = v4::SigningParams::builder()
        .identity(&identity)
        .region(region)
        .name("s3")
        .time(SystemTime::now())
        .settings(SigningSettings::default())
        .build()
        .context("build RustFS admin signing parameters")?
        .into();
    let headers = request
        .headers()
        .iter()
        .map(|(name, value)| {
            Ok((
                name.as_str(),
                value.to_str().context("RustFS admin header is not ASCII")?,
            ))
        })
        .collect::<Result<Vec<_>>>()?;
    let signable = SignableRequest::new(
        request.method().as_str(),
        request.uri().to_string(),
        headers.into_iter(),
        SignableBody::Bytes(request.body()),
    )
    .context("build signable RustFS admin request")?;
    let (instructions, _) = sign(signable, &params)
        .context("sign RustFS admin request")?
        .into_parts();
    instructions.apply_to_request_http1x(request);
    Ok(())
}

fn parse_erasure_layout(response: &[u8]) -> Result<RustfsErasureLayout> {
    let envelope: ServerInfoEnvelope =
        serde_json::from_slice(response).context("decode RustFS runtime info response")?;
    let deployment_id = envelope
        .info
        .deployment_id
        .filter(|value| !value.trim().is_empty())
        .context("RustFS runtime info is missing deploymentID")?;
    let backend = envelope
        .info
        .backend
        .context("RustFS runtime info is missing erasure backend data")?;
    let standard_parity = backend
        .standard_sc_parity
        .context("RustFS runtime info is missing standardSCParity")?;
    ensure!(
        !backend.total_sets.is_empty()
            && !backend.drives_per_set.is_empty()
            && backend.total_sets.len() == backend.drives_per_set.len(),
        "RustFS runtime info has inconsistent erasure layout arrays"
    );
    let servers = envelope
        .info
        .servers
        .context("RustFS runtime info is missing server drive membership")?
        .into_iter()
        .map(|server| RustfsServerLayout {
            endpoint: server.endpoint,
            drives: server
                .drives
                .into_iter()
                .map(|drive| RustfsDriveLayout {
                    slot_digest: (!drive.endpoint.trim().is_empty())
                        .then(|| hex::encode(Sha256::digest(drive.endpoint.as_bytes()))),
                    uuid: drive.uuid,
                    path: drive.path,
                    state: drive.state,
                    pool_index: drive.pool_index,
                    set_index: drive.set_index,
                })
                .collect(),
        })
        .collect::<Vec<_>>();
    ensure!(!servers.is_empty(), "RustFS runtime info has no servers");
    Ok(RustfsErasureLayout {
        deployment_id,
        standard_parity,
        total_sets: backend.total_sets,
        drives_per_set: backend.drives_per_set,
        online_drives: backend.online_drives,
        offline_drives: backend.offline_drives,
        unknown_drives: backend.unknown_drives,
        servers,
    })
}

#[cfg(test)]
mod tests {
    use super::{RustfsAdminTransport, parse_erasure_layout};

    #[test]
    fn admin_transport_rejects_ambiguous_endpoint_and_redacts_credentials() {
        assert!(
            RustfsAdminTransport::new(
                "https://rustfs.example/base",
                "us-east-1",
                "access",
                "secret",
                None,
                "test",
            )
            .is_err()
        );
        let transport = RustfsAdminTransport::new(
            "https://rustfs.example",
            "us-east-1",
            "visible-access",
            "visible-secret",
            Some("visible-token"),
            "test",
        )
        .expect("transport");
        let debug = format!("{transport:?}");
        assert!(!debug.contains("visible-access"));
        assert!(!debug.contains("visible-secret"));
        assert!(!debug.contains("visible-token"));
    }

    #[test]
    fn parses_runtime_erasure_layout_and_drive_health() {
        let layout = parse_erasure_layout(
            br#"{
                "info": {
                    "deploymentID": "deployment-1",
                    "backend": {
                        "standardSCParity": 4,
                        "totalSets": [1],
                        "totalDrivesPerSet": [8],
                        "onlineDisks": 8,
                        "offlineDisks": 0,
                        "unknownDisks": 0
                    },
                    "servers": [
                        {"endpoint": "http://rustfs-0.rustfs:9000", "drives": [
                            {"uuid": "drive-0", "state": "ok", "pool_index": 0, "set_index": 0}
                        ]},
                        {"endpoint": "http://rustfs-1.rustfs:9000", "drives": [
                            {"uuid": "drive-1", "state": "ok", "pool_index": 0, "set_index": 0}
                        ]}
                    ]
                }
            }"#,
        )
        .expect("layout");

        assert_eq!(layout.deployment_id, "deployment-1");
        assert_eq!(layout.standard_parity, 4);
        assert_eq!(layout.total_sets, vec![1]);
        assert_eq!(layout.drives_per_set, vec![8]);
        assert_eq!(layout.online_drives, 8);
        assert_eq!(layout.offline_drives, 0);
        assert_eq!(layout.unknown_drives, 0);
        assert_eq!(layout.servers.len(), 2);
        assert_eq!(layout.servers[0].drives[0].uuid, "drive-0");
        assert!(parse_erasure_layout(br#"{"info":{"deploymentID":"deployment-1"}}"#).is_err());
    }

    #[test]
    fn v5_replication_metrics_and_background_heal_do_not_fabricate_latch_clearance() {
        use super::{ProbeValue, interpret_background_heal_v5, interpret_replication_metrics_v5};

        // Aggregate replicationMetrics without an explicit startupResyncPending latch
        // is unsupported, never Observed(false).
        assert!(matches!(
            interpret_replication_metrics_v5(
                br#"{"name":"replicationMetrics","sampleTime":"2026-01-03T00:00:00Z","failedCount":"0","pendingBytes":"0"}"#,
                4
            ),
            ProbeValue::Unsupported
        ));

        // Explicit startupResyncPending=true blocks immediately; startupResyncPending=false
        // requires full multi-node coverage across expected_node_count.
        assert!(matches!(
            interpret_replication_metrics_v5(
                br#"{"name":"replicationMetrics","startupResyncPending":true}"#,
                4
            ),
            ProbeValue::Observed(true)
        ));
        assert!(matches!(
            interpret_replication_metrics_v5(
                br#"{"name":"replicationMetrics","startupResyncPending":false}"#,
                4
            ),
            ProbeValue::Failed(_)
        ));
        assert!(matches!(
            interpret_replication_metrics_v5(
                br#"{"name":"replicationMetrics","startupResyncPending":false,"partial":false,"coverage":{"expected":"4","responded":"4","unknown":"0"}}"#,
                4
            ),
            ProbeValue::Observed(false)
        ));

        // Aggregate backgroundHeal IDLE/ACTIVE without rootRecoveryPending is unsupported,
        // while DEGRADED/UNINITIALIZED or incomplete coverage fails closed.
        assert!(matches!(
            interpret_background_heal_v5(
                br#"{"name":"backgroundHeal","state":"IDLE","partial":false,"coverage":{"expected":"4","responded":"4","unknown":"0"}}"#,
                4
            ),
            ProbeValue::Unsupported
        ));
        assert!(matches!(
            interpret_background_heal_v5(
                br#"{"name":"backgroundHeal","state":"DEGRADED","partial":false,"coverage":{"expected":"4","responded":"4","unknown":"0"}}"#,
                4
            ),
            ProbeValue::Failed(_)
        ));
        assert!(matches!(
            interpret_background_heal_v5(
                br#"{"name":"backgroundHeal","state":"IDLE","partial":false,"coverage":{"expected":"4","responded":"4","unknown":"0"},"rootRecoveryPending":false}"#,
                4
            ),
            ProbeValue::Observed(false)
        ));
    }
}
