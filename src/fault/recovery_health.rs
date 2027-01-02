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

//! Post-recovery RustFS health contract.
//!
//! The S3 object-model checker proves that committed data is *readable* after
//! a fault. Reads reconstruct from any read-quorum subset of shards, so a
//! passing checker cannot distinguish a fully healed cluster from one whose
//! returned drive is still `offline`, `unknown`, or `faulty`. This module adds
//! the missing RustFS-side assertion: after the recovery gate, every drive
//! RustFS reported healthy before the fault must report `ok` again, the
//! deployment identity and erasure geometry must be unchanged, and every
//! RustFS Pod must answer its readiness endpoint.
//!
//! The observation is a bounded poll, not continuous monitoring: it proves the
//! cluster reached a healthy state within the recovery timeout.

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

use crate::rustfs::RustfsErasureLayout;

pub const RECOVERY_HEALTH_ARTIFACT: &str = "recovery-health.json";
/// RustFS readiness path probed on every Pod through the API server Pod proxy.
pub const RUSTFS_READINESS_PATH: &str = "/health/ready";
/// Prometheus exposition path probed when Admin V5 MRF summary is unavailable.
pub const RUSTFS_METRICS_PATH: &str = "/metrics";
/// RustFS S3 container port; the same port the tenant port-forward targets.
pub const RUSTFS_CONTAINER_PORT: u16 = 9000;
const HEALTHY_DRIVE_STATE: &str = "ok";

/// The healthy pre-fault RustFS layout. Captured from `/rustfs/admin/v5/cluster?view=DETAIL`
/// before the fault is applied, it defines what "recovered" must look like.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RecoveryHealthBaseline {
    pub observed_at_ms: u64,
    pub deployment_id: String,
    pub standard_parity: usize,
    pub total_sets: Vec<usize>,
    pub drives_per_set: Vec<usize>,
    /// Sorted RustFS server endpoints.
    pub server_endpoints: Vec<String>,
    /// Sorted drive UUIDs across every server; the recovered cluster must
    /// report exactly this set so a silently replaced or dropped drive fails.
    pub drive_uuids: Vec<String>,
}

impl RecoveryHealthBaseline {
    pub(crate) fn from_layout(layout: &RustfsErasureLayout, observed_at_ms: u64) -> Result<Self> {
        ensure!(observed_at_ms > 0, "baseline observation timestamp is zero");
        ensure!(
            !layout.deployment_id.trim().is_empty(),
            "RustFS baseline has no deployment identity"
        );
        let expected_drives = expected_drive_count(&layout.total_sets, &layout.drives_per_set)?;
        let mut server_endpoints = Vec::with_capacity(layout.servers.len());
        let mut drive_uuids = Vec::with_capacity(expected_drives);
        for server in &layout.servers {
            ensure!(
                !server.endpoint.trim().is_empty(),
                "RustFS baseline has a server without an endpoint"
            );
            server_endpoints.push(server.endpoint.clone());
            for drive in &server.drives {
                ensure!(
                    !drive.uuid.trim().is_empty(),
                    "RustFS baseline server {:?} has a drive without a UUID",
                    server.endpoint
                );
                ensure!(
                    drive.state == HEALTHY_DRIVE_STATE,
                    "RustFS baseline drive {:?} on {:?} is not healthy before the fault: {:?}",
                    drive.uuid,
                    server.endpoint,
                    drive.state
                );
                drive_uuids.push(drive.uuid.clone());
            }
        }
        server_endpoints.sort();
        drive_uuids.sort();
        ensure!(
            layout.online_drives == expected_drives
                && layout.offline_drives == 0
                && layout.unknown_drives == 0,
            "RustFS baseline is not fully online before the fault: online={} offline={} unknown={} expected={expected_drives}",
            layout.online_drives,
            layout.offline_drives,
            layout.unknown_drives
        );
        let baseline = Self {
            observed_at_ms,
            deployment_id: layout.deployment_id.clone(),
            standard_parity: layout.standard_parity,
            total_sets: layout.total_sets.clone(),
            drives_per_set: layout.drives_per_set.clone(),
            server_endpoints,
            drive_uuids,
        };
        baseline.validate()?;
        Ok(baseline)
    }

    /// Structural invariants a baseline must satisfy whether it was captured
    /// live or deserialized from an artifact: identities are sorted and
    /// unique so membership comparison is exact, and the drive set is exactly
    /// the drive count the declared erasure geometry implies. A report whose
    /// baseline silently dropped a drive therefore cannot certify recovery
    /// even when its observation agrees with that shrunken baseline.
    pub(crate) fn validate(&self) -> Result<()> {
        ensure!(
            self.observed_at_ms > 0,
            "baseline observation timestamp is zero"
        );
        ensure!(
            !self.deployment_id.trim().is_empty(),
            "RustFS baseline has no deployment identity"
        );
        let expected_drives = expected_drive_count(&self.total_sets, &self.drives_per_set)?;
        ensure!(
            !self.server_endpoints.is_empty(),
            "RustFS baseline lists no servers"
        );
        ensure!(
            self.server_endpoints
                .iter()
                .all(|endpoint| !endpoint.trim().is_empty()),
            "RustFS baseline has a server without an endpoint"
        );
        ensure!(
            self.server_endpoints
                .windows(2)
                .all(|pair| pair[0] < pair[1]),
            "RustFS baseline server endpoints are not sorted and unique"
        );
        ensure!(
            self.drive_uuids.iter().all(|uuid| !uuid.trim().is_empty()),
            "RustFS baseline has a drive without a UUID"
        );
        ensure!(
            self.drive_uuids.windows(2).all(|pair| pair[0] < pair[1]),
            "RustFS baseline drive UUIDs are not sorted and unique"
        );
        ensure!(
            self.drive_uuids.len() == expected_drives,
            "RustFS baseline lists {} drives but the erasure layout declares {expected_drives}",
            self.drive_uuids.len()
        );
        Ok(())
    }
}

fn expected_drive_count(total_sets: &[usize], drives_per_set: &[usize]) -> Result<usize> {
    ensure!(
        !total_sets.is_empty() && total_sets.len() == drives_per_set.len(),
        "RustFS erasure layout arrays are empty or inconsistent"
    );
    total_sets
        .iter()
        .zip(drives_per_set)
        .try_fold(0usize, |sum, (sets, drives)| {
            sets.checked_mul(*drives)
                .and_then(|pool| sum.checked_add(pool))
                .ok_or_else(|| anyhow::anyhow!("RustFS erasure layout drive count overflow"))
        })
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RecoveryDriveState {
    pub server_endpoint: String,
    pub drive_uuid: String,
    pub state: String,
    pub pool_index: i32,
    pub set_index: i32,
}

/// One bounded `/rustfs/admin/v5/cluster?view=DETAIL` read taken after the recovery gate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RecoveryHealthObservation {
    pub started_at_ms: u64,
    pub completed_at_ms: u64,
    pub deployment_id: String,
    pub standard_parity: usize,
    pub total_sets: Vec<usize>,
    pub drives_per_set: Vec<usize>,
    pub online_drives: usize,
    pub offline_drives: usize,
    pub unknown_drives: usize,
    pub drives: Vec<RecoveryDriveState>,
}

impl RecoveryHealthObservation {
    pub(crate) fn from_layout(
        layout: &RustfsErasureLayout,
        started_at_ms: u64,
        completed_at_ms: u64,
    ) -> Self {
        let mut drives = layout
            .servers
            .iter()
            .flat_map(|server| {
                server.drives.iter().map(move |drive| RecoveryDriveState {
                    server_endpoint: server.endpoint.clone(),
                    drive_uuid: drive.uuid.clone(),
                    state: drive.state.clone(),
                    pool_index: drive.pool_index,
                    set_index: drive.set_index,
                })
            })
            .collect::<Vec<_>>();
        drives.sort_by(|left, right| left.drive_uuid.cmp(&right.drive_uuid));
        Self {
            started_at_ms,
            completed_at_ms,
            deployment_id: layout.deployment_id.clone(),
            standard_parity: layout.standard_parity,
            total_sets: layout.total_sets.clone(),
            drives_per_set: layout.drives_per_set.clone(),
            online_drives: layout.online_drives,
            offline_drives: layout.offline_drives,
            unknown_drives: layout.unknown_drives,
            drives,
        }
    }

    /// Every way the observed cluster differs from the healthy baseline. An
    /// empty list means RustFS reports itself fully recovered.
    pub fn violations(&self, baseline: &RecoveryHealthBaseline) -> Vec<String> {
        let mut violations = Vec::new();
        if self.started_at_ms == 0 || self.started_at_ms > self.completed_at_ms {
            violations.push("observation interval is invalid".to_string());
        }
        if self.deployment_id != baseline.deployment_id {
            violations.push(format!(
                "deployment identity changed from {:?} to {:?}",
                baseline.deployment_id, self.deployment_id
            ));
        }
        if self.standard_parity != baseline.standard_parity
            || self.total_sets != baseline.total_sets
            || self.drives_per_set != baseline.drives_per_set
        {
            violations.push(format!(
                "erasure geometry changed: parity {} -> {}, sets {:?} -> {:?}, drives per set {:?} -> {:?}",
                baseline.standard_parity,
                self.standard_parity,
                baseline.total_sets,
                self.total_sets,
                baseline.drives_per_set,
                self.drives_per_set
            ));
        }
        let expected_drives = baseline.drive_uuids.len();
        if self.online_drives != expected_drives
            || self.offline_drives != 0
            || self.unknown_drives != 0
        {
            violations.push(format!(
                "drive counters not fully online: online={} offline={} unknown={} expected={expected_drives}",
                self.online_drives, self.offline_drives, self.unknown_drives
            ));
        }
        if self.drives.len() != expected_drives {
            violations.push(format!(
                "observation lists {} drives but the baseline declares {expected_drives}",
                self.drives.len()
            ));
        }
        let mut observed_uuids = self
            .drives
            .iter()
            .map(|drive| drive.drive_uuid.as_str())
            .collect::<Vec<_>>();
        observed_uuids.sort_unstable();
        observed_uuids.dedup();
        let baseline_uuids = baseline
            .drive_uuids
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>();
        if observed_uuids != baseline_uuids {
            let missing = baseline_uuids
                .iter()
                .filter(|uuid| observed_uuids.binary_search(uuid).is_err())
                .copied()
                .collect::<Vec<_>>();
            let added = observed_uuids
                .iter()
                .filter(|uuid| baseline_uuids.binary_search(uuid).is_err())
                .copied()
                .collect::<Vec<_>>();
            violations.push(format!(
                "drive membership changed: missing={missing:?} unexpected={added:?}"
            ));
        }
        let mut observed_endpoints = self
            .drives
            .iter()
            .map(|drive| drive.server_endpoint.as_str())
            .collect::<Vec<_>>();
        observed_endpoints.sort_unstable();
        observed_endpoints.dedup();
        let baseline_endpoints = baseline
            .server_endpoints
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>();
        if observed_endpoints != baseline_endpoints {
            violations.push(format!(
                "server membership changed from {baseline_endpoints:?} to {observed_endpoints:?}"
            ));
        }
        for drive in &self.drives {
            if drive.state != HEALTHY_DRIVE_STATE {
                violations.push(format!(
                    "drive {:?} on {:?} is {:?}, expected {HEALTHY_DRIVE_STATE:?}",
                    drive.drive_uuid, drive.server_endpoint, drive.state
                ));
            }
        }
        violations
    }
}

/// One readiness probe against a RustFS Pod through the API server Pod proxy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PodReadinessProbe {
    pub pod_name: String,
    pub proxy_path: String,
    pub ready: bool,
    pub observed_at_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// API server proxy path for a Pod's RustFS readiness endpoint. Going through
/// the API server needs no tooling inside the RustFS image and no extra
/// port-forward per Pod.
pub fn readiness_proxy_path(namespace: &str, pod_name: &str) -> String {
    format!(
        "/api/v1/namespaces/{namespace}/pods/{pod_name}:{RUSTFS_CONTAINER_PORT}/proxy{RUSTFS_READINESS_PATH}"
    )
}

pub const SIGNAL_AUDIT_DEGRADED: &str = "auditDegraded";
pub const SIGNAL_CUTOVER_WRITE_FENCE_ACTIVE: &str = "cutoverWriteFenceActive";
pub const SIGNAL_DIRTY_JOURNAL_INVALIDATED: &str = "dirtyJournalInvalidated";
pub const SIGNAL_KMS_DEGRADED: &str = "kmsDegraded";
pub const SIGNAL_REPLICATION_STARTUP_RESYNC_PENDING: &str = "replicationStartupResyncPending";
pub const SIGNAL_ROOT_RECOVERY_PENDING: &str = "rootRecoveryPending";
pub const SIGNAL_SCANNER_RECOVERY_STATE: &str = "scannerRecoveryState";

/// Post-fault background subsystem liveness observation captured alongside
/// `/rustfs/admin/v5/cluster?view=DETAIL` and `/health/ready`.
///
/// `/health/ready == 200` and online drive counters alone cannot detect silent
/// post-fault background-subsystem latches (`rustfs/rustfs#10949` and sibling
/// startup/transition transient-error latches). Signals that an older or
/// uninstrumented server neither exposes as an explicit Admin V5 latch nor
/// exports as a typed Prometheus gauge remain `None` and are listed in
/// `unsupported_signals` rather than being reported clear.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct SubsystemLivenessObservation {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mrf_checkpoint_readable: Option<bool>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mrf_unreadable_nodes: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mrf_missing_nodes: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mrf_observation_error: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub observation_errors: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unsupported_signals: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root_recovery_pending: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scanner_recovery_state: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dirty_journal_invalidated: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replication_startup_resync_pending: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub audit_degraded: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kms_degraded: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cutover_write_fence_active: Option<bool>,
}

pub(crate) fn looks_like_prometheus_text(text: &str) -> bool {
    let trimmed = text.trim_start();
    !trimmed.starts_with('<') && !trimmed.starts_with('{') && !trimmed.starts_with('[')
}

const MRF_CHECKPOINT_METRIC_NAME: &str = "rustfs_heal_mrf_checkpoint_readable";
const ROOT_RECOVERY_PENDING_METRIC_NAME: &str = "rustfs_heal_root_recovery_pending";
const SCANNER_CYCLE_RECOVERY_METRIC_NAME: &str = "rustfs_scanner_cycle_recovery_required";
const DIRTY_JOURNAL_INVALIDATED_METRIC_NAME: &str = "rustfs_scanner_dirty_journal_invalidated";
const REPLICATION_RESYNC_STATUS_METRIC_NAME: &str =
    "rustfs_replication_resync_startup_background_status";
const REPLICATION_RESYNC_PENDING_METRIC_NAME: &str = "rustfs_replication_startup_resync_pending";
const AUDIT_DEGRADED_METRIC_NAME: &str = "rustfs_audit_degraded";
const KMS_DEGRADED_METRIC_NAME: &str = "rustfs_kms_degraded";
const CUTOVER_FENCE_ACTIVE_METRIC_NAME: &str = "rustfs_pool_cutover_write_fence_active";
const MRF_NODE_LABEL_KEYS: [&str; 6] = ["node", "pod", "instance", "server", "host", "endpoint"];

const SUBSYSTEM_PROMETHEUS_METRICS: [&str; 9] = [
    MRF_CHECKPOINT_METRIC_NAME,
    ROOT_RECOVERY_PENDING_METRIC_NAME,
    SCANNER_CYCLE_RECOVERY_METRIC_NAME,
    DIRTY_JOURNAL_INVALIDATED_METRIC_NAME,
    REPLICATION_RESYNC_STATUS_METRIC_NAME,
    REPLICATION_RESYNC_PENDING_METRIC_NAME,
    AUDIT_DEGRADED_METRIC_NAME,
    KMS_DEGRADED_METRIC_NAME,
    CUTOVER_FENCE_ACTIVE_METRIC_NAME,
];

#[derive(Debug, Clone)]
struct ParsedPrometheusSample {
    metric: &'static str,
    display_node: Option<String>,
    series_discriminator: Option<String>,
    node_candidates: Vec<String>,
    value: f64,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct V5MrfSummaryPage {
    expected_nodes: usize,
    page_complete: bool,
    nodes: Vec<V5MrfNodeObservation>,
    #[serde(default)]
    next_cursor: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct V5MrfNodeObservation {
    node_id: String,
    host: String,
    state: String,
    #[serde(default)]
    reply: Option<V5MrfReply>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct V5MrfReply {
    result: String,
    #[serde(default)]
    summary: Option<V5MrfLifecycleSummary>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct V5MrfLifecycleSummary {
    checkpoint_readable: bool,
}

#[derive(Debug, Clone)]
struct ParsedNodeIdentity {
    host: String,
    is_ip: bool,
    has_domain: bool,
    short_host: Option<String>,
    port: Option<u16>,
}

impl ParsedNodeIdentity {
    fn parse(raw: &str) -> Option<Self> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return None;
        }
        let without_scheme = trimmed
            .strip_prefix("http://")
            .or_else(|| trimmed.strip_prefix("https://"))
            .unwrap_or(trimmed);
        let without_trailing_slash = without_scheme.strip_suffix('/').unwrap_or(without_scheme);
        if without_trailing_slash.is_empty() || without_trailing_slash.contains('/') {
            return Some(Self {
                host: without_trailing_slash.to_ascii_lowercase(),
                is_ip: false,
                has_domain: true,
                short_host: None,
                port: None,
            });
        }

        let (host, port) = if let Some(bracketed) = without_trailing_slash.strip_prefix('[') {
            if let Some((addr, rest)) = bracketed.split_once(']') {
                let parsed_port = rest
                    .strip_prefix(':')
                    .filter(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
                    .and_then(|p| p.parse::<u16>().ok());
                if !rest.is_empty() && parsed_port.is_none() {
                    (without_trailing_slash.to_ascii_lowercase(), None)
                } else {
                    (format!("[{}]", addr.to_ascii_lowercase()), parsed_port)
                }
            } else {
                (without_trailing_slash.to_ascii_lowercase(), None)
            }
        } else if without_trailing_slash.matches(':').count() == 1 {
            let (h, p) = without_trailing_slash.split_once(':').unwrap_or_default();
            if !h.is_empty() && !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) {
                if let Ok(port_num) = p.parse::<u16>() {
                    (h.to_ascii_lowercase(), Some(port_num))
                } else {
                    (without_trailing_slash.to_ascii_lowercase(), None)
                }
            } else {
                (without_trailing_slash.to_ascii_lowercase(), None)
            }
        } else {
            (without_trailing_slash.to_ascii_lowercase(), None)
        };

        let is_ip = host.starts_with('[')
            || host.contains(':')
            || (!host.is_empty() && host.bytes().all(|b| b.is_ascii_digit() || b == b'.'));
        let has_domain = !is_ip && host.contains('.');
        let short_host = if is_ip {
            None
        } else if let Some((first, _)) = host.split_once('.') {
            (!first.is_empty()).then(|| first.to_string())
        } else {
            Some(host.clone())
        };

        Some(Self {
            host,
            is_ip,
            has_domain,
            short_host,
            port,
        })
    }

    fn is_qualified_or_ip(&self) -> bool {
        self.is_ip || self.has_domain
    }
}

fn unique_required_short_hosts(required: &[(String, ParsedNodeIdentity)]) -> BTreeSet<String> {
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    for (_, parsed) in required {
        if let Some(short) = &parsed.short_host {
            *counts.entry(short.clone()).or_insert(0) += 1;
        }
    }
    counts
        .into_iter()
        .filter_map(|(short, count)| (count == 1).then_some(short))
        .collect()
}

fn node_identities_match(
    observed: &ParsedNodeIdentity,
    required: &ParsedNodeIdentity,
    unique_short_hosts: &BTreeSet<String>,
) -> bool {
    if let (Some(obs_port), Some(req_port)) = (observed.port, required.port)
        && obs_port != req_port
    {
        return false;
    }
    if observed.is_qualified_or_ip() && required.is_qualified_or_ip() {
        return observed.host == required.host;
    }
    if !observed.is_qualified_or_ip() && !required.is_qualified_or_ip() {
        return observed.host == required.host;
    }
    if observed.is_ip || required.is_ip {
        return false;
    }
    let unqualified = if !observed.is_qualified_or_ip() {
        observed.host.as_str()
    } else {
        required.host.as_str()
    };
    unique_short_hosts.contains(unqualified)
        && observed.short_host.as_deref() == Some(unqualified)
        && required.short_host.as_deref() == Some(unqualified)
}

fn match_candidates_to_required(
    candidates: &[String],
    required_parsed: &[(String, ParsedNodeIdentity)],
    unique_short_hosts: &BTreeSet<String>,
) -> BTreeSet<String> {
    let mut matched = BTreeSet::new();
    for candidate in candidates {
        let Some(obs) = ParsedNodeIdentity::parse(candidate) else {
            continue;
        };
        for (req_raw, req_parsed) in required_parsed {
            if node_identities_match(&obs, req_parsed, unique_short_hosts) {
                matched.insert(req_raw.clone());
            }
        }
    }
    matched
}

fn is_valid_prometheus_label_key(key: &str) -> bool {
    let mut bytes = key.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == b'_' || first == b':')
        && bytes.all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b':')
}

fn parse_prometheus_labels(raw: &str) -> std::result::Result<BTreeMap<String, String>, String> {
    let mut labels = BTreeMap::new();
    let mut cursor = raw.trim();
    while !cursor.is_empty() {
        let Some((key_raw, rest)) = cursor.split_once('=') else {
            return Err("malformed label assignment".to_string());
        };
        let key = key_raw.trim();
        if !is_valid_prometheus_label_key(key) {
            return Err(format!("invalid label key {key:?}"));
        }
        let rest = rest.trim_start();
        let Some(after_open_quote) = rest.strip_prefix('"') else {
            return Err(format!("label {key:?} value must be quoted"));
        };
        let mut value = String::new();
        let mut chars = after_open_quote.char_indices();
        let mut closed_at = None;
        while let Some((idx, ch)) = chars.next() {
            match ch {
                '\\' => {
                    let Some((_, escaped)) = chars.next() else {
                        return Err(format!("unterminated escape in label {key:?}"));
                    };
                    match escaped {
                        '"' => value.push('"'),
                        '\\' => value.push('\\'),
                        'n' => value.push('\n'),
                        other => {
                            value.push('\\');
                            value.push(other);
                        }
                    }
                }
                '"' => {
                    closed_at = Some(idx);
                    break;
                }
                other => value.push(other),
            }
        }
        let Some(close_idx) = closed_at else {
            return Err(format!("unterminated quoted value for label {key:?}"));
        };
        if labels.insert(key.to_string(), value).is_some() {
            return Err(format!("duplicate label key {key:?}"));
        }
        let remainder = after_open_quote[close_idx + 1..].trim_start();
        if remainder.is_empty() {
            break;
        }
        let Some(after_comma) = remainder.strip_prefix(',') else {
            return Err(format!("unexpected trailing tokens after label {key:?}"));
        };
        cursor = after_comma.trim_start();
    }
    Ok(labels)
}

fn parse_subsystem_metric_line(
    line: &str,
) -> std::result::Result<Option<ParsedPrometheusSample>, (&'static str, String)> {
    let mut matched_metric = None;
    for candidate in SUBSYSTEM_PROMETHEUS_METRICS {
        if let Some(rest) = line.strip_prefix(candidate)
            && (rest.starts_with('{') || rest.starts_with(char::is_whitespace))
        {
            matched_metric = Some((candidate, rest));
            break;
        }
    }
    let Some((metric, rest)) = matched_metric else {
        return Ok(None);
    };

    let (labels, after_labels) = if let Some(after_brace) = rest.strip_prefix('{') {
        let mut in_quotes = false;
        let mut escaped = false;
        let mut close_idx = None;
        for (idx, ch) in after_brace.char_indices() {
            if escaped {
                escaped = false;
                continue;
            }
            match ch {
                '\\' if in_quotes => escaped = true,
                '"' => in_quotes = !in_quotes,
                '}' if !in_quotes => {
                    close_idx = Some(idx);
                    break;
                }
                _ => {}
            }
        }
        let Some(close_idx) = close_idx else {
            return Err((metric, format!("unterminated label block on {metric}")));
        };
        let labels = parse_prometheus_labels(&after_brace[..close_idx]).map_err(|e| (metric, e))?;
        let remainder = &after_brace[close_idx + 1..];
        if !remainder.starts_with(char::is_whitespace) {
            return Err((
                metric,
                format!("missing whitespace before value on {metric}"),
            ));
        }
        (labels, remainder)
    } else {
        (BTreeMap::new(), rest)
    };

    let mut tokens = after_labels.split_whitespace();
    let Some(value_token) = tokens.next() else {
        return Err((metric, format!("missing numeric value on {metric}")));
    };
    if let Some(timestamp_token) = tokens.next()
        && (timestamp_token.parse::<i64>().is_err() || tokens.next().is_some())
    {
        return Err((metric, format!("unexpected trailing tokens on {metric}")));
    }
    let value = value_token
        .parse::<f64>()
        .ok()
        .filter(|parsed| parsed.is_finite())
        .ok_or_else(|| {
            (
                metric,
                format!("non-finite or invalid sample value {value_token:?} on {metric}"),
            )
        })?;

    if labels.is_empty() {
        return Ok(Some(ParsedPrometheusSample {
            metric,
            display_node: None,
            series_discriminator: None,
            node_candidates: Vec::new(),
            value,
        }));
    }

    let series_discriminator = if metric == REPLICATION_RESYNC_STATUS_METRIC_NAME {
        labels.get("mode").map(|m| m.trim().to_string())
    } else {
        None
    };

    let mut node_candidates = Vec::new();
    for key in MRF_NODE_LABEL_KEYS {
        if let Some(val) = labels.get(key) {
            let trimmed = val.trim();
            if trimmed.is_empty() {
                return Err((metric, format!("empty {key:?} label value on {metric}")));
            }
            if !node_candidates.iter().any(|existing| existing == trimmed) {
                node_candidates.push(trimmed.to_string());
            }
        }
    }

    if node_candidates.is_empty() && series_discriminator.is_some() && labels.len() == 1 {
        return Ok(Some(ParsedPrometheusSample {
            metric,
            display_node: None,
            series_discriminator,
            node_candidates: Vec::new(),
            value,
        }));
    }

    let display_node = if let Some(primary) = node_candidates.first() {
        primary.clone()
    } else {
        let canonical = labels
            .iter()
            .filter(|(k, _)| {
                !(metric == REPLICATION_RESYNC_STATUS_METRIC_NAME && k.as_str() == "mode")
            })
            .map(|(k, v)| format!("{k}={v:?}"))
            .collect::<Vec<_>>()
            .join(",");
        node_candidates.push(canonical.clone());
        canonical
    };

    Ok(Some(ParsedPrometheusSample {
        metric,
        display_node: Some(display_node),
        series_discriminator,
        node_candidates,
        value,
    }))
}

#[allow(clippy::too_many_arguments)]
fn evaluate_auxiliary_metric_samples(
    metric: &'static str,
    samples: &[ParsedPrometheusSample],
    canonical_required: &[String],
    required_parsed: &[(String, ParsedNodeIdentity)],
    unique_short_hosts: &BTreeSet<String>,
    single_series_only: bool,
    errors: &mut BTreeSet<String>,
) -> Option<Vec<f64>> {
    if samples.is_empty() {
        return None;
    }
    let allow_mode_discriminator = metric == REPLICATION_RESYNC_STATUS_METRIC_NAME;
    if single_series_only && !allow_mode_discriminator && samples.len() > 1 {
        errors.insert(format!(
            "ambiguous single-node {metric} scrape contains {} series",
            samples.len()
        ));
        return None;
    }

    let unlabeled = samples
        .iter()
        .filter(|s| s.display_node.is_none())
        .collect::<Vec<_>>();
    let has_labeled = samples.iter().any(|s| s.display_node.is_some());
    if has_labeled && !unlabeled.is_empty() {
        errors.insert(format!(
            "ambiguous {metric} scrape mixes labeled and unlabeled samples"
        ));
        return None;
    }
    if !unlabeled.is_empty() {
        let mut seen_disc = BTreeSet::new();
        for sample in &unlabeled {
            let disc = sample.series_discriminator.clone().unwrap_or_default();
            if !seen_disc.insert(disc) {
                errors.insert(format!(
                    "ambiguous {metric} scrape contains duplicate unlabeled samples"
                ));
                return None;
            }
        }
        if canonical_required.len() > 1 {
            errors.insert(format!(
                "unlabeled {metric} sample cannot cover {} required nodes",
                canonical_required.len()
            ));
            return None;
        }
        return Some(unlabeled.into_iter().map(|s| s.value).collect());
    }

    let mut by_series: BTreeMap<(String, String), (Vec<String>, Vec<f64>)> = BTreeMap::new();
    for sample in samples {
        let Some(node) = &sample.display_node else {
            continue;
        };
        let disc = sample.series_discriminator.clone().unwrap_or_default();
        let entry = by_series
            .entry((node.clone(), disc))
            .or_insert_with(|| (Vec::new(), Vec::new()));
        for candidate in &sample.node_candidates {
            if !entry.0.iter().any(|existing| existing == candidate) {
                entry.0.push(candidate.clone());
            }
        }
        entry.1.push(sample.value);
    }

    let duplicate_nodes = by_series
        .iter()
        .filter_map(|((node, _), (_, vals))| (vals.len() > 1).then_some(node.clone()))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect::<Vec<_>>();
    if !duplicate_nodes.is_empty() {
        errors.insert(format!(
            "ambiguous {metric} scrape contains duplicate samples for node(s) {duplicate_nodes:?}"
        ));
        return None;
    }

    if canonical_required.is_empty() {
        return Some(by_series.into_values().map(|(_, vals)| vals[0]).collect());
    }

    let mut matched_by_required: BTreeMap<(String, String), Vec<f64>> = BTreeMap::new();
    let mut covered_required = BTreeSet::new();
    for ((display_node, disc), (candidates, vals)) in &by_series {
        let targets = match_candidates_to_required(candidates, required_parsed, unique_short_hosts);
        match targets.len() {
            0 => {
                errors.insert(format!(
                    "unexpected {metric} sample for unknown node {display_node:?}"
                ));
                return None;
            }
            1 => {
                let req = targets.into_iter().next().unwrap_or_default();
                covered_required.insert(req.clone());
                matched_by_required
                    .entry((req, disc.clone()))
                    .or_default()
                    .push(vals[0]);
            }
            _ => {
                errors.insert(format!(
                    "ambiguous {metric} sample {display_node:?} matched multiple required nodes"
                ));
                return None;
            }
        }
    }

    if matched_by_required.values().any(|vals| vals.len() > 1) {
        errors.insert(format!(
            "ambiguous {metric} scrape mapped multiple samples to one required node"
        ));
        return None;
    }

    let missing = canonical_required
        .iter()
        .filter(|req| !covered_required.contains(*req))
        .cloned()
        .collect::<Vec<_>>();
    if !missing.is_empty() {
        errors.insert(format!(
            "{metric} missing required node sample(s): {missing:?}"
        ));
        return None;
    }

    Some(
        matched_by_required
            .into_values()
            .map(|vals| vals[0])
            .collect(),
    )
}

impl SubsystemLivenessObservation {
    pub fn healthy_mrf() -> Self {
        Self {
            mrf_checkpoint_readable: Some(true),
            ..Self::default()
        }
    }

    /// True when MRF Prometheus evaluation failed solely because a node-local
    /// `/metrics` scrape lacked samples for the remaining required Pods (as
    /// opposed to reporting `0` or malformed/ambiguous exposition text).
    pub(crate) fn lacks_multi_node_mrf_coverage(&self, required_count: usize) -> bool {
        required_count > 1
            && self.mrf_unreadable_nodes.is_empty()
            && self
                .observation_errors
                .iter()
                .all(|err| err.starts_with("unlabeled "))
            && ((!self.mrf_missing_nodes.is_empty() && self.mrf_observation_error.is_none())
                || self
                    .mrf_observation_error
                    .as_deref()
                    .is_some_and(|err| err.starts_with("unlabeled ")))
    }

    /// Parse `rustfs_heal_mrf_checkpoint_readable` across all series in a
    /// Prometheus text exposition body. Evaluates every sample in an
    /// order-independent pass and rejects empty, malformed, or ambiguous
    /// multi-series scrapes by returning `None`.
    pub fn parse_mrf_checkpoint_readable_metric(metrics_text: &str) -> Option<bool> {
        let observation = Self::from_mrf_prometheus_metrics(metrics_text, &[]);
        if observation.mrf_observation_error.is_some() {
            return None;
        }
        observation.mrf_checkpoint_readable
    }

    /// Evaluate a Prometheus exposition body against `required_nodes` without
    /// short-circuiting on the first readable sample. Line permutations produce
    /// identical `SubsystemLivenessObservation` values and violation sets.
    pub fn from_mrf_prometheus_metrics(metrics_text: &str, required_nodes: &[String]) -> Self {
        Self::evaluate_mrf_prometheus_metrics(metrics_text, required_nodes, false)
    }

    /// Evaluate per-node Prometheus scrapes where each scrape must describe at
    /// most one series per node for every reported runtime latch gauge and must
    /// include `rustfs_heal_mrf_checkpoint_readable`.
    pub fn from_single_node_mrf_prometheus_scrapes(
        scrapes: &[(String, std::result::Result<String, String>)],
        required_nodes: &[String],
    ) -> Self {
        Self::from_single_node_prometheus_scrapes_inner(scrapes, required_nodes, true)
    }

    /// Evaluate supplementary per-node Prometheus scrapes collected alongside
    /// Admin V5 so typed runtime latch gauges (`rustfs_heal_root_recovery_pending`,
    /// `rustfs_replication_resync_startup_background_status`,
    /// `rustfs_scanner_dirty_journal_invalidated`, etc.) are verified across all
    /// required Pods even when Admin V5 owns `mrf_checkpoint_readable`.
    pub(crate) fn from_single_node_supplementary_prometheus_scrapes(
        scrapes: &[(String, std::result::Result<String, String>)],
        required_nodes: &[String],
    ) -> Self {
        Self::from_single_node_prometheus_scrapes_inner(scrapes, required_nodes, false)
    }

    fn from_single_node_prometheus_scrapes_inner(
        scrapes: &[(String, std::result::Result<String, String>)],
        required_nodes: &[String],
        require_mrf_on_every_pod: bool,
    ) -> Self {
        let canonical_required = required_nodes
            .iter()
            .map(|node| node.trim())
            .filter(|node| !node.is_empty())
            .map(str::to_string)
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect::<Vec<_>>();
        let mut scrape_errors = BTreeSet::new();
        let mut mrf_errors = BTreeSet::new();
        let mut aux_errors = BTreeSet::new();
        let mut unreadable = BTreeSet::new();
        let mut observed_nodes = BTreeSet::new();
        let mut per_node_obs = Vec::new();
        let mut any_mrf_signal = require_mrf_on_every_pod;

        for (target_node, scrape_result) in scrapes {
            let target = target_node.trim();
            if target.is_empty() {
                scrape_errors.insert("empty target node name in per-node MRF scrape".to_string());
                continue;
            }
            if !observed_nodes.insert(target.to_string()) {
                scrape_errors.insert(format!("duplicate per-node MRF scrape for {target:?}"));
                continue;
            }
            match scrape_result {
                Err(error) => {
                    scrape_errors.insert(format!("MRF scrape for {target:?} failed: {error}"));
                }
                Ok(body) => {
                    let single_req = vec![target.to_string()];
                    let single = Self::evaluate_mrf_prometheus_metrics(body, &single_req, true);
                    for err in &single.observation_errors {
                        aux_errors.insert(format!("{target}: {err}"));
                    }
                    if single.mrf_observation_error.is_some()
                        || single.mrf_checkpoint_readable.is_some()
                        || !single.mrf_unreadable_nodes.is_empty()
                    {
                        any_mrf_signal = true;
                    }
                    per_node_obs.push((target.to_string(), single));
                }
            }
        }

        if any_mrf_signal {
            mrf_errors.extend(scrape_errors.iter().cloned());
            for (target, single) in &per_node_obs {
                if let Some(error) = &single.mrf_observation_error {
                    mrf_errors.insert(format!("{target}: {error}"));
                } else if single.mrf_checkpoint_readable == Some(true) {
                    // Node verified readable.
                } else if single.mrf_checkpoint_readable == Some(false)
                    && single.mrf_missing_nodes.is_empty()
                {
                    unreadable.insert(target.clone());
                } else {
                    mrf_errors.insert(format!(
                        "{target}: missing {MRF_CHECKPOINT_METRIC_NAME} sample"
                    ));
                }
            }
        } else {
            aux_errors.extend(scrape_errors.iter().cloned());
        }

        let missing = canonical_required
            .iter()
            .filter(|required| !observed_nodes.contains(*required))
            .cloned()
            .collect::<Vec<_>>();
        if !any_mrf_signal && !missing.is_empty() {
            aux_errors.insert(format!(
                "missing per-Pod Prometheus scrape(s) for required Pod(s): {missing:?}"
            ));
        }

        let scrape_complete =
            !per_node_obs.is_empty() && missing.is_empty() && scrape_errors.is_empty();
        let mut unsupported = BTreeSet::new();
        let aggregate_bool = |signal_name: &'static str,
                              metric_label: &str,
                              extract: fn(&Self) -> Option<bool>,
                              aux_errors: &mut BTreeSet<String>,
                              unsupported: &mut BTreeSet<&'static str>|
         -> Option<bool> {
            let any_pod_failed = per_node_obs.iter().any(|(_, obs)| {
                extract(obs).is_none() && !obs.unsupported_signals.iter().any(|s| s == signal_name)
            });
            let present = per_node_obs
                .iter()
                .filter_map(|(_, obs)| extract(obs))
                .collect::<Vec<_>>();
            if present.is_empty() {
                if scrape_complete && !any_pod_failed {
                    unsupported.insert(signal_name);
                }
                return None;
            }
            if !scrape_complete || any_pod_failed || present.len() != per_node_obs.len() {
                aux_errors.insert(format!(
                    "incomplete per-Pod Prometheus coverage for {metric_label} ({}/{} Pods reported)",
                    present.len(),
                    canonical_required.len().max(per_node_obs.len())
                ));
                return None;
            }
            Some(present.into_iter().any(|flag| flag))
        };

        let root_recovery_pending = aggregate_bool(
            SIGNAL_ROOT_RECOVERY_PENDING,
            ROOT_RECOVERY_PENDING_METRIC_NAME,
            |o| o.root_recovery_pending,
            &mut aux_errors,
            &mut unsupported,
        );
        let dirty_journal_invalidated = aggregate_bool(
            SIGNAL_DIRTY_JOURNAL_INVALIDATED,
            DIRTY_JOURNAL_INVALIDATED_METRIC_NAME,
            |o| o.dirty_journal_invalidated,
            &mut aux_errors,
            &mut unsupported,
        );
        let replication_startup_resync_pending = aggregate_bool(
            SIGNAL_REPLICATION_STARTUP_RESYNC_PENDING,
            REPLICATION_RESYNC_STATUS_METRIC_NAME,
            |o| o.replication_startup_resync_pending,
            &mut aux_errors,
            &mut unsupported,
        );
        let audit_degraded = aggregate_bool(
            SIGNAL_AUDIT_DEGRADED,
            AUDIT_DEGRADED_METRIC_NAME,
            |o| o.audit_degraded,
            &mut aux_errors,
            &mut unsupported,
        );
        let kms_degraded = aggregate_bool(
            SIGNAL_KMS_DEGRADED,
            KMS_DEGRADED_METRIC_NAME,
            |o| o.kms_degraded,
            &mut aux_errors,
            &mut unsupported,
        );
        let cutover_write_fence_active = aggregate_bool(
            SIGNAL_CUTOVER_WRITE_FENCE_ACTIVE,
            CUTOVER_FENCE_ACTIVE_METRIC_NAME,
            |o| o.cutover_write_fence_active,
            &mut aux_errors,
            &mut unsupported,
        );

        let scanner_any_failed = per_node_obs.iter().any(|(_, obs)| {
            obs.scanner_recovery_state.is_none()
                && !obs
                    .unsupported_signals
                    .iter()
                    .any(|s| s == SIGNAL_SCANNER_RECOVERY_STATE)
        });
        let scanner_states = per_node_obs
            .iter()
            .filter_map(|(_, obs)| obs.scanner_recovery_state.clone())
            .collect::<Vec<_>>();
        let scanner_recovery_state = if scanner_states.is_empty() {
            if scrape_complete && !scanner_any_failed {
                unsupported.insert(SIGNAL_SCANNER_RECOVERY_STATE);
            }
            None
        } else if !scrape_complete
            || scanner_any_failed
            || scanner_states.len() != per_node_obs.len()
        {
            aux_errors.insert(format!(
                "incomplete per-Pod Prometheus coverage for {SCANNER_CYCLE_RECOVERY_METRIC_NAME}"
            ));
            None
        } else if let Some(unhealthy) = scanner_states
            .iter()
            .find(|state| is_unhealthy_scanner_cycle_recovery_state(state))
        {
            Some(unhealthy.clone())
        } else {
            Some("healthy".to_string())
        };

        let (
            mrf_checkpoint_readable,
            mrf_unreadable_nodes,
            mrf_missing_nodes,
            mrf_observation_error,
        ) = if any_mrf_signal {
            let mrf_unreadable_nodes = unreadable.into_iter().collect::<Vec<_>>();
            let mrf_observation_error = (!mrf_errors.is_empty())
                .then(|| mrf_errors.into_iter().collect::<Vec<_>>().join("; "));
            let mrf_checkpoint_readable = if mrf_observation_error.is_some()
                || (observed_nodes.is_empty() && canonical_required.is_empty())
            {
                None
            } else {
                Some(mrf_unreadable_nodes.is_empty() && missing.is_empty())
            };
            (
                mrf_checkpoint_readable,
                mrf_unreadable_nodes,
                missing,
                mrf_observation_error,
            )
        } else {
            (None, Vec::new(), Vec::new(), None)
        };

        Self {
            mrf_checkpoint_readable,
            mrf_unreadable_nodes,
            mrf_missing_nodes,
            mrf_observation_error,
            observation_errors: aux_errors.into_iter().collect(),
            unsupported_signals: unsupported.into_iter().map(str::to_string).collect(),
            root_recovery_pending,
            scanner_recovery_state,
            dirty_journal_invalidated,
            replication_startup_resync_pending,
            audit_degraded,
            kms_degraded,
            cutover_write_fence_active,
        }
    }

    /// Merge supplementary per-Pod Prometheus runtime latch observations into an
    /// Admin V5 observation fail-closed, and record any genuinely unexposed
    /// latches in `unsupported_signals` without falsely reporting them clear.
    pub(crate) fn merge_supplementary_prometheus(
        &mut self,
        v5_failed_signals: &BTreeSet<&'static str>,
        prom: Option<Self>,
    ) {
        let mut errors: BTreeSet<String> = self.observation_errors.drain(..).collect();

        if let Some(prom) = prom {
            errors.extend(prom.observation_errors);
            if let Some(err) = prom.mrf_observation_error {
                errors.insert(format!("Prometheus MRF cross-check: {err}"));
            }
            if !prom.mrf_missing_nodes.is_empty() {
                errors.insert(format!(
                    "Prometheus MRF cross-check missing required node(s): {:?}",
                    prom.mrf_missing_nodes
                ));
            }
            if !prom.mrf_unreadable_nodes.is_empty() || prom.mrf_checkpoint_readable == Some(false)
            {
                let mut unreadable: BTreeSet<String> =
                    self.mrf_unreadable_nodes.drain(..).collect();
                unreadable.extend(prom.mrf_unreadable_nodes);
                self.mrf_unreadable_nodes = unreadable.into_iter().collect();
                if self.mrf_checkpoint_readable.is_some() {
                    self.mrf_checkpoint_readable = Some(false);
                }
            }

            let prom_unsupported: BTreeSet<&str> = prom
                .unsupported_signals
                .iter()
                .map(String::as_str)
                .collect();
            let merge_bool = |signal_name: &'static str,
                              v5_val: Option<bool>,
                              prom_val: Option<bool>|
             -> Option<bool> {
                let v5_failed = v5_failed_signals.contains(signal_name);
                let prom_failed = prom_val.is_none() && !prom_unsupported.contains(signal_name);
                match (v5_val, prom_val) {
                    (Some(a), Some(b)) => Some(a || b),
                    (Some(true), None) | (None, Some(true)) => Some(true),
                    (Some(false), None) => (!prom_failed).then_some(false),
                    (None, Some(false)) => (!v5_failed).then_some(false),
                    (None, None) => None,
                }
            };

            self.root_recovery_pending = merge_bool(
                SIGNAL_ROOT_RECOVERY_PENDING,
                self.root_recovery_pending,
                prom.root_recovery_pending,
            );
            self.dirty_journal_invalidated = merge_bool(
                SIGNAL_DIRTY_JOURNAL_INVALIDATED,
                self.dirty_journal_invalidated,
                prom.dirty_journal_invalidated,
            );
            self.replication_startup_resync_pending = merge_bool(
                SIGNAL_REPLICATION_STARTUP_RESYNC_PENDING,
                self.replication_startup_resync_pending,
                prom.replication_startup_resync_pending,
            );
            self.audit_degraded = merge_bool(
                SIGNAL_AUDIT_DEGRADED,
                self.audit_degraded,
                prom.audit_degraded,
            );
            self.kms_degraded =
                merge_bool(SIGNAL_KMS_DEGRADED, self.kms_degraded, prom.kms_degraded);
            self.cutover_write_fence_active = merge_bool(
                SIGNAL_CUTOVER_WRITE_FENCE_ACTIVE,
                self.cutover_write_fence_active,
                prom.cutover_write_fence_active,
            );

            let v5_scanner_failed = v5_failed_signals.contains(SIGNAL_SCANNER_RECOVERY_STATE);
            let prom_scanner_failed = prom.scanner_recovery_state.is_none()
                && !prom_unsupported.contains(SIGNAL_SCANNER_RECOVERY_STATE);
            let v5_scanner = self.scanner_recovery_state.take();
            let prom_scanner = prom.scanner_recovery_state;
            self.scanner_recovery_state = if v5_scanner
                .as_deref()
                .is_some_and(is_unhealthy_scanner_cycle_recovery_state)
            {
                v5_scanner
            } else if prom_scanner
                .as_deref()
                .is_some_and(is_unhealthy_scanner_cycle_recovery_state)
            {
                prom_scanner
            } else if v5_scanner_failed || prom_scanner_failed {
                None
            } else {
                v5_scanner.or(prom_scanner)
            };

            let mut unsupported = BTreeSet::new();
            for (signal_name, is_missing) in [
                (SIGNAL_AUDIT_DEGRADED, self.audit_degraded.is_none()),
                (
                    SIGNAL_CUTOVER_WRITE_FENCE_ACTIVE,
                    self.cutover_write_fence_active.is_none(),
                ),
                (
                    SIGNAL_DIRTY_JOURNAL_INVALIDATED,
                    self.dirty_journal_invalidated.is_none(),
                ),
                (SIGNAL_KMS_DEGRADED, self.kms_degraded.is_none()),
                (
                    SIGNAL_REPLICATION_STARTUP_RESYNC_PENDING,
                    self.replication_startup_resync_pending.is_none(),
                ),
                (
                    SIGNAL_ROOT_RECOVERY_PENDING,
                    self.root_recovery_pending.is_none(),
                ),
                (
                    SIGNAL_SCANNER_RECOVERY_STATE,
                    self.scanner_recovery_state.is_none(),
                ),
            ] {
                if is_missing
                    && !v5_failed_signals.contains(signal_name)
                    && prom_unsupported.contains(signal_name)
                {
                    unsupported.insert(signal_name.to_string());
                }
            }
            self.unsupported_signals = unsupported.into_iter().collect();
        } else {
            let mut unsupported = BTreeSet::new();
            for (signal_name, is_missing) in [
                (SIGNAL_AUDIT_DEGRADED, self.audit_degraded.is_none()),
                (
                    SIGNAL_CUTOVER_WRITE_FENCE_ACTIVE,
                    self.cutover_write_fence_active.is_none(),
                ),
                (
                    SIGNAL_DIRTY_JOURNAL_INVALIDATED,
                    self.dirty_journal_invalidated.is_none(),
                ),
                (SIGNAL_KMS_DEGRADED, self.kms_degraded.is_none()),
                (
                    SIGNAL_REPLICATION_STARTUP_RESYNC_PENDING,
                    self.replication_startup_resync_pending.is_none(),
                ),
                (
                    SIGNAL_ROOT_RECOVERY_PENDING,
                    self.root_recovery_pending.is_none(),
                ),
                (
                    SIGNAL_SCANNER_RECOVERY_STATE,
                    self.scanner_recovery_state.is_none(),
                ),
            ] {
                if is_missing && !v5_failed_signals.contains(signal_name) {
                    unsupported.insert(signal_name.to_string());
                }
            }
            self.unsupported_signals = unsupported.into_iter().collect();
        }

        self.observation_errors = errors.into_iter().collect();
    }

    fn evaluate_mrf_prometheus_metrics(
        metrics_text: &str,
        required_nodes: &[String],
        single_series_only: bool,
    ) -> Self {
        let canonical_required = required_nodes
            .iter()
            .map(|node| node.trim())
            .filter(|node| !node.is_empty())
            .map(str::to_string)
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect::<Vec<_>>();
        let required_parsed = canonical_required
            .iter()
            .filter_map(|req| ParsedNodeIdentity::parse(req).map(|p| (req.clone(), p)))
            .collect::<Vec<_>>();
        let unique_short_hosts = unique_required_short_hosts(&required_parsed);

        let mut mrf_parse_errors = BTreeSet::new();
        let mut aux_errors = BTreeSet::new();
        let mut failed_aux_metrics = BTreeSet::new();
        let mut by_metric: BTreeMap<&'static str, Vec<ParsedPrometheusSample>> = BTreeMap::new();
        for raw_line in metrics_text.lines() {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            match parse_subsystem_metric_line(line) {
                Ok(Some(sample)) => {
                    by_metric.entry(sample.metric).or_default().push(sample);
                }
                Ok(None) => {}
                Err((metric, error)) => {
                    if metric == MRF_CHECKPOINT_METRIC_NAME {
                        mrf_parse_errors.insert(error);
                    } else {
                        failed_aux_metrics.insert(metric);
                        aux_errors.insert(error);
                    }
                }
            }
        }

        let eval_aux = |metric: &'static str,
                        errors: &mut BTreeSet<String>,
                        failed: &mut BTreeSet<&'static str>|
         -> Option<Vec<f64>> {
            let samples = by_metric.get(metric).map_or(&[][..], Vec::as_slice);
            if samples.is_empty() {
                return None;
            }
            let res = evaluate_auxiliary_metric_samples(
                metric,
                samples,
                &canonical_required,
                &required_parsed,
                &unique_short_hosts,
                single_series_only,
                errors,
            );
            if res.is_none() {
                failed.insert(metric);
            }
            res
        };

        let root_recovery_pending = eval_aux(
            ROOT_RECOVERY_PENDING_METRIC_NAME,
            &mut aux_errors,
            &mut failed_aux_metrics,
        )
        .map(|vals| vals.into_iter().any(|v| v >= 1.0));
        let scanner_recovery_state = eval_aux(
            SCANNER_CYCLE_RECOVERY_METRIC_NAME,
            &mut aux_errors,
            &mut failed_aux_metrics,
        )
        .map(|vals| {
            if vals.into_iter().any(|v| v >= 1.0) {
                "recovery-required".to_string()
            } else {
                "healthy".to_string()
            }
        });
        let dirty_journal_invalidated = eval_aux(
            DIRTY_JOURNAL_INVALIDATED_METRIC_NAME,
            &mut aux_errors,
            &mut failed_aux_metrics,
        )
        .map(|vals| vals.into_iter().any(|v| v >= 1.0));
        let repl_status_pending = eval_aux(
            REPLICATION_RESYNC_STATUS_METRIC_NAME,
            &mut aux_errors,
            &mut failed_aux_metrics,
        )
        .map(|vals| vals.into_iter().any(|v| (v - 1.0).abs() > f64::EPSILON));
        let repl_flag_pending = eval_aux(
            REPLICATION_RESYNC_PENDING_METRIC_NAME,
            &mut aux_errors,
            &mut failed_aux_metrics,
        )
        .map(|vals| vals.into_iter().any(|v| v >= 1.0));
        let repl_failed = failed_aux_metrics.contains(REPLICATION_RESYNC_STATUS_METRIC_NAME)
            || failed_aux_metrics.contains(REPLICATION_RESYNC_PENDING_METRIC_NAME);
        let replication_startup_resync_pending = match (repl_status_pending, repl_flag_pending) {
            (Some(a), Some(b)) => Some(a || b),
            (Some(true), None) | (None, Some(true)) => Some(true),
            (Some(false), None) | (None, Some(false)) => (!repl_failed).then_some(false),
            (None, None) => None,
        };
        let audit_degraded = eval_aux(
            AUDIT_DEGRADED_METRIC_NAME,
            &mut aux_errors,
            &mut failed_aux_metrics,
        )
        .map(|vals| vals.into_iter().any(|v| v >= 1.0));
        let kms_degraded = eval_aux(
            KMS_DEGRADED_METRIC_NAME,
            &mut aux_errors,
            &mut failed_aux_metrics,
        )
        .map(|vals| vals.into_iter().any(|v| v >= 1.0));
        let cutover_write_fence_active = eval_aux(
            CUTOVER_FENCE_ACTIVE_METRIC_NAME,
            &mut aux_errors,
            &mut failed_aux_metrics,
        )
        .map(|vals| vals.into_iter().any(|v| v >= 1.0));

        let mut unsupported = BTreeSet::new();
        if audit_degraded.is_none() && !failed_aux_metrics.contains(AUDIT_DEGRADED_METRIC_NAME) {
            unsupported.insert(SIGNAL_AUDIT_DEGRADED.to_string());
        }
        if cutover_write_fence_active.is_none()
            && !failed_aux_metrics.contains(CUTOVER_FENCE_ACTIVE_METRIC_NAME)
        {
            unsupported.insert(SIGNAL_CUTOVER_WRITE_FENCE_ACTIVE.to_string());
        }
        if dirty_journal_invalidated.is_none()
            && !failed_aux_metrics.contains(DIRTY_JOURNAL_INVALIDATED_METRIC_NAME)
        {
            unsupported.insert(SIGNAL_DIRTY_JOURNAL_INVALIDATED.to_string());
        }
        if kms_degraded.is_none() && !failed_aux_metrics.contains(KMS_DEGRADED_METRIC_NAME) {
            unsupported.insert(SIGNAL_KMS_DEGRADED.to_string());
        }
        if replication_startup_resync_pending.is_none() && !repl_failed {
            unsupported.insert(SIGNAL_REPLICATION_STARTUP_RESYNC_PENDING.to_string());
        }
        if root_recovery_pending.is_none()
            && !failed_aux_metrics.contains(ROOT_RECOVERY_PENDING_METRIC_NAME)
        {
            unsupported.insert(SIGNAL_ROOT_RECOVERY_PENDING.to_string());
        }
        if scanner_recovery_state.is_none()
            && !failed_aux_metrics.contains(SCANNER_CYCLE_RECOVERY_METRIC_NAME)
        {
            unsupported.insert(SIGNAL_SCANNER_RECOVERY_STATE.to_string());
        }
        let unsupported_signals = unsupported.into_iter().collect::<Vec<_>>();

        let finish = |mrf_checkpoint_readable: Option<bool>,
                      mrf_unreadable_nodes: Vec<String>,
                      mrf_missing_nodes: Vec<String>,
                      mrf_observation_error: Option<String>,
                      aux_errors: BTreeSet<String>| Self {
            mrf_checkpoint_readable,
            mrf_unreadable_nodes,
            mrf_missing_nodes,
            mrf_observation_error,
            observation_errors: aux_errors.into_iter().collect(),
            unsupported_signals: unsupported_signals.clone(),
            root_recovery_pending,
            scanner_recovery_state: scanner_recovery_state.clone(),
            dirty_journal_invalidated,
            replication_startup_resync_pending,
            audit_degraded,
            kms_degraded,
            cutover_write_fence_active,
        };

        if !mrf_parse_errors.is_empty() {
            return finish(
                None,
                Vec::new(),
                Vec::new(),
                Some(mrf_parse_errors.into_iter().collect::<Vec<_>>().join("; ")),
                aux_errors,
            );
        }

        let samples = by_metric
            .remove(MRF_CHECKPOINT_METRIC_NAME)
            .unwrap_or_default();
        if samples.is_empty() {
            return finish(None, Vec::new(), canonical_required, None, aux_errors);
        }

        if single_series_only && samples.len() > 1 {
            return finish(
                None,
                Vec::new(),
                Vec::new(),
                Some(format!(
                    "ambiguous single-node {MRF_CHECKPOINT_METRIC_NAME} scrape contains {} series",
                    samples.len()
                )),
                aux_errors,
            );
        }

        let unlabeled_values = samples
            .iter()
            .filter(|sample| sample.display_node.is_none())
            .map(|sample| sample.value)
            .collect::<Vec<_>>();
        let has_labeled = samples.iter().any(|sample| sample.display_node.is_some());

        if has_labeled && !unlabeled_values.is_empty() {
            return finish(
                None,
                Vec::new(),
                Vec::new(),
                Some(format!(
                    "ambiguous {MRF_CHECKPOINT_METRIC_NAME} scrape mixes labeled and unlabeled samples"
                )),
                aux_errors,
            );
        }

        if unlabeled_values.len() > 1 {
            return finish(
                None,
                Vec::new(),
                Vec::new(),
                Some(format!(
                    "ambiguous {MRF_CHECKPOINT_METRIC_NAME} scrape contains duplicate unlabeled samples"
                )),
                aux_errors,
            );
        }

        if let [value] = unlabeled_values.as_slice() {
            if canonical_required.len() > 1 {
                return finish(
                    None,
                    Vec::new(),
                    canonical_required,
                    Some(format!(
                        "unlabeled {MRF_CHECKPOINT_METRIC_NAME} sample cannot cover {} required nodes",
                        required_nodes.len()
                    )),
                    aux_errors,
                );
            }
            let readable = *value >= 1.0;
            let mrf_unreadable_nodes = if readable {
                Vec::new()
            } else {
                canonical_required
            };
            return finish(
                Some(readable),
                mrf_unreadable_nodes,
                Vec::new(),
                None,
                aux_errors,
            );
        }

        let mut by_node: BTreeMap<String, (Vec<String>, Vec<f64>)> = BTreeMap::new();
        for sample in samples {
            let Some(display_node) = sample.display_node else {
                continue;
            };
            let entry = by_node
                .entry(display_node)
                .or_insert_with(|| (Vec::new(), Vec::new()));
            for candidate in sample.node_candidates {
                if !entry.0.iter().any(|existing| existing == &candidate) {
                    entry.0.push(candidate);
                }
            }
            entry.1.push(sample.value);
        }

        let duplicate_nodes = by_node
            .iter()
            .filter_map(|(node, (_, values))| (values.len() > 1).then_some(node.clone()))
            .collect::<Vec<_>>();
        if !duplicate_nodes.is_empty() {
            return finish(
                None,
                Vec::new(),
                Vec::new(),
                Some(format!(
                    "ambiguous {MRF_CHECKPOINT_METRIC_NAME} scrape contains duplicate samples for node(s) {duplicate_nodes:?}"
                )),
                aux_errors,
            );
        }

        if canonical_required.is_empty() {
            let mrf_unreadable_nodes = by_node
                .into_iter()
                .filter_map(|(node, (_, values))| (values[0] < 1.0).then_some(node))
                .collect::<Vec<_>>();
            return finish(
                Some(mrf_unreadable_nodes.is_empty()),
                mrf_unreadable_nodes,
                Vec::new(),
                None,
                aux_errors,
            );
        }

        let mut matched_by_required: BTreeMap<String, Vec<(String, f64)>> = BTreeMap::new();
        let mut ambiguous_samples = BTreeSet::new();
        let mut unexpected_nodes = BTreeSet::new();
        let mut unreadable = BTreeSet::new();

        for (display_node, (candidates, values)) in &by_node {
            let value = values[0];
            let matched_targets =
                match_candidates_to_required(candidates, &required_parsed, &unique_short_hosts);
            match matched_targets.len() {
                0 => {
                    unexpected_nodes.insert(display_node.clone());
                    if value < 1.0 {
                        unreadable.insert(display_node.clone());
                    }
                }
                1 => {
                    let required = matched_targets.into_iter().next().unwrap_or_default();
                    matched_by_required
                        .entry(required)
                        .or_default()
                        .push((display_node.clone(), value));
                }
                _ => {
                    ambiguous_samples.insert(display_node.clone());
                }
            }
        }

        let duplicate_required = matched_by_required
            .iter()
            .filter_map(|(required, matches)| (matches.len() > 1).then_some(required.clone()))
            .collect::<Vec<_>>();
        if !ambiguous_samples.is_empty() || !duplicate_required.is_empty() {
            let mut reasons = Vec::new();
            if !ambiguous_samples.is_empty() {
                reasons.push(format!(
                    "sample(s) {:?} matched multiple required nodes",
                    ambiguous_samples.into_iter().collect::<Vec<_>>()
                ));
            }
            if !duplicate_required.is_empty() {
                reasons.push(format!(
                    "multiple samples matched required node(s) {duplicate_required:?}"
                ));
            }
            return finish(
                None,
                Vec::new(),
                Vec::new(),
                Some(format!(
                    "ambiguous {MRF_CHECKPOINT_METRIC_NAME} node mapping: {}",
                    reasons.join("; ")
                )),
                aux_errors,
            );
        }

        let mut missing = Vec::new();
        for required in &canonical_required {
            match matched_by_required
                .get(required)
                .and_then(|list| list.first())
            {
                Some((_, value)) => {
                    if *value < 1.0 {
                        unreadable.insert(required.clone());
                    }
                }
                None => missing.push(required.clone()),
            }
        }

        let mrf_unreadable_nodes = unreadable.into_iter().collect::<Vec<_>>();
        let mrf_observation_error = (!unexpected_nodes.is_empty()).then(|| {
            format!(
                "unexpected {MRF_CHECKPOINT_METRIC_NAME} sample(s) for unknown node(s) {:?}",
                unexpected_nodes.into_iter().collect::<Vec<_>>()
            )
        });
        let mrf_checkpoint_readable = if mrf_observation_error.is_some() {
            None
        } else {
            Some(mrf_unreadable_nodes.is_empty() && missing.is_empty())
        };

        finish(
            mrf_checkpoint_readable,
            mrf_unreadable_nodes,
            missing,
            mrf_observation_error,
            aux_errors,
        )
    }

    /// Evaluate Admin V5 `GET /rustfs/admin/v5/healResponsibilities?view=SUMMARY`
    /// JSON page(s) against `required_nodes` in an order-independent pass.
    pub fn from_v5_mrf_summary_pages(pages: &[&[u8]], required_nodes: &[String]) -> Self {
        let canonical_required = required_nodes
            .iter()
            .map(|node| node.trim())
            .filter(|node| !node.is_empty())
            .map(str::to_string)
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect::<Vec<_>>();

        if pages.is_empty() {
            return Self {
                mrf_checkpoint_readable: None,
                mrf_missing_nodes: canonical_required,
                mrf_observation_error: Some("no Admin V5 MRF summary pages observed".to_string()),
                ..Self::default()
            };
        }

        #[derive(Debug, Clone)]
        enum V5NodeMrfVerdict {
            Readable,
            Unreadable,
            ObservationFailed(String),
        }

        let mut expected_total = None;
        let mut seen_node_ids = BTreeSet::new();
        let mut by_host: BTreeMap<String, V5NodeMrfVerdict> = BTreeMap::new();
        let mut duplicate_hosts = BTreeSet::new();
        let mut unexplained_incomplete_pages = Vec::new();

        for (index, raw_page) in pages.iter().enumerate() {
            let page: V5MrfSummaryPage = match serde_json::from_slice(raw_page) {
                Ok(parsed) => parsed,
                Err(error) => {
                    return Self {
                        mrf_checkpoint_readable: None,
                        mrf_observation_error: Some(format!(
                            "decode Admin V5 MRF summary page {}: {error}",
                            index + 1
                        )),
                        ..Self::default()
                    };
                }
            };
            if let Some(prev_expected) = expected_total {
                if prev_expected != page.expected_nodes {
                    return Self {
                        mrf_checkpoint_readable: None,
                        mrf_observation_error: Some(format!(
                            "Admin V5 MRF summary expectedNodes changed across pages ({prev_expected} -> {})",
                            page.expected_nodes
                        )),
                        ..Self::default()
                    };
                }
            } else {
                expected_total = Some(page.expected_nodes);
            }
            if index + 1 == pages.len() && page.next_cursor.is_some() {
                return Self {
                    mrf_checkpoint_readable: None,
                    mrf_observation_error: Some(
                        "Admin V5 MRF summary remained truncated with unconsumed nextCursor"
                            .to_string(),
                    ),
                    ..Self::default()
                };
            }
            let mut page_has_non_ok_node = false;
            for node in page.nodes {
                let host = node.host.trim().to_string();
                let node_id = node.node_id.trim().to_string();
                if host.is_empty() || node_id.is_empty() {
                    return Self {
                        mrf_checkpoint_readable: None,
                        mrf_observation_error: Some(
                            "Admin V5 MRF summary contained a node with empty host or nodeId"
                                .to_string(),
                        ),
                        ..Self::default()
                    };
                }
                if !seen_node_ids.insert(node_id.clone()) {
                    duplicate_hosts.insert(host);
                    continue;
                }
                if node.state != "ok" {
                    page_has_non_ok_node = true;
                }
                let verdict = match &node.reply {
                    Some(reply) if reply.result == "summary" => match &reply.summary {
                        Some(summary) if node.state == "ok" && summary.checkpoint_readable => {
                            V5NodeMrfVerdict::Readable
                        }
                        Some(summary) if !summary.checkpoint_readable => {
                            V5NodeMrfVerdict::Unreadable
                        }
                        _ => V5NodeMrfVerdict::ObservationFailed(format!("state={:?}", node.state)),
                    },
                    _ => V5NodeMrfVerdict::ObservationFailed(format!("state={:?}", node.state)),
                };
                if by_host.insert(host.clone(), verdict).is_some() {
                    duplicate_hosts.insert(host);
                }
            }
            // Upstream RustFS sets `pageComplete = nodes.iter().all(|n| n.state == "ok")`
            // and sets `node.state = "error"` whenever `summary.checkpointReadable == false`.
            // Flag `pageComplete=false` as a page-level protocol error only when no node entry
            // on the page accounts for the non-ok state.
            if !page.page_complete && !page_has_non_ok_node {
                unexplained_incomplete_pages.push(index + 1);
            }
        }

        if !unexplained_incomplete_pages.is_empty() {
            return Self {
                mrf_checkpoint_readable: None,
                mrf_observation_error: Some(format!(
                    "Admin V5 MRF summary page(s) {unexplained_incomplete_pages:?} reported pageComplete=false without non-ok node entries"
                )),
                ..Self::default()
            };
        }

        if !duplicate_hosts.is_empty() {
            return Self {
                mrf_checkpoint_readable: None,
                mrf_observation_error: Some(format!(
                    "Admin V5 MRF summary contained duplicate node entries for {:?}",
                    duplicate_hosts.into_iter().collect::<Vec<_>>()
                )),
                ..Self::default()
            };
        }

        let expected_nodes = expected_total.unwrap_or(0);
        if expected_nodes == 0 || by_host.len() != expected_nodes {
            return Self {
                mrf_checkpoint_readable: None,
                mrf_observation_error: Some(format!(
                    "Admin V5 MRF summary observed {} nodes, expected {expected_nodes}",
                    by_host.len()
                )),
                ..Self::default()
            };
        }

        if canonical_required.is_empty() {
            let mut failed_nodes = Vec::new();
            let mut mrf_unreadable_nodes = Vec::new();
            for (host, verdict) in by_host {
                match verdict {
                    V5NodeMrfVerdict::Readable => {}
                    V5NodeMrfVerdict::Unreadable => mrf_unreadable_nodes.push(host),
                    V5NodeMrfVerdict::ObservationFailed(reason) => {
                        failed_nodes.push(format!("{host} ({reason})"));
                    }
                }
            }
            let mrf_observation_error = (!failed_nodes.is_empty()).then(|| {
                format!(
                    "Admin V5 MRF summary could not observe node(s): {}",
                    failed_nodes.join(", ")
                )
            });
            let mrf_checkpoint_readable = mrf_observation_error
                .is_none()
                .then_some(mrf_unreadable_nodes.is_empty());
            return Self {
                mrf_checkpoint_readable,
                mrf_unreadable_nodes,
                mrf_observation_error,
                ..Self::default()
            };
        }

        let required_parsed = canonical_required
            .iter()
            .filter_map(|req| ParsedNodeIdentity::parse(req).map(|p| (req.clone(), p)))
            .collect::<Vec<_>>();
        let unique_short_hosts = unique_required_short_hosts(&required_parsed);
        let mut matched_by_required: BTreeMap<String, Vec<V5NodeMrfVerdict>> = BTreeMap::new();
        let mut unexpected_hosts = BTreeSet::new();
        let mut ambiguous_hosts = BTreeSet::new();
        let mut unreadable = BTreeSet::new();
        let mut failed_observations = Vec::new();

        for (host, verdict) in &by_host {
            let candidates = std::slice::from_ref(host);
            let targets =
                match_candidates_to_required(candidates, &required_parsed, &unique_short_hosts);
            match targets.len() {
                0 => {
                    unexpected_hosts.insert(host.clone());
                    if matches!(verdict, V5NodeMrfVerdict::Unreadable) {
                        unreadable.insert(host.clone());
                    }
                }
                1 => {
                    let required = targets.into_iter().next().unwrap_or_default();
                    matched_by_required
                        .entry(required)
                        .or_default()
                        .push(verdict.clone());
                }
                _ => {
                    ambiguous_hosts.insert(host.clone());
                }
            }
        }

        let duplicate_required = matched_by_required
            .iter()
            .filter_map(|(required, list)| (list.len() > 1).then_some(required.clone()))
            .collect::<Vec<_>>();
        if !ambiguous_hosts.is_empty() || !duplicate_required.is_empty() {
            return Self {
                mrf_checkpoint_readable: None,
                mrf_observation_error: Some(format!(
                    "ambiguous Admin V5 MRF summary node mapping: ambiguous_hosts={:?} duplicate_required={duplicate_required:?}",
                    ambiguous_hosts.into_iter().collect::<Vec<_>>()
                )),
                ..Self::default()
            };
        }

        let mut missing = Vec::new();
        for required in &canonical_required {
            match matched_by_required
                .get(required)
                .and_then(|list| list.first())
            {
                Some(V5NodeMrfVerdict::Readable) => {}
                Some(V5NodeMrfVerdict::Unreadable) => {
                    unreadable.insert(required.clone());
                }
                Some(V5NodeMrfVerdict::ObservationFailed(reason)) => {
                    failed_observations.push(format!("{required} ({reason})"));
                }
                None => missing.push(required.clone()),
            }
        }

        let mrf_unreadable_nodes = unreadable.into_iter().collect::<Vec<_>>();
        let mut error_reasons = Vec::new();
        if !unexpected_hosts.is_empty() {
            error_reasons.push(format!(
                "Admin V5 MRF summary reported unexpected host(s) {:?}",
                unexpected_hosts.into_iter().collect::<Vec<_>>()
            ));
        }
        if !failed_observations.is_empty() {
            error_reasons.push(format!(
                "Admin V5 MRF summary could not observe node(s): {}",
                failed_observations.join(", ")
            ));
        }
        let mrf_observation_error = (!error_reasons.is_empty()).then(|| error_reasons.join("; "));
        let mrf_checkpoint_readable = if mrf_observation_error.is_some() {
            None
        } else {
            Some(mrf_unreadable_nodes.is_empty() && missing.is_empty())
        };

        Self {
            mrf_checkpoint_readable,
            mrf_unreadable_nodes,
            mrf_missing_nodes: missing,
            mrf_observation_error,
            ..Self::default()
        }
    }

    pub fn violations(&self) -> Vec<String> {
        let mut violations = Vec::new();
        for error in &self.observation_errors {
            violations.push(format!("subsystem liveness probe failed: {error}"));
        }
        let mut mrf_flagged = false;
        if let Some(error) = &self.mrf_observation_error {
            violations.push(format!(
                "MRF checkpoint liveness observation invalid: {error}"
            ));
            mrf_flagged = true;
        }
        if !self.mrf_missing_nodes.is_empty() {
            violations.push(format!(
                "MRF checkpoint liveness missing required node sample(s): {:?}",
                self.mrf_missing_nodes
            ));
            mrf_flagged = true;
        }
        if !self.mrf_unreadable_nodes.is_empty() {
            violations.push(format!(
                "MRF checkpoint remains unreadable on node(s) {:?} ({MRF_CHECKPOINT_METRIC_NAME}=0)",
                self.mrf_unreadable_nodes
            ));
            mrf_flagged = true;
        }
        match self.mrf_checkpoint_readable {
            Some(true) => {}
            Some(false) if !mrf_flagged => {
                violations.push(format!(
                    "MRF checkpoint remains unreadable ({MRF_CHECKPOINT_METRIC_NAME}=0)"
                ));
            }
            Some(false) => {}
            None if !mrf_flagged => {
                violations.push(format!(
                    "MRF checkpoint liveness sample missing ({MRF_CHECKPOINT_METRIC_NAME} not observed)"
                ));
            }
            None => {}
        }
        if self.root_recovery_pending == Some(true) {
            violations.push("durable root heal startup recovery remains deferred".to_string());
        }
        if let Some(state) = &self.scanner_recovery_state
            && is_unhealthy_scanner_cycle_recovery_state(state)
        {
            violations.push(format!("scanner cycle recovery remains stuck in {state:?}"));
        }
        if self.dirty_journal_invalidated == Some(true) {
            violations.push("scanner durable dirty usage journal remains invalidated".to_string());
        }
        if self.replication_startup_resync_pending == Some(true) {
            violations.push(
                "replication startup resync or force-delete recovery remains incomplete"
                    .to_string(),
            );
        }
        if self.audit_degraded == Some(true) {
            violations
                .push("audit runtime remains degraded after transient startup fault".to_string());
        }
        if self.kms_degraded == Some(true) {
            violations.push(
                "persisted KMS runtime remains degraded after transient startup fault".to_string(),
            );
        }
        if self.cutover_write_fence_active == Some(true) {
            violations.push(
                "pool cutover write fence remains active outside an in-flight cutover".to_string(),
            );
        }
        violations
    }
}

pub(crate) fn is_unhealthy_scanner_cycle_recovery_state(state: &str) -> bool {
    matches!(
        state.trim().to_ascii_lowercase().as_str(),
        "unavailable"
            | "blocked"
            | "backoff"
            | "rebuilding"
            | "recovery-required"
            | "recovery_required"
            | "cleanup-pending"
            | "cleanup_pending"
            | "usage_floor_load_failed"
            | "usage_floor_recovery_pending"
            | "cache_cycle_ahead"
            | "error"
    )
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RecoveryHealthReport {
    pub scenario: String,
    pub run_id: String,
    pub baseline: RecoveryHealthBaseline,
    pub started_at_ms: u64,
    pub completed_at_ms: u64,
    pub timeout_seconds: u64,
    pub attempts: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_healthy_at_ms: Option<u64>,
    /// The last admin observation taken; the healthy one on success.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observation: Option<RecoveryHealthObservation>,
    /// Post-fault background subsystem liveness snapshot. Kept as `Option` only
    /// so pre-gate `recovery-health.json` files remain deserializable by
    /// historical readers (ack-calibration baseline checks and failed-run
    /// partial-artifact inspection); current recovery and `require_success()`
    /// validation intentionally require `Some(...)` with zero violations.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subsystem_liveness: Option<SubsystemLivenessObservation>,
    /// The last readiness probe round taken; all ready on success.
    #[serde(default)]
    pub readiness: Vec<PodReadinessProbe>,
    /// Sorted violations from the final attempt; empty on success.
    #[serde(default)]
    pub violations: Vec<String>,
    pub passed: bool,
}

impl RecoveryHealthReport {
    pub fn require_success(&self) -> Result<()> {
        // A deserialized baseline is re-validated here: the observation is
        // only compared against it, so an inconsistent baseline could
        // otherwise certify a cluster that agrees with a shrunken layout.
        self.baseline
            .validate()
            .context("recovery-health.json baseline is not a valid healthy layout")?;
        ensure!(
            self.passed && self.success_predicate(),
            "RustFS did not report a fully recovered cluster within {}s after {} attempt(s): {}",
            self.timeout_seconds,
            self.attempts,
            if !self.violations.is_empty() {
                self.violations.join("; ")
            } else if let Some(liveness) = &self.subsystem_liveness
                && !liveness.violations().is_empty()
            {
                liveness.violations().join("; ")
            } else if self.subsystem_liveness.is_none() {
                "subsystem liveness observation missing".to_string()
            } else {
                "no observation completed".to_string()
            }
        );
        Ok(())
    }

    fn success_predicate(&self) -> bool {
        self.attempts > 0
            && self.started_at_ms > 0
            && self.started_at_ms <= self.completed_at_ms
            && self.violations.is_empty()
            && self
                .first_healthy_at_ms
                .is_some_and(|at| at >= self.started_at_ms && at <= self.completed_at_ms)
            && self
                .observation
                .as_ref()
                .is_some_and(|observation| observation.violations(&self.baseline).is_empty())
            && self
                .subsystem_liveness
                .as_ref()
                .is_some_and(|liveness| liveness.violations().is_empty())
            && !self.readiness.is_empty()
            && self.readiness.iter().all(|probe| probe.ready)
    }

    /// The report must be taken after fault removal began and complete before
    /// recovery is declared finished, so it cannot describe a pre-fault cluster.
    pub fn require_within_recovery_window(
        &self,
        recovery_started_at_ms: u64,
        recovery_ended_at_ms: u64,
    ) -> Result<()> {
        ensure!(
            recovery_started_at_ms <= self.started_at_ms
                && self.completed_at_ms <= recovery_ended_at_ms,
            "recovery-health.json observation window [{}, {}] is outside the recovery window [{recovery_started_at_ms}, {recovery_ended_at_ms}]",
            self.started_at_ms,
            self.completed_at_ms
        );
        ensure!(
            self.baseline.observed_at_ms < recovery_started_at_ms,
            "recovery-health.json baseline was not captured before recovery started"
        );
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::{
        PodReadinessProbe, RecoveryHealthBaseline, RecoveryHealthObservation, RecoveryHealthReport,
        SubsystemLivenessObservation, readiness_proxy_path,
    };
    use crate::rustfs::{RustfsDriveLayout, RustfsErasureLayout, RustfsServerLayout};

    fn healthy_layout() -> RustfsErasureLayout {
        RustfsErasureLayout {
            deployment_id: "deployment-1".to_string(),
            standard_parity: 2,
            total_sets: vec![1],
            drives_per_set: vec![4],
            online_drives: 4,
            offline_drives: 0,
            unknown_drives: 0,
            servers: (0..4)
                .map(|index| RustfsServerLayout {
                    endpoint: format!("http://rustfs-{index}.rustfs:9000"),
                    drives: vec![RustfsDriveLayout {
                        slot_digest: None,
                        path: "/data/rustfs0".to_string(),
                        uuid: format!("drive-{index}"),
                        state: "ok".to_string(),
                        pool_index: 0,
                        set_index: 0,
                    }],
                })
                .collect(),
        }
    }

    fn build_report(
        baseline: RecoveryHealthBaseline,
        layout: &RustfsErasureLayout,
    ) -> RecoveryHealthReport {
        let observation = RecoveryHealthObservation::from_layout(layout, 100, 101);
        let violations = observation.violations(&baseline);
        let passed = violations.is_empty();
        RecoveryHealthReport {
            scenario: "io-eio".to_string(),
            run_id: "run-1".to_string(),
            baseline,
            started_at_ms: 100,
            completed_at_ms: 102,
            timeout_seconds: 300,
            attempts: 1,
            first_healthy_at_ms: passed.then_some(101),
            observation: Some(observation),
            subsystem_liveness: Some(SubsystemLivenessObservation::healthy_mrf()),
            readiness: vec![PodReadinessProbe {
                pod_name: "rustfs-0".to_string(),
                proxy_path: readiness_proxy_path("ns", "rustfs-0"),
                ready: true,
                observed_at_ms: 101,
                detail: None,
            }],
            violations,
            passed,
        }
    }

    #[test]
    fn baseline_requires_a_fully_healthy_pre_fault_layout() {
        let baseline = RecoveryHealthBaseline::from_layout(&healthy_layout(), 1).expect("baseline");
        assert_eq!(baseline.drive_uuids.len(), 4);
        assert_eq!(baseline.server_endpoints.len(), 4);

        let mut degraded = healthy_layout();
        degraded.servers[1].drives[0].state = "offline".to_string();
        assert!(RecoveryHealthBaseline::from_layout(&degraded, 1).is_err());

        let mut short = healthy_layout();
        short.servers.pop();
        assert!(RecoveryHealthBaseline::from_layout(&short, 1).is_err());

        let mut counters = healthy_layout();
        counters.unknown_drives = 1;
        assert!(RecoveryHealthBaseline::from_layout(&counters, 1).is_err());
    }

    #[test]
    fn recovered_layout_identical_to_baseline_passes() {
        let baseline = RecoveryHealthBaseline::from_layout(&healthy_layout(), 1).expect("baseline");
        let report = build_report(baseline, &healthy_layout());
        report.require_success().expect("healthy recovery");
        report
            .require_within_recovery_window(50, 200)
            .expect("inside window");
        assert!(report.require_within_recovery_window(101, 200).is_err());
        assert!(report.require_within_recovery_window(50, 101).is_err());
    }

    #[test]
    fn unknown_faulty_or_missing_drives_fail_recovery() {
        let baseline = RecoveryHealthBaseline::from_layout(&healthy_layout(), 1).expect("baseline");

        let mut unknown = healthy_layout();
        unknown.servers[2].drives[0].state = "unknown".to_string();
        unknown.online_drives = 3;
        unknown.unknown_drives = 1;
        let report = build_report(baseline.clone(), &unknown);
        let error = report.require_success().expect_err("unknown drive");
        assert!(error.to_string().contains("\"drive-2\""));
        assert!(error.to_string().contains("online=3"));

        // Counters can lie (rustfs/rustfs#5869 family): a per-drive state that
        // is not "ok" fails even when the aggregate counters look green.
        let mut faulty_counters_green = healthy_layout();
        faulty_counters_green.servers[0].drives[0].state = "faulty".to_string();
        assert!(
            build_report(baseline.clone(), &faulty_counters_green)
                .require_success()
                .is_err()
        );

        let mut replaced = healthy_layout();
        replaced.servers[3].drives[0].uuid = "drive-new".to_string();
        let error = build_report(baseline.clone(), &replaced)
            .require_success()
            .expect_err("replaced drive");
        assert!(error.to_string().contains("drive membership changed"));

        let mut redeployed = healthy_layout();
        redeployed.deployment_id = "deployment-2".to_string();
        assert!(
            build_report(baseline.clone(), &redeployed)
                .require_success()
                .is_err()
        );

        let mut reshaped = healthy_layout();
        reshaped.standard_parity = 1;
        assert!(build_report(baseline, &reshaped).require_success().is_err());
    }

    #[test]
    fn a_baseline_that_dropped_a_drive_cannot_certify_recovery() {
        let mut baseline =
            RecoveryHealthBaseline::from_layout(&healthy_layout(), 1).expect("baseline");
        // A report edited so baseline and observation agree on three drives
        // while the declared four-drive geometry is unchanged.
        baseline.drive_uuids.pop();
        baseline.server_endpoints.pop();
        let mut shrunken = healthy_layout();
        shrunken.servers.pop();
        shrunken.online_drives = 3;
        let report = build_report(baseline.clone(), &shrunken);
        assert!(
            report.violations.is_empty() && report.passed,
            "the observation agrees with the shrunken baseline: {:?}",
            report.violations
        );
        let error = report.require_success().expect_err("dropped drive");
        assert!(
            format!("{error:#}").contains("lists 3 drives but the erasure layout declares 4"),
            "{error:#}"
        );
        assert!(
            RecoveryHealthBaseline::from_layout(&shrunken, 1).is_err(),
            "the live capture rejects the same layout"
        );

        let mut unsorted =
            RecoveryHealthBaseline::from_layout(&healthy_layout(), 1).expect("baseline");
        unsorted.drive_uuids.swap(0, 1);
        assert!(unsorted.validate().is_err());
        let mut duplicated =
            RecoveryHealthBaseline::from_layout(&healthy_layout(), 1).expect("baseline");
        duplicated.drive_uuids[1] = duplicated.drive_uuids[0].clone();
        assert!(duplicated.validate().is_err());

        // An observation that lists one drive twice cannot pad its count.
        let mut padded = healthy_layout();
        let duplicate = padded.servers[0].drives[0].clone();
        padded.servers[0].drives.push(duplicate);
        let report = build_report(
            RecoveryHealthBaseline::from_layout(&healthy_layout(), 1).expect("baseline"),
            &padded,
        );
        assert!(
            report
                .violations
                .iter()
                .any(|violation| violation.contains("observation lists 5 drives")),
            "{:?}",
            report.violations
        );
    }

    #[test]
    fn readiness_failure_or_missing_probes_fail_even_with_healthy_drives() {
        let baseline = RecoveryHealthBaseline::from_layout(&healthy_layout(), 1).expect("baseline");
        let mut report = build_report(baseline, &healthy_layout());
        report.readiness[0].ready = false;
        report.passed = false;
        assert!(report.require_success().is_err());
        report.readiness.clear();
        assert!(report.require_success().is_err());
    }

    #[test]
    fn passed_flag_alone_cannot_claim_success() {
        let baseline = RecoveryHealthBaseline::from_layout(&healthy_layout(), 1).expect("baseline");
        let mut degraded = healthy_layout();
        degraded.servers[0].drives[0].state = "offline".to_string();
        let mut report = build_report(baseline, &degraded);
        report.passed = true;
        report.violations.clear();
        assert!(report.require_success().is_err());
    }

    #[test]
    fn readiness_proxy_path_targets_the_rustfs_port() {
        assert_eq!(
            readiness_proxy_path("rustfs-fault-test", "rustfs-0"),
            "/api/v1/namespaces/rustfs-fault-test/pods/rustfs-0:9000/proxy/health/ready"
        );
    }

    #[test]
    fn subsystem_liveness_latches_fail_recovery_even_when_drives_and_readiness_are_green() {
        let baseline = RecoveryHealthBaseline::from_layout(&healthy_layout(), 1).expect("baseline");
        let healthy_liveness = SubsystemLivenessObservation {
            mrf_checkpoint_readable: Some(true),
            mrf_unreadable_nodes: Vec::new(),
            mrf_missing_nodes: Vec::new(),
            mrf_observation_error: None,
            observation_errors: Vec::new(),
            unsupported_signals: Vec::new(),
            root_recovery_pending: Some(false),
            scanner_recovery_state: Some("healthy".to_string()),
            dirty_journal_invalidated: Some(false),
            replication_startup_resync_pending: Some(false),
            audit_degraded: Some(false),
            kms_degraded: Some(false),
            cutover_write_fence_active: Some(false),
        };
        let mut ok_report = build_report(baseline.clone(), &healthy_layout());
        ok_report.subsystem_liveness = Some(healthy_liveness.clone());
        ok_report
            .require_success()
            .expect("fully healthy subsystem liveness passes");

        // Missing subsystem liveness (`None`) or an empty observation (`Default`)
        // must both fail `require_success()`, while legacy JSON reports without
        // `subsystemLiveness` still deserialize cleanly.
        let mut missing_liveness_report = ok_report.clone();
        missing_liveness_report.subsystem_liveness = None;
        let legacy_json =
            serde_json::to_string(&missing_liveness_report).expect("serialize legacy report");
        assert!(
            !legacy_json.contains("subsystemLiveness"),
            "None subsystem_liveness must omit the field for legacy shape"
        );
        let deserialized_legacy: RecoveryHealthReport =
            serde_json::from_str(&legacy_json).expect("legacy report deserializes");
        assert!(deserialized_legacy.subsystem_liveness.is_none());
        let missing_err = deserialized_legacy
            .require_success()
            .expect_err("missing subsystem_liveness must not pass require_success");
        assert!(
            missing_err
                .to_string()
                .contains("subsystem liveness observation missing"),
            "{missing_err:#}"
        );

        let empty_liveness = SubsystemLivenessObservation::default();
        assert!(
            !empty_liveness.violations().is_empty(),
            "empty subsystem observation must report missing required MRF sample"
        );
        let mut empty_liveness_report = ok_report.clone();
        empty_liveness_report.subsystem_liveness = Some(empty_liveness);
        assert!(
            empty_liveness_report.require_success().is_err(),
            "empty SubsystemLivenessObservation must not pass require_success"
        );

        let cases: Vec<(&str, SubsystemLivenessObservation)> = vec![
            (
                "mrf_unreadable",
                SubsystemLivenessObservation {
                    mrf_checkpoint_readable: Some(false),
                    ..healthy_liveness.clone()
                },
            ),
            (
                "root_recovery_deferred",
                SubsystemLivenessObservation {
                    root_recovery_pending: Some(true),
                    ..healthy_liveness.clone()
                },
            ),
            (
                "scanner_cleanup_pending",
                SubsystemLivenessObservation {
                    scanner_recovery_state: Some("cleanup-pending".to_string()),
                    ..healthy_liveness.clone()
                },
            ),
            (
                "dirty_journal_invalidated",
                SubsystemLivenessObservation {
                    dirty_journal_invalidated: Some(true),
                    ..healthy_liveness.clone()
                },
            ),
            (
                "replication_resync_pending",
                SubsystemLivenessObservation {
                    replication_startup_resync_pending: Some(true),
                    ..healthy_liveness.clone()
                },
            ),
            (
                "audit_degraded",
                SubsystemLivenessObservation {
                    audit_degraded: Some(true),
                    ..healthy_liveness.clone()
                },
            ),
            (
                "kms_degraded",
                SubsystemLivenessObservation {
                    kms_degraded: Some(true),
                    ..healthy_liveness.clone()
                },
            ),
            (
                "cutover_fence_stuck",
                SubsystemLivenessObservation {
                    cutover_write_fence_active: Some(true),
                    ..healthy_liveness
                },
            ),
        ];

        for (label, liveness) in cases {
            assert!(
                !liveness.violations().is_empty(),
                "{label} must emit a subsystem liveness violation"
            );
            let mut report = build_report(baseline.clone(), &healthy_layout());
            report.subsystem_liveness = Some(liveness);
            assert!(
                report.require_success().is_err(),
                "{label} must fail recovery even when /health/ready and all drives are ok"
            );
        }

        assert_eq!(
            SubsystemLivenessObservation::parse_mrf_checkpoint_readable_metric(
                "# TYPE rustfs_heal_mrf_checkpoint_readable gauge\nrustfs_heal_mrf_checkpoint_readable 0\n"
            ),
            Some(false)
        );
        assert_eq!(
            SubsystemLivenessObservation::parse_mrf_checkpoint_readable_metric(
                "rustfs_heal_mrf_checkpoint_readable{node=\"n1\"} 1\n"
            ),
            Some(true)
        );
    }

    #[test]
    fn mrf_verdict_is_independent_of_sample_order_retains_failing_nodes_and_rejects_ambiguity() {
        let n1_then_n2 = "\
# HELP rustfs_heal_mrf_checkpoint_readable Whether local MRF checkpoint is readable
# TYPE rustfs_heal_mrf_checkpoint_readable gauge
rustfs_heal_mrf_checkpoint_readable{node=\"n1\"} 1
rustfs_heal_mrf_checkpoint_readable{node=\"n2\"} 0
";
        let n2_then_n1 = "\
# HELP rustfs_heal_mrf_checkpoint_readable Whether local MRF checkpoint is readable
# TYPE rustfs_heal_mrf_checkpoint_readable gauge
rustfs_heal_mrf_checkpoint_readable{node=\"n2\"} 0
rustfs_heal_mrf_checkpoint_readable{node=\"n1\"} 1
";
        assert_eq!(
            SubsystemLivenessObservation::parse_mrf_checkpoint_readable_metric(n1_then_n2),
            Some(false),
            "a readable first sample must not hide a later unreadable node"
        );
        assert_eq!(
            SubsystemLivenessObservation::parse_mrf_checkpoint_readable_metric(n2_then_n1),
            Some(false)
        );

        let required = vec!["n1".to_string(), "n2".to_string()];
        let obs_forward =
            SubsystemLivenessObservation::from_mrf_prometheus_metrics(n1_then_n2, &required);
        let obs_reverse =
            SubsystemLivenessObservation::from_mrf_prometheus_metrics(n2_then_n1, &required);
        assert_eq!(obs_forward, obs_reverse);
        assert_eq!(obs_forward.mrf_checkpoint_readable, Some(false));
        assert_eq!(obs_forward.mrf_unreadable_nodes, vec!["n2".to_string()]);
        assert!(obs_forward.mrf_missing_nodes.is_empty());
        assert_eq!(obs_forward.violations(), obs_reverse.violations());
        assert!(
            obs_forward
                .violations()
                .iter()
                .any(|v| v.contains("\"n2\"") && v.contains("unreadable")),
            "{:?}",
            obs_forward.violations()
        );

        // Missing required node sample fails closed and names the missing node.
        let four_nodes = (0..4)
            .map(|i| format!("http://rustfs-{i}.rustfs:9000"))
            .collect::<Vec<_>>();
        let three_samples = "\
rustfs_heal_mrf_checkpoint_readable{pod=\"rustfs-2\"} 1
rustfs_heal_mrf_checkpoint_readable{pod=\"rustfs-0\"} 1
rustfs_heal_mrf_checkpoint_readable{pod=\"rustfs-1\"} 1
";
        let missing_obs =
            SubsystemLivenessObservation::from_mrf_prometheus_metrics(three_samples, &four_nodes);
        assert_eq!(missing_obs.mrf_checkpoint_readable, Some(false));
        assert_eq!(
            missing_obs.mrf_missing_nodes,
            vec!["http://rustfs-3.rustfs:9000".to_string()]
        );
        assert!(
            missing_obs
                .violations()
                .iter()
                .any(|v| v.contains("http://rustfs-3.rustfs:9000")),
            "{:?}",
            missing_obs.violations()
        );

        // Ambiguous inputs are rejected identically regardless of line ordering.
        let ambiguous_pairs = [
            (
                "rustfs_heal_mrf_checkpoint_readable{node=\"n1\"} 1\nrustfs_heal_mrf_checkpoint_readable{node=\"n1\"} 0\n",
                "rustfs_heal_mrf_checkpoint_readable{node=\"n1\"} 0\nrustfs_heal_mrf_checkpoint_readable{node=\"n1\"} 1\n",
            ),
            (
                "rustfs_heal_mrf_checkpoint_readable 1\nrustfs_heal_mrf_checkpoint_readable{node=\"n1\"} 1\n",
                "rustfs_heal_mrf_checkpoint_readable{node=\"n1\"} 1\nrustfs_heal_mrf_checkpoint_readable 1\n",
            ),
            (
                "rustfs_heal_mrf_checkpoint_readable 1\nrustfs_heal_mrf_checkpoint_readable 0\n",
                "rustfs_heal_mrf_checkpoint_readable 0\nrustfs_heal_mrf_checkpoint_readable 1\n",
            ),
        ];
        for (order_a, order_b) in ambiguous_pairs {
            assert_eq!(
                SubsystemLivenessObservation::parse_mrf_checkpoint_readable_metric(order_a),
                None,
                "ambiguous input must return None: {order_a}"
            );
            assert_eq!(
                SubsystemLivenessObservation::parse_mrf_checkpoint_readable_metric(order_b),
                None,
                "ambiguous input must return None: {order_b}"
            );
            let eval_a =
                SubsystemLivenessObservation::from_mrf_prometheus_metrics(order_a, &required);
            let eval_b =
                SubsystemLivenessObservation::from_mrf_prometheus_metrics(order_b, &required);
            assert_eq!(eval_a, eval_b);
            assert!(eval_a.mrf_observation_error.is_some());
            assert!(!eval_a.violations().is_empty());
        }

        // Single-node scrapes must reject multi-series payloads even when all values are 1.
        let per_node = SubsystemLivenessObservation::from_single_node_mrf_prometheus_scrapes(
            &[
                (
                    "n1".to_string(),
                    Ok("rustfs_heal_mrf_checkpoint_readable{node=\"n1\"} 1\nrustfs_heal_mrf_checkpoint_readable{node=\"n2\"} 1\n".to_string()),
                ),
                (
                    "n2".to_string(),
                    Ok("rustfs_heal_mrf_checkpoint_readable{node=\"n2\"} 1\n".to_string()),
                ),
            ],
            &required,
        );
        assert!(per_node.mrf_observation_error.is_some());
        assert!(!per_node.violations().is_empty());

        // Admin V5 cluster MRF summary evaluation is independent of node order, handles upstream
        // `pageComplete: false` when a node reports `state: "error"` for `checkpointReadable: false`,
        // and distinguishes peer transport/unavailable failures (`reply: null`) from observed
        // unreadable checkpoints.
        let v5_forward = br#"{
            "expectedNodes": 2,
            "pageComplete": false,
            "nodes": [
                {"nodeId": "1111", "host": "rustfs-0.rustfs:9000", "state": "ok", "reply": {"result": "summary", "summary": {"checkpointReadable": true}}},
                {"nodeId": "2222", "host": "rustfs-1.rustfs:9000", "state": "error", "reply": {"result": "summary", "summary": {"checkpointReadable": false}}}
            ]
        }"#;
        let v5_reverse = br#"{
            "expectedNodes": 2,
            "pageComplete": false,
            "nodes": [
                {"nodeId": "2222", "host": "rustfs-1.rustfs:9000", "state": "error", "reply": {"result": "summary", "summary": {"checkpointReadable": false}}},
                {"nodeId": "1111", "host": "rustfs-0.rustfs:9000", "state": "ok", "reply": {"result": "summary", "summary": {"checkpointReadable": true}}}
            ]
        }"#;
        let two_servers = vec![
            "http://rustfs-0.rustfs:9000".to_string(),
            "http://rustfs-1.rustfs:9000".to_string(),
        ];
        let v5_a =
            SubsystemLivenessObservation::from_v5_mrf_summary_pages(&[v5_forward], &two_servers);
        let v5_b =
            SubsystemLivenessObservation::from_v5_mrf_summary_pages(&[v5_reverse], &two_servers);
        assert_eq!(v5_a, v5_b);
        assert_eq!(v5_a.mrf_checkpoint_readable, Some(false));
        assert!(v5_a.mrf_observation_error.is_none());
        assert_eq!(
            v5_a.mrf_unreadable_nodes,
            vec!["http://rustfs-1.rustfs:9000".to_string()]
        );
        assert_eq!(v5_a.violations(), v5_b.violations());

        let v5_peer_unavailable = br#"{
            "expectedNodes": 2,
            "pageComplete": false,
            "nodes": [
                {"nodeId": "1111", "host": "rustfs-0.rustfs:9000", "state": "ok", "reply": {"result": "summary", "summary": {"checkpointReadable": true}}},
                {"nodeId": "2222", "host": "rustfs-1.rustfs:9000", "state": "unavailable"}
            ]
        }"#;
        let v5_unavail_obs = SubsystemLivenessObservation::from_v5_mrf_summary_pages(
            &[v5_peer_unavailable],
            &two_servers,
        );
        assert_eq!(
            v5_unavail_obs.mrf_checkpoint_readable, None,
            "peer RPC unavailability must not fabricate mrfCheckpointReadable=false"
        );
        assert!(v5_unavail_obs.mrf_unreadable_nodes.is_empty());
        assert!(
            v5_unavail_obs
                .mrf_observation_error
                .as_deref()
                .is_some_and(|e| e.contains("rustfs-1") && e.contains("unavailable")),
            "{:?}",
            v5_unavail_obs.mrf_observation_error
        );

        // Full hostnames must match when both sides include domain names (`pool-b` must never
        // satisfy `pool-a`, and short-name matching is disallowed when two required nodes share
        // the same short prefix).
        let pool_a = vec!["http://rustfs-0.pool-a:9000".to_string()];
        let wrong_pool_prom = SubsystemLivenessObservation::from_mrf_prometheus_metrics(
            "rustfs_heal_mrf_checkpoint_readable{instance=\"rustfs-0.pool-b:9000\"} 1\n",
            &pool_a,
        );
        assert_eq!(wrong_pool_prom.mrf_checkpoint_readable, None);
        assert_eq!(wrong_pool_prom.mrf_missing_nodes, pool_a);
        assert!(wrong_pool_prom.mrf_observation_error.is_some());
        assert!(!wrong_pool_prom.violations().is_empty());

        let wrong_pool_v5 = SubsystemLivenessObservation::from_v5_mrf_summary_pages(
            &[br#"{
                "expectedNodes": 1,
                "pageComplete": true,
                "nodes": [
                    {"nodeId": "1111", "host": "rustfs-0.pool-b:9000", "state": "ok", "reply": {"result": "summary", "summary": {"checkpointReadable": true}}}
                ]
            }"#],
            &pool_a,
        );
        assert_eq!(wrong_pool_v5.mrf_checkpoint_readable, None);
        assert_eq!(wrong_pool_v5.mrf_missing_nodes, pool_a);
        assert!(wrong_pool_v5.mrf_observation_error.is_some());
        assert!(!wrong_pool_v5.violations().is_empty());

        let two_pools_same_short = vec![
            "http://rustfs-0.pool-a:9000".to_string(),
            "http://rustfs-0.pool-b:9000".to_string(),
        ];
        let short_against_two_pools = SubsystemLivenessObservation::from_mrf_prometheus_metrics(
            "rustfs_heal_mrf_checkpoint_readable{node=\"rustfs-0\"} 1\n",
            &two_pools_same_short,
        );
        assert!(short_against_two_pools.mrf_observation_error.is_some());
        assert!(!short_against_two_pools.violations().is_empty());

        // Auxiliary runtime latch gauges are carried through both multi-node and per-Pod scrapes,
        // and probe errors fail closed without fabricating product latch states.
        let full_prom = "\
rustfs_heal_mrf_checkpoint_readable{node=\"rustfs-0\"} 1
rustfs_heal_mrf_checkpoint_readable{node=\"rustfs-1\"} 1
rustfs_heal_root_recovery_pending{node=\"rustfs-0\"} 0
rustfs_heal_root_recovery_pending{node=\"rustfs-1\"} 1
rustfs_scanner_cycle_recovery_required{node=\"rustfs-0\"} 0
rustfs_scanner_cycle_recovery_required{node=\"rustfs-1\"} 1
rustfs_scanner_dirty_journal_invalidated{node=\"rustfs-0\"} 0
rustfs_scanner_dirty_journal_invalidated{node=\"rustfs-1\"} 1
rustfs_replication_resync_startup_background_status{node=\"rustfs-0\",mode=\"server\"} 1
rustfs_replication_resync_startup_background_status{node=\"rustfs-1\",mode=\"server\"} 2
rustfs_audit_degraded{node=\"rustfs-0\"} 0
rustfs_audit_degraded{node=\"rustfs-1\"} 1
rustfs_kms_degraded{node=\"rustfs-0\"} 0
rustfs_kms_degraded{node=\"rustfs-1\"} 1
rustfs_pool_cutover_write_fence_active{node=\"rustfs-0\"} 0
rustfs_pool_cutover_write_fence_active{node=\"rustfs-1\"} 1
";
        let latched_obs =
            SubsystemLivenessObservation::from_mrf_prometheus_metrics(full_prom, &two_servers);
        assert_eq!(latched_obs.mrf_checkpoint_readable, Some(true));
        assert_eq!(latched_obs.root_recovery_pending, Some(true));
        assert_eq!(
            latched_obs.scanner_recovery_state.as_deref(),
            Some("recovery-required")
        );
        assert_eq!(latched_obs.dirty_journal_invalidated, Some(true));
        assert_eq!(latched_obs.replication_startup_resync_pending, Some(true));
        assert_eq!(latched_obs.audit_degraded, Some(true));
        assert_eq!(latched_obs.kms_degraded, Some(true));
        assert_eq!(latched_obs.cutover_write_fence_active, Some(true));
        assert!(latched_obs.unsupported_signals.is_empty());
        assert_eq!(latched_obs.violations().len(), 7);

        // Canceled replication startup background status (3.0) on a live node is not
        // treated as replay completion; only 1.0 (succeeded) clears the latch.
        let canceled_repl = SubsystemLivenessObservation::from_mrf_prometheus_metrics(
            "rustfs_heal_mrf_checkpoint_readable{node=\"rustfs-0\"} 1\n\
             rustfs_heal_mrf_checkpoint_readable{node=\"rustfs-1\"} 1\n\
             rustfs_replication_resync_startup_background_status{node=\"rustfs-0\",mode=\"server\"} 1\n\
             rustfs_replication_resync_startup_background_status{node=\"rustfs-1\",mode=\"server\"} 3\n",
            &two_servers,
        );
        assert_eq!(
            canceled_repl.replication_startup_resync_pending,
            Some(true),
            "canceled startup resync must remain pending until reconcile succeeds"
        );
        assert!(
            !canceled_repl
                .unsupported_signals
                .iter()
                .any(|s| s == "replicationStartupResyncPending")
        );
        assert_eq!(
            canceled_repl.unsupported_signals,
            vec![
                "auditDegraded".to_string(),
                "cutoverWriteFenceActive".to_string(),
                "dirtyJournalInvalidated".to_string(),
                "kmsDegraded".to_string(),
                "rootRecoveryPending".to_string(),
                "scannerRecoveryState".to_string(),
            ]
        );

        let probe_err_only = SubsystemLivenessObservation {
            mrf_checkpoint_readable: Some(true),
            observation_errors: vec![
                "Pod rustfs-1 KMS probe unauthorized (status=403)".to_string(),
            ],
            ..SubsystemLivenessObservation::default()
        };
        assert_eq!(probe_err_only.kms_degraded, None);
        assert!(
            probe_err_only
                .violations()
                .iter()
                .any(|v| v.contains("KMS probe unauthorized")),
            "{:?}",
            probe_err_only.violations()
        );
    }
}
