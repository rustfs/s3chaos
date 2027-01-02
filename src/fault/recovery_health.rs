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

/// Post-fault background subsystem liveness observation captured alongside
/// `/rustfs/admin/v3/info` and `/health/ready`.
///
/// `/health/ready == 200` and online drive counters alone cannot detect silent
/// post-fault background-subsystem latches (`rustfs/rustfs#10949` and sibling
/// startup/transition transient-error latches).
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

const MRF_CHECKPOINT_METRIC_NAME: &str = "rustfs_heal_mrf_checkpoint_readable";
const MRF_NODE_LABEL_KEYS: [&str; 6] = ["node", "pod", "instance", "server", "host", "endpoint"];

#[derive(Debug, Clone)]
struct ParsedMrfSample {
    display_node: Option<String>,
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

fn normalize_node_aliases(raw: &str) -> Vec<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    let mut aliases = Vec::new();
    let mut push_unique = |candidate: &str| {
        let candidate = candidate.trim();
        if !candidate.is_empty() && !aliases.iter().any(|existing| existing == candidate) {
            aliases.push(candidate.to_string());
        }
    };
    push_unique(trimmed);
    let without_scheme = trimmed
        .strip_prefix("http://")
        .or_else(|| trimmed.strip_prefix("https://"))
        .unwrap_or(trimmed)
        .trim_end_matches('/');
    push_unique(without_scheme);

    let host_only = if let Some(bracketed) = without_scheme.strip_prefix('[') {
        bracketed
            .split_once(']')
            .map(|(host, _)| format!("[{host}]"))
            .unwrap_or_else(|| without_scheme.to_string())
    } else if let Some((host, port)) = without_scheme.rsplit_once(':') {
        if !host.contains(':') && port.bytes().all(|b| b.is_ascii_digit()) {
            host.to_string()
        } else {
            without_scheme.to_string()
        }
    } else {
        without_scheme.to_string()
    };
    push_unique(&host_only);

    let looks_like_ip = host_only.starts_with('[')
        || host_only.contains(':')
        || host_only
            .bytes()
            .all(|byte| byte.is_ascii_digit() || byte == b'.');
    if !looks_like_ip && let Some((short_host, _)) = host_only.split_once('.') {
        push_unique(short_host);
    }
    aliases
}

fn unique_required_node_alias_map(required_nodes: &[String]) -> BTreeMap<String, String> {
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut owner: BTreeMap<String, String> = BTreeMap::new();
    for required in required_nodes {
        for alias in normalize_node_aliases(required) {
            *counts.entry(alias.clone()).or_insert(0) += 1;
            owner.entry(alias).or_insert_with(|| required.clone());
        }
    }
    owner
        .into_iter()
        .filter(|(alias, _)| counts.get(alias).copied() == Some(1))
        .collect()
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

fn parse_mrf_metric_line(line: &str) -> std::result::Result<Option<ParsedMrfSample>, String> {
    let Some(rest) = line.strip_prefix(MRF_CHECKPOINT_METRIC_NAME) else {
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
            return Err(format!(
                "unterminated label block on {MRF_CHECKPOINT_METRIC_NAME}"
            ));
        };
        let labels = parse_prometheus_labels(&after_brace[..close_idx])?;
        let remainder = &after_brace[close_idx + 1..];
        if !remainder.starts_with(char::is_whitespace) {
            return Err(format!(
                "missing whitespace before value on {MRF_CHECKPOINT_METRIC_NAME}"
            ));
        }
        (labels, remainder)
    } else if rest.starts_with(char::is_whitespace) {
        (BTreeMap::new(), rest)
    } else {
        return Ok(None);
    };

    let mut tokens = after_labels.split_whitespace();
    let Some(value_token) = tokens.next() else {
        return Err(format!(
            "missing numeric value on {MRF_CHECKPOINT_METRIC_NAME}"
        ));
    };
    if let Some(timestamp_token) = tokens.next()
        && (timestamp_token.parse::<i64>().is_err() || tokens.next().is_some())
    {
        return Err(format!(
            "unexpected trailing tokens on {MRF_CHECKPOINT_METRIC_NAME}"
        ));
    }
    let value = value_token
        .parse::<f64>()
        .ok()
        .filter(|parsed| parsed.is_finite())
        .ok_or_else(|| {
            format!(
                "non-finite or invalid sample value {value_token:?} on {MRF_CHECKPOINT_METRIC_NAME}"
            )
        })?;

    if labels.is_empty() {
        return Ok(Some(ParsedMrfSample {
            display_node: None,
            node_candidates: Vec::new(),
            value,
        }));
    }

    let mut node_candidates = Vec::new();
    for key in MRF_NODE_LABEL_KEYS {
        if let Some(val) = labels.get(key) {
            let trimmed = val.trim();
            if trimmed.is_empty() {
                return Err(format!(
                    "empty {key:?} label value on {MRF_CHECKPOINT_METRIC_NAME}"
                ));
            }
            if !node_candidates.iter().any(|existing| existing == trimmed) {
                node_candidates.push(trimmed.to_string());
            }
        }
    }
    let display_node = if let Some(primary) = node_candidates.first() {
        primary.clone()
    } else {
        let canonical = labels
            .iter()
            .map(|(k, v)| format!("{k}={v:?}"))
            .collect::<Vec<_>>()
            .join(",");
        node_candidates.push(canonical.clone());
        canonical
    };

    Ok(Some(ParsedMrfSample {
        display_node: Some(display_node),
        node_candidates,
        value,
    }))
}

impl SubsystemLivenessObservation {
    pub fn healthy_mrf() -> Self {
        Self {
            mrf_checkpoint_readable: Some(true),
            ..Self::default()
        }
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
    /// most one series for that specific node.
    pub fn from_single_node_mrf_prometheus_scrapes(
        scrapes: &[(String, std::result::Result<String, String>)],
        required_nodes: &[String],
    ) -> Self {
        let canonical_required = required_nodes
            .iter()
            .map(|node| node.trim())
            .filter(|node| !node.is_empty())
            .map(str::to_string)
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect::<Vec<_>>();
        let mut errors = BTreeSet::new();
        let mut unreadable = BTreeSet::new();
        let mut observed_nodes = BTreeSet::new();

        for (target_node, scrape_result) in scrapes {
            let target = target_node.trim();
            if target.is_empty() {
                errors.insert("empty target node name in per-node MRF scrape".to_string());
                continue;
            }
            if !observed_nodes.insert(target.to_string()) {
                errors.insert(format!("duplicate per-node MRF scrape for {target:?}"));
                continue;
            }
            match scrape_result {
                Err(error) => {
                    errors.insert(format!("MRF scrape for {target:?} failed: {error}"));
                }
                Ok(body) => {
                    let single_req = vec![target.to_string()];
                    let single = Self::evaluate_mrf_prometheus_metrics(body, &single_req, true);
                    if let Some(error) = single.mrf_observation_error {
                        errors.insert(format!("{target}: {error}"));
                    } else if single.mrf_checkpoint_readable == Some(true) {
                        // Node verified readable.
                    } else if single.mrf_checkpoint_readable == Some(false)
                        && single.mrf_missing_nodes.is_empty()
                    {
                        unreadable.insert(target.to_string());
                    } else {
                        errors.insert(format!(
                            "{target}: missing {MRF_CHECKPOINT_METRIC_NAME} sample"
                        ));
                    }
                }
            }
        }

        let missing = canonical_required
            .iter()
            .filter(|required| !observed_nodes.contains(*required))
            .cloned()
            .collect::<Vec<_>>();
        let mrf_unreadable_nodes = unreadable.into_iter().collect::<Vec<_>>();
        let mrf_observation_error =
            (!errors.is_empty()).then(|| errors.into_iter().collect::<Vec<_>>().join("; "));
        let mrf_checkpoint_readable = if mrf_observation_error.is_some()
            || (observed_nodes.is_empty() && canonical_required.is_empty())
        {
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

        let mut parse_errors = BTreeSet::new();
        let mut samples = Vec::new();
        for raw_line in metrics_text.lines() {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            match parse_mrf_metric_line(line) {
                Ok(Some(sample)) => samples.push(sample),
                Ok(None) => {}
                Err(error) => {
                    parse_errors.insert(error);
                }
            }
        }

        if !parse_errors.is_empty() {
            return Self {
                mrf_checkpoint_readable: None,
                mrf_observation_error: Some(
                    parse_errors.into_iter().collect::<Vec<_>>().join("; "),
                ),
                ..Self::default()
            };
        }

        if samples.is_empty() {
            return Self {
                mrf_checkpoint_readable: None,
                mrf_missing_nodes: canonical_required,
                ..Self::default()
            };
        }

        if single_series_only && samples.len() > 1 {
            return Self {
                mrf_checkpoint_readable: None,
                mrf_observation_error: Some(format!(
                    "ambiguous single-node {MRF_CHECKPOINT_METRIC_NAME} scrape contains {} series",
                    samples.len()
                )),
                ..Self::default()
            };
        }

        let unlabeled_values = samples
            .iter()
            .filter(|sample| sample.display_node.is_none())
            .map(|sample| sample.value)
            .collect::<Vec<_>>();
        let has_labeled = samples.iter().any(|sample| sample.display_node.is_some());

        if has_labeled && !unlabeled_values.is_empty() {
            return Self {
                mrf_checkpoint_readable: None,
                mrf_observation_error: Some(format!(
                    "ambiguous {MRF_CHECKPOINT_METRIC_NAME} scrape mixes labeled and unlabeled samples"
                )),
                ..Self::default()
            };
        }

        if unlabeled_values.len() > 1 {
            return Self {
                mrf_checkpoint_readable: None,
                mrf_observation_error: Some(format!(
                    "ambiguous {MRF_CHECKPOINT_METRIC_NAME} scrape contains duplicate unlabeled samples"
                )),
                ..Self::default()
            };
        }

        if let [value] = unlabeled_values.as_slice() {
            if canonical_required.len() > 1 {
                return Self {
                    mrf_checkpoint_readable: None,
                    mrf_missing_nodes: canonical_required,
                    mrf_observation_error: Some(format!(
                        "unlabeled {MRF_CHECKPOINT_METRIC_NAME} sample cannot cover {} required nodes",
                        required_nodes.len()
                    )),
                    ..Self::default()
                };
            }
            let readable = *value >= 1.0;
            let mrf_unreadable_nodes = if readable {
                Vec::new()
            } else {
                canonical_required
            };
            return Self {
                mrf_checkpoint_readable: Some(readable),
                mrf_unreadable_nodes,
                ..Self::default()
            };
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
            return Self {
                mrf_checkpoint_readable: None,
                mrf_observation_error: Some(format!(
                    "ambiguous {MRF_CHECKPOINT_METRIC_NAME} scrape contains duplicate samples for node(s) {duplicate_nodes:?}"
                )),
                ..Self::default()
            };
        }

        if canonical_required.is_empty() {
            let mrf_unreadable_nodes = by_node
                .into_iter()
                .filter_map(|(node, (_, values))| (values[0] < 1.0).then_some(node))
                .collect::<Vec<_>>();
            return Self {
                mrf_checkpoint_readable: Some(mrf_unreadable_nodes.is_empty()),
                mrf_unreadable_nodes,
                ..Self::default()
            };
        }

        let alias_map = unique_required_node_alias_map(&canonical_required);
        let mut matched_by_required: BTreeMap<String, Vec<(String, f64)>> = BTreeMap::new();
        let mut ambiguous_samples = BTreeSet::new();
        let mut unexpected_nodes = BTreeSet::new();
        let mut unreadable = BTreeSet::new();

        for (display_node, (candidates, values)) in &by_node {
            let value = values[0];
            let mut matched_targets = BTreeSet::new();
            for candidate in candidates {
                for alias in normalize_node_aliases(candidate) {
                    if let Some(required) = alias_map.get(&alias) {
                        matched_targets.insert(required.clone());
                    }
                }
            }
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
            return Self {
                mrf_checkpoint_readable: None,
                mrf_observation_error: Some(format!(
                    "ambiguous {MRF_CHECKPOINT_METRIC_NAME} node mapping: {}",
                    reasons.join("; ")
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

        Self {
            mrf_checkpoint_readable,
            mrf_unreadable_nodes,
            mrf_missing_nodes: missing,
            mrf_observation_error,
            ..Self::default()
        }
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

        let mut expected_total = None;
        let mut seen_node_ids = BTreeSet::new();
        let mut by_host: BTreeMap<String, bool> = BTreeMap::new();
        let mut duplicate_hosts = BTreeSet::new();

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
            if !page.page_complete {
                return Self {
                    mrf_checkpoint_readable: None,
                    mrf_observation_error: Some(format!(
                        "Admin V5 MRF summary page {} reported pageComplete=false",
                        index + 1
                    )),
                    ..Self::default()
                };
            }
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
                let readable = node.state == "ok"
                    && node.reply.as_ref().is_some_and(|reply| {
                        reply.result == "summary"
                            && reply
                                .summary
                                .as_ref()
                                .is_some_and(|summary| summary.checkpoint_readable)
                    });
                if by_host.insert(host.clone(), readable).is_some() {
                    duplicate_hosts.insert(host);
                }
            }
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
            let mrf_unreadable_nodes = by_host
                .into_iter()
                .filter_map(|(host, readable)| (!readable).then_some(host))
                .collect::<Vec<_>>();
            return Self {
                mrf_checkpoint_readable: Some(mrf_unreadable_nodes.is_empty()),
                mrf_unreadable_nodes,
                ..Self::default()
            };
        }

        let alias_map = unique_required_node_alias_map(&canonical_required);
        let mut matched_by_required: BTreeMap<String, Vec<bool>> = BTreeMap::new();
        let mut unexpected_hosts = BTreeSet::new();
        let mut ambiguous_hosts = BTreeSet::new();
        let mut unreadable = BTreeSet::new();

        for (host, readable) in &by_host {
            let mut targets = BTreeSet::new();
            for alias in normalize_node_aliases(host) {
                if let Some(required) = alias_map.get(&alias) {
                    targets.insert(required.clone());
                }
            }
            match targets.len() {
                0 => {
                    unexpected_hosts.insert(host.clone());
                    if !readable {
                        unreadable.insert(host.clone());
                    }
                }
                1 => {
                    let required = targets.into_iter().next().unwrap_or_default();
                    matched_by_required
                        .entry(required)
                        .or_default()
                        .push(*readable);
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
                Some(true) => {}
                Some(false) => {
                    unreadable.insert(required.clone());
                }
                None => missing.push(required.clone()),
            }
        }

        let mrf_unreadable_nodes = unreadable.into_iter().collect::<Vec<_>>();
        let mrf_observation_error = (!unexpected_hosts.is_empty()).then(|| {
            format!(
                "Admin V5 MRF summary reported unexpected host(s) {:?}",
                unexpected_hosts.into_iter().collect::<Vec<_>>()
            )
        });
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
            && matches!(
                state.to_ascii_lowercase().as_str(),
                "unavailable"
                    | "cleanup-pending"
                    | "cleanup_pending"
                    | "blocked"
                    | "recovery-required"
                    | "recovery_required"
                    | "error"
            )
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
    /// Optional post-fault background subsystem liveness snapshot.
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
            root_recovery_pending: Some(false),
            scanner_recovery_state: Some("idle".to_string()),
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

        // Admin V5 cluster MRF summary evaluation is also independent of node order.
        let v5_forward = br#"{
            "expectedNodes": 2,
            "pageComplete": true,
            "nodes": [
                {"nodeId": "1111", "host": "rustfs-0.rustfs:9000", "state": "ok", "reply": {"result": "summary", "summary": {"checkpointReadable": true}}},
                {"nodeId": "2222", "host": "rustfs-1.rustfs:9000", "state": "error", "reply": {"result": "summary", "summary": {"checkpointReadable": false}}}
            ]
        }"#;
        let v5_reverse = br#"{
            "expectedNodes": 2,
            "pageComplete": true,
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
        assert_eq!(
            v5_a.mrf_unreadable_nodes,
            vec!["http://rustfs-1.rustfs:9000".to_string()]
        );
        assert_eq!(v5_a.violations(), v5_b.violations());
    }
}
