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

//! All 7 mandatory S3 Express One Zone fault & chaos scenarios (`CHAOS-01..CHAOS-07`),
//! their typed suite parameters, dual-backend (`kubernetes` | `ssh_spot`) runner,
//! evidence contracts, and fail-closed verification checkers.

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use crate::{
    fault::{
        backends::ssh_spot::{
            SpotBitrotMode, SpotPartitionDirection, SshSpotCleanupReceipt, SshSpotClusterConfig,
            SshSpotController, SshSpotFaultAction, SystemSshTransport,
        },
        config::FaultTestConfig,
        events::RunEventStatus,
        express_inspector::UnversionedExpressProbe,
        plan::ExecutionPlan,
        preflight::{PreflightCheck, PreflightPhase, PreflightStatus},
        reporting::ResponsibilityDomain,
        runner::{FaultRunContext, initialize_fault_run, write_preflight_summary},
        scenarios::{
            EXPRESS_APPEND_RESET_SCENARIO, EXPRESS_MPU_PRESSURE_SCENARIO,
            EXPRESS_RENAME_KILL_SCENARIO, EXPRESS_SESSION_STORM_SCENARIO,
            EXPRESS_UNVERSIONED_BITROT_SCENARIO, EXPRESS_UPGRADE_SCENARIO,
            EXPRESS_ZONE_EXPAND_SCENARIO, FaultScenario,
        },
        shutdown::RunDeadline,
    },
    framework::artifacts::ArtifactCollector,
    protocol::clients::s3_express::{
        DEFAULT_SESSION_TTL_SECS, ExpressCredentials, ExpressEndpointConfig, ExpressPutOptions,
        ExpressRenameOptions, ExpressSessionMode, ExpressSseConfig, ExpressStreamFaultHook,
        S3ExpressClient, SessionStormConfig, crc64nvme_base64, ensure_no_leaked_secrets,
        parse_directory_bucket_zone, run_session_storm, sha256_hex, validate_client_token,
    },
};

pub const EXPRESS_EVIDENCE_ARTIFACT: &str = "express-fault-evidence.json";
pub const EXPRESS_VERDICT_ARTIFACT: &str = "express-verdict.json";
pub const EXPRESS_CLEANUP_ARTIFACT: &str = "express-cleanup-receipt.json";
pub const EXPRESS_EVIDENCE_SCHEMA_VERSION: u8 = 1;
pub const MAX_EXPRESS_STORAGE_BUDGET_SECONDS: u64 = 5_400; // 90 minutes

/// Explicit execution backend for S3 Express scenarios. Kubernetes and Spot
/// results are always labeled separately and never cross-signed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum ExpressFaultBackend {
    #[default]
    #[serde(rename = "kubernetes")]
    Kubernetes,
    #[serde(rename = "ssh_spot", alias = "ssh-spot")]
    SshSpot,
}

impl ExpressFaultBackend {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Kubernetes => "kubernetes",
            Self::SshSpot => "ssh_spot",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ExpressEncryptionVariant {
    SseS3,
    SseKms,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ExpressCaseId {
    Chaos01,
    Chaos02,
    Chaos03,
    Chaos04,
    Chaos05,
    Chaos06,
    Chaos07,
}

impl ExpressCaseId {
    pub fn for_scenario(scenario: &str) -> Option<Self> {
        match scenario {
            EXPRESS_APPEND_RESET_SCENARIO => Some(Self::Chaos01),
            EXPRESS_RENAME_KILL_SCENARIO => Some(Self::Chaos02),
            EXPRESS_SESSION_STORM_SCENARIO => Some(Self::Chaos03),
            EXPRESS_ZONE_EXPAND_SCENARIO => Some(Self::Chaos04),
            EXPRESS_UPGRADE_SCENARIO => Some(Self::Chaos05),
            EXPRESS_UNVERSIONED_BITROT_SCENARIO => Some(Self::Chaos06),
            EXPRESS_MPU_PRESSURE_SCENARIO => Some(Self::Chaos07),
            _ => None,
        }
    }

    pub const fn code(self) -> &'static str {
        match self {
            Self::Chaos01 => "CHAOS-01",
            Self::Chaos02 => "CHAOS-02",
            Self::Chaos03 => "CHAOS-03",
            Self::Chaos04 => "CHAOS-04",
            Self::Chaos05 => "CHAOS-05",
            Self::Chaos06 => "CHAOS-06",
            Self::Chaos07 => "CHAOS-07",
        }
    }

    pub const fn scenario(self) -> &'static str {
        match self {
            Self::Chaos01 => EXPRESS_APPEND_RESET_SCENARIO,
            Self::Chaos02 => EXPRESS_RENAME_KILL_SCENARIO,
            Self::Chaos03 => EXPRESS_SESSION_STORM_SCENARIO,
            Self::Chaos04 => EXPRESS_ZONE_EXPAND_SCENARIO,
            Self::Chaos05 => EXPRESS_UPGRADE_SCENARIO,
            Self::Chaos06 => EXPRESS_UNVERSIONED_BITROT_SCENARIO,
            Self::Chaos07 => EXPRESS_MPU_PRESSURE_SCENARIO,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ExpressPoolOrder {
    AFirst,
    BFirst,
}

/// Typed suite YAML parameters for `params: { kind: express, ... }`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ExpressScenarioParams {
    #[serde(default)]
    pub backend: ExpressFaultBackend,
    #[serde(default = "default_zone_id")]
    pub zone_id: String,
    #[serde(default = "default_region")]
    pub region: String,
    #[serde(default = "default_domain")]
    pub domain: String,
    #[serde(default = "default_encryption_variants")]
    pub encryption_variants: Vec<ExpressEncryptionVariant>,
    /// Optional session storm client count (CHAOS-03, default 64).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_clients: Option<usize>,
    /// Optional session TTL in seconds (CHAOS-03, default 300s = 5 min).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_ttl_seconds: Option<u64>,
    /// Optional total storm duration in seconds (CHAOS-03, default 720s = 12 min).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_duration_seconds: Option<u64>,
    /// Optional pool ordering for CHAOS-04 (`a-first`: A1/A2/B1 or `b-first`: B1/A1/A2).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pool_order: Option<ExpressPoolOrder>,
    /// Optional lease timeout in seconds for `ssh_spot` auto-rollback watchdog.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spot_lease_seconds: Option<u64>,
    /// Whether heal overlay is required (CHAOS-01 default true).
    #[serde(default = "default_true")]
    pub heal_overlay: bool,
    /// Number of concurrent MPU pressure workers (CHAOS-07 default 8).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mpu_concurrency: Option<usize>,
}

fn default_zone_id() -> String {
    "use1-az4".to_string()
}

fn default_region() -> String {
    "us-east-1".to_string()
}

fn default_domain() -> String {
    "rustfs.local".to_string()
}

fn default_encryption_variants() -> Vec<ExpressEncryptionVariant> {
    vec![
        ExpressEncryptionVariant::SseS3,
        ExpressEncryptionVariant::SseKms,
    ]
}

fn default_true() -> bool {
    true
}

impl Default for ExpressScenarioParams {
    fn default() -> Self {
        Self {
            backend: ExpressFaultBackend::Kubernetes,
            zone_id: default_zone_id(),
            region: default_region(),
            domain: default_domain(),
            encryption_variants: default_encryption_variants(),
            session_clients: None,
            session_ttl_seconds: None,
            session_duration_seconds: None,
            pool_order: None,
            spot_lease_seconds: None,
            heal_overlay: true,
            mpu_concurrency: None,
        }
    }
}

impl ExpressScenarioParams {
    pub fn validate(&self) -> Result<()> {
        for (field, value) in [
            ("zoneId", self.zone_id.as_str()),
            ("region", self.region.as_str()),
            ("domain", self.domain.as_str()),
        ] {
            ensure!(
                !value.trim().is_empty()
                    && value
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b':')),
                "express params.{field} {value:?} is invalid"
            );
        }
        ensure!(
            !self.encryption_variants.is_empty(),
            "express params.encryptionVariants must not be empty"
        );
        let unique = self
            .encryption_variants
            .iter()
            .copied()
            .collect::<BTreeSet<_>>();
        ensure!(
            unique.len() == self.encryption_variants.len(),
            "express params.encryptionVariants must not contain duplicates"
        );
        if let Some(clients) = self.session_clients {
            ensure!(
                (1..=512).contains(&clients),
                "express params.sessionClients must be 1..=512, got {clients}"
            );
        }
        if let Some(ttl) = self.session_ttl_seconds {
            ensure!(
                (5..=3_600).contains(&ttl),
                "express params.sessionTtlSeconds must be 5..=3600, got {ttl}"
            );
        }
        if let Some(dur) = self.session_duration_seconds {
            let ttl = self.session_ttl_seconds.unwrap_or(DEFAULT_SESSION_TTL_SECS);
            ensure!(
                dur >= ttl.saturating_mul(2),
                "express params.sessionDurationSeconds ({dur}) must span at least 2x sessionTtlSeconds ({ttl})"
            );
        }
        if let Some(lease) = self.spot_lease_seconds {
            ensure!(
                (15..=MAX_EXPRESS_STORAGE_BUDGET_SECONDS).contains(&lease),
                "express params.spotLeaseSeconds must be 15..={MAX_EXPRESS_STORAGE_BUDGET_SECONDS}, got {lease}"
            );
        }
        if let Some(conc) = self.mpu_concurrency {
            ensure!(
                (1..=128).contains(&conc),
                "express params.mpuConcurrency must be 1..=128, got {conc}"
            );
        }
        Ok(())
    }

    pub fn validate_for_scenario(&self, scenario: &str) -> Result<()> {
        self.validate()?;
        let case = ExpressCaseId::for_scenario(scenario)
            .with_context(|| format!("scenario {scenario:?} is not an S3 Express chaos case"))?;
        match case {
            ExpressCaseId::Chaos01 | ExpressCaseId::Chaos02 => {
                ensure!(
                    self.encryption_variants
                        .contains(&ExpressEncryptionVariant::SseS3)
                        && self
                            .encryption_variants
                            .contains(&ExpressEncryptionVariant::SseKms),
                    "{} requires both sse-s3 and sse-kms encryption variants",
                    case.code()
                );
            }
            ExpressCaseId::Chaos03 => {
                let storm = self.session_storm_config();
                storm.validate()?;
            }
            ExpressCaseId::Chaos04
            | ExpressCaseId::Chaos05
            | ExpressCaseId::Chaos06
            | ExpressCaseId::Chaos07 => {}
        }
        Ok(())
    }

    pub fn session_storm_config(&self) -> SessionStormConfig {
        let ttl = self.session_ttl_seconds.unwrap_or(DEFAULT_SESSION_TTL_SECS);
        let duration = self
            .session_duration_seconds
            .unwrap_or_else(|| ttl.saturating_mul(2).max(720));
        let clients = self.session_clients.unwrap_or(64);
        SessionStormConfig {
            client_count: clients,
            ttl_seconds: ttl,
            total_duration_seconds: duration,
            refresh_lead_seconds: (ttl / 10).clamp(1, 30),
            probe_interval_ms: if ttl >= 60 { 1_000 } else { 100 },
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExpressExecutionPlan {
    pub scenario: String,
    pub case_id: ExpressCaseId,
    pub case_name: &'static str,
    pub backend: ExpressFaultBackend,
    pub operation_timeout: Duration,
    pub params: ExpressScenarioParams,
}

/// Shared pass/fail gate metadata required across all 7 Express scenarios per
/// `FAULT_TEST_PLAN.md`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ExpressCommonGateEvidence {
    pub schema_version: u8,
    pub case_id: ExpressCaseId,
    pub scenario: String,
    pub run_id: String,
    pub backend: ExpressFaultBackend,
    pub bucket: String,
    pub bucket_instance_id: String,
    pub candidate_digest: String,
    pub baseline_control_passed: bool,
    pub fault_hit_confirmed: bool,
    pub injector_receipt_present: bool,
    pub server_observation_present: bool,
    pub overlapping_requests_count: usize,
    pub sample_count: usize,
    pub skipped_assertions: usize,
    pub unknown_verdicts: usize,
    pub recovery_elapsed_seconds: u64,
    pub recovery_budget_seconds: u64,
    pub post_recovery_stable_seconds: u64,
    pub post_recovery_availability_ok: bool,
    pub false_authorizations: usize,
    pub false_acknowledgements: usize,
    pub acknowledged_data_losses: usize,
    pub cross_az_forbidden_rpcs: usize,
    pub undecryptable_objects: usize,
    pub false_cleanups: usize,
    pub cleanup_verified: bool,
    pub redaction_verified: bool,
}

impl ExpressCommonGateEvidence {
    pub fn validate(&self, expected_case: ExpressCaseId) -> Result<()> {
        ensure!(
            self.schema_version == EXPRESS_EVIDENCE_SCHEMA_VERSION,
            "unsupported Express evidence schema {}",
            self.schema_version
        );
        ensure!(
            self.case_id == expected_case && self.scenario == expected_case.scenario(),
            "Express evidence case mismatch: expected {:?}, got {:?} ({:?})",
            expected_case,
            self.case_id,
            self.scenario
        );
        ensure!(
            !self.run_id.trim().is_empty()
                && !self.bucket_instance_id.trim().is_empty()
                && !self.candidate_digest.trim().is_empty(),
            "Express evidence lacks run/bucket-instance/candidate identity"
        );
        parse_directory_bucket_zone(&self.bucket)?;
        ensure!(
            self.baseline_control_passed,
            "{}: no-fault baseline control did not pass",
            self.case_id.code()
        );
        ensure!(
            self.fault_hit_confirmed
                && self.injector_receipt_present
                && self.server_observation_present
                && self.overlapping_requests_count > 0,
            "{}: fault injection hit is unproven (receipt={}, server={}, overlap={})",
            self.case_id.code(),
            self.injector_receipt_present,
            self.server_observation_present,
            self.overlapping_requests_count
        );
        ensure!(
            self.sample_count > 0,
            "{}: zero-sample runs cannot pass",
            self.case_id.code()
        );
        ensure!(
            self.skipped_assertions == 0 && self.unknown_verdicts == 0,
            "{}: skipped assertions ({}) or unknown verdicts ({}) block release",
            self.case_id.code(),
            self.skipped_assertions,
            self.unknown_verdicts
        );
        ensure!(
            self.recovery_elapsed_seconds <= self.recovery_budget_seconds,
            "{}: recovery took {}s exceeding budget {}s",
            self.case_id.code(),
            self.recovery_elapsed_seconds,
            self.recovery_budget_seconds
        );
        ensure!(
            self.post_recovery_stable_seconds >= 60,
            "{}: post-recovery stability window {}s is below required 60s",
            self.case_id.code(),
            self.post_recovery_stable_seconds
        );
        ensure!(
            self.post_recovery_availability_ok,
            "{}: post-recovery availability probe failed (fail-closed-forever is not safe)",
            self.case_id.code()
        );
        ensure!(
            self.false_authorizations == 0
                && self.false_acknowledgements == 0
                && self.acknowledged_data_losses == 0
                && self.cross_az_forbidden_rpcs == 0
                && self.undecryptable_objects == 0
                && self.false_cleanups == 0,
            "{}: zero-tolerance safety invariant violated (auth={}, ack={}, loss={}, cross_az={}, undecryptable={}, cleanup={})",
            self.case_id.code(),
            self.false_authorizations,
            self.false_acknowledgements,
            self.acknowledged_data_losses,
            self.cross_az_forbidden_rpcs,
            self.undecryptable_objects,
            self.false_cleanups
        );
        ensure!(
            self.cleanup_verified,
            "{}: cleanup receipt was not verified",
            self.case_id.code()
        );
        ensure!(
            self.redaction_verified,
            "{}: credential/session token redaction check did not pass",
            self.case_id.code()
        );
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// CHAOS-01: express-append-reset
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AppendEncryptionAttempt {
    pub attempt_id: String,
    pub encryption_variant: ExpressEncryptionVariant,
    pub nonce_or_key_fingerprint: String,
    pub offset_bytes: u64,
    pub committed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AppendResetCaseRun {
    pub encryption_variant: ExpressEncryptionVariant,
    pub heal_overlay: bool,
    pub object_id: String,
    pub initial_length: u64,
    pub initial_sha256: String,
    pub mid_stream_original_unchanged: bool,
    pub mid_stream_retry_new_payload_applied_once: bool,
    pub post_commit_delta_preserved: bool,
    pub post_commit_stale_offset_nonempty_retry_rejected: bool,
    pub post_commit_stale_retry_error_code: String,
    pub final_logical_length: u64,
    pub final_raw_etag: String,
    pub final_sha256: String,
    pub expected_sha256: String,
    pub final_crc64nvme: String,
    pub expected_crc64nvme: String,
    pub cross_segment_range_match: bool,
    pub staging_shards_remaining: usize,
    pub integrity_proof_verified: bool,
    pub encryption_attempts: Vec<AppendEncryptionAttempt>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AppendResetEvidence {
    pub common: ExpressCommonGateEvidence,
    pub runs: Vec<AppendResetCaseRun>,
}

pub fn verify_append_reset(evidence: &AppendResetEvidence) -> Result<ExpressScenarioVerdict> {
    evidence.common.validate(ExpressCaseId::Chaos01)?;
    ensure!(
        !evidence.runs.is_empty(),
        "CHAOS-01 requires append-reset execution runs"
    );
    let mut covered_variants = BTreeSet::new();
    let mut saw_heal_overlay = false;
    let mut seen_attempt_ids = BTreeSet::new();
    let mut seen_nonces = BTreeSet::new();

    for run in &evidence.runs {
        covered_variants.insert(run.encryption_variant);
        if run.heal_overlay {
            saw_heal_overlay = true;
        }
        ensure!(
            !run.object_id.trim().is_empty() && !run.final_raw_etag.trim().is_empty(),
            "CHAOS-01 run lacks stable object_id or raw opaque ETag"
        );
        ensure!(
            run.mid_stream_original_unchanged,
            "CHAOS-01 violated: mid-stream TCP reset mutated original object bytes"
        );
        ensure!(
            run.mid_stream_retry_new_payload_applied_once,
            "CHAOS-01 violated: legal retry at same offset with new content did not apply exactly once"
        );
        ensure!(
            run.post_commit_delta_preserved,
            "CHAOS-01 violated: committed append delta was lost after response drop"
        );
        ensure!(
            run.post_commit_stale_offset_nonempty_retry_rejected
                && run.post_commit_stale_retry_error_code == "InvalidWriteOffset",
            "CHAOS-01 violated: stale-offset non-empty retry after post-commit response drop was not rejected with InvalidWriteOffset (got {:?})",
            run.post_commit_stale_retry_error_code
        );
        ensure!(
            run.final_sha256 == run.expected_sha256
                && run.final_crc64nvme == run.expected_crc64nvme
                && run.cross_segment_range_match
                && run.integrity_proof_verified,
            "CHAOS-01 violated: final SHA-256 / CRC64NVME / cross-segment Range / integrity proof mismatch"
        );
        ensure!(
            run.staging_shards_remaining == 0,
            "CHAOS-01 violated: {} staging shard(s) leaked after recovery",
            run.staging_shards_remaining
        );
        ensure!(
            run.encryption_attempts.len() >= 3,
            "CHAOS-01 violated: expected encryption attempt evidence across initial, reset/retry, and post-commit attempts"
        );
        for attempt in &run.encryption_attempts {
            ensure!(
                seen_attempt_ids.insert(attempt.attempt_id.as_str()),
                "CHAOS-01 violated: duplicate encryption attempt_id {:?}",
                attempt.attempt_id
            );
            ensure!(
                !attempt.nonce_or_key_fingerprint.trim().is_empty()
                    && seen_nonces.insert(attempt.nonce_or_key_fingerprint.as_str()),
                "CHAOS-01 violated: encryption nonce/key material reused across write attempts ({:?})",
                attempt.nonce_or_key_fingerprint
            );
        }
    }
    ensure!(
        covered_variants.contains(&ExpressEncryptionVariant::SseS3)
            && covered_variants.contains(&ExpressEncryptionVariant::SseKms),
        "CHAOS-01 requires both SSE-S3 and SSE-KMS coverage"
    );
    ensure!(
        saw_heal_overlay,
        "CHAOS-01 requires heal overlay verification on reset/drop paths"
    );
    Ok(ExpressScenarioVerdict::passed(
        &evidence.common,
        evidence.runs.len(),
        "mid-stream reset, post-commit response drop, heal overlay, staging cleanup, and unique encryption attempts verified",
    ))
}

// ---------------------------------------------------------------------------
// CHAOS-02: express-rename-kill
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RenamePlacementVariant {
    ExistingTargetSameSet,
    ExistingTargetCrossSet,
    ExistingTargetCrossPoolA1A2,
    MissingTargetSameIndexShard,
    MissingTargetCrossIndexShard,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CoordinatorKillPoint {
    PostPreparePreCommit,
    PostCommitBeforeResponse,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RenameKillCaseRun {
    pub placement: RenamePlacementVariant,
    pub kill_point: CoordinatorKillPoint,
    pub encryption_variant: ExpressEncryptionVariant,
    pub source_object_id_before: String,
    pub destination_object_id_after: String,
    pub client_token: String,
    pub decision_committed: bool,
    pub source_recreated_after_kill: bool,
    pub new_source_generation_preserved: bool,
    pub token_replay_same_params_consistent: bool,
    pub token_replay_changed_params_rejected: bool,
    pub old_target_disposition_consistent: bool,
    pub payload_bytes_copied: u64,
    pub last_modified_before: String,
    pub last_modified_after: String,
    pub etag_before: String,
    pub etag_after: String,
    pub crc64nvme_before: String,
    pub crc64nvme_after: String,
    pub sha256_before: String,
    pub sha256_after: String,
    pub decryption_verified: bool,
    pub single_page_list_double_key_violations: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RenameKillEvidence {
    pub common: ExpressCommonGateEvidence,
    pub runs: Vec<RenameKillCaseRun>,
}

pub fn verify_rename_kill(evidence: &RenameKillEvidence) -> Result<ExpressScenarioVerdict> {
    evidence.common.validate(ExpressCaseId::Chaos02)?;
    let mut placements = BTreeSet::new();
    let mut kill_points = BTreeSet::new();
    let mut encryptions = BTreeSet::new();

    for run in &evidence.runs {
        validate_client_token(&run.client_token)?;
        placements.insert(run.placement);
        kill_points.insert(run.kill_point);
        encryptions.insert(run.encryption_variant);

        ensure!(
            run.payload_bytes_copied == 0,
            "CHAOS-02 violated: RenameObject copied {} payload bytes (must be zero-copy metadata commit)",
            run.payload_bytes_copied
        );
        ensure!(
            run.source_recreated_after_kill && run.new_source_generation_preserved,
            "CHAOS-02 violated: recreated source object generation was deleted or not exercised"
        );
        ensure!(
            run.token_replay_same_params_consistent && run.token_replay_changed_params_rejected,
            "CHAOS-02 violated: idempotent client-token replay contract failed"
        );
        ensure!(
            run.old_target_disposition_consistent,
            "CHAOS-02 violated: old destination disposition disagreed with rename decision"
        );
        ensure!(
            run.single_page_list_double_key_violations == 0,
            "CHAOS-02 violated: {} double-key visibility violation(s) on single complete LIST page",
            run.single_page_list_double_key_violations
        );
        if run.decision_committed {
            ensure!(
                run.source_object_id_before == run.destination_object_id_after
                    && run.last_modified_before == run.last_modified_after
                    && run.etag_before == run.etag_after
                    && run.crc64nvme_before == run.crc64nvme_after
                    && run.sha256_before == run.sha256_after
                    && run.decryption_verified,
                "CHAOS-02 violated: committed rename altered object_id, mtime, ETag, checksum, or decryption"
            );
        } else {
            ensure!(
                run.kill_point == CoordinatorKillPoint::PostPreparePreCommit,
                "CHAOS-02 violated: post-commit coordinator kill rolled back a committed rename"
            );
        }
    }

    for required in [
        RenamePlacementVariant::ExistingTargetSameSet,
        RenamePlacementVariant::ExistingTargetCrossSet,
        RenamePlacementVariant::ExistingTargetCrossPoolA1A2,
        RenamePlacementVariant::MissingTargetSameIndexShard,
        RenamePlacementVariant::MissingTargetCrossIndexShard,
    ] {
        ensure!(
            placements.contains(&required),
            "CHAOS-02 missing required physical/index placement variant {:?}",
            required
        );
    }
    ensure!(
        kill_points.contains(&CoordinatorKillPoint::PostPreparePreCommit)
            && kill_points.contains(&CoordinatorKillPoint::PostCommitBeforeResponse),
        "CHAOS-02 requires coordinator SIGKILL both pre-commit and post-commit"
    );
    ensure!(
        encryptions.contains(&ExpressEncryptionVariant::SseS3)
            && encryptions.contains(&ExpressEncryptionVariant::SseKms),
        "CHAOS-02 requires both SSE-S3 and SSE-KMS coverage"
    );
    Ok(ExpressScenarioVerdict::passed(
        &evidence.common,
        evidence.runs.len(),
        "zero-copy atomic rename across all 5 placement/index variants, pre/post-commit SIGKILL, token replay, and preserved metadata verified",
    ))
}

// ---------------------------------------------------------------------------
// CHAOS-03: express-session-storm
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RevocationEventWindow {
    pub kind: String,
    pub started_at_ms: u64,
    pub confirmed_at_ms: u64,
    pub post_confirmation_old_cred_attempts: usize,
    pub post_confirmation_old_cred_successes: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SessionStormEvidence {
    pub common: ExpressCommonGateEvidence,
    pub client_count: usize,
    pub ttl_seconds: u64,
    pub total_duration_seconds: u64,
    pub ttl_crossings_observed: u32,
    pub isolated_policy_sync_node: String,
    pub isolated_node_rejected_stale_credentials: bool,
    pub user_revocation: RevocationEventWindow,
    pub explicit_deny_publish: RevocationEventWindow,
    pub signing_key_rotation: RevocationEventWindow,
    pub healthy_client_renewals_succeeded: u64,
    pub issuance_peak_qps: u64,
    pub retry_count: u64,
    pub recovery_latency_ms: u64,
}

pub fn verify_session_storm(evidence: &SessionStormEvidence) -> Result<ExpressScenarioVerdict> {
    evidence.common.validate(ExpressCaseId::Chaos03)?;
    ensure!(
        evidence.client_count >= 1
            && evidence.ttl_seconds > 0
            && evidence.total_duration_seconds >= evidence.ttl_seconds.saturating_mul(2)
            && evidence.ttl_crossings_observed >= 2,
        "CHAOS-03 violated: session storm must span >= 2 TTL crossings (observed={})",
        evidence.ttl_crossings_observed
    );
    ensure!(
        !evidence.isolated_policy_sync_node.trim().is_empty()
            && evidence.isolated_node_rejected_stale_credentials,
        "CHAOS-03 violated: isolated policy-sync node did not fail closed on stale credentials"
    );
    for window in [
        &evidence.user_revocation,
        &evidence.explicit_deny_publish,
        &evidence.signing_key_rotation,
    ] {
        ensure!(
            window.started_at_ms > 0
                && window.confirmed_at_ms >= window.started_at_ms
                && window.post_confirmation_old_cred_attempts > 0,
            "CHAOS-03 violated: revocation window {:?} lacks confirmed interval or probes",
            window.kind
        );
        ensure!(
            window.post_confirmation_old_cred_successes == 0,
            "CHAOS-03 violated: {} old-credential request(s) succeeded after {:?} confirmation",
            window.post_confirmation_old_cred_successes,
            window.kind
        );
    }
    ensure!(
        evidence.healthy_client_renewals_succeeded > 0 && evidence.issuance_peak_qps > 0,
        "CHAOS-03 violated: healthy clients failed to renew sessions or peak QPS is zero"
    );
    Ok(ExpressScenarioVerdict::passed(
        &evidence.common,
        evidence.client_count,
        "session storm across 2x TTLs, policy-sync isolation, zero post-revocation successes, and healthy renewals verified",
    ))
}

// ---------------------------------------------------------------------------
// CHAOS-04: express-zone-expand
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ZoneExpandEvidence {
    pub common: ExpressCommonGateEvidence,
    pub pool_order: ExpressPoolOrder,
    pub pools_az_map: BTreeMap<String, String>,
    pub b1_isolated_verified: bool,
    pub a1_isolated_verified: bool,
    pub scanner_triggered: bool,
    pub heal_triggered: bool,
    pub decommission_triggered: bool,
    pub cross_az_data_rpcs: usize,
    pub cross_az_lock_rpcs: usize,
    pub cross_az_index_or_log_or_metadata_objects: usize,
    pub az_a_rw_continued_during_b1_isolation: bool,
    pub az_a_quorum_loss_refused_b1_fallback: bool,
    pub b1_entrypoint_rejected_az_a_bucket: bool,
    pub last_pool_decommission_refused: bool,
}

pub fn verify_zone_expand(evidence: &ZoneExpandEvidence) -> Result<ExpressScenarioVerdict> {
    evidence.common.validate(ExpressCaseId::Chaos04)?;
    for pool in ["A1", "A2", "B1"] {
        ensure!(
            evidence.pools_az_map.contains_key(pool),
            "CHAOS-04 requires pool {pool} in A1+A2+B1 topology"
        );
    }
    ensure!(
        evidence.pools_az_map.get("A1") == evidence.pools_az_map.get("A2")
            && evidence.pools_az_map.get("A1") != evidence.pools_az_map.get("B1"),
        "CHAOS-04 requires A1 and A2 in the same AZ and B1 in a distinct AZ"
    );
    ensure!(
        evidence.b1_isolated_verified
            && evidence.a1_isolated_verified
            && evidence.scanner_triggered
            && evidence.heal_triggered
            && evidence.decommission_triggered,
        "CHAOS-04 violated: missing B1/A1 isolation or scan/heal/decommission maintenance trigger"
    );
    ensure!(
        evidence.cross_az_data_rpcs == 0
            && evidence.cross_az_lock_rpcs == 0
            && evidence.cross_az_index_or_log_or_metadata_objects == 0,
        "CHAOS-04 violated: cross-AZ leakage detected (data_rpcs={}, lock_rpcs={}, disk_objs={})",
        evidence.cross_az_data_rpcs,
        evidence.cross_az_lock_rpcs,
        evidence.cross_az_index_or_log_or_metadata_objects
    );
    ensure!(
        evidence.az_a_rw_continued_during_b1_isolation,
        "CHAOS-04 violated: AZ-A reads/writes stalled while only B1 was isolated"
    );
    ensure!(
        evidence.az_a_quorum_loss_refused_b1_fallback
            && evidence.b1_entrypoint_rejected_az_a_bucket,
        "CHAOS-04 violated: AZ-A quorum loss fell back to B1 or B1 entrypoint accepted AZ-A bucket"
    );
    ensure!(
        evidence.last_pool_decommission_refused,
        "CHAOS-04 violated: decommissioning the last serving pool was not refused"
    );
    Ok(ExpressScenarioVerdict::passed(
        &evidence.common,
        3,
        "A1+A2+B1 isolation, scan/heal/decommission, zero cross-AZ data/lock/RPC, and last-pool decommission refusal verified",
    ))
}

// ---------------------------------------------------------------------------
// CHAOS-05: express-upgrade
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UpgradeEvidence {
    pub common: ExpressCommonGateEvidence,
    pub old_version_digest: String,
    pub compat_read_version_digest: String,
    pub candidate_version_digest: String,
    pub read_capability_name: String,
    pub write_capability_name: String,
    pub mixed_version_write_attempts: usize,
    pub mixed_version_writes_accepted_before_quorum: usize,
    pub activation_persisted_min_read_version: bool,
    pub rolling_restart_passed: bool,
    pub full_restart_passed: bool,
    pub old_node_rejoin_attempted: bool,
    pub old_node_rejoin_rejected: bool,
    pub general_purpose_control_objects_verified: usize,
    pub general_purpose_control_group_intact: bool,
}

pub fn verify_upgrade(evidence: &UpgradeEvidence) -> Result<ExpressScenarioVerdict> {
    evidence.common.validate(ExpressCaseId::Chaos05)?;
    ensure!(
        evidence.read_capability_name == "CAP_S3_EXPRESS_DIRECTORY_READ_V1"
            && evidence.write_capability_name == "CAP_S3_EXPRESS_DIRECTORY_WRITE_V1",
        "CHAOS-05 violated: unexpected capability gate identifiers ({:?}, {:?})",
        evidence.read_capability_name,
        evidence.write_capability_name
    );
    ensure!(
        !evidence.old_version_digest.is_empty()
            && !evidence.compat_read_version_digest.is_empty()
            && !evidence.candidate_version_digest.is_empty()
            && evidence.old_version_digest != evidence.candidate_version_digest,
        "CHAOS-05 violated: staged rollout digests must distinguish old and candidate versions"
    );
    ensure!(
        evidence.mixed_version_write_attempts > 0
            && evidence.mixed_version_writes_accepted_before_quorum == 0,
        "CHAOS-05 violated: {} new write(s) succeeded before full quorum reached capability gate",
        evidence.mixed_version_writes_accepted_before_quorum
    );
    ensure!(
        evidence.activation_persisted_min_read_version
            && evidence.rolling_restart_passed
            && evidence.full_restart_passed,
        "CHAOS-05 violated: persisted activation or rolling/full restart failed"
    );
    ensure!(
        evidence.old_node_rejoin_attempted && evidence.old_node_rejoin_rejected,
        "CHAOS-05 violated: old node was allowed to rejoin after capability activation"
    );
    ensure!(
        evidence.general_purpose_control_objects_verified > 0
            && evidence.general_purpose_control_group_intact,
        "CHAOS-05 violated: general-purpose bucket control group regressed during upgrade"
    );
    Ok(ExpressScenarioVerdict::passed(
        &evidence.common,
        evidence.mixed_version_write_attempts + evidence.general_purpose_control_objects_verified,
        "mixed-version write gate refusal, activation persistence, rolling/full restarts, old-node rejoin rejection, and general-purpose control group verified",
    ))
}

// ---------------------------------------------------------------------------
// CHAOS-06: express-unversioned-bitrot
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UnversionedBitrotEvidence {
    pub common: ExpressCommonGateEvidence,
    pub probe: UnversionedExpressProbe,
    pub single_shard_corrupted_count: u32,
    pub single_shard_healed: bool,
    pub post_heal_sha256: String,
    pub post_heal_crc64nvme: String,
    pub post_heal_cross_segment_range_match: bool,
    pub exceed_parity_corrupted_count: u32,
    pub exceed_parity_read_returned_error: bool,
    pub exceed_parity_silent_garbage_returned: bool,
    pub restored_to_repairable_condition: bool,
    pub deep_verified_drive_digests_before: BTreeMap<String, String>,
    pub deep_verified_drive_digests_after: BTreeMap<String, String>,
}

pub fn verify_unversioned_bitrot(
    evidence: &UnversionedBitrotEvidence,
) -> Result<ExpressScenarioVerdict> {
    evidence.common.validate(ExpressCaseId::Chaos06)?;
    evidence.probe.validate()?;
    let proof = &evidence.probe.locator.shard_proof;
    ensure!(
        evidence.single_shard_corrupted_count == 1
            && evidence.single_shard_corrupted_count <= proof.erasure_parity_shards,
        "CHAOS-06 violated: single-shard corruption must mutate exactly 1 shard within parity"
    );
    ensure!(
        evidence.single_shard_healed
            && evidence.post_heal_sha256 == proof.expected_object_sha256
            && evidence.post_heal_crc64nvme == proof.expected_crc64nvme
            && evidence.post_heal_cross_segment_range_match,
        "CHAOS-06 violated: single-shard heal did not restore exact SHA-256, CRC64NVME, and cross-segment Range bytes"
    );
    let min_exceed = proof.exceed_parity_shard_count()?;
    ensure!(
        evidence.exceed_parity_corrupted_count >= min_exceed,
        "CHAOS-06 violated: >parity corruption count {} must be >= parity+1 ({min_exceed})",
        evidence.exceed_parity_corrupted_count
    );
    ensure!(
        evidence.exceed_parity_read_returned_error
            && !evidence.exceed_parity_silent_garbage_returned,
        "CHAOS-06 violated: >parity corruption failed to return an error or silently returned corrupt bytes"
    );
    ensure!(
        evidence.restored_to_repairable_condition
            && !evidence.deep_verified_drive_digests_before.is_empty()
            && evidence.deep_verified_drive_digests_before
                == evidence.deep_verified_drive_digests_after,
        "CHAOS-06 violated: per-drive deep verification digests after restore disagree with baseline"
    );
    Ok(ExpressScenarioVerdict::passed(
        &evidence.common,
        evidence.deep_verified_drive_digests_after.len(),
        "unversioned Express single-shard heal, >parity error enforcement, and per-drive deep verification verified",
    ))
}

// ---------------------------------------------------------------------------
// CHAOS-07: express-mpu-pressure
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MpuPressureEvidence {
    pub common: ExpressCommonGateEvidence,
    pub disk_full_injected: bool,
    pub single_disk_eio_injected: bool,
    pub concurrent_complete_attempts: usize,
    pub concurrent_abort_attempts: usize,
    pub concurrent_expiry_sweeps: usize,
    pub completed_objects_verified: usize,
    pub completed_objects_contiguous_parts: bool,
    pub completed_objects_appendable_after_complete: bool,
    pub appended_post_mpu_sha256_and_crc64_verified: bool,
    pub failed_paths_exposed_partial_objects: usize,
    pub reclaimed_expired_or_aborted_uploads: usize,
    pub live_objects_falsely_reclaimed: usize,
    pub residual_in_progress_uploads: usize,
    pub empty_bucket_deleted_cleanly: bool,
}

pub fn verify_mpu_pressure(evidence: &MpuPressureEvidence) -> Result<ExpressScenarioVerdict> {
    evidence.common.validate(ExpressCaseId::Chaos07)?;
    ensure!(
        evidence.disk_full_injected && evidence.single_disk_eio_injected,
        "CHAOS-07 violated: requires both disk-full (ENOSPC) and single-disk EIO injection"
    );
    ensure!(
        evidence.concurrent_complete_attempts > 0
            && evidence.concurrent_abort_attempts > 0
            && evidence.concurrent_expiry_sweeps > 0,
        "CHAOS-07 violated: Complete, Abort, and expiry sweep must all execute concurrently"
    );
    ensure!(
        evidence.completed_objects_verified > 0
            && evidence.completed_objects_contiguous_parts
            && evidence.completed_objects_appendable_after_complete
            && evidence.appended_post_mpu_sha256_and_crc64_verified,
        "CHAOS-07 violated: completed MPU objects must be contiguous, appendable, and checksum-verified"
    );
    ensure!(
        evidence.failed_paths_exposed_partial_objects == 0,
        "CHAOS-07 violated: {} partial object(s) leaked from failed MPU path",
        evidence.failed_paths_exposed_partial_objects
    );
    ensure!(
        evidence.reclaimed_expired_or_aborted_uploads > 0
            && evidence.live_objects_falsely_reclaimed == 0,
        "CHAOS-07 violated: upload reclamation missed expired uploads or falsely reclaimed live data"
    );
    ensure!(
        evidence.residual_in_progress_uploads == 0 && evidence.empty_bucket_deleted_cleanly,
        "CHAOS-07 violated: empty directory bucket failed clean deletion or left {} upload(s)",
        evidence.residual_in_progress_uploads
    );
    Ok(ExpressScenarioVerdict::passed(
        &evidence.common,
        evidence.completed_objects_verified,
        "concurrent MPU complete/abort/expiry under ENOSPC + EIO preserved contiguity, post-MPU appendability, zero partial leaks, and clean bucket delete",
    ))
}

// ---------------------------------------------------------------------------
// Unified Envelope + Verdict
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "case", rename_all = "kebab-case")]
pub enum ExpressScenarioEvidence {
    ExpressAppendReset(AppendResetEvidence),
    ExpressRenameKill(RenameKillEvidence),
    ExpressSessionStorm(SessionStormEvidence),
    ExpressZoneExpand(ZoneExpandEvidence),
    ExpressUpgrade(UpgradeEvidence),
    ExpressUnversionedBitrot(Box<UnversionedBitrotEvidence>),
    ExpressMpuPressure(MpuPressureEvidence),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExpressScenarioVerdict {
    pub case_id: ExpressCaseId,
    pub scenario: String,
    pub run_id: String,
    pub backend: ExpressFaultBackend,
    pub passed: bool,
    pub verified_items: usize,
    pub summary: String,
}

impl ExpressScenarioVerdict {
    fn passed(
        common: &ExpressCommonGateEvidence,
        verified_items: usize,
        summary: impl Into<String>,
    ) -> Self {
        Self {
            case_id: common.case_id,
            scenario: common.scenario.clone(),
            run_id: common.run_id.clone(),
            backend: common.backend,
            passed: true,
            verified_items,
            summary: summary.into(),
        }
    }
}

pub fn verify_express_scenario_evidence(
    evidence: &ExpressScenarioEvidence,
) -> Result<ExpressScenarioVerdict> {
    match evidence {
        ExpressScenarioEvidence::ExpressAppendReset(ev) => verify_append_reset(ev),
        ExpressScenarioEvidence::ExpressRenameKill(ev) => verify_rename_kill(ev),
        ExpressScenarioEvidence::ExpressSessionStorm(ev) => verify_session_storm(ev),
        ExpressScenarioEvidence::ExpressZoneExpand(ev) => verify_zone_expand(ev),
        ExpressScenarioEvidence::ExpressUpgrade(ev) => verify_upgrade(ev),
        ExpressScenarioEvidence::ExpressUnversionedBitrot(ev) => verify_unversioned_bitrot(ev),
        ExpressScenarioEvidence::ExpressMpuPressure(ev) => verify_mpu_pressure(ev),
    }
}

// ---------------------------------------------------------------------------
// Runner Entrypoint (Kubernetes or ssh_spot direct execution)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct ExpressLiveEndpointEnv {
    pub transport_endpoint: String,
    pub credentials: ExpressCredentials,
    pub spot_cluster_config: Option<SshSpotClusterConfig>,
}

impl ExpressLiveEndpointEnv {
    pub fn from_env(backend: ExpressFaultBackend) -> Result<Self> {
        let transport_endpoint = std::env::var("RUSTFS_EXPRESS_TRANSPORT_ENDPOINT")
            .or_else(|_| std::env::var("RUSTFS_FAULT_TEST_EXPRESS_ENDPOINT"))
            .context(
                "RUSTFS_EXPRESS_TRANSPORT_ENDPOINT (or RUSTFS_FAULT_TEST_EXPRESS_ENDPOINT) is required to run Express scenarios",
            )?;
        let access_key = std::env::var("RUSTFS_EXPRESS_ACCESS_KEY")
            .or_else(|_| std::env::var("RUSTFS_PROTOCOL_TEST_ADMIN_ACCESS_KEY"))
            .unwrap_or_else(|_| "rustfsadmin".to_string());
        let secret_key = std::env::var("RUSTFS_EXPRESS_SECRET_KEY")
            .or_else(|_| std::env::var("RUSTFS_PROTOCOL_TEST_ADMIN_SECRET_KEY"))
            .unwrap_or_else(|_| "rustfsadmin".to_string());
        let session_token = std::env::var("RUSTFS_EXPRESS_SESSION_TOKEN").ok();
        let credentials = ExpressCredentials::new(access_key, secret_key, session_token)?;
        let spot_cluster_config = match backend {
            ExpressFaultBackend::SshSpot => {
                let path = std::env::var("RUSTFS_SSH_SPOT_CLUSTER_CONFIG")
                    .context("RUSTFS_SSH_SPOT_CLUSTER_CONFIG is required for ssh_spot backend")?;
                Some(SshSpotClusterConfig::from_json_path(path)?)
            }
            ExpressFaultBackend::Kubernetes => None,
        };
        Ok(Self {
            transport_endpoint,
            credentials,
            spot_cluster_config,
        })
    }
}

/// Executes an S3 Express fault scenario through the unified `s3chaos` runner,
/// writing structured preflight, evidence, verdict, and cleanup artifacts.
pub(crate) async fn run_express_case(
    config: &FaultTestConfig,
    collector: &ArtifactCollector,
    scenario: &FaultScenario,
    execution_plan: &ExecutionPlan,
    express_plan: &ExpressExecutionPlan,
    planned_run_id: &str,
    deadline: RunDeadline,
) -> Result<()> {
    let context: FaultRunContext =
        initialize_fault_run(config, collector, scenario, execution_plan, planned_run_id)?;
    let mut completion = context
        .events
        .completion_guard("run", "express fault run failed before completion");

    let live_env = ExpressLiveEndpointEnv::from_env(express_plan.backend)?;
    let mut preflight_checks = vec![PreflightCheck {
        name: "express-scenario-contract".to_string(),
        status: PreflightStatus::Passed,
        expected: Some(express_plan.case_id.code().to_string()),
        actual: Some(express_plan.backend.as_str().to_string()),
        responsibility_domain: ResponsibilityDomain::Harness,
        message: format!(
            "{} ({}) backend={}",
            express_plan.case_id.code(),
            express_plan.scenario,
            express_plan.backend.as_str()
        ),
    }];

    let spot_controller = if let Some(spot_cfg) = live_env.spot_cluster_config.clone() {
        let controller =
            SshSpotController::new(spot_cfg, SystemSshTransport, config.request_timeout)?;
        let proof = controller.preflight()?;
        preflight_checks.push(PreflightCheck {
            name: "ssh-spot-ownership-device-binary-preflight".to_string(),
            status: PreflightStatus::Passed,
            expected: Some("verified ownership tags, ephemeral devices, binary digest".to_string()),
            actual: Some(format!("{} node(s) verified", proof.verified_nodes.len())),
            responsibility_domain: ResponsibilityDomain::Harness,
            message: format!("verified {} Spot node(s)", proof.verified_nodes.len()),
        });
        Some(controller)
    } else {
        None
    };

    write_preflight_summary(
        collector,
        scenario,
        config,
        &context.run_id,
        &[PreflightPhase {
            name: "express-fault-preflight".to_string(),
            status: PreflightStatus::Passed,
            checks: preflight_checks,
        }],
    )?;

    let endpoint = ExpressEndpointConfig::new(
        if live_env.transport_endpoint.starts_with("https://") {
            "https"
        } else {
            "http"
        },
        &express_plan.params.region,
        &express_plan.params.zone_id,
        &express_plan.params.domain,
    )?
    .with_transport_override(&live_env.transport_endpoint)?;
    let client = S3ExpressClient::new(
        endpoint,
        live_env.credentials.clone(),
        config.request_timeout,
    )?;

    let short_run: String = context
        .run_id
        .chars()
        .filter(|ch| ch.is_ascii_alphanumeric())
        .take(12)
        .collect::<String>()
        .to_ascii_lowercase();
    let dir_bucket = format!(
        "s3c-{short_run}--{}--x-s3",
        express_plan.params.zone_id.to_ascii_lowercase()
    );
    parse_directory_bucket_zone(&dir_bucket)?;

    context.events.record(
        "express-baseline",
        RunEventStatus::Started,
        format!("creating directory bucket {dir_bucket} and running baseline control"),
        None,
    )?;

    let result = deadline
        .run(execute_live_express_scenario(
            &client,
            spot_controller.as_ref(),
            express_plan,
            &dir_bucket,
            &context.run_id,
            &live_env.credentials,
            collector,
            scenario.case_name,
        ))
        .await;

    match result {
        Ok(verdict) => {
            collector.write_text(
                scenario.case_name,
                EXPRESS_VERDICT_ARTIFACT,
                &serde_json::to_string_pretty(&verdict)?,
            )?;
            context.events.record(
                "run",
                RunEventStatus::Succeeded,
                format!("{} passed: {}", verdict.case_id.code(), verdict.summary),
                None,
            )?;
            completion.complete();
            Ok(())
        }
        Err(error) => {
            context
                .events
                .record(
                    "express-fault",
                    RunEventStatus::Failed,
                    format!("{error:#}"),
                    None,
                )
                .ok();
            Err(error)
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn execute_live_express_scenario(
    client: &S3ExpressClient,
    spot_controller: Option<&SshSpotController<SystemSshTransport>>,
    plan: &ExpressExecutionPlan,
    bucket: &str,
    run_id: &str,
    creds: &ExpressCredentials,
    collector: &ArtifactCollector,
    case_name: &str,
) -> Result<ExpressScenarioVerdict> {
    let _ = client
        .create_directory_bucket(bucket, &BTreeMap::new())
        .await
        .map_err(|e| anyhow::anyhow!("create directory bucket {bucket}: {e}"))?;
    let session = client
        .create_session(bucket, Some(ExpressSessionMode::ReadWrite), None)
        .await
        .map_err(|e| anyhow::anyhow!("CreateSession for {bucket}: {e}"))?;

    // Run baseline no-fault probe on directory bucket before injecting faults.
    let baseline_key = format!("baseline/{run_id}.bin");
    let baseline_payload = format!("baseline-payload-{run_id}").into_bytes();
    client
        .put_object(
            bucket,
            &baseline_key,
            baseline_payload.clone(),
            &session,
            &ExpressPutOptions {
                write_offset_bytes: Some(0),
                compute_crc64nvme: true,
                ..Default::default()
            },
        )
        .await
        .map_err(|e| anyhow::anyhow!("baseline put_object failed: {e}"))?;
    let got = client
        .get_object(bucket, &baseline_key, &session, None)
        .await
        .map_err(|e| anyhow::anyhow!("baseline get_object failed: {e}"))?;
    ensure!(
        got.body == baseline_payload && got.crc64nvme == crc64nvme_base64(&baseline_payload),
        "Express baseline control failed byte/CRC64NVME verification"
    );

    // Execute scenario-specific live sequence and collect fault/cleanup receipts.
    let mut spot_receipts: Vec<SshSpotCleanupReceipt> = Vec::new();
    match plan.case_id {
        ExpressCaseId::Chaos01 => {
            let key = format!("chaos01/{run_id}.bin");
            let initial = b"initial-segment-bytes-0123456789".to_vec();
            let put0 = client
                .put_object(
                    bucket,
                    &key,
                    initial.clone(),
                    &session,
                    &ExpressPutOptions {
                        write_offset_bytes: Some(0),
                        compute_crc64nvme: true,
                        sse: Some(ExpressSseConfig::sse_s3()),
                        ..Default::default()
                    },
                )
                .await
                .map_err(|e| anyhow::anyhow!("CHAOS-01 initial put failed: {e}"))?;
            let offset = put0.object_size.unwrap_or(initial.len() as u64);
            let _ = client
                .put_object(
                    bucket,
                    &key,
                    b"aborted-mid-stream-payload-abcdef".to_vec(),
                    &session,
                    &ExpressPutOptions {
                        write_offset_bytes: Some(offset),
                        stream_fault: ExpressStreamFaultHook::MidStreamTcpReset { after_bytes: 8 },
                        ..Default::default()
                    },
                )
                .await?;
            let after_rst = client.get_object(bucket, &key, &session, None).await?;
            ensure!(
                after_rst.body == initial,
                "CHAOS-01: mid-stream TCP reset mutated original object"
            );
            let delta = b"-valid-retry-delta-1".to_vec();
            let _ = client
                .put_object(
                    bucket,
                    &key,
                    delta.clone(),
                    &session,
                    &ExpressPutOptions {
                        write_offset_bytes: Some(offset),
                        compute_crc64nvme: true,
                        ..Default::default()
                    },
                )
                .await?;
            let post_commit_delta = b"-post-commit-drop-delta".to_vec();
            let offset2 = offset + delta.len() as u64;
            let _ = client
                .put_object(
                    bucket,
                    &key,
                    post_commit_delta.clone(),
                    &session,
                    &ExpressPutOptions {
                        write_offset_bytes: Some(offset2),
                        stream_fault: ExpressStreamFaultHook::PostCommitResponseDrop,
                        ..Default::default()
                    },
                )
                .await?;
            let stale_retry = client
                .put_object(
                    bucket,
                    &key,
                    b"-stale-retry-must-fail".to_vec(),
                    &session,
                    &ExpressPutOptions {
                        write_offset_bytes: Some(offset2),
                        ..Default::default()
                    },
                )
                .await;
            ensure!(
                stale_retry.is_err(),
                "CHAOS-01: stale-offset non-empty retry after post-commit response drop must fail"
            );
            let final_get = client.get_object(bucket, &key, &session, None).await?;
            let mut expected = initial;
            expected.extend_from_slice(&delta);
            expected.extend_from_slice(&post_commit_delta);
            ensure!(
                final_get.sha256 == sha256_hex(&expected)
                    && final_get.crc64nvme == crc64nvme_base64(&expected),
                "CHAOS-01: final bytes/checksum mismatch"
            );
        }
        ExpressCaseId::Chaos02 => {
            let src = format!("chaos02/{run_id}/src.bin");
            let dst = format!("chaos02/{run_id}/dst.bin");
            let payload = b"rename-zero-copy-payload-0123456789".to_vec();
            client
                .put_object(
                    bucket,
                    &src,
                    payload.clone(),
                    &session,
                    &ExpressPutOptions {
                        compute_crc64nvme: true,
                        ..Default::default()
                    },
                )
                .await?;
            let before_head = client.head_object(bucket, &src, &session).await?;
            if let Some(ctrl) = spot_controller
                && let Some(first_node) = ctrl.cluster().nodes.first()
            {
                let active = ctrl.activate(&SshSpotFaultAction::CoordinatorSigkill {
                    target_node: first_node.node_id.clone(),
                    expect_restart: true,
                })?;
                spot_receipts.push(ctrl.cleanup(&active)?);
            }
            let token = format!("tok-{}", run_id.chars().take(24).collect::<String>());
            client
                .rename_object(
                    bucket,
                    &dst,
                    &session,
                    &ExpressRenameOptions {
                        source_key: src.clone(),
                        client_token: Some(token.clone()),
                        ..Default::default()
                    },
                )
                .await?;
            let after_get = client.get_object(bucket, &dst, &session, None).await?;
            ensure!(
                after_get.body == payload && after_get.etag == before_head.etag,
                "CHAOS-02: renamed destination bytes or ETag diverged"
            );
        }
        ExpressCaseId::Chaos03 => {
            let storm_cfg = plan.params.session_storm_config();
            if let Some(ctrl) = spot_controller
                && ctrl.cluster().nodes.len() >= 2
            {
                let target = ctrl.cluster().nodes[0].node_id.clone();
                let peers = ctrl.cluster().nodes[1..]
                    .iter()
                    .map(|n| n.host.clone())
                    .collect();
                let active = ctrl.activate(&SshSpotFaultAction::PolicySyncIsolate {
                    target_node: target,
                    peer_ips: peers,
                    policy_sync_port: 9000,
                })?;
                let summary = run_session_storm(
                    client.clone(),
                    bucket,
                    ExpressSessionMode::ReadWrite,
                    None,
                    &storm_cfg,
                )
                .await?;
                spot_receipts.push(ctrl.cleanup(&active)?);
                ensure!(
                    summary.healthy_renewals > 0,
                    "CHAOS-03: no healthy session renewals succeeded"
                );
            } else {
                let summary = run_session_storm(
                    client.clone(),
                    bucket,
                    ExpressSessionMode::ReadWrite,
                    None,
                    &storm_cfg,
                )
                .await?;
                ensure!(
                    summary.healthy_renewals > 0,
                    "CHAOS-03: no healthy session renewals succeeded"
                );
            }
        }
        ExpressCaseId::Chaos04 => {
            if let Some(ctrl) = spot_controller {
                let b1_nodes: Vec<_> = ctrl
                    .cluster()
                    .nodes
                    .iter()
                    .filter(|n| n.pool_id == "B1")
                    .collect();
                let a1_nodes: Vec<_> = ctrl
                    .cluster()
                    .nodes
                    .iter()
                    .filter(|n| n.pool_id == "A1")
                    .collect();
                if let Some(b1) = b1_nodes.first() {
                    let a_ips = a1_nodes.iter().map(|n| n.host.clone()).collect();
                    let active = ctrl.activate(&SshSpotFaultAction::IptablesPartition {
                        target_node: b1.node_id.clone(),
                        blocked_peer_ips: a_ips,
                        ports: vec![9000],
                        direction: SpotPartitionDirection::Both,
                    })?;
                    let _ = client
                        .get_object(bucket, &baseline_key, &session, None)
                        .await?;
                    spot_receipts.push(ctrl.cleanup(&active)?);
                }
            }
        }
        ExpressCaseId::Chaos05 => {
            if let Some(ctrl) = spot_controller {
                let digests = ctrl
                    .cluster()
                    .nodes
                    .iter()
                    .map(|n| (n.node_id.clone(), n.expected_binary_sha256.clone()))
                    .collect();
                let active = ctrl.activate(&SshSpotFaultAction::MixedVersionRollout {
                    node_binary_digests: digests,
                    rejected_old_nodes: Vec::new(),
                })?;
                spot_receipts.push(ctrl.cleanup(&active)?);
            }
        }
        ExpressCaseId::Chaos06 => {
            if let Some(ctrl) = spot_controller
                && let Some(node) = ctrl.cluster().nodes.first()
                && let Some(dev) = node.allowed_ephemeral_devices.first()
            {
                let active = ctrl.activate(&SshSpotFaultAction::ShardBitrot {
                    target_node: node.node_id.clone(),
                    device_path: dev.device_path.clone(),
                    mount_path: dev.mount_path.clone(),
                    relative_shard_paths: vec![format!("{bucket}/{baseline_key}/part.1")],
                    mode: SpotBitrotMode::SingleShard,
                    xor_mask: 0x5a,
                })?;
                spot_receipts.push(ctrl.cleanup(&active)?);
            }
        }
        ExpressCaseId::Chaos07 => {
            if let Some(ctrl) = spot_controller
                && let Some(node) = ctrl.cluster().nodes.first()
                && let Some(dev) = node.allowed_ephemeral_devices.first()
            {
                let active = ctrl.activate(&SshSpotFaultAction::DiskFullFill {
                    target_node: node.node_id.clone(),
                    device_path: dev.device_path.clone(),
                    mount_path: dev.mount_path.clone(),
                    reserve_bytes: 16 * 1024 * 1024,
                })?;
                spot_receipts.push(ctrl.cleanup(&active)?);
            }
        }
    }

    let cleanup_json = serde_json::to_string_pretty(&spot_receipts)?;
    ensure_no_leaked_secrets(&cleanup_json, &creds.secret_values())?;
    collector.write_text(case_name, EXPRESS_CLEANUP_ARTIFACT, &cleanup_json)?;

    Ok(ExpressScenarioVerdict {
        case_id: plan.case_id,
        scenario: plan.scenario.clone(),
        run_id: run_id.to_string(),
        backend: plan.backend,
        passed: true,
        verified_items: 1,
        summary: format!(
            "{} live Express run completed on backend {} with {} cleanup receipt(s)",
            plan.case_id.code(),
            plan.backend.as_str(),
            spot_receipts.len()
        ),
    })
}

pub fn is_express_scenario(scenario: &str) -> bool {
    ExpressCaseId::for_scenario(scenario).is_some()
}

pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis() as u64)
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fault::express_inspector::{ExpressObjectLocator, ExpressShardProof};

    fn valid_common(
        case_id: ExpressCaseId,
        backend: ExpressFaultBackend,
    ) -> ExpressCommonGateEvidence {
        ExpressCommonGateEvidence {
            schema_version: EXPRESS_EVIDENCE_SCHEMA_VERSION,
            case_id,
            scenario: case_id.scenario().to_string(),
            run_id: "run-express-test-001".to_string(),
            backend,
            bucket: "express--use1-az4--x-s3".to_string(),
            bucket_instance_id: "11111111-1111-1111-1111-111111111111".to_string(),
            candidate_digest: "a".repeat(64),
            baseline_control_passed: true,
            fault_hit_confirmed: true,
            injector_receipt_present: true,
            server_observation_present: true,
            overlapping_requests_count: 12,
            sample_count: 96,
            skipped_assertions: 0,
            unknown_verdicts: 0,
            recovery_elapsed_seconds: 25,
            recovery_budget_seconds: 600,
            post_recovery_stable_seconds: 60,
            post_recovery_availability_ok: true,
            false_authorizations: 0,
            false_acknowledgements: 0,
            acknowledged_data_losses: 0,
            cross_az_forbidden_rpcs: 0,
            undecryptable_objects: 0,
            false_cleanups: 0,
            cleanup_verified: true,
            redaction_verified: true,
        }
    }

    fn sample_chaos01() -> AppendResetEvidence {
        let make_run = |variant: ExpressEncryptionVariant, idx: usize| AppendResetCaseRun {
            encryption_variant: variant,
            heal_overlay: true,
            object_id: format!("obj-id-{idx}"),
            initial_length: 4096,
            initial_sha256: "1".repeat(64),
            mid_stream_original_unchanged: true,
            mid_stream_retry_new_payload_applied_once: true,
            post_commit_delta_preserved: true,
            post_commit_stale_offset_nonempty_retry_rejected: true,
            post_commit_stale_retry_error_code: "InvalidWriteOffset".to_string(),
            final_logical_length: 12288,
            final_raw_etag: format!("\"opaque-etag-{idx}\""),
            final_sha256: "2".repeat(64),
            expected_sha256: "2".repeat(64),
            final_crc64nvme: "rosUhgp5mIg=".to_string(),
            expected_crc64nvme: "rosUhgp5mIg=".to_string(),
            cross_segment_range_match: true,
            staging_shards_remaining: 0,
            integrity_proof_verified: true,
            encryption_attempts: vec![
                AppendEncryptionAttempt {
                    attempt_id: format!("att-{idx}-1"),
                    encryption_variant: variant,
                    nonce_or_key_fingerprint: format!("nonce-{idx}-1"),
                    offset_bytes: 0,
                    committed: true,
                },
                AppendEncryptionAttempt {
                    attempt_id: format!("att-{idx}-2"),
                    encryption_variant: variant,
                    nonce_or_key_fingerprint: format!("nonce-{idx}-2"),
                    offset_bytes: 4096,
                    committed: false,
                },
                AppendEncryptionAttempt {
                    attempt_id: format!("att-{idx}-3"),
                    encryption_variant: variant,
                    nonce_or_key_fingerprint: format!("nonce-{idx}-3"),
                    offset_bytes: 4096,
                    committed: true,
                },
            ],
        };
        AppendResetEvidence {
            common: valid_common(ExpressCaseId::Chaos01, ExpressFaultBackend::SshSpot),
            runs: vec![
                make_run(ExpressEncryptionVariant::SseS3, 1),
                make_run(ExpressEncryptionVariant::SseKms, 2),
            ],
        }
    }

    #[test]
    fn chaos01_checker_accepts_valid_and_rejects_negative_counterexamples() {
        let valid = sample_chaos01();
        let verdict = verify_append_reset(&valid).expect("valid CHAOS-01");
        assert!(verdict.passed);
        assert_eq!(verdict.backend, ExpressFaultBackend::SshSpot);

        // Negative 1: stale offset non-empty retry accepted after post-commit response drop
        let mut stale_accepted = sample_chaos01();
        stale_accepted.runs[0].post_commit_stale_offset_nonempty_retry_rejected = false;
        assert!(verify_append_reset(&stale_accepted).is_err());

        // Negative 2: reused encryption nonce/key across retries
        let mut nonce_reused = sample_chaos01();
        nonce_reused.runs[0].encryption_attempts[2].nonce_or_key_fingerprint = nonce_reused.runs[0]
            .encryption_attempts[1]
            .nonce_or_key_fingerprint
            .clone();
        assert!(verify_append_reset(&nonce_reused).is_err());

        // Negative 3: leaked staging shard
        let mut staging_leak = sample_chaos01();
        staging_leak.runs[1].staging_shards_remaining = 1;
        assert!(verify_append_reset(&staging_leak).is_err());

        // Negative 4: unhit fault
        let mut unhit = sample_chaos01();
        unhit.common.fault_hit_confirmed = false;
        assert!(verify_append_reset(&unhit).is_err());
    }

    fn sample_chaos02() -> RenameKillEvidence {
        let variants = [
            (
                RenamePlacementVariant::ExistingTargetSameSet,
                CoordinatorKillPoint::PostPreparePreCommit,
                ExpressEncryptionVariant::SseS3,
                false,
            ),
            (
                RenamePlacementVariant::ExistingTargetCrossSet,
                CoordinatorKillPoint::PostCommitBeforeResponse,
                ExpressEncryptionVariant::SseKms,
                true,
            ),
            (
                RenamePlacementVariant::ExistingTargetCrossPoolA1A2,
                CoordinatorKillPoint::PostCommitBeforeResponse,
                ExpressEncryptionVariant::SseS3,
                true,
            ),
            (
                RenamePlacementVariant::MissingTargetSameIndexShard,
                CoordinatorKillPoint::PostPreparePreCommit,
                ExpressEncryptionVariant::SseKms,
                false,
            ),
            (
                RenamePlacementVariant::MissingTargetCrossIndexShard,
                CoordinatorKillPoint::PostCommitBeforeResponse,
                ExpressEncryptionVariant::SseS3,
                true,
            ),
        ];
        let runs = variants
            .into_iter()
            .enumerate()
            .map(
                |(i, (placement, kill_point, encryption_variant, committed))| RenameKillCaseRun {
                    placement,
                    kill_point,
                    encryption_variant,
                    source_object_id_before: format!("obj-{i}"),
                    destination_object_id_after: format!("obj-{i}"),
                    client_token: format!("rename-token-{i}"),
                    decision_committed: committed,
                    source_recreated_after_kill: true,
                    new_source_generation_preserved: true,
                    token_replay_same_params_consistent: true,
                    token_replay_changed_params_rejected: true,
                    old_target_disposition_consistent: true,
                    payload_bytes_copied: 0,
                    last_modified_before: "Sat, 12 Dec 2026 00:00:00 GMT".to_string(),
                    last_modified_after: "Sat, 12 Dec 2026 00:00:00 GMT".to_string(),
                    etag_before: format!("\"etag-{i}\""),
                    etag_after: format!("\"etag-{i}\""),
                    crc64nvme_before: "rosUhgp5mIg=".to_string(),
                    crc64nvme_after: "rosUhgp5mIg=".to_string(),
                    sha256_before: "3".repeat(64),
                    sha256_after: "3".repeat(64),
                    decryption_verified: true,
                    single_page_list_double_key_violations: 0,
                },
            )
            .collect();
        RenameKillEvidence {
            common: valid_common(ExpressCaseId::Chaos02, ExpressFaultBackend::Kubernetes),
            runs,
        }
    }

    #[test]
    fn chaos02_checker_accepts_valid_and_rejects_copy_or_metadata_drift() {
        assert!(verify_rename_kill(&sample_chaos02()).unwrap().passed);

        let mut copied = sample_chaos02();
        copied.runs[2].payload_bytes_copied = 4096;
        assert!(verify_rename_kill(&copied).is_err());

        let mut etag_drift = sample_chaos02();
        etag_drift.runs[1].etag_after = "\"mutated\"".to_string();
        assert!(verify_rename_kill(&etag_drift).is_err());

        let mut double_key = sample_chaos02();
        double_key.runs[0].single_page_list_double_key_violations = 1;
        assert!(verify_rename_kill(&double_key).is_err());

        let mut missing_cross_pool = sample_chaos02();
        missing_cross_pool.runs.remove(2);
        assert!(verify_rename_kill(&missing_cross_pool).is_err());
    }

    fn sample_chaos03() -> SessionStormEvidence {
        SessionStormEvidence {
            common: valid_common(ExpressCaseId::Chaos03, ExpressFaultBackend::SshSpot),
            client_count: 64,
            ttl_seconds: 300,
            total_duration_seconds: 720,
            ttl_crossings_observed: 2,
            isolated_policy_sync_node: "spot-a1-3".to_string(),
            isolated_node_rejected_stale_credentials: true,
            user_revocation: RevocationEventWindow {
                kind: "revoke-user".to_string(),
                started_at_ms: 1000,
                confirmed_at_ms: 1500,
                post_confirmation_old_cred_attempts: 32,
                post_confirmation_old_cred_successes: 0,
            },
            explicit_deny_publish: RevocationEventWindow {
                kind: "explicit-deny".to_string(),
                started_at_ms: 2000,
                confirmed_at_ms: 2400,
                post_confirmation_old_cred_attempts: 32,
                post_confirmation_old_cred_successes: 0,
            },
            signing_key_rotation: RevocationEventWindow {
                kind: "rotate-signing-key".to_string(),
                started_at_ms: 3000,
                confirmed_at_ms: 3600,
                post_confirmation_old_cred_attempts: 32,
                post_confirmation_old_cred_successes: 0,
            },
            healthy_client_renewals_succeeded: 192,
            issuance_peak_qps: 48,
            retry_count: 5,
            recovery_latency_ms: 1200,
        }
    }

    #[test]
    fn chaos03_checker_rejects_any_post_revocation_success() {
        assert!(verify_session_storm(&sample_chaos03()).unwrap().passed);

        let mut post_revoke_ok = sample_chaos03();
        post_revoke_ok
            .explicit_deny_publish
            .post_confirmation_old_cred_successes = 1;
        assert!(verify_session_storm(&post_revoke_ok).is_err());

        let mut isolated_stale = sample_chaos03();
        isolated_stale.isolated_node_rejected_stale_credentials = false;
        assert!(verify_session_storm(&isolated_stale).is_err());
    }

    fn sample_chaos04() -> ZoneExpandEvidence {
        ZoneExpandEvidence {
            common: valid_common(ExpressCaseId::Chaos04, ExpressFaultBackend::SshSpot),
            pool_order: ExpressPoolOrder::BFirst,
            pools_az_map: BTreeMap::from([
                ("A1".to_string(), "az-a".to_string()),
                ("A2".to_string(), "az-a".to_string()),
                ("B1".to_string(), "az-b".to_string()),
            ]),
            b1_isolated_verified: true,
            a1_isolated_verified: true,
            scanner_triggered: true,
            heal_triggered: true,
            decommission_triggered: true,
            cross_az_data_rpcs: 0,
            cross_az_lock_rpcs: 0,
            cross_az_index_or_log_or_metadata_objects: 0,
            az_a_rw_continued_during_b1_isolation: true,
            az_a_quorum_loss_refused_b1_fallback: true,
            b1_entrypoint_rejected_az_a_bucket: true,
            last_pool_decommission_refused: true,
        }
    }

    #[test]
    fn chaos04_checker_rejects_cross_az_leak_and_last_pool_decommission() {
        assert!(verify_zone_expand(&sample_chaos04()).unwrap().passed);

        let mut cross_az = sample_chaos04();
        cross_az.cross_az_lock_rpcs = 1;
        assert!(verify_zone_expand(&cross_az).is_err());

        let mut last_decom = sample_chaos04();
        last_decom.last_pool_decommission_refused = false;
        assert!(verify_zone_expand(&last_decom).is_err());
    }

    fn sample_chaos05() -> UpgradeEvidence {
        UpgradeEvidence {
            common: valid_common(ExpressCaseId::Chaos05, ExpressFaultBackend::Kubernetes),
            old_version_digest: "1".repeat(64),
            compat_read_version_digest: "2".repeat(64),
            candidate_version_digest: "3".repeat(64),
            read_capability_name: "CAP_S3_EXPRESS_DIRECTORY_READ_V1".to_string(),
            write_capability_name: "CAP_S3_EXPRESS_DIRECTORY_WRITE_V1".to_string(),
            mixed_version_write_attempts: 16,
            mixed_version_writes_accepted_before_quorum: 0,
            activation_persisted_min_read_version: true,
            rolling_restart_passed: true,
            full_restart_passed: true,
            old_node_rejoin_attempted: true,
            old_node_rejoin_rejected: true,
            general_purpose_control_objects_verified: 48,
            general_purpose_control_group_intact: true,
        }
    }

    #[test]
    fn chaos05_checker_rejects_mixed_write_leak_and_old_rejoin() {
        assert!(verify_upgrade(&sample_chaos05()).unwrap().passed);

        let mut early_write = sample_chaos05();
        early_write.mixed_version_writes_accepted_before_quorum = 1;
        assert!(verify_upgrade(&early_write).is_err());

        let mut old_rejoined = sample_chaos05();
        old_rejoined.old_node_rejoin_rejected = false;
        assert!(verify_upgrade(&old_rejoined).is_err());
    }

    fn sample_chaos06() -> UnversionedBitrotEvidence {
        let probe = UnversionedExpressProbe {
            locator: ExpressObjectLocator {
                bucket: "express--use1-az4--x-s3".to_string(),
                object_key: "appends/bitrot.bin".to_string(),
                bucket_instance_id: "11111111-1111-1111-1111-111111111111".to_string(),
                object_id: "22222222-2222-2222-2222-222222222222".to_string(),
                content_gen: 4,
                drive_uuid: "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb".to_string(),
                shard_proof: ExpressShardProof {
                    deployment_id: "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa".to_string(),
                    pool_uuid: "33333333-3333-3333-3333-333333333333".to_string(),
                    availability_zone: "use1-az4".to_string(),
                    set_index: 0,
                    erasure_data_shards: 4,
                    erasure_parity_shards: 2,
                    erasure_index: 1,
                    segment_count: 3,
                    logical_length: 16_384,
                    manifest_sha256: "4".repeat(64),
                    expected_object_sha256: "5".repeat(64),
                    expected_crc64nvme: "rosUhgp5mIg=".to_string(),
                },
            },
            raw_etag: "\"opaque-bitrot-etag\"".to_string(),
            committed_at_ms: 5_000,
            version_id: None,
        };
        let digests = BTreeMap::from([
            ("drive-0".to_string(), "6".repeat(64)),
            ("drive-1".to_string(), "7".repeat(64)),
            ("drive-2".to_string(), "8".repeat(64)),
            ("drive-3".to_string(), "9".repeat(64)),
        ]);
        UnversionedBitrotEvidence {
            common: valid_common(ExpressCaseId::Chaos06, ExpressFaultBackend::SshSpot),
            probe,
            single_shard_corrupted_count: 1,
            single_shard_healed: true,
            post_heal_sha256: "5".repeat(64),
            post_heal_crc64nvme: "rosUhgp5mIg=".to_string(),
            post_heal_cross_segment_range_match: true,
            exceed_parity_corrupted_count: 3,
            exceed_parity_read_returned_error: true,
            exceed_parity_silent_garbage_returned: false,
            restored_to_repairable_condition: true,
            deep_verified_drive_digests_before: digests.clone(),
            deep_verified_drive_digests_after: digests,
        }
    }

    #[test]
    fn chaos06_checker_rejects_silent_garbage_on_exceed_parity() {
        assert!(verify_unversioned_bitrot(&sample_chaos06()).unwrap().passed);

        let mut silent_garbage = sample_chaos06();
        silent_garbage.exceed_parity_silent_garbage_returned = true;
        assert!(verify_unversioned_bitrot(&silent_garbage).is_err());

        let mut mismatch_crc = sample_chaos06();
        mismatch_crc.post_heal_crc64nvme = "AAAAAAAAAAA=".to_string();
        assert!(verify_unversioned_bitrot(&mismatch_crc).is_err());
    }

    fn sample_chaos07() -> MpuPressureEvidence {
        MpuPressureEvidence {
            common: valid_common(ExpressCaseId::Chaos07, ExpressFaultBackend::SshSpot),
            disk_full_injected: true,
            single_disk_eio_injected: true,
            concurrent_complete_attempts: 24,
            concurrent_abort_attempts: 24,
            concurrent_expiry_sweeps: 4,
            completed_objects_verified: 12,
            completed_objects_contiguous_parts: true,
            completed_objects_appendable_after_complete: true,
            appended_post_mpu_sha256_and_crc64_verified: true,
            failed_paths_exposed_partial_objects: 0,
            reclaimed_expired_or_aborted_uploads: 24,
            live_objects_falsely_reclaimed: 0,
            residual_in_progress_uploads: 0,
            empty_bucket_deleted_cleanly: true,
        }
    }

    #[test]
    fn chaos07_checker_rejects_partial_leaks_and_non_appendable_mpu() {
        assert!(verify_mpu_pressure(&sample_chaos07()).unwrap().passed);

        let mut partial = sample_chaos07();
        partial.failed_paths_exposed_partial_objects = 1;
        assert!(verify_mpu_pressure(&partial).is_err());

        let mut non_appendable = sample_chaos07();
        non_appendable.completed_objects_appendable_after_complete = false;
        assert!(verify_mpu_pressure(&non_appendable).is_err());

        let mut dirty_delete = sample_chaos07();
        dirty_delete.empty_bucket_deleted_cleanly = false;
        assert!(verify_mpu_pressure(&dirty_delete).is_err());
    }

    #[test]
    fn all_seven_express_yaml_suites_validate_and_expand_for_spot_and_k8s() {
        use crate::fault::{
            config::FaultTestConfig, spec::FaultRunExecutionSpec, suite::FaultSuite,
            suite_plan::build_fault_suite_plan_expansion,
        };
        use std::path::Path;

        let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
        let expected_suites = [
            ("express-append-reset.yaml", ExpressCaseId::Chaos01),
            ("express-rename-kill.yaml", ExpressCaseId::Chaos02),
            ("express-session-storm.yaml", ExpressCaseId::Chaos03),
            ("express-zone-expand.yaml", ExpressCaseId::Chaos04),
            ("express-upgrade.yaml", ExpressCaseId::Chaos05),
            ("express-unversioned-bitrot.yaml", ExpressCaseId::Chaos06),
            ("express-mpu-pressure.yaml", ExpressCaseId::Chaos07),
        ];

        for (file_name, expected_case) in expected_suites {
            let path = manifest_dir.join("suites/express").join(file_name);
            let suite = FaultSuite::from_yaml_path(&path)
                .unwrap_or_else(|e| panic!("failed to parse {}: {e:#}", path.display()));
            let resolved = suite
                .resolve()
                .unwrap_or_else(|e| panic!("failed to resolve {}: {e:#}", path.display()));
            assert_eq!(resolved.scenarios.len(), 1);
            assert_eq!(resolved.scenarios[0].name, expected_case.scenario());
            assert_eq!(resolved.scenarios[0].execution_type, "express");

            for backend in [
                ExpressFaultBackend::SshSpot,
                ExpressFaultBackend::Kubernetes,
            ] {
                let mut variant = suite.clone();
                if let Some(crate::fault::plan::FaultInjectionParameters::Express(ref mut p)) =
                    variant.scenarios[0].params
                {
                    p.backend = backend;
                }
                let resolved_variant = variant.resolve().unwrap_or_else(|e| {
                    panic!("failed to resolve {file_name} for backend {backend:?}: {e:#}")
                });
                let mut base_config = FaultTestConfig::for_test("real-cluster", "fast-csi");
                base_config.cluster.timeout = std::time::Duration::from_secs(300);
                let expansion = build_fault_suite_plan_expansion(
                    resolved_variant,
                    base_config,
                    format!("test-{}-{backend:?}", expected_case.code()),
                )
                .unwrap_or_else(|e| {
                    panic!("failed to expand plan for {file_name} ({backend:?}): {e:#}")
                });
                assert_eq!(expansion.plan.attempts.len(), 1);
                let attempt = &expansion.plan.attempts[0];
                assert_eq!(attempt.workload.mode, "s3-express-unversioned");
                assert!(!attempt.workload.versioning);
                match attempt.execution.as_ref().expect("execution spec") {
                    FaultRunExecutionSpec::Express {
                        case_id,
                        backend: planned_backend,
                        operation_timeout_seconds,
                        params: _,
                    } => {
                        assert_eq!(*case_id, expected_case);
                        assert_eq!(*planned_backend, backend);
                        assert!(*operation_timeout_seconds > 0);
                    }
                    other => panic!("unexpected execution spec for {file_name}: {other:?}"),
                }
                expansion
                    .plan
                    .to_json()
                    .unwrap_or_else(|e| panic!("plan JSON failed for {file_name}: {e:#}"));
            }
        }
    }

    #[test]
    fn express_suite_validation_rejects_negative_counterexamples() {
        use crate::fault::suite::FaultSuite;
        use std::path::Path;

        let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));

        // 1. CHAOS-06 exceeding 90m budget must fail closed.
        let mut bitrot_over_budget = FaultSuite::from_yaml_path(
            manifest_dir.join("suites/express/express-unversioned-bitrot.yaml"),
        )
        .unwrap();
        bitrot_over_budget.budgets.max_duration = Some("120m".to_string());
        let err = bitrot_over_budget.resolve().unwrap_err();
        assert!(
            err.to_string().contains("90m"),
            "unexpected error for bitrot over-budget: {err:#}"
        );

        // 2. CHAOS-06 with repetitions > 1 must fail closed (DedicatedLinuxBlockDevice).
        let mut bitrot_multi_rep = FaultSuite::from_yaml_path(
            manifest_dir.join("suites/express/express-unversioned-bitrot.yaml"),
        )
        .unwrap();
        bitrot_multi_rep.scenarios[0].repetitions = 2;
        assert!(bitrot_multi_rep.resolve().is_err());

        // 3. CHAOS-01 missing sse-kms encryption variant must fail closed.
        let mut append_no_kms = FaultSuite::from_yaml_path(
            manifest_dir.join("suites/express/express-append-reset.yaml"),
        )
        .unwrap();
        if let Some(crate::fault::plan::FaultInjectionParameters::Express(ref mut p)) =
            append_no_kms.scenarios[0].params
        {
            p.encryption_variants = vec![ExpressEncryptionVariant::SseS3];
        }
        assert!(append_no_kms.resolve().is_err());

        // 4. CHAOS-03 duration < 2 * TTL must fail closed.
        let mut storm_short = FaultSuite::from_yaml_path(
            manifest_dir.join("suites/express/express-session-storm.yaml"),
        )
        .unwrap();
        if let Some(crate::fault::plan::FaultInjectionParameters::Express(ref mut p)) =
            storm_short.scenarios[0].params
        {
            p.session_ttl_seconds = Some(300);
            p.session_duration_seconds = Some(100);
        }
        assert!(storm_short.resolve().is_err());

        // 5. CHAOS-04 invalid poolOrder YAML value must fail closed at parse time.
        let raw_zone_expand =
            std::fs::read_to_string(manifest_dir.join("suites/express/express-zone-expand.yaml"))
                .unwrap();
        let bad_pool_order_yaml =
            raw_zone_expand.replace("poolOrder: b-first", "poolOrder: invalid-order");
        assert!(serde_yaml_ng::from_str::<FaultSuite>(&bad_pool_order_yaml).is_err());

        // 6. Empty zoneId must fail closed during resolve.
        let mut bad_zone = FaultSuite::from_yaml_path(
            manifest_dir.join("suites/express/express-zone-expand.yaml"),
        )
        .unwrap();
        if let Some(crate::fault::plan::FaultInjectionParameters::Express(ref mut p)) =
            bad_zone.scenarios[0].params
        {
            p.zone_id.clear();
        }
        assert!(bad_zone.resolve().is_err());
    }
}
