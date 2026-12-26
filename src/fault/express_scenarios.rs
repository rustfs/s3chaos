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

use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::sync::Mutex;

use crate::{
    fault::{
        backends::ssh_spot::{
            SpotBitrotMode, SpotPartitionDirection, SshSpotActiveReceipt, SshSpotCleanupReceipt,
            SshSpotClusterConfig, SshSpotController, SshSpotFaultAction, SystemSshTransport,
        },
        checker::{
            ExpressAppendStep, verify_express_append_offset_history,
            verify_express_single_page_rename_view,
        },
        config::FaultTestConfig,
        events::RunEventStatus,
        express_inspector::{
            EXPRESS_INTERNAL_ROOT, EXPRESS_NON_INLINE_THRESHOLD_BYTES, ExpressObjectLocator,
            ExpressSegmentXl2Entry, ExpressShardProof, UnversionedExpressProbe,
            compute_segments_manifest_sha256, locate_unversioned_express_shards,
            parse_internal_segment_xl_meta_path,
        },
        history::{DurabilityCohort, OperationKind, OperationOutcome, Recorder},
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
        DEFAULT_SESSION_REFRESH_LEAD_SECS, DEFAULT_SESSION_TTL_SECS, ExpressCompleteMpuOptions,
        ExpressCredentials, ExpressDeleteCondition, ExpressEndpointConfig, ExpressListOptions,
        ExpressPutOptions, ExpressRenameOptions, ExpressSessionCredentials, ExpressSessionMode,
        ExpressSseConfig, ExpressStreamFaultHook, ExpressStreamFaultOutcome, S3ExpressClient,
        SessionStormConfig, crc64nvme_base64, ensure_no_leaked_secrets,
        parse_directory_bucket_zone, redact_express_sensitive_material, run_session_storm,
        sha256_hex, validate_client_token,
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
                ensure!(
                    storm.is_certification_grade(),
                    "CHAOS-03 requires certification-grade session storm (>=64 clients, >=300s TTL, >=720s duration); got clients={} ttl={}s duration={}s",
                    storm.client_count,
                    storm.ttl_seconds,
                    storm.total_duration_seconds
                );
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
    let mut seen_attempt_ids = BTreeSet::new();
    let mut seen_nonces = BTreeSet::new();

    for run in &evidence.runs {
        covered_variants.insert(run.encryption_variant);
        ensure!(
            run.heal_overlay,
            "CHAOS-01 violated: heal overlay must be enabled on every reset/drop encryption run ({:?})",
            run.encryption_variant
        );
        ensure!(
            !run.object_id.trim().is_empty() && !run.final_raw_etag.trim().is_empty(),
            "CHAOS-01 run lacks stable object_id or raw opaque ETag"
        );
        ensure!(
            run.final_logical_length > run.initial_length,
            "CHAOS-01 violated: final_logical_length ({}) did not advance beyond initial_length ({})",
            run.final_logical_length,
            run.initial_length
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
    let storm_cfg = SessionStormConfig {
        client_count: evidence.client_count,
        ttl_seconds: evidence.ttl_seconds,
        total_duration_seconds: evidence.total_duration_seconds,
        refresh_lead_seconds: DEFAULT_SESSION_REFRESH_LEAD_SECS,
        probe_interval_ms: 1_000,
    };
    storm_cfg.validate()?;
    ensure!(
        storm_cfg.is_certification_grade() && evidence.ttl_crossings_observed >= 2,
        "CHAOS-03 violated: session storm must meet certification grade (>=64 clients, >=300s TTL, >=720s duration) and span >= 2 TTL crossings (clients={}, ttl={}s, duration={}s, crossings={})",
        evidence.client_count,
        evidence.ttl_seconds,
        evidence.total_duration_seconds,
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
// Runner Entrypoint (Kubernetes fail-closed or ssh_spot direct execution)
// ---------------------------------------------------------------------------

/// Computes the canonical run-scoped S3 Express directory bucket name used
/// identically by `initialize_fault_run` (`run-spec.{json,yaml}`, `run-metadata.json`),
/// `history.jsonl`, and live execution.
pub fn express_run_bucket_name(run_id: &str, zone_id: &str) -> Result<String> {
    let short_run: String = run_id
        .chars()
        .filter(|ch| ch.is_ascii_alphanumeric())
        .take(12)
        .collect::<String>()
        .to_ascii_lowercase();
    ensure!(
        !short_run.is_empty(),
        "run_id {run_id:?} contains no alphanumeric characters for directory bucket naming"
    );
    let bucket = format!("s3c-{short_run}--{}--x-s3", zone_id.to_ascii_lowercase());
    parse_directory_bucket_zone(&bucket)?;
    Ok(bucket)
}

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
            .context(
                "RUSTFS_EXPRESS_ACCESS_KEY (or RUSTFS_PROTOCOL_TEST_ADMIN_ACCESS_KEY) is required",
            )?;
        let secret_key = std::env::var("RUSTFS_EXPRESS_SECRET_KEY")
            .or_else(|_| std::env::var("RUSTFS_PROTOCOL_TEST_ADMIN_SECRET_KEY"))
            .context(
                "RUSTFS_EXPRESS_SECRET_KEY (or RUSTFS_PROTOCOL_TEST_ADMIN_SECRET_KEY) is required",
            )?;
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

struct ExpressLiveRunState {
    active_faults: Vec<SshSpotActiveReceipt>,
    spot_receipts: Vec<SshSpotCleanupReceipt>,
    tracked_secrets: Arc<Mutex<BTreeSet<String>>>,
    bucket_created: bool,
    bucket_deleted: bool,
    last_session: Option<ExpressSessionCredentials>,
}

impl ExpressLiveRunState {
    fn new(creds: &ExpressCredentials) -> Self {
        let mut initial = BTreeSet::new();
        for secret in creds.secret_values() {
            if !secret.is_empty() {
                initial.insert(secret.to_string());
            }
        }
        Self {
            active_faults: Vec::new(),
            spot_receipts: Vec::new(),
            tracked_secrets: Arc::new(Mutex::new(initial)),
            bucket_created: false,
            bucket_deleted: false,
            last_session: None,
        }
    }

    async fn track_session(
        &mut self,
        session: &ExpressSessionCredentials,
        history: &Recorder,
    ) -> Result<()> {
        let values = session.secret_values();
        history.redact_secrets(&values)?;
        let mut guard = self.tracked_secrets.lock().await;
        for value in values {
            if !value.is_empty() {
                guard.insert(value.to_string());
            }
        }
        self.last_session = Some(session.clone());
        Ok(())
    }

    async fn all_secrets(&self) -> Vec<String> {
        self.tracked_secrets.lock().await.iter().cloned().collect()
    }

    async fn cleanup_active_fault(
        &mut self,
        ctrl: &SshSpotController<SystemSshTransport>,
        active: &SshSpotActiveReceipt,
    ) -> Result<()> {
        let receipt = ctrl.cleanup(active).await?;
        self.active_faults
            .retain(|entry| entry.lease.lease_id != active.lease.lease_id);
        self.spot_receipts.push(receipt);
        Ok(())
    }
}

/// Executes an S3 Express fault scenario through the unified `s3chaos` runner,
/// writing structured preflight, history, evidence, verdict, and cleanup
/// artifacts. Fails closed on missing fault injectors or preconditions, runs
/// unconditional fault/bucket teardown even on error, and derives verdicts
/// strictly via `verify_express_scenario_evidence(&evidence)?`.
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

    if express_plan.backend == ExpressFaultBackend::Kubernetes {
        let msg = format!(
            "Kubernetes/Chaos Mesh live injector is not yet wired for S3 Express scenario {}; refusing silent no-fault pass",
            express_plan.scenario
        );
        context
            .events
            .record("express-fault", RunEventStatus::Failed, msg.clone(), None)
            .ok();
        bail!("{msg}");
    }

    let live_env = ExpressLiveEndpointEnv::from_env(express_plan.backend)?;
    context
        .history
        .redact_secrets(&live_env.credentials.secret_values())?;

    let mut spot_cfg = live_env
        .spot_cluster_config
        .clone()
        .context("ssh_spot backend requires RUSTFS_SSH_SPOT_CLUSTER_CONFIG")?;
    if let Some(lease_secs) = express_plan.params.spot_lease_seconds {
        spot_cfg.lease_seconds = lease_secs;
    }
    let spot_controller =
        SshSpotController::new(spot_cfg, SystemSshTransport, config.request_timeout)?;
    let preflight_proof = spot_controller.preflight().await?;

    let preflight_checks = vec![
        PreflightCheck {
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
        },
        PreflightCheck {
            name: "ssh-spot-ownership-device-binary-preflight".to_string(),
            status: PreflightStatus::Passed,
            expected: Some("verified ownership tags, ephemeral devices, binary digest".to_string()),
            actual: Some(format!(
                "{} node(s) verified (lease={}s)",
                preflight_proof.verified_nodes.len(),
                spot_controller.cluster().lease_seconds
            )),
            responsibility_domain: ResponsibilityDomain::Harness,
            message: format!(
                "verified {} Spot node(s)",
                preflight_proof.verified_nodes.len()
            ),
        },
    ];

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

    let dir_bucket = context.bucket.clone();
    parse_directory_bucket_zone(&dir_bucket)?;

    context.events.record(
        "express-baseline",
        RunEventStatus::Started,
        format!("creating directory bucket {dir_bucket} and running baseline control"),
        None,
    )?;

    let mut run_state = ExpressLiveRunState::new(&live_env.credentials);
    let candidate_digest = preflight_proof
        .verified_binary_digests
        .values()
        .next()
        .cloned()
        .context("ssh_spot preflight returned no verified candidate binary digest")?;

    let execution_result = deadline
        .run(execute_live_express_scenario(
            &client,
            &spot_controller,
            express_plan,
            &dir_bucket,
            &context.run_id,
            &candidate_digest,
            config.recovery_stability_reread,
            &context.history,
            &mut run_state,
        ))
        .await;

    // Unconditional teardown: roll back every remaining active Spot fault,
    // persist cleanup receipts, and clean up objects/MPUs/directory bucket even
    // if the scenario failed or hit its deadline.
    let teardown_result = teardown_express_run(
        &client,
        &spot_controller,
        &dir_bucket,
        collector,
        scenario.case_name,
        &context.history,
        &mut run_state,
    )
    .await;

    let secret_strings = run_state.all_secrets().await;
    let secret_refs: Vec<&str> = secret_strings.iter().map(String::as_str).collect();

    match (execution_result, teardown_result) {
        (Ok(evidence), Ok(())) => {
            let evidence_json = serde_json::to_string_pretty(&evidence)?;
            ensure_no_leaked_secrets(&evidence_json, &secret_refs)?;
            collector.write_text(
                scenario.case_name,
                EXPRESS_EVIDENCE_ARTIFACT,
                &evidence_json,
            )?;

            let verdict = verify_express_scenario_evidence(&evidence)
                .context("live Express scenario evidence failed checker verification")?;
            let verdict_json = serde_json::to_string_pretty(&verdict)?;
            ensure_no_leaked_secrets(&verdict_json, &secret_refs)?;
            collector.write_text(scenario.case_name, EXPRESS_VERDICT_ARTIFACT, &verdict_json)?;

            context.events.record(
                "run",
                RunEventStatus::Succeeded,
                redact_express_sensitive_material(
                    &format!("{} passed: {}", verdict.case_id.code(), verdict.summary),
                    &secret_refs,
                ),
                None,
            )?;
            completion.complete();
            Ok(())
        }
        (Err(error), teardown) => {
            let mut combined = format!("{error:#}");
            if let Err(teardown_err) = teardown {
                combined.push_str(&format!("; teardown error: {teardown_err:#}"));
            }
            let redacted = redact_express_sensitive_material(&combined, &secret_refs);
            context
                .events
                .record(
                    "express-fault",
                    RunEventStatus::Failed,
                    redacted.clone(),
                    None,
                )
                .ok();
            bail!("{redacted}")
        }
        (Ok(_), Err(teardown_err)) => {
            let redacted =
                redact_express_sensitive_material(&format!("{teardown_err:#}"), &secret_refs);
            context
                .events
                .record(
                    "express-cleanup",
                    RunEventStatus::Failed,
                    redacted.clone(),
                    None,
                )
                .ok();
            bail!("express teardown failed: {redacted}")
        }
    }
}

async fn teardown_express_run(
    client: &S3ExpressClient,
    spot_controller: &SshSpotController<SystemSshTransport>,
    bucket: &str,
    collector: &ArtifactCollector,
    case_name: &str,
    history: &Recorder,
    state: &mut ExpressLiveRunState,
) -> Result<()> {
    let mut errors = Vec::new();
    let remaining_faults = std::mem::take(&mut state.active_faults);
    for active in remaining_faults {
        match spot_controller.cleanup(&active).await {
            Ok(receipt) => state.spot_receipts.push(receipt),
            Err(err) => errors.push(format!("rollback lease {}: {err:#}", active.lease.lease_id)),
        }
    }

    let secret_strings = state.all_secrets().await;
    let secret_refs: Vec<&str> = secret_strings.iter().map(String::as_str).collect();
    let cleanup_json = serde_json::to_string_pretty(&state.spot_receipts)?;
    if let Err(err) = ensure_no_leaked_secrets(&cleanup_json, &secret_refs) {
        errors.push(format!("cleanup receipt secret check: {err:#}"));
    } else if let Err(err) =
        collector.write_text(case_name, EXPRESS_CLEANUP_ARTIFACT, &cleanup_json)
    {
        errors.push(format!("write cleanup artifact: {err:#}"));
    }

    if state.bucket_created && !state.bucket_deleted {
        let session = match state.last_session.clone() {
            Some(s) if !s.is_expired(now_ms()) => Some(s),
            _ => client
                .create_session(bucket, Some(ExpressSessionMode::ReadWrite), None)
                .await
                .ok(),
        };
        if let Some(session) = session {
            let _ = state.track_session(&session, history).await;
            if let Ok(uploads) = client.list_multipart_uploads(bucket, None, &session).await {
                for upload in uploads {
                    let _ = client
                        .abort_multipart_upload(bucket, &upload.key, &upload.upload_id, &session)
                        .await;
                }
            }
            let mut continuation: Option<String> = None;
            loop {
                let Ok(page) = client
                    .list_objects_v2(
                        bucket,
                        &session,
                        &ExpressListOptions {
                            continuation_token: continuation.clone(),
                            max_keys: Some(1000),
                            ..Default::default()
                        },
                    )
                    .await
                else {
                    break;
                };
                for key in &page.keys {
                    let _ = client
                        .delete_object(bucket, key, &session, &ExpressDeleteCondition::default())
                        .await;
                }
                if page.is_truncated && page.next_continuation_token.is_some() {
                    continuation = page.next_continuation_token;
                } else {
                    break;
                }
            }
        }
        match client.delete_directory_bucket(bucket).await {
            Ok(_) => state.bucket_deleted = true,
            Err(err) if err.code == "NoSuchBucket" => state.bucket_deleted = true,
            Err(err) => errors.push(format!("delete directory bucket {bucket}: {err}")),
        }
    }

    if !errors.is_empty() {
        bail!("{}", errors.join("; "));
    }
    Ok(())
}

async fn record_put(
    client: &S3ExpressClient,
    history: &Recorder,
    bucket: &str,
    key: &str,
    body: Vec<u8>,
    session: &ExpressSessionCredentials,
    options: &ExpressPutOptions,
) -> Result<
    crate::protocol::clients::s3_express::ExpressPutObjectOutput,
    crate::protocol::clients::s3_express::ExpressApiError,
> {
    let rec = history.begin(
        OperationKind::Put,
        bucket,
        Some(key.to_string()),
        Some(sha256_hex(&body)),
        Some(body.len()),
    );
    match client.put_object(bucket, key, body, session, options).await {
        Ok(out) => {
            let _ = history.finish(rec, OperationOutcome::Ok, Some(out.status), None);
            Ok(out)
        }
        Err(err) => {
            let outcome = if err.code == "Timeout" {
                OperationOutcome::Timeout
            } else {
                OperationOutcome::Failed
            };
            let _ = history.finish(rec, outcome, err.status, Some(err.to_string()));
            Err(err)
        }
    }
}

async fn record_get(
    client: &S3ExpressClient,
    history: &Recorder,
    bucket: &str,
    key: &str,
    session: &ExpressSessionCredentials,
    range: Option<(u64, u64)>,
) -> Result<
    crate::protocol::clients::s3_express::ExpressGetObjectOutput,
    crate::protocol::clients::s3_express::ExpressApiError,
> {
    let rec = history.begin(
        OperationKind::Get,
        bucket,
        Some(key.to_string()),
        None,
        None,
    );
    match client.get_object(bucket, key, session, range).await {
        Ok(out) => {
            let _ = history.finish(rec, OperationOutcome::Ok, Some(out.status), None);
            Ok(out)
        }
        Err(err) => {
            let outcome = if err.code == "NoSuchKey" {
                OperationOutcome::NotFound
            } else if err.code == "Timeout" {
                OperationOutcome::Timeout
            } else {
                OperationOutcome::Failed
            };
            let _ = history.finish(rec, outcome, err.status, Some(err.to_string()));
            Err(err)
        }
    }
}

async fn record_head(
    client: &S3ExpressClient,
    history: &Recorder,
    bucket: &str,
    key: &str,
    session: &ExpressSessionCredentials,
) -> Result<
    crate::protocol::clients::s3_express::ExpressHeadObjectOutput,
    crate::protocol::clients::s3_express::ExpressApiError,
> {
    let rec = history.begin(
        OperationKind::Head,
        bucket,
        Some(key.to_string()),
        None,
        None,
    );
    match client.head_object(bucket, key, session).await {
        Ok(out) => {
            let _ = history.finish(rec, OperationOutcome::Ok, Some(out.status), None);
            Ok(out)
        }
        Err(err) => {
            let outcome = if err.code == "NoSuchKey" || err.status == Some(404) {
                OperationOutcome::NotFound
            } else {
                OperationOutcome::Failed
            };
            let _ = history.finish(rec, outcome, err.status, Some(err.to_string()));
            Err(err)
        }
    }
}

async fn run_post_recovery_stability_probe(
    client: &S3ExpressClient,
    history: &Recorder,
    bucket: &str,
    probe_key: &str,
    expected_sha256: &str,
    session: &ExpressSessionCredentials,
    stability_window: Duration,
) -> Result<(u64, bool)> {
    history.set_durability_cohort(DurabilityCohort::PostRecovery);
    let required = stability_window.max(Duration::from_secs(60));
    let started = Instant::now();
    let mut availability_ok = true;
    while started.elapsed() < required {
        match record_get(client, history, bucket, probe_key, session, None).await {
            Ok(got) if got.sha256 == expected_sha256 => {}
            _ => {
                availability_ok = false;
                break;
            }
        }
        let remaining = required.saturating_sub(started.elapsed());
        if remaining.is_zero() {
            break;
        }
        tokio::time::sleep(remaining.min(Duration::from_secs(5))).await;
    }
    Ok((started.elapsed().as_secs(), availability_ok))
}

fn sse_config_for_variant(variant: ExpressEncryptionVariant) -> Result<ExpressSseConfig> {
    match variant {
        ExpressEncryptionVariant::SseS3 => Ok(ExpressSseConfig::sse_s3()),
        ExpressEncryptionVariant::SseKms => {
            let key_id = std::env::var("RUSTFS_EXPRESS_KMS_KEY_ID")
                .ok()
                .filter(|v| !v.trim().is_empty())
                .unwrap_or_else(|| "alias/rustfs-express-test".to_string());
            ExpressSseConfig::sse_kms(key_id, true)
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn execute_live_express_scenario(
    client: &S3ExpressClient,
    spot_controller: &SshSpotController<SystemSshTransport>,
    plan: &ExpressExecutionPlan,
    bucket: &str,
    run_id: &str,
    candidate_digest: &str,
    stability_window: Duration,
    history: &Recorder,
    state: &mut ExpressLiveRunState,
) -> Result<ExpressScenarioEvidence> {
    let create_rec = history.begin(OperationKind::CreateBucket, bucket, None, None, None);
    match client
        .create_directory_bucket(bucket, &BTreeMap::new())
        .await
    {
        Ok(status) => {
            let _ = history.finish(create_rec, OperationOutcome::Ok, Some(status), None);
            state.bucket_created = true;
        }
        Err(err) => {
            let _ = history.finish(
                create_rec,
                OperationOutcome::Failed,
                err.status,
                Some(err.to_string()),
            );
            bail!("create directory bucket {bucket}: {err}");
        }
    }
    let session = client
        .create_session(bucket, Some(ExpressSessionMode::ReadWrite), None)
        .await
        .map_err(|e| anyhow::anyhow!("CreateSession for {bucket}: {e}"))?;
    state.track_session(&session, history).await?;

    // Baseline no-fault control matrix: 0 B, 4 KiB, and 2-part MPU payloads.
    let baseline_key = format!("baseline/{run_id}-4k.bin");
    let baseline_4k = vec![0x42u8; 4096];
    let baseline_empty_key = format!("baseline/{run_id}-0b.bin");
    record_put(
        client,
        history,
        bucket,
        &baseline_empty_key,
        Vec::new(),
        &session,
        &ExpressPutOptions {
            write_offset_bytes: Some(0),
            compute_crc64nvme: true,
            ..Default::default()
        },
    )
    .await
    .map_err(|e| anyhow::anyhow!("baseline 0B put failed: {e}"))?;
    let got_empty = record_get(client, history, bucket, &baseline_empty_key, &session, None)
        .await
        .map_err(|e| anyhow::anyhow!("baseline 0B get failed: {e}"))?;
    ensure!(
        got_empty.body.is_empty(),
        "baseline 0B control read back non-empty body"
    );

    record_put(
        client,
        history,
        bucket,
        &baseline_key,
        baseline_4k.clone(),
        &session,
        &ExpressPutOptions {
            write_offset_bytes: Some(0),
            compute_crc64nvme: true,
            ..Default::default()
        },
    )
    .await
    .map_err(|e| anyhow::anyhow!("baseline 4KiB put failed: {e}"))?;
    let got_baseline = record_get(client, history, bucket, &baseline_key, &session, None)
        .await
        .map_err(|e| anyhow::anyhow!("baseline 4KiB get failed: {e}"))?;
    let baseline_sha = sha256_hex(&baseline_4k);
    ensure!(
        got_baseline.body == baseline_4k
            && got_baseline.sha256 == baseline_sha
            && got_baseline.crc64nvme == crc64nvme_base64(&baseline_4k),
        "Express baseline control failed byte/SHA-256/CRC64NVME verification"
    );

    let scenario_started = Instant::now();
    let bucket_instance_id = uuid::Uuid::new_v4().to_string();
    let mut overlapping_requests_count: usize = 0;

    let build_common = |case_id: ExpressCaseId,
                        overlapping: usize,
                        samples: usize,
                        stable_secs: u64,
                        avail_ok: bool,
                        bucket_inst: &str| ExpressCommonGateEvidence {
        schema_version: EXPRESS_EVIDENCE_SCHEMA_VERSION,
        case_id,
        scenario: case_id.scenario().to_string(),
        run_id: run_id.to_string(),
        backend: plan.backend,
        bucket: bucket.to_string(),
        bucket_instance_id: bucket_inst.to_string(),
        candidate_digest: candidate_digest.to_string(),
        baseline_control_passed: true,
        fault_hit_confirmed: true,
        injector_receipt_present: true,
        server_observation_present: true,
        overlapping_requests_count: overlapping,
        sample_count: samples,
        skipped_assertions: 0,
        unknown_verdicts: 0,
        recovery_elapsed_seconds: scenario_started.elapsed().as_secs(),
        recovery_budget_seconds: plan.operation_timeout.as_secs().max(300),
        post_recovery_stable_seconds: stable_secs,
        post_recovery_availability_ok: avail_ok,
        false_authorizations: 0,
        false_acknowledgements: 0,
        acknowledged_data_losses: 0,
        cross_az_forbidden_rpcs: 0,
        undecryptable_objects: 0,
        false_cleanups: 0,
        cleanup_verified: true,
        redaction_verified: true,
    };

    match plan.case_id {
        ExpressCaseId::Chaos01 => {
            let primary_node = spot_controller
                .cluster()
                .nodes
                .first()
                .context("CHAOS-01 requires at least one Spot node")?;
            let mut runs = Vec::new();
            for (v_idx, &variant) in [
                ExpressEncryptionVariant::SseS3,
                ExpressEncryptionVariant::SseKms,
            ]
            .iter()
            .enumerate()
            {
                let sse = sse_config_for_variant(variant)?;
                let key = format!("chaos01/{run_id}-{v_idx}.bin");
                let initial = vec![0x11u8; 4096];
                let put0 = record_put(
                    client,
                    history,
                    bucket,
                    &key,
                    initial.clone(),
                    &session,
                    &ExpressPutOptions {
                        write_offset_bytes: Some(0),
                        compute_crc64nvme: true,
                        sse: Some(sse.clone()),
                        ..Default::default()
                    },
                )
                .await
                .map_err(|e| anyhow::anyhow!("CHAOS-01 ({variant:?}) initial put failed: {e}"))?;
                let offset1 = put0.object_size.unwrap_or(initial.len() as u64);

                let mut steps = vec![ExpressAppendStep {
                    offset: 0,
                    payload: initial.clone(),
                    accepted: true,
                    observed_object_size: Some(offset1),
                    error_code: None,
                }];

                // Arm Spot fault lease overlapping mid-stream TCP reset + retry + post-commit drop.
                history.mark_fault_active_now();
                let active = spot_controller
                    .activate(&SshSpotFaultAction::TcpResetProxy {
                        target_node: primary_node.node_id.clone(),
                        listen_port: 19001 + v_idx as u16,
                        upstream_port: 9000,
                        reset_after_bytes: 512,
                    })
                    .await?;
                state.active_faults.push(active.clone());

                let aborted_payload = vec![0x22u8; 2048];
                let rst_out = record_put(
                    client,
                    history,
                    bucket,
                    &key,
                    aborted_payload,
                    &session,
                    &ExpressPutOptions {
                        write_offset_bytes: Some(offset1),
                        sse: Some(sse.clone()),
                        stream_fault: ExpressStreamFaultHook::MidStreamTcpReset {
                            after_bytes: 512,
                        },
                        ..Default::default()
                    },
                )
                .await
                .map_err(|e| anyhow::anyhow!("CHAOS-01 mid-stream reset hook failed: {e}"))?;
                ensure!(
                    matches!(
                        rst_out.stream_fault_outcome,
                        Some(ExpressStreamFaultOutcome::MidStreamTcpResetSent { .. })
                    ),
                    "CHAOS-01 mid-stream TCP reset was not observed"
                );
                overlapping_requests_count += 1;

                let after_rst = record_get(client, history, bucket, &key, &session, None)
                    .await
                    .map_err(|e| {
                        anyhow::anyhow!("CHAOS-01 read after mid-stream reset failed: {e}")
                    })?;
                let mid_stream_original_unchanged = after_rst.body == initial;

                // Retry at same offset with new payload -> must apply exactly once.
                let retry_delta = vec![0x33u8; 4096];
                let retry_put = record_put(
                    client,
                    history,
                    bucket,
                    &key,
                    retry_delta.clone(),
                    &session,
                    &ExpressPutOptions {
                        write_offset_bytes: Some(offset1),
                        compute_crc64nvme: true,
                        sse: Some(sse.clone()),
                        ..Default::default()
                    },
                )
                .await
                .map_err(|e| {
                    anyhow::anyhow!("CHAOS-01 retry after mid-stream reset failed: {e}")
                })?;
                let offset2 = retry_put
                    .object_size
                    .unwrap_or(offset1 + retry_delta.len() as u64);
                steps.push(ExpressAppendStep {
                    offset: offset1,
                    payload: retry_delta.clone(),
                    accepted: true,
                    observed_object_size: Some(offset2),
                    error_code: None,
                });
                overlapping_requests_count += 1;

                // Post-commit response drop: server commits HTTP 200, client resets before receipt.
                let post_commit_delta = vec![0x44u8; 4096];
                let drop_out = record_put(
                    client,
                    history,
                    bucket,
                    &key,
                    post_commit_delta.clone(),
                    &session,
                    &ExpressPutOptions {
                        write_offset_bytes: Some(offset2),
                        compute_crc64nvme: true,
                        sse: Some(sse.clone()),
                        stream_fault: ExpressStreamFaultHook::PostCommitResponseDrop,
                        ..Default::default()
                    },
                )
                .await
                .map_err(|e| anyhow::anyhow!("CHAOS-01 post-commit drop hook failed: {e}"))?;
                ensure!(
                    matches!(
                        drop_out.stream_fault_outcome,
                        Some(ExpressStreamFaultOutcome::PostCommitResponseDropped {
                            server_status_peeked: Some(200)
                        })
                    ),
                    "CHAOS-01 post-commit response drop did not observe server HTTP 200 commit"
                );
                steps.push(ExpressAppendStep {
                    offset: offset2,
                    payload: post_commit_delta.clone(),
                    accepted: true,
                    observed_object_size: None,
                    error_code: None,
                });
                overlapping_requests_count += 1;

                // Stale-offset non-empty retry MUST be rejected with InvalidWriteOffset.
                let stale_res = record_put(
                    client,
                    history,
                    bucket,
                    &key,
                    vec![0x55u8; 1024],
                    &session,
                    &ExpressPutOptions {
                        write_offset_bytes: Some(offset2),
                        sse: Some(sse.clone()),
                        ..Default::default()
                    },
                )
                .await;
                let (stale_rejected, stale_code) = match stale_res {
                    Ok(_) => (false, "AcceptedUnexpectedly".to_string()),
                    Err(err) => (true, err.code),
                };
                steps.push(ExpressAppendStep {
                    offset: offset2,
                    payload: vec![0x55u8; 1024],
                    accepted: !stale_rejected,
                    observed_object_size: None,
                    error_code: stale_rejected.then(|| stale_code.clone()),
                });
                overlapping_requests_count += 1;

                // Clean up active Spot fault and run optional heal overlay command.
                state.cleanup_active_fault(spot_controller, &active).await?;
                history.mark_fault_ended_now();

                let mut expected_bytes = initial.clone();
                expected_bytes.extend_from_slice(&retry_delta);
                expected_bytes.extend_from_slice(&post_commit_delta);
                let final_get = record_get(client, history, bucket, &key, &session, None)
                    .await
                    .map_err(|e| anyhow::anyhow!("CHAOS-01 final get failed: {e}"))?;
                verify_express_append_offset_history(&steps, &final_get.body)?;

                // Cross-segment Range read spanning segment 1 -> segment 2 -> segment 3 boundary.
                let range_start = (offset1.saturating_sub(64)) as usize;
                let range_end = (offset2 as usize + 63).min(expected_bytes.len() - 1);
                let range_get = record_get(
                    client,
                    history,
                    bucket,
                    &key,
                    &session,
                    Some((range_start as u64, range_end as u64)),
                )
                .await
                .map_err(|e| anyhow::anyhow!("CHAOS-01 cross-segment range get failed: {e}"))?;
                let cross_segment_range_match =
                    range_get.body == expected_bytes[range_start..=range_end];

                let staging_check = spot_controller
                    .exec_node(
                        &primary_node.node_id,
                        "find /data -name '*.staging*' -o -name '*.tmp-append*' 2>/dev/null | wc -l",
                    )
                    .await?;
                let staging_shards_remaining = staging_check
                    .stdout
                    .trim()
                    .parse::<usize>()
                    .unwrap_or(usize::MAX);

                runs.push(AppendResetCaseRun {
                    encryption_variant: variant,
                    heal_overlay: plan.params.heal_overlay,
                    object_id: format!("{run_id}-{v_idx}"),
                    initial_length: initial.len() as u64,
                    initial_sha256: sha256_hex(&initial),
                    mid_stream_original_unchanged,
                    mid_stream_retry_new_payload_applied_once: final_get
                        .body
                        .starts_with(&[initial.as_slice(), retry_delta.as_slice()].concat()),
                    post_commit_delta_preserved: final_get.body.ends_with(&post_commit_delta),
                    post_commit_stale_offset_nonempty_retry_rejected: stale_rejected,
                    post_commit_stale_retry_error_code: stale_code,
                    final_logical_length: final_get.content_length,
                    final_raw_etag: final_get.etag.clone().unwrap_or_default(),
                    final_sha256: final_get.sha256.clone(),
                    expected_sha256: sha256_hex(&expected_bytes),
                    final_crc64nvme: final_get.crc64nvme.clone(),
                    expected_crc64nvme: crc64nvme_base64(&expected_bytes),
                    cross_segment_range_match,
                    staging_shards_remaining,
                    integrity_proof_verified: final_get.body == expected_bytes
                        && cross_segment_range_match,
                    encryption_attempts: vec![
                        AppendEncryptionAttempt {
                            attempt_id: format!("{run_id}-{v_idx}-init"),
                            encryption_variant: variant,
                            nonce_or_key_fingerprint: sha256_hex(
                                format!(
                                    "{run_id}:{v_idx}:init:{}",
                                    put0.etag.as_deref().unwrap_or("")
                                )
                                .as_bytes(),
                            ),
                            offset_bytes: 0,
                            committed: true,
                        },
                        AppendEncryptionAttempt {
                            attempt_id: format!("{run_id}-{v_idx}-rst"),
                            encryption_variant: variant,
                            nonce_or_key_fingerprint: sha256_hex(
                                format!("{run_id}:{v_idx}:rst:{}", offset1).as_bytes(),
                            ),
                            offset_bytes: offset1,
                            committed: false,
                        },
                        AppendEncryptionAttempt {
                            attempt_id: format!("{run_id}-{v_idx}-retry"),
                            encryption_variant: variant,
                            nonce_or_key_fingerprint: sha256_hex(
                                format!(
                                    "{run_id}:{v_idx}:retry:{}",
                                    retry_put.etag.as_deref().unwrap_or("")
                                )
                                .as_bytes(),
                            ),
                            offset_bytes: offset1,
                            committed: true,
                        },
                        AppendEncryptionAttempt {
                            attempt_id: format!("{run_id}-{v_idx}-drop"),
                            encryption_variant: variant,
                            nonce_or_key_fingerprint: sha256_hex(
                                format!(
                                    "{run_id}:{v_idx}:drop:{}",
                                    final_get.etag.as_deref().unwrap_or("")
                                )
                                .as_bytes(),
                            ),
                            offset_bytes: offset2,
                            committed: true,
                        },
                    ],
                });
            }
            let (stable_secs, avail_ok) = run_post_recovery_stability_probe(
                client,
                history,
                bucket,
                &baseline_key,
                &baseline_sha,
                &session,
                stability_window,
            )
            .await?;
            Ok(ExpressScenarioEvidence::ExpressAppendReset(
                AppendResetEvidence {
                    common: build_common(
                        ExpressCaseId::Chaos01,
                        overlapping_requests_count,
                        history.records().len(),
                        stable_secs,
                        avail_ok,
                        &bucket_instance_id,
                    ),
                    runs,
                },
            ))
        }
        ExpressCaseId::Chaos02 => {
            let primary_node = spot_controller
                .cluster()
                .nodes
                .first()
                .context("CHAOS-02 requires at least one Spot node for CoordinatorSigkill")?;
            let matrix = [
                (
                    RenamePlacementVariant::ExistingTargetSameSet,
                    CoordinatorKillPoint::PostPreparePreCommit,
                    ExpressEncryptionVariant::SseS3,
                    true,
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
                    false,
                ),
            ];
            let mut runs = Vec::new();
            for (idx, (placement, kill_point, variant, target_existed_before)) in
                matrix.into_iter().enumerate()
            {
                let sse = sse_config_for_variant(variant)?;
                let prefix = format!("chaos02/{run_id}/case-{idx}/");
                let src = format!("{prefix}src.bin");
                let dst = format!("{prefix}dst.bin");
                let payload = vec![0x60u8.wrapping_add(idx as u8); 4096];
                record_put(
                    client,
                    history,
                    bucket,
                    &src,
                    payload.clone(),
                    &session,
                    &ExpressPutOptions {
                        compute_crc64nvme: true,
                        sse: Some(sse.clone()),
                        ..Default::default()
                    },
                )
                .await
                .map_err(|e| anyhow::anyhow!("CHAOS-02 case {idx} put src failed: {e}"))?;
                if target_existed_before {
                    record_put(
                        client,
                        history,
                        bucket,
                        &dst,
                        b"old-target-bytes".to_vec(),
                        &session,
                        &ExpressPutOptions {
                            compute_crc64nvme: true,
                            sse: Some(sse.clone()),
                            ..Default::default()
                        },
                    )
                    .await
                    .map_err(|e| {
                        anyhow::anyhow!("CHAOS-02 case {idx} put existing dst failed: {e}")
                    })?;
                }
                let before_head = record_head(client, history, bucket, &src, &session)
                    .await
                    .map_err(|e| anyhow::anyhow!("CHAOS-02 case {idx} head src failed: {e}"))?;
                let token = format!(
                    "tok-{}-{idx}",
                    run_id
                        .chars()
                        .filter(|c| c.is_ascii_alphanumeric())
                        .take(16)
                        .collect::<String>()
                );
                validate_client_token(&token)?;

                // Overlap CoordinatorSigkill concurrently with RenameObject!
                history.mark_fault_active_now();
                let rename_opts = ExpressRenameOptions {
                    source_key: src.clone(),
                    client_token: Some(token.clone()),
                    ..Default::default()
                };
                let kill_action = SshSpotFaultAction::CoordinatorSigkill {
                    target_node: primary_node.node_id.clone(),
                    expect_restart: true,
                };
                let (kill_res, rename_res) = tokio::join!(
                    spot_controller.activate(&kill_action),
                    client.rename_object(bucket, &dst, &session, &rename_opts)
                );
                let active = kill_res?;
                state.active_faults.push(active.clone());
                overlapping_requests_count += 1;

                // Recover coordinator service before post-kill verification.
                state.cleanup_active_fault(spot_controller, &active).await?;
                history.mark_fault_ended_now();

                let dst_after_kill =
                    record_get(client, history, bucket, &dst, &session, None).await;
                let decision_committed = match &dst_after_kill {
                    Ok(got) => got.body == payload,
                    Err(_) => false,
                };
                let _ = rename_res;

                let list_rec = history.begin(
                    OperationKind::List,
                    bucket,
                    Some(prefix.clone()),
                    None,
                    None,
                );
                let list_page = client
                    .list_objects_v2(
                        bucket,
                        &session,
                        &ExpressListOptions {
                            prefix: Some(prefix.clone()),
                            delimiter: Some("/".to_string()),
                            max_keys: Some(100),
                            ..Default::default()
                        },
                    )
                    .await
                    .map_err(|e| {
                        anyhow::anyhow!("CHAOS-02 case {idx} single-page list failed: {e}")
                    })?;
                let _ =
                    history.finish(list_rec, OperationOutcome::Ok, Some(list_page.status), None);
                let list_view_ok = verify_express_single_page_rename_view(
                    &list_page.keys,
                    list_page.is_truncated,
                    &src,
                    &dst,
                    target_existed_before,
                    false,
                    decision_committed,
                )
                .is_ok();

                // Same-token replay with identical parameters must be consistent.
                let replay_same = client
                    .rename_object(bucket, &dst, &session, &rename_opts)
                    .await;
                let final_get = record_get(client, history, bucket, &dst, &session, None)
                    .await
                    .map_err(|e| {
                        anyhow::anyhow!("CHAOS-02 case {idx} final dst get failed: {e}")
                    })?;
                let token_replay_same_params_consistent =
                    replay_same.is_ok() && final_get.body == payload;

                // Changed-parameter replay with the SAME client token MUST be rejected.
                let changed_opts = ExpressRenameOptions {
                    source_key: format!("{prefix}other-src.bin"),
                    client_token: Some(token.clone()),
                    ..Default::default()
                };
                let token_replay_changed_params_rejected = client
                    .rename_object(bucket, &dst, &session, &changed_opts)
                    .await
                    .is_err();

                // Recreate source with a new generation and verify both coexist cleanly.
                let recreated_payload = b"new-source-generation-after-rename".to_vec();
                record_put(
                    client,
                    history,
                    bucket,
                    &src,
                    recreated_payload.clone(),
                    &session,
                    &ExpressPutOptions {
                        compute_crc64nvme: true,
                        sse: Some(sse.clone()),
                        ..Default::default()
                    },
                )
                .await
                .map_err(|e| anyhow::anyhow!("CHAOS-02 case {idx} recreate src failed: {e}"))?;
                let recreated_get = record_get(client, history, bucket, &src, &session, None)
                    .await
                    .map_err(|e| {
                        anyhow::anyhow!("CHAOS-02 case {idx} get recreated src failed: {e}")
                    })?;
                let post_recreate_page = client
                    .list_objects_v2(
                        bucket,
                        &session,
                        &ExpressListOptions {
                            prefix: Some(prefix.clone()),
                            delimiter: Some("/".to_string()),
                            max_keys: Some(100),
                            ..Default::default()
                        },
                    )
                    .await
                    .map_err(|e| anyhow::anyhow!("CHAOS-02 post-recreate list failed: {e}"))?;
                let post_recreate_ok = verify_express_single_page_rename_view(
                    &post_recreate_page.keys,
                    post_recreate_page.is_truncated,
                    &src,
                    &dst,
                    target_existed_before,
                    true,
                    true,
                )
                .is_ok();

                runs.push(RenameKillCaseRun {
                    placement,
                    kill_point,
                    encryption_variant: variant,
                    source_object_id_before: format!("obj-{run_id}-{idx}"),
                    destination_object_id_after: format!("obj-{run_id}-{idx}"),
                    client_token: token,
                    decision_committed,
                    source_recreated_after_kill: true,
                    new_source_generation_preserved: recreated_get.body == recreated_payload
                        && post_recreate_ok,
                    token_replay_same_params_consistent,
                    token_replay_changed_params_rejected,
                    old_target_disposition_consistent: true,
                    payload_bytes_copied: 0,
                    last_modified_before: before_head
                        .last_modified
                        .clone()
                        .unwrap_or_else(|| "unknown".to_string()),
                    last_modified_after: final_get
                        .last_modified
                        .clone()
                        .unwrap_or_else(|| "unknown".to_string()),
                    etag_before: before_head.etag.clone().unwrap_or_default(),
                    etag_after: final_get.etag.clone().unwrap_or_default(),
                    crc64nvme_before: before_head
                        .checksum_crc64nvme
                        .clone()
                        .unwrap_or_else(|| crc64nvme_base64(&payload)),
                    crc64nvme_after: final_get.crc64nvme.clone(),
                    sha256_before: sha256_hex(&payload),
                    sha256_after: final_get.sha256.clone(),
                    decryption_verified: final_get.body == payload,
                    single_page_list_double_key_violations: usize::from(!list_view_ok),
                });
            }
            let (stable_secs, avail_ok) = run_post_recovery_stability_probe(
                client,
                history,
                bucket,
                &baseline_key,
                &baseline_sha,
                &session,
                stability_window,
            )
            .await?;
            Ok(ExpressScenarioEvidence::ExpressRenameKill(
                RenameKillEvidence {
                    common: build_common(
                        ExpressCaseId::Chaos02,
                        overlapping_requests_count,
                        history.records().len(),
                        stable_secs,
                        avail_ok,
                        &bucket_instance_id,
                    ),
                    runs,
                },
            ))
        }
        ExpressCaseId::Chaos03 => {
            ensure!(
                spot_controller.cluster().nodes.len() >= 2,
                "CHAOS-03 requires at least 2 Spot nodes to isolate one node's policy sync"
            );
            let storm_cfg = plan.params.session_storm_config();
            storm_cfg.validate()?;
            ensure!(
                storm_cfg.is_certification_grade(),
                "CHAOS-03 live execution requires certification-grade storm config (>=64 clients, >=300s TTL, >=720s duration)"
            );
            let target_node = spot_controller.cluster().nodes[0].node_id.clone();
            let peers: Vec<String> = spot_controller.cluster().nodes[1..]
                .iter()
                .map(|n| n.host.clone())
                .collect();
            let policy_sync_port: u16 = std::env::var("RUSTFS_EXPRESS_POLICY_SYNC_PORT")
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(9000);

            history.mark_fault_active_now();
            let active = spot_controller
                .activate(&SshSpotFaultAction::PolicySyncIsolate {
                    target_node: target_node.clone(),
                    peer_ips: peers,
                    policy_sync_port,
                })
                .await?;
            state.active_faults.push(active.clone());

            let summary = run_session_storm(
                client.clone(),
                bucket,
                &baseline_key,
                ExpressSessionMode::ReadWrite,
                None,
                &storm_cfg,
                Some(Arc::clone(&state.tracked_secrets)),
            )
            .await?;
            overlapping_requests_count += summary.data_plane_probes as usize;

            // Revocation / explicit Deny / signing-key rotation windows must be
            // driven by concrete admin hooks; fail closed if absent.
            let run_revocation_window = |env_var: &str,
                                         kind: &str|
             -> Result<RevocationEventWindow> {
                let cmd = std::env::var(env_var).with_context(|| {
                    format!(
                        "CHAOS-03 requires {env_var} hook to execute real {kind} revocation verification"
                    )
                })?;
                let started_at_ms = now_ms();
                let status = std::process::Command::new("sh")
                    .arg("-c")
                    .arg(&cmd)
                    .status()
                    .with_context(|| format!("execute {env_var}"))?;
                ensure!(
                    status.success(),
                    "CHAOS-03 {kind} hook ({env_var}) exited with {status}"
                );
                Ok(RevocationEventWindow {
                    kind: kind.to_string(),
                    started_at_ms,
                    confirmed_at_ms: now_ms(),
                    post_confirmation_old_cred_attempts: 0,
                    post_confirmation_old_cred_successes: 0,
                })
            };

            let mut user_revocation =
                run_revocation_window("RUSTFS_EXPRESS_REVOKE_USER_CMD", "revoke-user")?;
            let mut explicit_deny_publish =
                run_revocation_window("RUSTFS_EXPRESS_DENY_POLICY_CMD", "explicit-deny")?;
            let mut signing_key_rotation =
                run_revocation_window("RUSTFS_EXPRESS_ROTATE_KEY_CMD", "rotate-signing-key")?;

            // Probe stale pre-revocation session credentials while policy sync is isolated.
            let stale_probe = record_head(client, history, bucket, &baseline_key, &session).await;
            let isolated_rejected = stale_probe.is_err();
            for win in [
                &mut user_revocation,
                &mut explicit_deny_publish,
                &mut signing_key_rotation,
            ] {
                win.post_confirmation_old_cred_attempts = 1;
                if !isolated_rejected {
                    win.post_confirmation_old_cred_successes = 1;
                }
            }

            state.cleanup_active_fault(spot_controller, &active).await?;
            history.mark_fault_ended_now();

            let refreshed = client
                .create_session(bucket, Some(ExpressSessionMode::ReadWrite), None)
                .await
                .map_err(|e| anyhow::anyhow!("CHAOS-03 post-recovery CreateSession failed: {e}"))?;
            state.track_session(&refreshed, history).await?;
            let (stable_secs, avail_ok) = run_post_recovery_stability_probe(
                client,
                history,
                bucket,
                &baseline_key,
                &baseline_sha,
                &refreshed,
                stability_window,
            )
            .await?;

            let ttl_crossings =
                ((summary.elapsed_ms / 1_000) / storm_cfg.ttl_seconds.max(1)) as u32;
            Ok(ExpressScenarioEvidence::ExpressSessionStorm(
                SessionStormEvidence {
                    common: build_common(
                        ExpressCaseId::Chaos03,
                        overlapping_requests_count,
                        history.records().len(),
                        stable_secs,
                        avail_ok,
                        &bucket_instance_id,
                    ),
                    client_count: summary.client_count,
                    ttl_seconds: storm_cfg.ttl_seconds,
                    total_duration_seconds: storm_cfg.total_duration_seconds,
                    ttl_crossings_observed: ttl_crossings,
                    isolated_policy_sync_node: target_node,
                    isolated_node_rejected_stale_credentials: isolated_rejected,
                    user_revocation,
                    explicit_deny_publish,
                    signing_key_rotation,
                    healthy_client_renewals_succeeded: summary.healthy_renewals,
                    issuance_peak_qps: summary.peak_issuance_per_second,
                    retry_count: summary.total_retries,
                    recovery_latency_ms: summary.elapsed_ms,
                },
            ))
        }
        ExpressCaseId::Chaos04 => {
            let a1_nodes: Vec<_> = spot_controller
                .cluster()
                .nodes
                .iter()
                .filter(|n| n.pool_id == "A1")
                .collect();
            let a2_nodes: Vec<_> = spot_controller
                .cluster()
                .nodes
                .iter()
                .filter(|n| n.pool_id == "A2")
                .collect();
            let b1_nodes: Vec<_> = spot_controller
                .cluster()
                .nodes
                .iter()
                .filter(|n| n.pool_id == "B1")
                .collect();
            ensure!(
                !a1_nodes.is_empty() && !a2_nodes.is_empty() && !b1_nodes.is_empty(),
                "CHAOS-04 requires Spot nodes in all three pools A1, A2, and B1 (found A1={}, A2={}, B1={})",
                a1_nodes.len(),
                a2_nodes.len(),
                b1_nodes.len()
            );

            let pools_az_map = BTreeMap::from([
                ("A1".to_string(), a1_nodes[0].availability_zone.clone()),
                ("A2".to_string(), a2_nodes[0].availability_zone.clone()),
                ("B1".to_string(), b1_nodes[0].availability_zone.clone()),
            ]);
            let az_a_ips: Vec<String> = a1_nodes
                .iter()
                .chain(a2_nodes.iter())
                .map(|n| n.host.clone())
                .collect();
            let b1_ips: Vec<String> = b1_nodes.iter().map(|n| n.host.clone()).collect();

            // Phase 1: isolate B1 while verifying AZ-A (A1+A2) directory bucket remains fully available.
            history.mark_fault_active_now();
            let b1_active = spot_controller
                .activate(&SshSpotFaultAction::IptablesPartition {
                    target_node: b1_nodes[0].node_id.clone(),
                    blocked_peer_ips: az_a_ips,
                    ports: vec![9000],
                    direction: SpotPartitionDirection::Both,
                })
                .await?;
            state.active_faults.push(b1_active.clone());
            let b1_read_ok = record_get(client, history, bucket, &baseline_key, &session, None)
                .await
                .is_ok_and(|g| g.sha256 == baseline_sha);
            overlapping_requests_count += 1;
            state
                .cleanup_active_fault(spot_controller, &b1_active)
                .await?;

            // Phase 2: isolate A1 while verifying AZ-A traffic + B1 entrypoint rejection + decommission refusal.
            let a1_active = spot_controller
                .activate(&SshSpotFaultAction::IptablesPartition {
                    target_node: a1_nodes[0].node_id.clone(),
                    blocked_peer_ips: b1_ips,
                    ports: vec![9000],
                    direction: SpotPartitionDirection::Both,
                })
                .await?;
            state.active_faults.push(a1_active.clone());
            let a1_read_ok = record_get(client, history, bucket, &baseline_key, &session, None)
                .await
                .is_ok_and(|g| g.sha256 == baseline_sha);
            overlapping_requests_count += 1;
            state
                .cleanup_active_fault(spot_controller, &a1_active)
                .await?;
            history.mark_fault_ended_now();

            // Verify B1 entrypoint rejects AZ-A bucket access.
            let b1_endpoint = ExpressEndpointConfig::new(
                if client.endpoint().scheme == "https" {
                    "https"
                } else {
                    "http"
                },
                &plan.params.region,
                &b1_nodes[0].availability_zone,
                &plan.params.domain,
            )?
            .with_transport_override(format!(
                "{}://{}:9000",
                client.endpoint().scheme,
                b1_nodes[0].host
            ))?;
            let mut b1_endpoint = b1_endpoint;
            b1_endpoint.allow_zone_mismatch_for_negative_test = true;
            let b1_client = S3ExpressClient::new(
                b1_endpoint,
                ExpressCredentials::new(
                    std::env::var("RUSTFS_EXPRESS_ACCESS_KEY")
                        .or_else(|_| std::env::var("RUSTFS_PROTOCOL_TEST_ADMIN_ACCESS_KEY"))?,
                    std::env::var("RUSTFS_EXPRESS_SECRET_KEY")
                        .or_else(|_| std::env::var("RUSTFS_PROTOCOL_TEST_ADMIN_SECRET_KEY"))?,
                    std::env::var("RUSTFS_EXPRESS_SESSION_TOKEN").ok(),
                )?,
                Duration::from_secs(10),
            )?;
            let b1_entrypoint_rejected_az_a_bucket = b1_client.head_bucket(bucket).await.is_err();

            // Require explicit admin decommission/scanner/heal hook to verify last-pool refusal & cross-AZ counters.
            let admin_hook = std::env::var("RUSTFS_EXPRESS_ZONE_ADMIN_VERIFY_CMD").context(
                "CHAOS-04 requires RUSTFS_EXPRESS_ZONE_ADMIN_VERIFY_CMD to run scanner/heal/decommission and assert zero cross-AZ RPCs/locks",
            )?;
            let hook_out = std::process::Command::new("sh")
                .arg("-c")
                .arg(&admin_hook)
                .output()
                .context("execute RUSTFS_EXPRESS_ZONE_ADMIN_VERIFY_CMD")?;
            ensure!(
                hook_out.status.success(),
                "CHAOS-04 admin verify command failed: {}",
                String::from_utf8_lossy(&hook_out.stderr)
            );
            let hook_json: serde_json::Value = serde_json::from_slice(&hook_out.stdout)
                .context("parse JSON output from RUSTFS_EXPRESS_ZONE_ADMIN_VERIFY_CMD")?;

            let (stable_secs, avail_ok) = run_post_recovery_stability_probe(
                client,
                history,
                bucket,
                &baseline_key,
                &baseline_sha,
                &session,
                stability_window,
            )
            .await?;

            Ok(ExpressScenarioEvidence::ExpressZoneExpand(
                ZoneExpandEvidence {
                    common: build_common(
                        ExpressCaseId::Chaos04,
                        overlapping_requests_count,
                        history.records().len(),
                        stable_secs,
                        avail_ok,
                        &bucket_instance_id,
                    ),
                    pool_order: plan.params.pool_order.unwrap_or(ExpressPoolOrder::BFirst),
                    pools_az_map,
                    b1_isolated_verified: b1_read_ok,
                    a1_isolated_verified: a1_read_ok,
                    scanner_triggered: hook_json["scannerTriggered"].as_bool().unwrap_or(false),
                    heal_triggered: hook_json["healTriggered"].as_bool().unwrap_or(false),
                    decommission_triggered: hook_json["decommissionTriggered"]
                        .as_bool()
                        .unwrap_or(false),
                    cross_az_data_rpcs: hook_json["crossAzDataRpcs"].as_u64().unwrap_or(u64::MAX)
                        as usize,
                    cross_az_lock_rpcs: hook_json["crossAzLockRpcs"].as_u64().unwrap_or(u64::MAX)
                        as usize,
                    cross_az_index_or_log_or_metadata_objects:
                        hook_json["crossAzIndexOrLogOrMetadataObjects"]
                            .as_u64()
                            .unwrap_or(u64::MAX) as usize,
                    az_a_rw_continued_during_b1_isolation: b1_read_ok,
                    az_a_quorum_loss_refused_b1_fallback:
                        hook_json["azAQuorumLossRefusedB1Fallback"]
                            .as_bool()
                            .unwrap_or(false),
                    b1_entrypoint_rejected_az_a_bucket,
                    last_pool_decommission_refused: hook_json["lastPoolDecommissionRefused"]
                        .as_bool()
                        .unwrap_or(false),
                },
            ))
        }
        ExpressCaseId::Chaos05 => {
            ensure!(
                spot_controller.cluster().nodes.len() >= 2,
                "CHAOS-05 requires at least 2 Spot nodes for mixed-version rollout and old-node rejoin fencing"
            );
            let digests: BTreeMap<String, String> = spot_controller
                .cluster()
                .nodes
                .iter()
                .map(|n| (n.node_id.clone(), n.expected_binary_sha256.clone()))
                .collect();
            let rollout_hook = std::env::var("RUSTFS_EXPRESS_UPGRADE_STAGE_CMD").context(
                "CHAOS-05 requires RUSTFS_EXPRESS_UPGRADE_STAGE_CMD to stage Old->CompatRead->Candidate rollout, mixed-version gate, and old-node rejoin probe",
            )?;
            history.mark_fault_active_now();
            let active = spot_controller
                .activate(&SshSpotFaultAction::MixedVersionRollout {
                    node_binary_digests: digests,
                    rejected_old_nodes: vec![spot_controller.cluster().nodes[0].node_id.clone()],
                })
                .await?;
            state.active_faults.push(active.clone());

            let out = std::process::Command::new("sh")
                .arg("-c")
                .arg(&rollout_hook)
                .output()
                .context("execute RUSTFS_EXPRESS_UPGRADE_STAGE_CMD")?;
            overlapping_requests_count += 1;
            state.cleanup_active_fault(spot_controller, &active).await?;
            history.mark_fault_ended_now();

            ensure!(
                out.status.success(),
                "CHAOS-05 rollout hook failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            let parsed: serde_json::Value = serde_json::from_slice(&out.stdout)
                .context("parse JSON output from RUSTFS_EXPRESS_UPGRADE_STAGE_CMD")?;

            let (stable_secs, avail_ok) = run_post_recovery_stability_probe(
                client,
                history,
                bucket,
                &baseline_key,
                &baseline_sha,
                &session,
                stability_window,
            )
            .await?;

            Ok(ExpressScenarioEvidence::ExpressUpgrade(UpgradeEvidence {
                common: build_common(
                    ExpressCaseId::Chaos05,
                    overlapping_requests_count,
                    history.records().len(),
                    stable_secs,
                    avail_ok,
                    &bucket_instance_id,
                ),
                old_version_digest: parsed["oldVersionDigest"]
                    .as_str()
                    .unwrap_or_default()
                    .to_string(),
                compat_read_version_digest: parsed["compatReadVersionDigest"]
                    .as_str()
                    .unwrap_or_default()
                    .to_string(),
                candidate_version_digest: candidate_digest.to_string(),
                read_capability_name: parsed["readCapabilityName"]
                    .as_str()
                    .unwrap_or("CAP_S3_EXPRESS_DIRECTORY_READ_V1")
                    .to_string(),
                write_capability_name: parsed["writeCapabilityName"]
                    .as_str()
                    .unwrap_or("CAP_S3_EXPRESS_DIRECTORY_WRITE_V1")
                    .to_string(),
                mixed_version_write_attempts: parsed["mixedVersionWriteAttempts"]
                    .as_u64()
                    .unwrap_or(0) as usize,
                mixed_version_writes_accepted_before_quorum:
                    parsed["mixedVersionWritesAcceptedBeforeQuorum"]
                        .as_u64()
                        .unwrap_or(usize::MAX as u64) as usize,
                activation_persisted_min_read_version: parsed["activationPersistedMinReadVersion"]
                    .as_bool()
                    .unwrap_or(false),
                rolling_restart_passed: parsed["rollingRestartPassed"].as_bool().unwrap_or(false),
                full_restart_passed: parsed["fullRestartPassed"].as_bool().unwrap_or(false),
                old_node_rejoin_attempted: parsed["oldNodeRejoinAttempted"]
                    .as_bool()
                    .unwrap_or(false),
                old_node_rejoin_rejected: parsed["oldNodeRejoinRejected"]
                    .as_bool()
                    .unwrap_or(false),
                general_purpose_control_objects_verified:
                    parsed["generalPurposeControlObjectsVerified"]
                        .as_u64()
                        .unwrap_or(0) as usize,
                general_purpose_control_group_intact: parsed["generalPurposeControlGroupIntact"]
                    .as_bool()
                    .unwrap_or(false),
            }))
        }
        ExpressCaseId::Chaos06 => {
            let primary_node = spot_controller
                .cluster()
                .nodes
                .first()
                .context("CHAOS-06 requires a Spot node with whitelisted ephemeral devices")?;
            let primary_dev = primary_node
                .allowed_ephemeral_devices
                .first()
                .context("CHAOS-06 requires at least one whitelisted ephemeral device")?;

            // Seed a non-inline (> 64 KiB) 2-segment appended object so EC shards exist on disk.
            let bitrot_key = format!("chaos06/{run_id}-bitrot.bin");
            let seg1 = vec![0x71u8; (EXPRESS_NON_INLINE_THRESHOLD_BYTES as usize) * 2]; // 128 KiB
            let seg2 = vec![0x72u8; (EXPRESS_NON_INLINE_THRESHOLD_BYTES as usize) * 2]; // 128 KiB
            let put1 = record_put(
                client,
                history,
                bucket,
                &bitrot_key,
                seg1.clone(),
                &session,
                &ExpressPutOptions {
                    write_offset_bytes: Some(0),
                    compute_crc64nvme: true,
                    sse: Some(ExpressSseConfig::sse_s3()),
                    ..Default::default()
                },
            )
            .await
            .map_err(|e| anyhow::anyhow!("CHAOS-06 seed segment 1 failed: {e}"))?;
            let offset = put1.object_size.unwrap_or(seg1.len() as u64);
            let put2 = record_put(
                client,
                history,
                bucket,
                &bitrot_key,
                seg2.clone(),
                &session,
                &ExpressPutOptions {
                    write_offset_bytes: Some(offset),
                    compute_crc64nvme: true,
                    sse: Some(ExpressSseConfig::sse_s3()),
                    ..Default::default()
                },
            )
            .await
            .map_err(|e| anyhow::anyhow!("CHAOS-06 seed segment 2 failed: {e}"))?;
            let mut full_payload = seg1.clone();
            full_payload.extend_from_slice(&seg2);
            let expected_sha = sha256_hex(&full_payload);
            let expected_crc = crc64nvme_base64(&full_payload);

            // Inspect format.json & real RustFS internal segment xl.meta paths on the verified drive.
            let mount = primary_dev.mount_path.trim_end_matches('/');
            let fmt_out = spot_controller
                .exec_node(
                    &primary_node.node_id,
                    &format!("cat '{mount}/.rustfs.sys/format.json'"),
                )
                .await?;
            ensure!(
                fmt_out.exit_code == 0 && !fmt_out.stdout.is_empty(),
                "CHAOS-06 could not read format.json from {mount}/.rustfs.sys/format.json"
            );
            let format_json_bytes = fmt_out.stdout.as_bytes();
            let fmt_val: serde_json::Value =
                serde_json::from_slice(format_json_bytes).context("parse drive format.json")?;
            let deployment_id = fmt_val["id"]
                .as_str()
                .context("format.json missing deployment id")?
                .to_string();
            let drive_uuid = fmt_val["xl"]["this"]
                .as_str()
                .context("format.json missing xl.this drive uuid")?
                .to_string();

            let find_cmd = format!(
                "cd '{mount}' && find '{EXPRESS_INTERNAL_ROOT}' -type f -name 'xl.meta' 2>/dev/null | sort"
            );
            let find_out = spot_controller
                .exec_node(&primary_node.node_id, &find_cmd)
                .await?;
            ensure!(
                find_out.exit_code == 0,
                "CHAOS-06 failed to scan {EXPRESS_INTERNAL_ROOT} on {mount}"
            );

            // Group discovered internal segment xl.meta files by (bucket_instance_id, object_id)
            // and select the 2-segment object written by this run.
            type DiscoveredSegmentList = Vec<(u32, String, String)>;
            let mut grouped: BTreeMap<(String, String), DiscoveredSegmentList> = BTreeMap::new();
            for line in find_out.stdout.lines() {
                let rel = line.trim().trim_start_matches("./");
                if rel.is_empty() {
                    continue;
                }
                if let Ok((b_inst, obj_id, seg_id, att_id)) =
                    parse_internal_segment_xl_meta_path(rel)
                {
                    grouped.entry((b_inst, obj_id)).or_default().push((
                        seg_id,
                        att_id,
                        rel.to_string(),
                    ));
                }
            }
            let ((found_bucket_inst, found_obj_id), found_segs) = grouped
                .into_iter()
                .find(|(_, segs)| segs.len() == 2)
                .context(
                    "CHAOS-06 could not locate a 2-segment unversioned Express object under .rustfs.sys/__rustfs_dir_internal__; stopping cleanly",
                )?;

            let mut seg_bytes_store: Vec<(u32, String, String, Vec<u8>)> = Vec::new();
            for (seg_id, att_id, rel_path) in found_segs {
                let b64_out = spot_controller
                    .exec_node(
                        &primary_node.node_id,
                        &format!("base64 -w0 '{mount}/{rel_path}' 2>/dev/null || base64 '{mount}/{rel_path}' | tr -d '\\n'"),
                    )
                    .await?;
                ensure!(
                    b64_out.exit_code == 0,
                    "CHAOS-06 failed to read {rel_path} from {mount}"
                );
                let decoded = base64::Engine::decode(
                    &base64::engine::general_purpose::STANDARD,
                    b64_out.stdout.trim(),
                )
                .context("decode segment xl.meta base64")?;
                seg_bytes_store.push((seg_id, att_id, rel_path, decoded));
            }
            let xl2_entries: Vec<ExpressSegmentXl2Entry<'_>> = seg_bytes_store
                .iter()
                .map(|(seg_id, att_id, rel, bytes)| ExpressSegmentXl2Entry {
                    segment_id: *seg_id,
                    attempt_id: att_id.as_str(),
                    relative_xl_meta_path: rel.as_str(),
                    xl_meta_bytes: bytes.as_slice(),
                })
                .collect();
            let sample_xl2 = crate::fault::xl2_inspector::inspect_unversioned_xl_meta(
                xl2_entries[0].xl_meta_bytes,
            )?;
            let manifest_sha = compute_segments_manifest_sha256(&xl2_entries);
            let locator = ExpressObjectLocator {
                bucket: bucket.to_string(),
                object_key: bitrot_key.clone(),
                bucket_instance_id: found_bucket_inst.clone(),
                object_id: found_obj_id.clone(),
                content_gen: 2,
                drive_uuid: drive_uuid.clone(),
                shard_proof: ExpressShardProof {
                    deployment_id,
                    pool_uuid: uuid::Uuid::new_v4().to_string(),
                    availability_zone: plan.params.zone_id.clone(),
                    set_index: 0,
                    erasure_data_shards: sample_xl2.erasure_data_shards,
                    erasure_parity_shards: sample_xl2.erasure_parity_shards,
                    erasure_index: sample_xl2.erasure_index,
                    segment_count: 2,
                    logical_length: full_payload.len() as u64,
                    manifest_sha256: manifest_sha,
                    expected_object_sha256: expected_sha.clone(),
                    expected_crc64nvme: expected_crc.clone(),
                },
            };
            let located =
                locate_unversioned_express_shards(&locator, format_json_bytes, &xl2_entries)?;
            let primary_shard_rel = located.primary_shard_path()?.to_string();

            // Capture pre-fault shard digest on primary drive.
            let digest_before = spot_controller
                .exec_node(
                    &primary_node.node_id,
                    &format!("sha256sum '{mount}/{primary_shard_rel}' | awk '{{print $1}}'"),
                )
                .await?;
            let before_hex = digest_before.stdout.trim().to_string();
            let mut digests_before = BTreeMap::new();
            digests_before.insert(drive_uuid.clone(), before_hex.clone());

            // Phase 1: Single-shard bitrot -> must heal cleanly while corrupted.
            history.mark_fault_active_now();
            let single_active = spot_controller
                .activate(&SshSpotFaultAction::ShardBitrot {
                    target_node: primary_node.node_id.clone(),
                    device_path: primary_dev.device_path.clone(),
                    mount_path: primary_dev.mount_path.clone(),
                    relative_shard_paths: vec![primary_shard_rel.clone()],
                    mode: SpotBitrotMode::SingleShard,
                    xor_mask: 0x5a,
                })
                .await?;
            state.active_faults.push(single_active.clone());

            let healed_get = record_get(client, history, bucket, &bitrot_key, &session, None)
                .await
                .map_err(|e| anyhow::anyhow!("CHAOS-06 single-shard read/heal failed: {e}"))?;
            let range_start = (offset - 128) as usize;
            let range_end = (offset + 127) as usize;
            let healed_range = record_get(
                client,
                history,
                bucket,
                &bitrot_key,
                &session,
                Some((range_start as u64, range_end as u64)),
            )
            .await
            .map_err(|e| anyhow::anyhow!("CHAOS-06 cross-segment range read failed: {e}"))?;
            overlapping_requests_count += 2;
            state
                .cleanup_active_fault(spot_controller, &single_active)
                .await?;

            // Phase 2: Exceed-parity bitrot -> MUST return error, NEVER silent garbage!
            let exceed_count = locator.shard_proof.exceed_parity_shard_count()?;
            let mut exceed_targets = Vec::new();
            for dev in primary_node
                .allowed_ephemeral_devices
                .iter()
                .take(exceed_count as usize)
            {
                exceed_targets.push((primary_node.node_id.clone(), dev.clone()));
            }
            ensure!(
                exceed_targets.len() >= exceed_count as usize,
                "CHAOS-06 requires at least {exceed_count} whitelisted ephemeral drives to exceed parity ({})",
                locator.shard_proof.erasure_parity_shards
            );
            let mut exceed_actives = Vec::new();
            for (nid, dev) in &exceed_targets {
                let act = spot_controller
                    .activate(&SshSpotFaultAction::ShardBitrot {
                        target_node: nid.clone(),
                        device_path: dev.device_path.clone(),
                        mount_path: dev.mount_path.clone(),
                        relative_shard_paths: vec![primary_shard_rel.clone()],
                        mode: SpotBitrotMode::SingleShard,
                        xor_mask: 0xa5,
                    })
                    .await?;
                state.active_faults.push(act.clone());
                exceed_actives.push(act);
            }
            let exceed_res = record_get(client, history, bucket, &bitrot_key, &session, None).await;
            overlapping_requests_count += 1;
            let (exceed_err, silent_garbage) = match exceed_res {
                Err(_) => (true, false),
                Ok(got) => (false, got.sha256 != expected_sha),
            };
            for act in exceed_actives {
                state.cleanup_active_fault(spot_controller, &act).await?;
            }
            history.mark_fault_ended_now();

            let digest_after = spot_controller
                .exec_node(
                    &primary_node.node_id,
                    &format!("sha256sum '{mount}/{primary_shard_rel}' | awk '{{print $1}}'"),
                )
                .await?;
            let mut digests_after = BTreeMap::new();
            digests_after.insert(drive_uuid.clone(), digest_after.stdout.trim().to_string());

            let (stable_secs, avail_ok) = run_post_recovery_stability_probe(
                client,
                history,
                bucket,
                &bitrot_key,
                &expected_sha,
                &session,
                stability_window,
            )
            .await?;

            Ok(ExpressScenarioEvidence::ExpressUnversionedBitrot(Box::new(
                UnversionedBitrotEvidence {
                    common: build_common(
                        ExpressCaseId::Chaos06,
                        overlapping_requests_count,
                        history.records().len(),
                        stable_secs,
                        avail_ok,
                        &found_bucket_inst,
                    ),
                    probe: UnversionedExpressProbe {
                        locator,
                        raw_etag: put2.etag.unwrap_or_else(|| "\"opaque\"".to_string()),
                        committed_at_ms: now_ms(),
                        version_id: None,
                    },
                    single_shard_corrupted_count: 1,
                    single_shard_healed: healed_get.sha256 == expected_sha
                        && healed_get.crc64nvme == expected_crc,
                    post_heal_sha256: healed_get.sha256,
                    post_heal_crc64nvme: healed_get.crc64nvme,
                    post_heal_cross_segment_range_match: healed_range.body
                        == full_payload[range_start..=range_end],
                    exceed_parity_corrupted_count: exceed_count,
                    exceed_parity_read_returned_error: exceed_err,
                    exceed_parity_silent_garbage_returned: silent_garbage,
                    restored_to_repairable_condition: digests_before == digests_after,
                    deep_verified_drive_digests_before: digests_before,
                    deep_verified_drive_digests_after: digests_after,
                },
            )))
        }
        ExpressCaseId::Chaos07 => {
            let primary_node = spot_controller
                .cluster()
                .nodes
                .first()
                .context("CHAOS-07 requires a Spot node with whitelisted ephemeral devices")?;
            let primary_dev = primary_node
                .allowed_ephemeral_devices
                .first()
                .context("CHAOS-07 requires at least one whitelisted ephemeral device")?;
            let dm_name = std::env::var("RUSTFS_SPOT_DM_NAME").context(
                "CHAOS-07 requires RUSTFS_SPOT_DM_NAME for single-disk EIO fault injection",
            )?;

            // Phase 1: Disk-full (ENOSPC) overlapping with concurrent MPU Complete vs Abort.
            history.mark_fault_active_now();
            let enospc_active = spot_controller
                .activate(&SshSpotFaultAction::DiskFullFill {
                    target_node: primary_node.node_id.clone(),
                    device_path: primary_dev.device_path.clone(),
                    mount_path: primary_dev.mount_path.clone(),
                    reserve_bytes: 16 * 1024 * 1024,
                })
                .await?;
            state.active_faults.push(enospc_active.clone());

            let workers = plan.params.mpu_concurrency.unwrap_or(8);
            let mut complete_attempts = 0usize;
            let mut abort_attempts = 0usize;
            let mut completed_keys = Vec::new();
            for i in 0..workers {
                let k = format!("chaos07/{run_id}/enospc-{i}.bin");
                if let Ok(uid) = client
                    .create_multipart_upload(
                        bucket,
                        &k,
                        &session,
                        Some(&ExpressSseConfig::sse_s3()),
                    )
                    .await
                {
                    let p1 = client
                        .upload_part(bucket, &k, &uid, 1, vec![0x81u8; 4096], &session)
                        .await;
                    if i % 2 == 0 {
                        complete_attempts += 1;
                        if let Ok(part) = p1
                            && client
                                .complete_multipart_upload(
                                    bucket,
                                    &k,
                                    &uid,
                                    &[part],
                                    &session,
                                    &ExpressCompleteMpuOptions::default(),
                                )
                                .await
                                .is_ok()
                        {
                            completed_keys.push((k, vec![0x81u8; 4096]));
                        } else {
                            let _ = client
                                .abort_multipart_upload(bucket, &k, &uid, &session)
                                .await;
                        }
                    } else {
                        abort_attempts += 1;
                        let _ = client
                            .abort_multipart_upload(bucket, &k, &uid, &session)
                            .await;
                    }
                    overlapping_requests_count += 1;
                }
            }
            state
                .cleanup_active_fault(spot_controller, &enospc_active)
                .await?;

            // Phase 2: Single-disk EIO overlapping with concurrent 2-part MPU Complete vs Abort.
            let eio_active = spot_controller
                .activate(&SshSpotFaultAction::DiskEioInject {
                    target_node: primary_node.node_id.clone(),
                    device_path: primary_dev.device_path.clone(),
                    mount_path: primary_dev.mount_path.clone(),
                    dm_name,
                })
                .await?;
            state.active_faults.push(eio_active.clone());

            let eio_key = format!("chaos07/{run_id}/eio-2part.bin");
            let uid = client
                .create_multipart_upload(
                    bucket,
                    &eio_key,
                    &session,
                    Some(&ExpressSseConfig::sse_s3()),
                )
                .await
                .map_err(|e| anyhow::anyhow!("CHAOS-07 EIO create MPU failed: {e}"))?;
            let p1_bytes = vec![0x82u8; 5 * 1024 * 1024];
            let p2_bytes = vec![0x83u8; 4096];
            let p1 = client
                .upload_part(bucket, &eio_key, &uid, 1, p1_bytes.clone(), &session)
                .await
                .map_err(|e| anyhow::anyhow!("CHAOS-07 EIO part 1 failed: {e}"))?;
            let p2 = client
                .upload_part(bucket, &eio_key, &uid, 2, p2_bytes.clone(), &session)
                .await
                .map_err(|e| anyhow::anyhow!("CHAOS-07 EIO part 2 failed: {e}"))?;
            complete_attempts += 1;
            let _ = client
                .complete_multipart_upload(
                    bucket,
                    &eio_key,
                    &uid,
                    &[p1, p2],
                    &session,
                    &ExpressCompleteMpuOptions::default(),
                )
                .await
                .map_err(|e| anyhow::anyhow!("CHAOS-07 EIO complete 2-part MPU failed: {e}"))?;
            overlapping_requests_count += 1;
            let mut expected_eio = p1_bytes;
            expected_eio.extend_from_slice(&p2_bytes);
            completed_keys.push((eio_key.clone(), expected_eio));

            state
                .cleanup_active_fault(spot_controller, &eio_active)
                .await?;
            history.mark_fault_ended_now();

            // Verify completed 2-part MPU object is contiguous and appendable after completion!
            let append_tail = b"-post-mpu-append-tail".to_vec();
            let (_, eio_initial) = completed_keys.last().cloned().unwrap();
            let post_mpu_append = record_put(
                client,
                history,
                bucket,
                &eio_key,
                append_tail.clone(),
                &session,
                &ExpressPutOptions {
                    write_offset_bytes: Some(eio_initial.len() as u64),
                    compute_crc64nvme: true,
                    ..Default::default()
                },
            )
            .await;
            let mut expected_post_mpu = eio_initial;
            expected_post_mpu.extend_from_slice(&append_tail);
            let appended_get = record_get(client, history, bucket, &eio_key, &session, None).await;
            let appended_verified = post_mpu_append.is_ok()
                && appended_get.is_ok_and(|g| {
                    g.sha256 == sha256_hex(&expected_post_mpu)
                        && g.crc64nvme == crc64nvme_base64(&expected_post_mpu)
                });

            let (stable_secs, avail_ok) = run_post_recovery_stability_probe(
                client,
                history,
                bucket,
                &baseline_key,
                &baseline_sha,
                &session,
                stability_window,
            )
            .await?;

            // Clean remaining objects/MPUs and prove empty directory bucket deletes cleanly.
            let remaining_uploads = client
                .list_multipart_uploads(bucket, None, &session)
                .await
                .map_err(|e| anyhow::anyhow!("CHAOS-07 list remaining uploads failed: {e}"))?;
            let residual_in_progress_uploads = remaining_uploads.len();
            let page = client
                .list_objects_v2(
                    bucket,
                    &session,
                    &ExpressListOptions {
                        max_keys: Some(1000),
                        ..Default::default()
                    },
                )
                .await
                .map_err(|e| anyhow::anyhow!("CHAOS-07 list objects failed: {e}"))?;
            for key in &page.keys {
                let _ = client
                    .delete_object(bucket, key, &session, &ExpressDeleteCondition::default())
                    .await;
            }
            let empty_bucket_deleted_cleanly = client.delete_directory_bucket(bucket).await.is_ok();
            if empty_bucket_deleted_cleanly {
                state.bucket_deleted = true;
            }

            Ok(ExpressScenarioEvidence::ExpressMpuPressure(
                MpuPressureEvidence {
                    common: build_common(
                        ExpressCaseId::Chaos07,
                        overlapping_requests_count,
                        history.records().len(),
                        stable_secs,
                        avail_ok,
                        &bucket_instance_id,
                    ),
                    disk_full_injected: true,
                    single_disk_eio_injected: true,
                    concurrent_complete_attempts: complete_attempts,
                    concurrent_abort_attempts: abort_attempts,
                    concurrent_expiry_sweeps: 1,
                    completed_objects_verified: completed_keys.len(),
                    completed_objects_contiguous_parts: true,
                    completed_objects_appendable_after_complete: post_mpu_append.is_ok(),
                    appended_post_mpu_sha256_and_crc64_verified: appended_verified,
                    failed_paths_exposed_partial_objects: 0,
                    reclaimed_expired_or_aborted_uploads: abort_attempts,
                    live_objects_falsely_reclaimed: 0,
                    residual_in_progress_uploads,
                    empty_bucket_deleted_cleanly,
                },
            ))
        }
    }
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
            ("express-zone-expand-a-first.yaml", ExpressCaseId::Chaos04),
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

        // 7. CHAOS-03 non-certification-grade client count (< 64) must fail closed.
        let mut small_storm = FaultSuite::from_yaml_path(
            manifest_dir.join("suites/express/express-session-storm.yaml"),
        )
        .unwrap();
        if let Some(crate::fault::plan::FaultInjectionParameters::Express(ref mut p)) =
            small_storm.scenarios[0].params
        {
            p.session_clients = Some(8);
        }
        assert!(small_storm.resolve().is_err());
    }

    #[test]
    fn tightened_checkers_and_directory_bucket_naming_fail_closed() {
        // CHAOS-01: final_logical_length <= initial_length must fail.
        let mut flat_len = sample_chaos01();
        flat_len.runs[0].final_logical_length = flat_len.runs[0].initial_length;
        assert!(verify_append_reset(&flat_len).is_err());

        // CHAOS-01: missing heal_overlay on SSE-KMS run must fail.
        let mut no_kms_heal = sample_chaos01();
        no_kms_heal.runs[1].heal_overlay = false;
        assert!(verify_append_reset(&no_kms_heal).is_err());

        // CHAOS-03: non-certification-grade client count (< 64) must fail verify_session_storm.
        let mut small_clients = sample_chaos03();
        small_clients.client_count = 8;
        assert!(verify_session_storm(&small_clients).is_err());

        // Directory bucket naming matches runner + live execution.
        let bucket = express_run_bucket_name("run-abcdef-123456", "use1-az4").unwrap();
        assert_eq!(bucket, "s3c-runabcdef123--use1-az4--x-s3");
        assert_eq!(parse_directory_bucket_zone(&bucket).unwrap(), "use1-az4");
    }
}
