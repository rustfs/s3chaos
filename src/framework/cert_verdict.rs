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

//! Standardized Release Certification Verdict exporter (`schema_version: 1`).
//!
//! Produces fail-closed certification verdicts for both fault-injection runs
//! (`fault-cert-verdict`, default `gate_id = "gate_2_crash_fault"`) and S3
//! protocol conformance suites (`protocol-cert-verdict`, default
//! `gate_id = "gate_4_protocol"`), reusing `validate_fault_artifacts` and
//! `validate_protocol_artifacts` directly so missing, corrupted, or tampered
//! artifacts never silently pass.

use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Component, Path, PathBuf};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};
use uuid::Uuid;

use crate::fault::{
    artifact_validation::{
        ArtifactValidationOptions, ArtifactValidationReport, validate_expected_failure_artifacts,
        validate_fault_artifacts,
    },
    config::DEFAULT_RUSTFS_VOLUME_PATH,
    events::{RunEvent, RunEventStatus},
    reporting::FailureSummary,
    scenarios::scenario_spec,
    spec::FaultRunSpec,
    suite_plan::{
        FAULT_SUITE_PLAN_API_VERSION, FAULT_SUITE_PLAN_KIND, FaultSuitePlan, FaultSuitePlanAttempt,
    },
    suite_runner::{
        FAULT_SUITE_RUN_API_VERSION, FAULT_SUITE_RUN_KIND, FaultSuiteRunAttempt,
        FaultSuiteRunFailure, FaultSuiteRunFailureKind, FaultSuiteRunSummary, SuiteAttemptStatus,
        SuiteRunStatus,
    },
};
use crate::protocol::{
    artifact_validation::validate_protocol_artifacts,
    fixture::registry::RESOURCE_REGISTRY_FILE,
    reporting::{
        PROTOCOL_FLAKE_HISTORY_FILE, PROTOCOL_JUNIT_FILE, ProtocolCaseOutcome, ProtocolCaseStatus,
        ProtocolCleanupReport, ProtocolSuiteSummary,
    },
};

pub const CERT_VERDICT_SCHEMA_VERSION: u8 = 1;
pub const CERT_VERDICT_PRODUCER: &str = "rustfs-s3chaos";
pub const DEFAULT_FAULT_GATE_ID: &str = "gate_2_crash_fault";
pub const DEFAULT_PROTOCOL_GATE_ID: &str = "gate_4_protocol";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum CertVerdictStatus {
    Pass,
    Fail,
    Inconclusive,
}

impl CertVerdictStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pass => "PASS",
            Self::Fail => "FAIL",
            Self::Inconclusive => "INCONCLUSIVE",
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CertCandidate {
    pub version: Option<String>,
    pub source_sha: Option<String>,
    pub package_sha256: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CertSummary {
    pub total_checks: usize,
    pub passed: usize,
    pub failed: usize,
    pub skipped: usize,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CertVerdict {
    pub schema_version: u8,
    pub gate_id: String,
    pub producer: String,
    pub status: CertVerdictStatus,
    pub generated_at_utc: String,
    pub candidate: CertCandidate,
    pub summary: CertSummary,
    pub metrics: BTreeMap<String, Value>,
    pub failures: Vec<String>,
    pub evidence_refs: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertVerdictOptions {
    pub gate_id: String,
    pub candidate: CertCandidate,
    pub generated_at_utc: Option<String>,
}

impl CertVerdictOptions {
    pub fn for_fault() -> Self {
        Self {
            gate_id: DEFAULT_FAULT_GATE_ID.to_string(),
            candidate: CertCandidate::default(),
            generated_at_utc: None,
        }
    }

    pub fn for_protocol() -> Self {
        Self {
            gate_id: DEFAULT_PROTOCOL_GATE_ID.to_string(),
            candidate: CertCandidate::default(),
            generated_at_utc: None,
        }
    }

    fn validate_and_timestamp(&self) -> Result<(String, CertCandidate, String)> {
        let gate_id = self.gate_id.trim();
        ensure!(
            !gate_id.is_empty()
                && gate_id.len() <= 128
                && gate_id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-')),
            "gate_id must be a non-empty identifier containing only ASCII letters, digits, '_' or '-'"
        );
        let candidate = CertCandidate {
            version: normalize_optional_field("candidate.version", &self.candidate.version)?,
            source_sha: normalize_optional_field(
                "candidate.source_sha",
                &self.candidate.source_sha,
            )?,
            package_sha256: normalize_optional_field(
                "candidate.package_sha256",
                &self.candidate.package_sha256,
            )?,
        };
        let generated_at_utc = match &self.generated_at_utc {
            Some(ts) => {
                let trimmed = ts.trim();
                ensure!(!trimmed.is_empty(), "generated_at_utc must not be empty");
                OffsetDateTime::parse(trimmed, &Rfc3339)
                    .with_context(|| format!("invalid RFC3339 generated_at_utc {trimmed:?}"))?;
                trimmed.to_string()
            }
            None => OffsetDateTime::now_utc()
                .format(&Rfc3339)
                .context("format UTC timestamp for certification verdict")?,
        };
        Ok((gate_id.to_string(), candidate, generated_at_utc))
    }
}

fn normalize_optional_field(label: &str, value: &Option<String>) -> Result<Option<String>> {
    match value {
        None => Ok(None),
        Some(raw) => {
            let trimmed = raw.trim();
            ensure!(
                !trimmed.is_empty(),
                "{label} must not be empty when provided"
            );
            ensure!(
                !trimmed.chars().any(|ch| ch.is_control()),
                "{label} must not contain control characters"
            );
            Ok(Some(trimmed.to_string()))
        }
    }
}

pub fn write_cert_verdict_atomic(path: impl AsRef<Path>, verdict: &CertVerdict) -> Result<()> {
    let path = path.as_ref();
    let parent = path
        .parent()
        .filter(|dir| !dir.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent).with_context(|| {
        format!(
            "create certification verdict directory {}",
            parent.display()
        )
    })?;
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .context("certification verdict output path must have a file name")?;
    let temp_path = parent.join(format!(
        ".{file_name}.tmp.{}.{}",
        std::process::id(),
        Uuid::new_v4()
    ));
    let mut payload =
        serde_json::to_string_pretty(verdict).context("serialize certification verdict JSON")?;
    payload.push('\n');
    fs::write(&temp_path, payload.as_bytes()).with_context(|| {
        format!(
            "write temporary certification verdict {}",
            temp_path.display()
        )
    })?;
    if let Err(error) = fs::rename(&temp_path, path) {
        let _ = fs::remove_file(&temp_path);
        return Err(error).with_context(|| {
            format!(
                "atomically rename certification verdict into {}",
                path.display()
            )
        });
    }
    Ok(())
}

/// Export a fail-closed release certification verdict for a protocol artifact root.
pub fn export_protocol_cert_verdict(
    artifact_root: impl AsRef<Path>,
    options: &CertVerdictOptions,
    forbidden_material: &[String],
) -> Result<CertVerdict> {
    let (gate_id, candidate, generated_at_utc) = options.validate_and_timestamp()?;
    let root = artifact_root.as_ref();

    let mut metrics = BTreeMap::new();
    let mut failures = Vec::new();
    let mut evidence_refs = BTreeSet::new();
    metrics.insert(
        "artifact_root".to_string(),
        Value::String(root.display().to_string()),
    );

    if !root.is_dir() {
        failures.push(format!(
            "protocol artifact root {} does not exist or is not a directory",
            root.display()
        ));
        metrics.insert("artifact_validation_valid".to_string(), Value::Bool(false));
        return Ok(CertVerdict {
            schema_version: CERT_VERDICT_SCHEMA_VERSION,
            gate_id,
            producer: CERT_VERDICT_PRODUCER.to_string(),
            status: CertVerdictStatus::Fail,
            generated_at_utc,
            candidate,
            summary: CertSummary {
                total_checks: 1,
                passed: 0,
                failed: 1,
                skipped: 0,
            },
            metrics,
            failures,
            evidence_refs: Vec::new(),
        });
    }

    for name in [
        "protocol-suite.yaml",
        "protocol-suite-plan.json",
        "preflight-summary.json",
        RESOURCE_REGISTRY_FILE,
        "cleanup-report.json",
        PROTOCOL_FLAKE_HISTORY_FILE,
        PROTOCOL_JUNIT_FILE,
        "protocol-suite-summary.json",
    ] {
        if root.join(name).is_file() {
            evidence_refs.insert(name.to_string());
        }
    }

    let validation = validate_protocol_artifacts(root, forbidden_material);
    let parsed_summary =
        read_json::<ProtocolSuiteSummary>(&root.join("protocol-suite-summary.json"));
    let parsed_cleanup = read_json::<ProtocolCleanupReport>(&root.join("cleanup-report.json"));

    if let Ok(summary) = &parsed_summary {
        for report_ref in &summary.case_reports {
            if is_safe_relative_path(report_ref) && root.join(report_ref).is_file() {
                evidence_refs.insert(report_ref.clone());
            }
        }
        metrics.insert("suite".to_string(), Value::String(summary.suite.clone()));
        metrics.insert("run_id".to_string(), Value::String(summary.run_id.clone()));
        metrics.insert(
            "profile".to_string(),
            Value::String(summary.profile.to_string()),
        );
        metrics.insert(
            "target_fingerprint".to_string(),
            Value::String(summary.target_fingerprint.clone()),
        );
    }

    let validation_report = match validation {
        Ok(report) => {
            metrics.insert("artifact_validation_valid".to_string(), Value::Bool(true));
            metrics.insert("checked_files".to_string(), json!(report.checked_files));
            Some(report)
        }
        Err(error) => {
            metrics.insert("artifact_validation_valid".to_string(), Value::Bool(false));
            failures.push(format!("protocol artifact validation failed: {error}"));
            None
        }
    };

    let mut summary_counts = CertSummary::default();
    let mut expected_divergence = 0usize;
    let mut not_run = 0usize;
    let mut total_duration_millis: u128 = 0;

    if let Ok(suite_summary) = &parsed_summary {
        for result in &suite_summary.case_results {
            total_duration_millis = total_duration_millis.saturating_add(result.duration_millis);
            match result.outcome {
                ProtocolCaseOutcome::Passed => {
                    if result.cleanup_succeeded {
                        summary_counts.passed += 1;
                    } else {
                        summary_counts.failed += 1;
                        failures.push(format!(
                            "protocol case {} ({}) passed execution but failed cleanup",
                            result.case_id, result.variant_id
                        ));
                    }
                }
                ProtocolCaseOutcome::ExpectedDivergence => {
                    expected_divergence += 1;
                    if result.cleanup_succeeded {
                        summary_counts.passed += 1;
                    } else {
                        summary_counts.failed += 1;
                        failures.push(format!(
                            "protocol case {} ({}) cleanup failed",
                            result.case_id, result.variant_id
                        ));
                    }
                }
                ProtocolCaseOutcome::CapabilitySkipped => {
                    if result.cleanup_succeeded {
                        summary_counts.skipped += 1;
                    } else {
                        summary_counts.failed += 1;
                        failures.push(format!(
                            "protocol case {} ({}) cleanup failed after capability skip",
                            result.case_id, result.variant_id
                        ));
                    }
                }
                ProtocolCaseOutcome::NotRun => {
                    not_run += 1;
                    summary_counts.skipped += 1;
                    if !result.cleanup_succeeded {
                        failures.push(format!(
                            "protocol case {} ({}) cleanup failed while not run",
                            result.case_id, result.variant_id
                        ));
                    }
                }
                ProtocolCaseOutcome::Failed => {
                    summary_counts.failed += 1;
                    let reason = result.failure_classification.as_deref().unwrap_or("failed");
                    failures.push(format!(
                        "protocol case {} ({}) failed: {reason}",
                        result.case_id, result.variant_id
                    ));
                }
            }
        }
        summary_counts.total_checks = suite_summary.case_results.len();
    } else if let Err(error) = &parsed_summary {
        failures.push(format!("read protocol-suite-summary.json failed: {error}"));
    }

    let cleanup_succeeded = match &parsed_cleanup {
        Ok(cleanup) => {
            metrics.insert(
                "cleanup_succeeded".to_string(),
                Value::Bool(cleanup.succeeded),
            );
            metrics.insert(
                "cleanup_leftovers".to_string(),
                json!(cleanup.leftovers.len()),
            );
            if !cleanup.succeeded {
                failures.push(format!(
                    "protocol suite cleanup failed ({} leftover(s))",
                    cleanup.leftovers.len()
                ));
            }
            cleanup.succeeded
        }
        Err(error) => {
            metrics.insert("cleanup_succeeded".to_string(), Value::Bool(false));
            failures.push(format!("read cleanup-report.json failed: {error}"));
            false
        }
    };

    metrics.insert(
        "expected_divergence_cases".to_string(),
        json!(expected_divergence),
    );
    metrics.insert("not_run_cases".to_string(), json!(not_run));
    metrics.insert(
        "total_duration_millis".to_string(),
        json!(total_duration_millis),
    );

    let status = if validation_report.is_none()
        || !cleanup_succeeded
        || summary_counts.failed > 0
        || !failures.is_empty()
        || parsed_summary
            .as_ref()
            .is_ok_and(|summary| summary.status == ProtocolCaseStatus::Failed)
    {
        if failures.is_empty() {
            failures.push("protocol suite summary reported failed status".to_string());
        }
        if summary_counts.failed == 0 {
            summary_counts.failed = 1;
        }
        summary_counts.total_checks = summary_counts
            .total_checks
            .max(summary_counts.passed + summary_counts.failed + summary_counts.skipped);
        CertVerdictStatus::Fail
    } else if summary_counts.total_checks == 0 || summary_counts.passed == 0 || not_run > 0 {
        failures.push(
            "protocol suite had zero passed executable checks or unexecuted cases".to_string(),
        );
        CertVerdictStatus::Inconclusive
    } else {
        CertVerdictStatus::Pass
    };

    Ok(CertVerdict {
        schema_version: CERT_VERDICT_SCHEMA_VERSION,
        gate_id,
        producer: CERT_VERDICT_PRODUCER.to_string(),
        status,
        generated_at_utc,
        candidate,
        summary: summary_counts,
        metrics,
        failures,
        evidence_refs: evidence_refs.into_iter().collect(),
    })
}

/// Export a fail-closed release certification verdict for either a fault suite root
/// (`suite-plan.json` + `suite-summary.json`) or a single-scenario fault artifact root
/// (`<case_name>/run-spec.json` or `run-spec.json`).
pub fn export_fault_cert_verdict(
    artifact_root: impl AsRef<Path>,
    scenario_override: Option<&str>,
    options: &CertVerdictOptions,
) -> Result<CertVerdict> {
    let (gate_id, candidate, generated_at_utc) = options.validate_and_timestamp()?;
    let root = artifact_root.as_ref();

    if !root.is_dir() {
        let mut metrics = BTreeMap::new();
        metrics.insert(
            "artifact_root".to_string(),
            Value::String(root.display().to_string()),
        );
        metrics.insert("artifact_validation_valid".to_string(), Value::Bool(false));
        return Ok(CertVerdict {
            schema_version: CERT_VERDICT_SCHEMA_VERSION,
            gate_id,
            producer: CERT_VERDICT_PRODUCER.to_string(),
            status: CertVerdictStatus::Fail,
            generated_at_utc,
            candidate,
            summary: CertSummary {
                total_checks: 1,
                passed: 0,
                failed: 1,
                skipped: 0,
            },
            metrics,
            failures: vec![format!(
                "fault artifact root {} does not exist or is not a directory",
                root.display()
            )],
            evidence_refs: Vec::new(),
        });
    }

    let has_suite_plan = root.join("suite-plan.json").exists();
    let has_suite_summary = root.join("suite-summary.json").exists();
    if has_suite_plan || has_suite_summary {
        export_fault_suite_verdict(
            root,
            scenario_override,
            gate_id,
            candidate,
            generated_at_utc,
        )
    } else {
        export_fault_single_run_verdict(
            root,
            scenario_override,
            gate_id,
            candidate,
            generated_at_utc,
        )
    }
}

fn export_fault_suite_verdict(
    root: &Path,
    scenario_override: Option<&str>,
    gate_id: String,
    candidate: CertCandidate,
    generated_at_utc: String,
) -> Result<CertVerdict> {
    let mut metrics = BTreeMap::new();
    let mut failures = Vec::new();
    let mut inconclusive_reasons = Vec::new();
    let mut evidence_refs = BTreeSet::new();

    metrics.insert("mode".to_string(), Value::String("suite".to_string()));
    metrics.insert(
        "artifact_root".to_string(),
        Value::String(root.display().to_string()),
    );

    let canonical_root = match fs::canonicalize(root) {
        Ok(path) => path,
        Err(error) => {
            return Ok(fail_closed_fault_verdict(
                gate_id,
                candidate,
                generated_at_utc,
                metrics,
                vec![format!("canonicalize fault suite root failed: {error}")],
                evidence_refs,
            ));
        }
    };

    let plan_path = root.join("suite-plan.json");
    let summary_path = root.join("suite-summary.json");
    if plan_path.is_file() {
        evidence_refs.insert("suite-plan.json".to_string());
    }
    if summary_path.is_file() {
        evidence_refs.insert("suite-summary.json".to_string());
    }

    let plan: FaultSuitePlan = match read_json(&plan_path) {
        Ok(plan) => plan,
        Err(error) => {
            return Ok(fail_closed_fault_verdict(
                gate_id,
                candidate,
                generated_at_utc,
                metrics,
                vec![format!("invalid or missing suite-plan.json: {error}")],
                evidence_refs,
            ));
        }
    };
    let summary: FaultSuiteRunSummary = match read_json(&summary_path) {
        Ok(summary) => summary,
        Err(error) => {
            return Ok(fail_closed_fault_verdict(
                gate_id,
                candidate,
                generated_at_utc,
                metrics,
                vec![format!("invalid or missing suite-summary.json: {error}")],
                evidence_refs,
            ));
        }
    };

    metrics.insert("suite".to_string(), Value::String(summary.suite.clone()));
    metrics.insert("run_id".to_string(), Value::String(summary.run_id.clone()));
    metrics.insert("planned_attempts".to_string(), json!(plan.attempts.len()));
    metrics.insert(
        "recorded_attempts".to_string(),
        json!(summary.attempts.len()),
    );
    metrics.insert(
        "total_client_disruptions".to_string(),
        json!(summary.total_client_disruptions),
    );
    if let Some(elapsed) = summary.elapsed_seconds {
        metrics.insert("elapsed_seconds".to_string(), json!(elapsed));
    }

    if plan.api_version != FAULT_SUITE_PLAN_API_VERSION || plan.kind != FAULT_SUITE_PLAN_KIND {
        failures.push(format!(
            "suite-plan.json has unsupported apiVersion/kind ({}/{})",
            plan.api_version, plan.kind
        ));
    }
    if summary.api_version != FAULT_SUITE_RUN_API_VERSION || summary.kind != FAULT_SUITE_RUN_KIND {
        failures.push(format!(
            "suite-summary.json has unsupported apiVersion/kind ({}/{})",
            summary.api_version, summary.kind
        ));
    }
    if plan.run_id != summary.run_id || plan.suite != summary.suite {
        failures.push(format!(
            "suite-plan.json and suite-summary.json disagree on suite/runId ({}/{} vs {}/{})",
            plan.suite, plan.run_id, summary.suite, summary.run_id
        ));
    }
    if let Some(scenario) = scenario_override
        && !plan
            .attempts
            .iter()
            .any(|attempt| attempt.scenario == scenario)
    {
        failures.push(format!(
            "requested scenario {scenario:?} is not present in suite-plan.json"
        ));
    }

    let mut summary_counts = CertSummary::default();
    let mut total_committed: usize = 0;
    let mut total_recommitted: usize = 0;
    let mut validated_attempts: usize = 0;
    let mut verified_no_signal_attempts: usize = 0;
    let mut verified_no_signal_attempt_indices = BTreeSet::new();

    if summary.status == SuiteRunStatus::Running {
        inconclusive_reasons
            .push("fault suite run is still in progress (status=running)".to_string());
    }

    let planned_by_index = plan
        .attempts
        .iter()
        .map(|attempt| (attempt.index, attempt))
        .collect::<BTreeMap<_, _>>();

    let mut deferred_no_signal_suite_failures = Vec::new();
    for suite_failure in &summary.failures {
        if let Some(filter) = scenario_override
            && suite_failure_scenario(suite_failure, &planned_by_index)
                .is_some_and(|scenario| scenario != filter)
        {
            continue;
        }
        if suite_failure.classification.as_deref() == Some("no_signal")
            && suite_failure.kind == FaultSuiteRunFailureKind::AttemptFailure
        {
            deferred_no_signal_suite_failures.push(suite_failure);
        } else {
            failures.push(format!(
                "suite failure {} ({:?}): {}",
                suite_failure.index, suite_failure.kind, suite_failure.reason
            ));
        }
    }

    let mut seen_attempt_indices = BTreeSet::new();
    let mut seen_run_ids = BTreeSet::new();
    let mut seen_attempt_roots = BTreeSet::new();

    for attempt in &summary.attempts {
        if let Some(filter) = scenario_override
            && attempt.scenario != filter
        {
            continue;
        }
        if !seen_attempt_indices.insert(attempt.index) {
            summary_counts.failed += 1;
            failures.push(format!(
                "suite-summary contains duplicate attempt index {} ({})",
                attempt.index, attempt.scenario
            ));
            continue;
        }
        let Some(planned) = planned_by_index.get(&attempt.index) else {
            summary_counts.failed += 1;
            failures.push(format!(
                "suite-summary attempt {} ({}) is absent from suite-plan.json",
                attempt.index, attempt.scenario
            ));
            continue;
        };
        if planned.scenario != attempt.scenario || planned.repetition != attempt.repetition {
            summary_counts.failed += 1;
            failures.push(format!(
                "attempt {} identity mismatch between suite-plan.json and suite-summary.json",
                attempt.index
            ));
            continue;
        }
        let Some(planned_run_id) = planned
            .run_id
            .as_deref()
            .filter(|run_id| !run_id.trim().is_empty())
        else {
            summary_counts.failed += 1;
            failures.push(format!(
                "suite-plan.json attempt {} ({}) is missing a planned runId",
                attempt.index, attempt.scenario
            ));
            continue;
        };
        if attempt.run_id != planned_run_id {
            summary_counts.failed += 1;
            failures.push(format!(
                "attempt {} ({}) runId {:?} does not match planned runId {:?}",
                attempt.index, attempt.scenario, attempt.run_id, planned_run_id
            ));
            continue;
        }
        if !seen_run_ids.insert(attempt.run_id.clone()) {
            summary_counts.failed += 1;
            failures.push(format!(
                "suite-summary contains duplicate attempt runId {:?} at attempt {} ({})",
                attempt.run_id, attempt.index, attempt.scenario
            ));
            continue;
        }

        match attempt.status {
            SuiteAttemptStatus::Running => {
                if summary.status != SuiteRunStatus::Running {
                    summary_counts.failed += 1;
                    failures.push(format!(
                        "attempt {} ({}) is still marked running inside completed suite (status={:?})",
                        attempt.index, attempt.scenario, summary.status
                    ));
                } else {
                    summary_counts.skipped += 1;
                    inconclusive_reasons.push(format!(
                        "attempt {} ({}) is still running",
                        attempt.index, attempt.scenario
                    ));
                }
            }
            SuiteAttemptStatus::Succeeded => {
                if let Some(expected) = &planned.expected_failure {
                    summary_counts.failed += 1;
                    failures.push(format!(
                        "attempt {} ({}) is marked succeeded but the suite plan requires expected failure {}",
                        attempt.index, attempt.scenario, expected.classification.as_str()
                    ));
                    continue;
                }
                let attempt_root = match resolve_unique_planned_attempt_root(
                    &canonical_root,
                    &plan.artifact_root,
                    planned,
                    attempt,
                    &mut seen_attempt_roots,
                ) {
                    Ok(path) => path,
                    Err(error) => {
                        summary_counts.failed += 1;
                        failures.push(format!(
                            "attempt {} ({}) artifact path invalid: {error:#}",
                            attempt.index, attempt.scenario
                        ));
                        continue;
                    }
                };
                match validate_single_attempt_under_root(
                    &attempt_root,
                    Some(&planned.scenario),
                    Some(planned_run_id),
                    Some(&planned.case_name),
                ) {
                    Ok((report, rel_refs)) => {
                        for rel in rel_refs {
                            if let Ok(full_rel) =
                                attempt_root.join(&rel).strip_prefix(&canonical_root)
                            {
                                evidence_refs.insert(full_rel.display().to_string());
                            }
                        }
                        if report.run_succeeded {
                            summary_counts.passed += 1;
                            validated_attempts += 1;
                            total_committed = total_committed.saturating_add(report.committed);
                            total_recommitted =
                                total_recommitted.saturating_add(report.recommitted);
                        } else {
                            summary_counts.failed += 1;
                            failures.push(format!(
                                "attempt {} ({}) marked succeeded in suite-summary.json but artifact validation reported run_succeeded=false",
                                attempt.index, attempt.scenario
                            ));
                        }
                    }
                    Err(error) => {
                        summary_counts.failed += 1;
                        failures.push(format!(
                            "attempt {} ({}) artifact validation failed: {error:#}",
                            attempt.index, attempt.scenario
                        ));
                    }
                }
            }
            SuiteAttemptStatus::ExpectedFailure => {
                match validate_suite_expected_failure_attempt(
                    &canonical_root,
                    &plan.artifact_root,
                    planned,
                    attempt,
                    planned_run_id,
                    &mut seen_attempt_roots,
                ) {
                    Ok(refs) => {
                        evidence_refs.extend(refs);
                        summary_counts.passed += 1;
                        validated_attempts += 1;
                    }
                    Err(error) => {
                        summary_counts.failed += 1;
                        failures.push(format!(
                            "expected-failure attempt {} ({}) validation failed: {error:#}",
                            attempt.index, attempt.scenario
                        ));
                    }
                }
            }
            SuiteAttemptStatus::Failed => {
                if attempt.classification.as_deref() == Some("no_signal") {
                    match validate_suite_no_signal_attempt(
                        &canonical_root,
                        &plan.artifact_root,
                        planned,
                        attempt,
                        planned_run_id,
                        &mut seen_attempt_roots,
                    ) {
                        Ok(rel_ref) => {
                            evidence_refs.insert(rel_ref);
                            summary_counts.skipped += 1;
                            verified_no_signal_attempts += 1;
                            verified_no_signal_attempt_indices.insert(attempt.index);
                            inconclusive_reasons.push(format!(
                                "attempt {} ({}) produced verified no_signal",
                                attempt.index, attempt.scenario
                            ));
                        }
                        Err(error) => {
                            summary_counts.failed += 1;
                            failures.push(format!(
                                "attempt {} ({}) claimed no_signal in suite-summary.json but artifact verification failed: {error:#}",
                                attempt.index, attempt.scenario
                            ));
                        }
                    }
                } else {
                    summary_counts.failed += 1;
                    let reason = attempt
                        .error
                        .as_deref()
                        .or(attempt.classification.as_deref())
                        .unwrap_or("attempt failed");
                    failures.push(format!(
                        "attempt {} ({}) failed: {reason}",
                        attempt.index, attempt.scenario
                    ));
                }
            }
        }
    }

    for suite_failure in deferred_no_signal_suite_failures {
        let backed_by_verified_attempt = suite_failure
            .attempt_index
            .is_some_and(|index| verified_no_signal_attempt_indices.contains(&index));
        if backed_by_verified_attempt {
            inconclusive_reasons.push(format!(
                "suite failure {} ({}): verified no_signal",
                suite_failure.index, suite_failure.reason
            ));
        } else {
            failures.push(format!(
                "suite failure {} claimed no_signal without a matching verified no_signal attempt: {}",
                suite_failure.index, suite_failure.reason
            ));
        }
    }

    let expected_attempts = plan
        .attempts
        .iter()
        .filter(|attempt| scenario_override.is_none_or(|filter| attempt.scenario == filter))
        .count();
    let executed_attempts = summary_counts.passed + summary_counts.failed + summary_counts.skipped;
    if executed_attempts < expected_attempts && summary.status != SuiteRunStatus::Running {
        let missing = expected_attempts - executed_attempts;
        summary_counts.failed += missing;
        failures.push(format!(
            "fault suite completed with {missing} missing planned attempt(s) ({executed_attempts}/{expected_attempts} recorded)"
        ));
    }
    summary_counts.total_checks = expected_attempts.max(executed_attempts);

    metrics.insert("validated_attempts".to_string(), json!(validated_attempts));
    metrics.insert(
        "total_committed_objects".to_string(),
        json!(total_committed),
    );
    metrics.insert(
        "total_recommitted_objects".to_string(),
        json!(total_recommitted),
    );

    let failed_explained_solely_by_no_signal = verified_no_signal_attempts > 0
        && summary_counts.failed == 0
        && failures.is_empty()
        && summary_counts.passed + verified_no_signal_attempts == expected_attempts
        && expected_attempts == executed_attempts;
    let other_scenario_failed = scenario_override.is_some_and(|filter| {
        summary.attempts.iter().any(|attempt| {
            attempt.scenario != filter && attempt.status == SuiteAttemptStatus::Failed
        }) || summary.failures.iter().any(|suite_failure| {
            suite_failure_scenario(suite_failure, &planned_by_index)
                .is_some_and(|scenario| scenario != filter)
        })
    });
    let unexplained_suite_failure = summary.status == SuiteRunStatus::Failed
        && !failed_explained_solely_by_no_signal
        && !other_scenario_failed;

    let all_artifacts_valid = failures.is_empty() && !unexplained_suite_failure;
    metrics.insert(
        "artifact_validation_valid".to_string(),
        Value::Bool(all_artifacts_valid),
    );

    let status = if !failures.is_empty() || unexplained_suite_failure {
        if failures.is_empty() {
            failures.push(
                "fault suite reported failed status without verified no_signal-only attempts"
                    .to_string(),
            );
        }
        if summary_counts.failed == 0 {
            summary_counts.failed = 1;
            summary_counts.total_checks = summary_counts
                .total_checks
                .max(summary_counts.passed + summary_counts.failed + summary_counts.skipped);
        }
        CertVerdictStatus::Fail
    } else if !inconclusive_reasons.is_empty()
        || summary_counts.total_checks == 0
        || summary_counts.passed == 0
    {
        if inconclusive_reasons.is_empty() {
            inconclusive_reasons.push("fault suite executed zero passing attempts".to_string());
        }
        failures.extend(inconclusive_reasons);
        CertVerdictStatus::Inconclusive
    } else {
        CertVerdictStatus::Pass
    };

    Ok(CertVerdict {
        schema_version: CERT_VERDICT_SCHEMA_VERSION,
        gate_id,
        producer: CERT_VERDICT_PRODUCER.to_string(),
        status,
        generated_at_utc,
        candidate,
        summary: summary_counts,
        metrics,
        failures,
        evidence_refs: evidence_refs.into_iter().collect(),
    })
}

fn export_fault_single_run_verdict(
    root: &Path,
    scenario_override: Option<&str>,
    gate_id: String,
    candidate: CertCandidate,
    generated_at_utc: String,
) -> Result<CertVerdict> {
    let mut metrics = BTreeMap::new();
    let mut evidence_refs = BTreeSet::new();
    metrics.insert("mode".to_string(), Value::String("single-run".to_string()));
    metrics.insert(
        "artifact_root".to_string(),
        Value::String(root.display().to_string()),
    );

    let (effective_root, case_dir, run_spec) =
        match locate_single_fault_run_spec(root, scenario_override) {
            Ok(found) => found,
            Err(error) => {
                return Ok(fail_closed_fault_verdict(
                    gate_id,
                    candidate,
                    generated_at_utc,
                    metrics,
                    vec![error.to_string()],
                    evidence_refs,
                ));
            }
        };

    let scenario = run_spec.scenario.name.clone();
    let case_name = run_spec.scenario.case_name.clone();
    metrics.insert("scenario".to_string(), Value::String(scenario.clone()));
    metrics.insert("case_name".to_string(), Value::String(case_name.clone()));
    metrics.insert(
        "run_id".to_string(),
        Value::String(run_spec.metadata.run_id.clone()),
    );
    metrics.insert("seed".to_string(), json!(run_spec.workload.seed));

    if let Some(expected_scenario) = scenario_override
        && expected_scenario != scenario
    {
        return Ok(fail_closed_fault_verdict(
            gate_id,
            candidate,
            generated_at_utc,
            metrics,
            vec![format!(
                "run-spec.json scenario {scenario:?} does not match requested --scenario {expected_scenario:?}"
            )],
            evidence_refs,
        ));
    }

    // Collect existing standard evidence refs relative to `root`.
    for artifact in [
        "run-spec.json",
        "run-spec.yaml",
        "run-metadata.json",
        "run-events.jsonl",
        "fault-evidence.json",
        "checker-report.json",
        "failure-summary.json",
        "workload-summary.json",
        "target-proof.json",
        "lazyfs-plan.json",
        "lazyfs-active.json",
        "lazyfs-post-cleanup.json",
    ] {
        let candidate_path = case_dir.join(artifact);
        if candidate_path.is_file() {
            let reference = candidate_path
                .strip_prefix(root)
                .unwrap_or(&candidate_path)
                .display()
                .to_string();
            evidence_refs.insert(reference);
        }
    }

    // Detect clean, uncorrupted in-progress/interrupted runs before hard-failing on missing terminal artifacts.
    if is_uncorrupted_incomplete_run(&case_dir, &scenario, &run_spec.metadata.run_id)? {
        metrics.insert("artifact_validation_valid".to_string(), Value::Bool(false));
        metrics.insert("run_incomplete".to_string(), Value::Bool(true));
        return Ok(CertVerdict {
            schema_version: CERT_VERDICT_SCHEMA_VERSION,
            gate_id,
            producer: CERT_VERDICT_PRODUCER.to_string(),
            status: CertVerdictStatus::Inconclusive,
            generated_at_utc,
            candidate,
            summary: CertSummary {
                total_checks: 1,
                passed: 0,
                failed: 0,
                skipped: 1,
            },
            metrics,
            failures: vec![format!(
                "fault run {scenario} ({}) started without a terminal succeeded/failed event",
                run_spec.metadata.run_id
            )],
            evidence_refs: evidence_refs.into_iter().collect(),
        });
    }

    let options = validation_options_from_run_spec(&effective_root, &run_spec);
    match validate_fault_artifacts(&options) {
        Ok(report) => {
            metrics.insert("artifact_validation_valid".to_string(), Value::Bool(true));
            metrics.insert(
                "terminal_stage".to_string(),
                Value::String(report.terminal_stage.clone()),
            );
            metrics.insert("committed_objects".to_string(), json!(report.committed));
            metrics.insert("recommitted_objects".to_string(), json!(report.recommitted));
            metrics.insert(
                "client_disruptions".to_string(),
                json!(report.client_disruptions),
            );
            for required in &report.required_artifacts {
                let candidate_path = case_dir.join(required);
                if candidate_path.is_file() {
                    let reference = candidate_path
                        .strip_prefix(root)
                        .unwrap_or(&candidate_path)
                        .display()
                        .to_string();
                    evidence_refs.insert(reference);
                }
            }

            if report.run_succeeded {
                Ok(CertVerdict {
                    schema_version: CERT_VERDICT_SCHEMA_VERSION,
                    gate_id,
                    producer: CERT_VERDICT_PRODUCER.to_string(),
                    status: CertVerdictStatus::Pass,
                    generated_at_utc,
                    candidate,
                    summary: CertSummary {
                        total_checks: 1,
                        passed: 1,
                        failed: 0,
                        skipped: 0,
                    },
                    metrics,
                    failures: Vec::new(),
                    evidence_refs: evidence_refs.into_iter().collect(),
                })
            } else {
                let failure_summary =
                    read_json::<FailureSummary>(&case_dir.join("failure-summary.json")).ok();
                if let Some(summary) = &failure_summary {
                    metrics.insert(
                        "failure_classification".to_string(),
                        Value::String(summary.classification.clone()),
                    );
                }
                let claimed_no_signal = failure_summary
                    .as_ref()
                    .is_some_and(|summary| summary.classification == "no_signal");
                let no_signal_validation = if claimed_no_signal {
                    Some(validate_no_signal_failure_summary(
                        &case_dir,
                        &scenario,
                        &run_spec.metadata.run_id,
                        &case_name,
                    ))
                } else {
                    None
                };
                if let Some(Ok(_)) = no_signal_validation {
                    Ok(CertVerdict {
                        schema_version: CERT_VERDICT_SCHEMA_VERSION,
                        gate_id,
                        producer: CERT_VERDICT_PRODUCER.to_string(),
                        status: CertVerdictStatus::Inconclusive,
                        generated_at_utc,
                        candidate,
                        summary: CertSummary {
                            total_checks: 1,
                            passed: 0,
                            failed: 0,
                            skipped: 1,
                        },
                        metrics,
                        failures: vec![format!(
                            "fault scenario {scenario} terminated with classification no_signal"
                        )],
                        evidence_refs: evidence_refs.into_iter().collect(),
                    })
                } else {
                    let reason = if let Some(Err(error)) = no_signal_validation {
                        format!(
                            "fault scenario {scenario} claimed no_signal but failure-summary.json verification failed: {error:#}"
                        )
                    } else {
                        failure_summary
                            .map(|summary| {
                                format!(
                                    "fault scenario {scenario} failed ({}): {}",
                                    summary.classification, summary.message
                                )
                            })
                            .unwrap_or_else(|| {
                                format!(
                                    "fault scenario {scenario} failed at terminal stage {}",
                                    report.terminal_stage
                                )
                            })
                    };
                    Ok(CertVerdict {
                        schema_version: CERT_VERDICT_SCHEMA_VERSION,
                        gate_id,
                        producer: CERT_VERDICT_PRODUCER.to_string(),
                        status: CertVerdictStatus::Fail,
                        generated_at_utc,
                        candidate,
                        summary: CertSummary {
                            total_checks: 1,
                            passed: 0,
                            failed: 1,
                            skipped: 0,
                        },
                        metrics,
                        failures: vec![reason],
                        evidence_refs: evidence_refs.into_iter().collect(),
                    })
                }
            }
        }
        Err(error) => {
            metrics.insert("artifact_validation_valid".to_string(), Value::Bool(false));
            Ok(fail_closed_fault_verdict(
                gate_id,
                candidate,
                generated_at_utc,
                metrics,
                vec![format!("fault artifact validation failed: {error}")],
                evidence_refs,
            ))
        }
    }
}

fn fail_closed_fault_verdict(
    gate_id: String,
    candidate: CertCandidate,
    generated_at_utc: String,
    mut metrics: BTreeMap<String, Value>,
    failures: Vec<String>,
    evidence_refs: BTreeSet<String>,
) -> CertVerdict {
    metrics
        .entry("artifact_validation_valid".to_string())
        .or_insert(Value::Bool(false));
    CertVerdict {
        schema_version: CERT_VERDICT_SCHEMA_VERSION,
        gate_id,
        producer: CERT_VERDICT_PRODUCER.to_string(),
        status: CertVerdictStatus::Fail,
        generated_at_utc,
        candidate,
        summary: CertSummary {
            total_checks: 1,
            passed: 0,
            failed: 1,
            skipped: 0,
        },
        metrics,
        failures,
        evidence_refs: evidence_refs.into_iter().collect(),
    }
}

fn suite_failure_scenario<'a>(
    suite_failure: &'a FaultSuiteRunFailure,
    planned_by_index: &'a BTreeMap<usize, &'a FaultSuitePlanAttempt>,
) -> Option<&'a str> {
    suite_failure.scenario.as_deref().or_else(|| {
        suite_failure
            .attempt_index
            .and_then(|idx| planned_by_index.get(&idx))
            .map(|planned| planned.scenario.as_str())
    })
}

fn resolve_unique_planned_attempt_root(
    canonical_suite_root: &Path,
    recorded_plan_root: &str,
    planned: &FaultSuitePlanAttempt,
    attempt: &FaultSuiteRunAttempt,
    seen_attempt_roots: &mut BTreeSet<PathBuf>,
) -> Result<PathBuf> {
    let planned_root = resolve_bounded_suite_attempt_root(
        canonical_suite_root,
        recorded_plan_root,
        &planned.artifacts.attempt_dir,
    )
    .context("resolve planned attempt artifact dir")?;
    let recorded_root = resolve_bounded_suite_attempt_root(
        canonical_suite_root,
        recorded_plan_root,
        &attempt.artifacts_dir,
    )
    .context("resolve recorded attempt artifact dir")?;
    ensure!(
        recorded_root == planned_root,
        "recorded attempt artifact dir {} does not match planned attempt artifact dir {}",
        recorded_root.display(),
        planned_root.display()
    );
    ensure!(
        seen_attempt_roots.insert(recorded_root.clone()),
        "attempt artifact dir {} was reused across multiple suite attempts",
        recorded_root.display()
    );
    Ok(recorded_root)
}

fn validate_suite_expected_failure_attempt(
    canonical_suite_root: &Path,
    recorded_plan_root: &str,
    planned: &FaultSuitePlanAttempt,
    attempt: &FaultSuiteRunAttempt,
    planned_run_id: &str,
    seen_attempt_roots: &mut BTreeSet<PathBuf>,
) -> Result<Vec<String>> {
    ensure!(
        attempt.expected_failure_matched == Some(true),
        "expected-failure attempt must record expectedFailureMatched=true"
    );
    let expected_contract = planned
        .expected_failure
        .as_ref()
        .context("suite-plan.json attempt has no expectedFailure contract")?;
    let ended_at_ms = attempt
        .ended_at_ms
        .context("expected-failure attempt is missing endedAtMs")?;
    let attempt_root = resolve_unique_planned_attempt_root(
        canonical_suite_root,
        recorded_plan_root,
        planned,
        attempt,
        seen_attempt_roots,
    )?;
    let case_dir = attempt_root.join(&planned.case_name);
    let report = validate_expected_failure_artifacts(
        canonical_suite_root,
        &case_dir,
        planned_run_id,
        &planned.scenario,
        &planned.case_name,
        attempt.started_at_ms,
        ended_at_ms,
    )?;
    expected_contract.validate_observed(
        report.summary.classification(),
        report.summary.severity(),
        report.summary.responsibility_domain(),
        report.summary.primary_evidence_refs(),
    )?;
    let mut refs = Vec::with_capacity(1 + report.summary.primary_evidence_refs.len());
    refs.push(report.failure_summary);
    refs.extend(report.summary.primary_evidence_refs);
    Ok(refs)
}

fn validate_no_signal_failure_summary(
    case_dir: &Path,
    expected_scenario: &str,
    expected_run_id: &str,
    expected_case_name: &str,
) -> Result<PathBuf> {
    let canonical_case_dir = fs::canonicalize(case_dir).with_context(|| {
        format!(
            "canonicalize no_signal case directory {}",
            case_dir.display()
        )
    })?;
    let failure_path = fs::canonicalize(canonical_case_dir.join("failure-summary.json"))
        .with_context(|| {
            format!(
                "missing or unreadable failure-summary.json under {}",
                canonical_case_dir.display()
            )
        })?;
    ensure!(
        failure_path.parent() == Some(canonical_case_dir.as_path()),
        "no_signal failure-summary.json {} escapes case directory {}",
        failure_path.display(),
        canonical_case_dir.display()
    );
    let summary = read_json::<FailureSummary>(&failure_path)?;
    summary.validate_classification_projection()?;
    ensure!(
        summary.scenario == expected_scenario,
        "failure-summary.json scenario {:?} does not match expected scenario {:?}",
        summary.scenario,
        expected_scenario
    );
    ensure!(
        summary.classification == "no_signal",
        "failure-summary.json classification {:?} does not match claimed no_signal",
        summary.classification
    );
    ensure!(
        summary.run_id.as_deref() == Some(expected_run_id),
        "failure-summary.json run_id {:?} does not match expected runId {:?}",
        summary.run_id,
        expected_run_id
    );
    ensure!(
        summary
            .case_name
            .as_deref()
            .is_none_or(|case_name| case_name == expected_case_name),
        "failure-summary.json case_name {:?} does not match expected case_name {:?}",
        summary.case_name,
        expected_case_name
    );
    Ok(failure_path)
}

fn validate_suite_no_signal_attempt(
    canonical_suite_root: &Path,
    recorded_plan_root: &str,
    planned: &FaultSuitePlanAttempt,
    attempt: &FaultSuiteRunAttempt,
    planned_run_id: &str,
    seen_attempt_roots: &mut BTreeSet<PathBuf>,
) -> Result<String> {
    let attempt_root = resolve_unique_planned_attempt_root(
        canonical_suite_root,
        recorded_plan_root,
        planned,
        attempt,
        seen_attempt_roots,
    )?;
    let case_dir = fs::canonicalize(attempt_root.join(&planned.case_name)).with_context(|| {
        format!(
            "canonicalize no_signal case directory {}",
            attempt_root.join(&planned.case_name).display()
        )
    })?;
    ensure!(
        case_dir.starts_with(&attempt_root),
        "no_signal case directory {} escapes attempt root {}",
        case_dir.display(),
        attempt_root.display()
    );
    let failure_path = validate_no_signal_failure_summary(
        &case_dir,
        &planned.scenario,
        planned_run_id,
        &planned.case_name,
    )?;
    let rel = failure_path
        .strip_prefix(canonical_suite_root)
        .context("failure-summary.json is outside suite artifact root")?;
    Ok(rel.display().to_string())
}

fn validate_single_attempt_under_root(
    attempt_root: &Path,
    expected_scenario: Option<&str>,
    expected_run_id: Option<&str>,
    expected_case_name: Option<&str>,
) -> Result<(ArtifactValidationReport, Vec<String>)> {
    let (effective_root, case_dir, run_spec) =
        locate_single_fault_run_spec(attempt_root, expected_scenario)?;
    if let Some(scenario) = expected_scenario {
        ensure!(
            run_spec.scenario.name == scenario,
            "run-spec.json scenario {:?} does not match expected {scenario:?}",
            run_spec.scenario.name
        );
    }
    if let Some(run_id) = expected_run_id {
        ensure!(
            run_spec.metadata.run_id == run_id,
            "run-spec.json run_id {:?} does not match expected {run_id:?}",
            run_spec.metadata.run_id
        );
    }
    if let Some(case_name) = expected_case_name {
        ensure!(
            run_spec.scenario.case_name == case_name,
            "run-spec.json case_name {:?} does not match expected {case_name:?}",
            run_spec.scenario.case_name
        );
    }
    let options = validation_options_from_run_spec(&effective_root, &run_spec);
    let report = validate_fault_artifacts(&options)?;
    let mut rels = Vec::new();
    for required in &report.required_artifacts {
        let full = case_dir.join(required);
        if full.is_file()
            && let Ok(rel) = full.strip_prefix(attempt_root)
        {
            rels.push(rel.display().to_string());
        }
    }
    Ok((report, rels))
}

fn locate_single_fault_run_spec(
    root: &Path,
    scenario_override: Option<&str>,
) -> Result<(PathBuf, PathBuf, FaultRunSpec)> {
    // Direct case directory (`<root>/run-spec.json`)
    let direct_spec = root.join("run-spec.json");
    if direct_spec.is_file() {
        let spec: FaultRunSpec = read_json(&direct_spec)?;
        let parent = root
            .parent()
            .filter(|dir| !dir.as_os_str().is_empty())
            .with_context(|| {
                format!(
                    "fault case directory {} has no parent artifact root",
                    root.display()
                )
            })?;
        ensure!(
            root.file_name().and_then(|name| name.to_str())
                == Some(spec.scenario.case_name.as_str()),
            "fault case directory {} does not match run-spec.json case_name {:?}",
            root.display(),
            spec.scenario.case_name
        );
        return Ok((parent.to_path_buf(), root.to_path_buf(), spec));
    }

    if let Some(scenario) = scenario_override {
        let spec_entry = scenario_spec(scenario)?;
        let case_dir = root.join(spec_entry.case_name);
        let spec_path = case_dir.join("run-spec.json");
        ensure!(
            spec_path.is_file(),
            "missing required fault artifact {}",
            spec_path.display()
        );
        let spec: FaultRunSpec = read_json(&spec_path)?;
        return Ok((root.to_path_buf(), case_dir, spec));
    }

    let mut discovered = Vec::new();
    for entry in fs::read_dir(root)
        .with_context(|| format!("read fault artifact root {}", root.display()))?
    {
        let entry = entry?;
        if entry.file_type()?.is_dir() {
            let candidate = entry.path().join("run-spec.json");
            if candidate.is_file() {
                discovered.push((entry.path(), candidate));
            }
        }
    }
    discovered.sort_by(|left, right| left.0.cmp(&right.0));
    match discovered.len() {
        0 => bail!(
            "no fault suite-plan.json/suite-summary.json or <case>/run-spec.json found under {}",
            root.display()
        ),
        1 => {
            let (case_dir, spec_path) = discovered.remove(0);
            let spec: FaultRunSpec = read_json(&spec_path)?;
            Ok((root.to_path_buf(), case_dir, spec))
        }
        count => bail!(
            "found {count} fault case directories under {} without suite-plan.json; specify --scenario or pass a suite root",
            root.display()
        ),
    }
}

fn validation_options_from_run_spec(
    artifact_root: &Path,
    run_spec: &FaultRunSpec,
) -> ArtifactValidationOptions {
    let expected_rustfs_volume_path = run_spec
        .faults
        .iter()
        .find_map(|fault| fault.target.path.clone())
        .unwrap_or_else(|| DEFAULT_RUSTFS_VOLUME_PATH.to_string());
    ArtifactValidationOptions {
        scenario: run_spec.scenario.name.clone(),
        artifact_root: artifact_root.to_path_buf(),
        expected_workload_objects: run_spec.workload.object_count,
        expected_workload_concurrency: run_spec.workload.concurrency,
        expected_workload_versioning: run_spec.workload.versioning,
        expected_rustfs_pod_count: run_spec.recovery.expected_rustfs_pod_count,
        expected_stable_window_seconds: run_spec.recovery.stable_pod_window_seconds,
        expected_recovery_stability_reread_seconds: run_spec
            .recovery
            .recovery_stability_reread_seconds,
        expected_rustfs_volume_path,
    }
}

fn is_uncorrupted_incomplete_run(case_dir: &Path, scenario: &str, run_id: &str) -> Result<bool> {
    let events_path = case_dir.join("run-events.jsonl");
    if !events_path.is_file() || case_dir.join("failure-summary.json").is_file() {
        return Ok(false);
    }
    let raw = match fs::read_to_string(&events_path) {
        Ok(raw) => raw,
        Err(_) => return Ok(false),
    };
    let mut events = Vec::new();
    for line in raw.lines().filter(|line| !line.trim().is_empty()) {
        let Ok(event) = serde_json::from_str::<RunEvent>(line) else {
            // Corrupted JSONL must fail closed as FAIL, never INCONCLUSIVE.
            return Ok(false);
        };
        if event.scenario != scenario || event.run_id != run_id {
            return Ok(false);
        }
        events.push(event);
    }
    let has_run_started = events
        .iter()
        .any(|event| event.stage == "run" && event.status == RunEventStatus::Started);
    let has_run_terminal = events.iter().any(|event| {
        event.stage == "run"
            && matches!(
                event.status,
                RunEventStatus::Succeeded | RunEventStatus::Failed
            )
    });
    let has_any_failed_stage = events
        .iter()
        .any(|event| event.status == RunEventStatus::Failed);
    Ok(has_run_started && !has_run_terminal && !has_any_failed_stage)
}

fn resolve_bounded_suite_attempt_root(
    canonical_suite_root: &Path,
    recorded_plan_root: &str,
    recorded_attempt_dir: &str,
) -> Result<PathBuf> {
    let candidate = if Path::new(recorded_attempt_dir).is_relative() {
        ensure!(
            is_safe_relative_path(recorded_attempt_dir),
            "attempt artifacts_dir {recorded_attempt_dir:?} contains unsafe path components"
        );
        canonical_suite_root.join(recorded_attempt_dir)
    } else if let Ok(stripped) = Path::new(recorded_attempt_dir).strip_prefix(recorded_plan_root) {
        ensure!(
            stripped
                .components()
                .all(|component| matches!(component, Component::Normal(_))),
            "re-rooted attempt path {} contains unsafe components",
            stripped.display()
        );
        canonical_suite_root.join(stripped)
    } else {
        PathBuf::from(recorded_attempt_dir)
    };
    let canonical_attempt = fs::canonicalize(&candidate).with_context(|| {
        format!(
            "canonicalize fault suite attempt artifact dir {}",
            candidate.display()
        )
    })?;
    ensure!(
        canonical_attempt.starts_with(canonical_suite_root),
        "attempt artifact dir {} escapes suite artifact root {}",
        canonical_attempt.display(),
        canonical_suite_root.display()
    );
    Ok(canonical_attempt)
}

fn is_safe_relative_path(raw: &str) -> bool {
    let path = Path::new(raw);
    !raw.is_empty()
        && !path.is_absolute()
        && path
            .components()
            .all(|component| matches!(component, Component::Normal(_)))
}

fn read_json<T: DeserializeOwned>(path: &Path) -> Result<T> {
    let raw = fs::read_to_string(path)
        .with_context(|| format!("read JSON artifact {}", path.display()))?;
    serde_json::from_str(&raw).with_context(|| format!("parse JSON artifact {}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::{
        CERT_VERDICT_PRODUCER, CERT_VERDICT_SCHEMA_VERSION, CertCandidate, CertVerdict,
        CertVerdictOptions, CertVerdictStatus, DEFAULT_FAULT_GATE_ID, DEFAULT_PROTOCOL_GATE_ID,
        export_fault_cert_verdict, export_protocol_cert_verdict, write_cert_verdict_atomic,
    };
    use crate::fault::{
        artifact_validation::{
            write_lazyfs_success_artifacts_for_test, write_success_artifacts_for_test,
            write_success_artifacts_with_run_id_for_test,
        },
        config::FaultTestConfig,
        events::{RunEvent, RunEventStatus},
        reporting::FailureSummary,
        spec::FaultRunSpec,
        suite::FaultSuite,
        suite_plan::build_fault_suite_plan_expansion,
        suite_runner::{
            FAULT_SUITE_RUN_API_VERSION, FAULT_SUITE_RUN_KIND, FaultSuiteRunAttempt,
            FaultSuiteRunFailure, FaultSuiteRunFailureKind, FaultSuiteRunSummary,
            SuiteAttemptStatus, SuiteRunStatus,
        },
    };
    use crate::protocol::{
        catalog::{
            ProtocolCapability, ProtocolCapabilityCheck, ProtocolCapabilitySource,
            ProtocolCapabilityState,
        },
        fixture::registry::{RESOURCE_REGISTRY_FILE, ResourceRegistry},
        preflight::{ProtocolPreflightSummary, ProtocolStaleResourceScan},
        reporting::{
            PROTOCOL_FLAKE_HISTORY_FILE, PROTOCOL_JUNIT_FILE, ProtocolAssertion,
            ProtocolCaseOutcome, ProtocolCaseReport, ProtocolCaseResultSummary, ProtocolCaseStatus,
            ProtocolCleanupReport, ProtocolFlakeHistory, ProtocolFlakeHistoryEntry,
            ProtocolReproduction, ProtocolSuiteSummary, protocol_flake_signals,
            protocol_flake_status, protocol_junit_xml,
        },
        runner::artifacts::ProtocolArtifactWriter,
        suite::{ProtocolSuite, protocol_suite_template_yaml},
        suite_plan::{ProtocolSuitePlan, TargetFingerprint},
    };
    use std::fs;
    use std::path::Path;

    fn write_protocol_fixture(
        base: &Path,
        case_status: ProtocolCaseStatus,
        case_outcome: ProtocolCaseOutcome,
        cleanup_succeeded: bool,
    ) -> std::path::PathBuf {
        let suite: ProtocolSuite =
            serde_yaml_ng::from_str(protocol_suite_template_yaml()).expect("template suite");
        let resolved = suite.resolve().expect("resolved suite");
        let fingerprint = TargetFingerprint::new(
            "http://127.0.0.1:9000",
            "us-east-1",
            "deployment-1",
            None,
            None,
        )
        .expect("fingerprint");
        let capability_matrix = vec![
            ProtocolCapabilityCheck {
                capability: ProtocolCapability::S3,
                source: ProtocolCapabilitySource::BuiltIn,
                state: ProtocolCapabilityState::Pass,
                reason: "ok".to_string(),
            },
            ProtocolCapabilityCheck {
                capability: ProtocolCapability::AdminApi,
                source: ProtocolCapabilitySource::BuiltIn,
                state: ProtocolCapabilityState::Pass,
                reason: "ok".to_string(),
            },
            ProtocolCapabilityCheck {
                capability: ProtocolCapability::BucketPolicy,
                source: ProtocolCapabilitySource::BuiltIn,
                state: if case_outcome == ProtocolCaseOutcome::CapabilitySkipped {
                    ProtocolCapabilityState::Skip
                } else {
                    ProtocolCapabilityState::Pass
                },
                reason: "checked".to_string(),
            },
            ProtocolCapabilityCheck {
                capability: ProtocolCapability::Identity,
                source: ProtocolCapabilitySource::BuiltIn,
                state: ProtocolCapabilityState::Pass,
                reason: "ok".to_string(),
            },
        ];
        let case_id = "bucket-policy-authenticated-user-rw";
        let preflight = ProtocolPreflightSummary {
            api_version: resolved.api_version.clone(),
            kind: "ProtocolPreflightSummary".to_string(),
            target_fingerprint: fingerprint.clone(),
            endpoint_reachable: true,
            admin_api_reachable: true,
            external_identity: None,
            selected_cases: vec![case_id.to_string()],
            capability_matrix: capability_matrix.clone(),
            stale_resources: ProtocolStaleResourceScan {
                bucket_prefix: "s3c".to_string(),
                identity_prefix: "s3chaos".to_string(),
                buckets: Vec::new(),
                identities: Vec::new(),
                policy: "record-only-phase-1".to_string(),
            },
            mutating_permission_probe:
                crate::protocol::suite_plan::ProtocolMutatingProbeSummary::not_run(),
        };
        let plan = ProtocolSuitePlan::build(
            &resolved,
            fingerprint.clone(),
            (&preflight).into(),
            base,
            "run-proto-1",
        )
        .expect("protocol plan");
        let root = plan.artifact_root();
        let artifacts = ProtocolArtifactWriter::file(&root);
        let suite_source = tempfile::NamedTempFile::new().expect("suite source");
        fs::write(suite_source.path(), protocol_suite_template_yaml()).expect("suite source");
        artifacts
            .initialize_run(suite_source.path())
            .expect("initialize run");
        artifacts.create_case_dir(case_id).expect("case dir");
        artifacts
            .write_json("protocol-suite-plan.json", &plan)
            .expect("suite plan");
        artifacts
            .write_json("preflight-summary.json", &preflight)
            .expect("preflight");
        let _suite_registry =
            ResourceRegistry::create(&root, "run-proto-1", fingerprint.clone()).expect("registry");

        let case_dir = root.join("cases").join(case_id);
        let mut case_registry =
            ResourceRegistry::create(&case_dir, "run-proto-1", fingerprint).expect("case registry");
        case_registry
            .bind_case(case_id, crate::protocol::catalog::DEFAULT_PROTOCOL_VARIANT)
            .expect("bind case contract");
        let mut leftovers = Vec::new();
        if !cleanup_succeeded {
            let handle = case_registry
                .plan(
                    crate::protocol::fixture::registry::ResourceKind::Bucket,
                    "s3c-leftover-bucket",
                    case_id,
                    Vec::new(),
                )
                .expect("plan leftover");
            case_registry
                .transition(
                    &handle.id,
                    crate::protocol::fixture::registry::ResourceState::Creating,
                    None,
                )
                .expect("creating");
            case_registry
                .transition(
                    &handle.id,
                    crate::protocol::fixture::registry::ResourceState::Created,
                    None,
                )
                .expect("created");
            leftovers.push(handle.id);
        }

        let cleanup = ProtocolCleanupReport {
            api_version: resolved.api_version.clone(),
            kind: "ProtocolCleanupReport".to_string(),
            attempts: Vec::new(),
            leftovers: leftovers.clone(),
            succeeded: cleanup_succeeded,
        };
        artifacts
            .write_json("cleanup-report.json", &cleanup)
            .expect("cleanup");
        artifacts
            .write_json(format!("cases/{case_id}/cleanup-report.json"), &cleanup)
            .expect("case cleanup");
        artifacts
            .write_json_lines::<ProtocolAssertion>(
                format!("cases/{case_id}/operation-history.jsonl"),
                &[],
            )
            .expect("history");

        let case_report_path = format!("cases/{case_id}/case-report.json");
        let case_report = ProtocolCaseReport {
            api_version: resolved.api_version.clone(),
            kind: "ProtocolCaseReport".to_string(),
            case_id: case_id.to_string(),
            variant_id: crate::protocol::catalog::DEFAULT_PROTOCOL_VARIANT.to_string(),
            domain: crate::protocol::catalog::ProtocolDomain::Authorization,
            status: case_status,
            outcome: case_outcome,
            duration_millis: 42,
            capabilities: capability_matrix.clone(),
            actors: Vec::new(),
            assertions: Vec::new(),
            failure_phase: (case_status == ProtocolCaseStatus::Failed)
                .then(|| "assertion".to_string()),
            failure: (case_status == ProtocolCaseStatus::Failed)
                .then(|| "assertion failed".to_string()),
            failure_classification: (case_status == ProtocolCaseStatus::Failed)
                .then(|| "protocol-case-failure".to_string()),
            cleanup_succeeded,
            cleanup_failure: (!cleanup_succeeded).then(|| {
                crate::protocol::reporting::ProtocolCaseCleanupFailure {
                    classification: "cleanup-failure".to_string(),
                    message: "leftover bucket".to_string(),
                    leftovers: leftovers.clone(),
                }
            }),
            evidence: vec![
                case_report_path.clone(),
                format!("cases/{case_id}/cleanup-report.json"),
                format!("cases/{case_id}/operation-history.jsonl"),
                format!("cases/{case_id}/{RESOURCE_REGISTRY_FILE}"),
            ],
            reproduction: Some(ProtocolReproduction {
                command: format!("s3chaos protocol-suite-reproduce 'artifacts' '{case_id}'"),
                suite: plan.suite.clone(),
                case_id: case_id.to_string(),
                variant_id: crate::protocol::catalog::DEFAULT_PROTOCOL_VARIANT.to_string(),
                seed: "deterministic-no-randomized-order".to_string(),
                original_run_id: plan.run_id.clone(),
                target_fingerprint: plan.target.fingerprint.sha256.clone(),
                capability_profile: plan.cases[0].requires.clone(),
            }),
        };
        artifacts
            .write_json(&case_report_path, &case_report)
            .expect("case report");

        let flake_entry = ProtocolFlakeHistoryEntry {
            run_id: plan.run_id.clone(),
            source_revision: plan.source_revision.clone(),
            case_id: case_report.case_id.clone(),
            variant_id: case_report.variant_id.clone(),
            status: protocol_flake_status(&case_report),
            implicit_retry_count: 0,
        };
        let flake_history = ProtocolFlakeHistory {
            api_version: resolved.api_version.clone(),
            kind: "ProtocolFlakeHistory".to_string(),
            profile: plan.profile,
            entries: vec![flake_entry.clone()],
            signals: protocol_flake_signals(&[flake_entry]),
        };
        artifacts
            .write_json(PROTOCOL_FLAKE_HISTORY_FILE, &flake_history)
            .expect("flake history");

        let suite_status = if case_status != ProtocolCaseStatus::Failed && cleanup_succeeded {
            ProtocolCaseStatus::Passed
        } else {
            ProtocolCaseStatus::Failed
        };
        let failure_summary_ref = if suite_status == ProtocolCaseStatus::Failed {
            let failure_summary = crate::protocol::reporting::ProtocolFailureSummary {
                api_version: resolved.api_version.clone(),
                kind: "ProtocolFailureSummary".to_string(),
                stage: "case".to_string(),
                classification: "protocol-case-failure".to_string(),
                case_id: Some(case_id.to_string()),
                evidence: vec![case_report_path.clone()],
            };
            artifacts
                .write_json("failure-summary.json", &failure_summary)
                .expect("failure summary");
            Some("failure-summary.json".to_string())
        } else {
            None
        };
        let summary = ProtocolSuiteSummary {
            api_version: resolved.api_version,
            kind: "ProtocolSuiteSummary".to_string(),
            suite: resolved.metadata.name,
            run_id: "run-proto-1".to_string(),
            profile: plan.profile,
            target_fingerprint: plan.target.fingerprint.sha256.clone(),
            capability_matrix,
            status: suite_status,
            plan: "protocol-suite-plan.json".to_string(),
            preflight: "preflight-summary.json".to_string(),
            registry: RESOURCE_REGISTRY_FILE.to_string(),
            cleanup: "cleanup-report.json".to_string(),
            compatibility_coverage: None,
            flaky_history: PROTOCOL_FLAKE_HISTORY_FILE.to_string(),
            case_reports: vec![case_report_path.clone()],
            case_results: vec![
                ProtocolCaseResultSummary::from_report(&case_report, case_report_path)
                    .expect("case result"),
            ],
            failure_summary: failure_summary_ref,
        };
        artifacts
            .write_json("protocol-suite-summary.json", &summary)
            .expect("summary");
        artifacts
            .write_text(
                PROTOCOL_JUNIT_FILE,
                &protocol_junit_xml(&summary.suite, &[&case_report], cleanup.succeeded),
            )
            .expect("junit");
        root
    }

    #[test]
    fn protocol_cert_verdict_emits_exact_schema_v1_for_pass_fail_and_inconclusive() {
        // 1. PASS case + exact JSON contract verification (including null candidate fields).
        let pass_dir = tempfile::tempdir().expect("pass tempdir");
        let pass_root = write_protocol_fixture(
            pass_dir.path(),
            ProtocolCaseStatus::Passed,
            ProtocolCaseOutcome::Passed,
            true,
        );
        let options = CertVerdictOptions {
            generated_at_utc: Some("2026-12-08T15:00:00Z".to_string()),
            ..CertVerdictOptions::for_protocol()
        };
        let verdict =
            export_protocol_cert_verdict(&pass_root, &options, &[]).expect("export pass verdict");
        assert_eq!(verdict.schema_version, CERT_VERDICT_SCHEMA_VERSION);
        assert_eq!(verdict.gate_id, DEFAULT_PROTOCOL_GATE_ID);
        assert_eq!(verdict.producer, CERT_VERDICT_PRODUCER);
        assert_eq!(verdict.status, CertVerdictStatus::Pass);
        assert_eq!(verdict.summary.total_checks, 1);
        assert_eq!(verdict.summary.passed, 1);
        assert_eq!(verdict.summary.failed, 0);
        assert_eq!(verdict.summary.skipped, 0);
        assert!(verdict.failures.is_empty());
        assert!(
            verdict
                .evidence_refs
                .contains(&"protocol-suite-summary.json".to_string())
        );

        let json_val = serde_json::to_value(&verdict).expect("verdict JSON");
        assert_eq!(json_val["schema_version"], 1);
        assert_eq!(json_val["gate_id"], "gate_4_protocol");
        assert_eq!(json_val["producer"], "rustfs-s3chaos");
        assert_eq!(json_val["status"], "PASS");
        assert_eq!(json_val["generated_at_utc"], "2026-12-08T15:00:00Z");
        assert!(json_val["candidate"]["version"].is_null());
        assert!(json_val["candidate"]["source_sha"].is_null());
        assert!(json_val["candidate"]["package_sha256"].is_null());
        assert_eq!(json_val["summary"]["total_checks"], 1);
        assert_eq!(json_val["summary"]["passed"], 1);
        assert_eq!(json_val["summary"]["failed"], 0);
        assert_eq!(json_val["summary"]["skipped"], 0);

        // Atomic file write round-trip.
        let out_path = pass_dir.path().join("nested/protocol-cert-verdict.json");
        write_cert_verdict_atomic(&out_path, &verdict).expect("atomic write");
        let reread: CertVerdict =
            serde_json::from_str(&fs::read_to_string(&out_path).expect("read written verdict"))
                .expect("parse written verdict");
        assert_eq!(reread, verdict);

        // 2. FAIL on corrupted artifact (fail-closed even though summary says passed).
        let corrupt_dir = tempfile::tempdir().expect("corrupt tempdir");
        let corrupt_root = write_protocol_fixture(
            corrupt_dir.path(),
            ProtocolCaseStatus::Passed,
            ProtocolCaseOutcome::Passed,
            true,
        );
        fs::write(corrupt_root.join(PROTOCOL_JUNIT_FILE), "<corrupted/>").expect("corrupt junit");
        let corrupt_verdict = export_protocol_cert_verdict(&corrupt_root, &options, &[])
            .expect("export corrupt verdict");
        assert_eq!(corrupt_verdict.status, CertVerdictStatus::Fail);
        assert!(corrupt_verdict.summary.failed >= 1);
        assert!(
            corrupt_verdict
                .failures
                .iter()
                .any(|reason| reason.contains("protocol artifact validation failed"))
        );

        // 3. FAIL on failing case summary.
        let fail_dir = tempfile::tempdir().expect("fail tempdir");
        let fail_root = write_protocol_fixture(
            fail_dir.path(),
            ProtocolCaseStatus::Failed,
            ProtocolCaseOutcome::Failed,
            true,
        );
        let fail_verdict =
            export_protocol_cert_verdict(&fail_root, &options, &[]).expect("export fail verdict");
        assert_eq!(fail_verdict.status, CertVerdictStatus::Fail);
        assert_eq!(fail_verdict.summary.failed, 1);
        assert_eq!(fail_verdict.summary.passed, 0);
        assert_eq!(
            fail_verdict.metrics["artifact_validation_valid"],
            serde_json::json!(true)
        );

        // 4. INCONCLUSIVE when every case was capability-skipped (zero passing checks).
        let skip_dir = tempfile::tempdir().expect("skip tempdir");
        let skip_root = write_protocol_fixture(
            skip_dir.path(),
            ProtocolCaseStatus::Skipped,
            ProtocolCaseOutcome::CapabilitySkipped,
            true,
        );
        let skip_verdict =
            export_protocol_cert_verdict(&skip_root, &options, &[]).expect("export skip verdict");
        assert_eq!(skip_verdict.status, CertVerdictStatus::Inconclusive);
        assert_eq!(skip_verdict.summary.passed, 0);
        assert_eq!(skip_verdict.summary.skipped, 1);
        assert_eq!(skip_verdict.summary.failed, 0);
    }

    #[test]
    fn fault_cert_verdict_single_run_covers_pass_corrupt_fail_and_inconclusive() {
        let options = CertVerdictOptions {
            gate_id: DEFAULT_FAULT_GATE_ID.to_string(),
            candidate: CertCandidate {
                version: Some("v1.0.0-rc.1".to_string()),
                source_sha: Some("deadbeef1234".to_string()),
                package_sha256: Some("a".repeat(64)),
            },
            generated_at_utc: Some("2026-12-08T15:00:00Z".to_string()),
        };

        // 1. PASS on validated single-scenario fault artifact root.
        let pass_dir = tempfile::tempdir().expect("pass tempdir");
        write_success_artifacts_for_test(pass_dir.path(), "io-eio");
        let verdict =
            export_fault_cert_verdict(pass_dir.path(), None, &options).expect("export fault pass");
        assert_eq!(verdict.schema_version, 1);
        assert_eq!(verdict.gate_id, "gate_2_crash_fault");
        assert_eq!(verdict.producer, "rustfs-s3chaos");
        assert_eq!(verdict.status, CertVerdictStatus::Pass);
        assert_eq!(verdict.summary.total_checks, 1);
        assert_eq!(verdict.summary.passed, 1);
        assert_eq!(verdict.summary.failed, 0);
        assert_eq!(verdict.candidate.version.as_deref(), Some("v1.0.0-rc.1"));
        assert!(verdict.failures.is_empty());
        assert_eq!(
            verdict.metrics["artifact_validation_valid"],
            serde_json::json!(true)
        );

        // 2. FAIL on tampered checker-report.json (fail-closed).
        let tampered_dir = tempfile::tempdir().expect("tampered tempdir");
        write_success_artifacts_for_test(tampered_dir.path(), "io-eio");
        let case_dir = tampered_dir
            .path()
            .join("fault_io_eio_preserves_committed_objects");
        fs::write(case_dir.join("checker-report.json"), "{not-valid-json")
            .expect("corrupt checker report");
        let tampered = export_fault_cert_verdict(tampered_dir.path(), None, &options)
            .expect("export fault tampered");
        assert_eq!(tampered.status, CertVerdictStatus::Fail);
        assert_eq!(tampered.summary.failed, 1);
        assert_eq!(
            tampered.metrics["artifact_validation_valid"],
            serde_json::json!(false)
        );

        // 3. INCONCLUSIVE on uncorrupted incomplete run (run started without terminal event).
        let incomplete_dir = tempfile::tempdir().expect("incomplete tempdir");
        write_success_artifacts_for_test(incomplete_dir.path(), "io-eio");
        let inc_case_dir = incomplete_dir
            .path()
            .join("fault_io_eio_preserves_committed_objects");
        let run_spec: FaultRunSpec = serde_json::from_str(
            &fs::read_to_string(inc_case_dir.join("run-spec.json")).expect("run-spec"),
        )
        .expect("parse run-spec");
        let started_only = RunEvent {
            at_ms: 1000,
            run_id: run_spec.metadata.run_id.clone(),
            scenario: run_spec.scenario.name.clone(),
            stage: "run".to_string(),
            status: RunEventStatus::Started,
            message: "started".to_string(),
            details: None,
        };
        fs::write(
            inc_case_dir.join("run-events.jsonl"),
            format!("{}\n", serde_json::to_string(&started_only).expect("event")),
        )
        .expect("write started-only events");
        let _ = fs::remove_file(inc_case_dir.join("checker-report.json"));
        let incomplete = export_fault_cert_verdict(incomplete_dir.path(), None, &options)
            .expect("export fault incomplete");
        assert_eq!(incomplete.status, CertVerdictStatus::Inconclusive);
        assert_eq!(incomplete.summary.passed, 0);
        assert_eq!(incomplete.summary.failed, 0);
        assert_eq!(incomplete.summary.skipped, 1);

        // 4. FAIL when a stage recorded Failed even without a terminal run event or failure-summary.json.
        let stage_failed_events = [
            serde_json::to_string(&started_only).expect("started event"),
            serde_json::to_string(&RunEvent {
                at_ms: 1500,
                run_id: run_spec.metadata.run_id.clone(),
                scenario: run_spec.scenario.name.clone(),
                stage: "workload".to_string(),
                status: RunEventStatus::Failed,
                message: "workload crashed before terminal run event".to_string(),
                details: None,
            })
            .expect("stage failed event"),
        ]
        .join("\n");
        fs::write(
            inc_case_dir.join("run-events.jsonl"),
            format!("{stage_failed_events}\n"),
        )
        .expect("write stage-failed events");
        let stage_failed = export_fault_cert_verdict(incomplete_dir.path(), None, &options)
            .expect("export stage failed verdict");
        assert_eq!(stage_failed.status, CertVerdictStatus::Fail);
        assert_eq!(stage_failed.summary.failed, 1);
    }

    fn write_bound_success_attempt(planned: &crate::fault::suite_plan::FaultSuitePlanAttempt) {
        let attempt_dir = Path::new(&planned.artifacts.attempt_dir);
        fs::create_dir_all(attempt_dir).expect("attempt dir");
        let planned_run_id = planned.run_id.as_deref().expect("planned run id");
        write_success_artifacts_with_run_id_for_test(
            attempt_dir,
            &planned.scenario,
            planned_run_id,
        );
    }

    fn write_expected_failure_attempt_fixture(
        suite_root: &Path,
        planned: &crate::fault::suite_plan::FaultSuitePlanAttempt,
    ) -> serde_json::Value {
        let case_dir = Path::new(&planned.artifacts.case_dir);
        let run_id = planned.run_id.as_deref().expect("planned run id");
        fs::create_dir_all(case_dir).expect("case dir");
        fs::write(
            case_dir.join("run-spec.json"),
            serde_json::to_string(&serde_json::json!({
                "metadata": {"name": planned.case_name, "run_id": run_id},
                "scenario": {
                    "name": planned.scenario,
                    "case_name": planned.case_name,
                    "detector": planned.detector
                }
            }))
            .expect("run spec json"),
        )
        .expect("write run spec");
        fs::write(
            case_dir.join("checker-report.json"),
            serde_json::to_string(&serde_json::json!({
                "scenario": planned.scenario,
                "run_id": run_id,
                "committed_puts": 1,
                "expected_live_objects": 1,
                "verified_live_objects": 1,
                "missing_committed_objects": [],
                "unavailable_committed_objects": [],
                "unknown_committed_read_failures": [],
                "hash_mismatches": ["k: hash mismatch"],
                "successful_corrupted_reads": [],
                "unexpected_visible_deleted_objects": [],
                "list_history_warning_count": 0,
                "final_list_warning_count": 0,
                "list_history_warnings": [],
                "list_warnings": [],
                "final_listed_objects": 1,
                "tenant_recovered": true,
                "passed": false
            }))
            .expect("checker json"),
        )
        .expect("write checker report");
        fs::write(
            case_dir.join("fault-evidence.json"),
            serde_json::to_string(&serde_json::json!({
                "scenario": planned.scenario,
                "run_id": run_id,
                "injected": true,
                "active_during_workload": true,
                "recovered": true,
                "require_client_disruption": false,
                "client_disruptions": 1,
                "pods_before": [],
                "pods_after": [],
                "active_snapshots": [{}],
                "workload_snapshots": [{}],
                "fault_apply_started_at_ms": 20,
                "fault_active_at_ms": 30,
                "workload_started_at_ms": 40,
                "workload_ended_at_ms": 50,
                "fault_delete_started_at_ms": 60,
                "recovery_started_at_ms": 70,
                "recovery_ended_at_ms": 80
            }))
            .expect("fault evidence json"),
        )
        .expect("write fault evidence");
        let counts = |failed: usize| {
            serde_json::json!({
                "ok": 0,
                "not_found": 0,
                "failed": failed,
                "timeout": 0,
                "unknown": 0
            })
        };
        fs::write(
            case_dir.join("workload-summary.json"),
            serde_json::to_string(&serde_json::json!({
                "scenario": planned.scenario,
                "run_id": run_id,
                "seed": 1,
                "object_count": 1,
                "concurrency": 1,
                "recommitted_after_recovery": 0,
                "puts": counts(1),
                "gets": counts(0),
                "deletes": counts(0),
                "lists": counts(0),
                "multipart_completes": counts(0),
                "multipart_aborts": counts(0)
            }))
            .expect("workload summary json"),
        )
        .expect("write workload summary");
        fs::write(
            case_dir.join("workload-plan.json"),
            serde_json::to_string(&serde_json::json!({
                "scenario": planned.scenario,
                "run_id": run_id
            }))
            .expect("workload plan json"),
        )
        .expect("write workload plan");
        fs::write(
            case_dir.join("run-events.jsonl"),
            [
                serde_json::json!({"at_ms": 10, "scenario": planned.scenario, "run_id": run_id, "stage": "run", "status": "started", "message": "started"}).to_string(),
                serde_json::json!({"at_ms": 83, "scenario": planned.scenario, "run_id": run_id, "stage": "checker-final", "status": "failed", "message": "hash mismatch"}).to_string(),
                serde_json::json!({"at_ms": 84, "scenario": planned.scenario, "run_id": run_id, "stage": "checker-verdict", "status": "failed", "message": "hash mismatch"}).to_string(),
                serde_json::json!({"at_ms": 90, "scenario": planned.scenario, "run_id": run_id, "stage": "run", "status": "failed", "message": "failed"}).to_string(),
            ]
            .join("\n"),
        )
        .expect("write run events");
        let relative_case = case_dir.strip_prefix(suite_root).expect("relative case");
        let evidence_ref = |name: &str| relative_case.join(name).display().to_string();
        let summary = serde_json::json!({
            "schema_version": 2,
            "scenario": planned.scenario,
            "run_id": run_id,
            "case_name": planned.case_name,
            "observed_at_ms": 85,
            "stage": "checker-verdict",
            "phase": "checker",
            "verdict": "failed",
            "severity": "fail_correctness",
            "classification": "data_corruption",
            "s3_model_classification": "data_corruption",
            "responsibility_domain": "product",
            "data_correctness": "failed",
            "availability": "unknown",
            "primary_evidence_refs": [
                evidence_ref("checker-report.json"),
                evidence_ref("fault-evidence.json"),
                evidence_ref("run-events.jsonl")
            ],
            "corruption": true,
            "evidence_classifications": ["data_corruption"],
            "message": "hash mismatch"
        });
        fs::write(
            case_dir.join("failure-summary.json"),
            serde_json::to_string_pretty(&summary).expect("failure summary json"),
        )
        .expect("write failure summary");
        summary
    }

    #[test]
    fn fault_cert_verdict_suite_covers_pass_fail_and_inconclusive() {
        let suite = serde_yaml_ng::from_str::<FaultSuite>(
            r#"
apiVersion: rustfs.com/s3chaos/v1alpha1
kind: FaultSuite
metadata:
  name: cert-suite-test
scenarios:
  - name: io-eio
"#,
        )
        .expect("suite yaml")
        .resolve()
        .expect("resolved suite");

        let dir = tempfile::tempdir().expect("suite tempdir");
        let mut base = FaultTestConfig::for_test("real-cluster", "fast-csi");
        base.cluster.artifacts_dir = dir.path().to_path_buf();
        let expanded =
            build_fault_suite_plan_expansion(suite, base, "suite-run-1".to_string()).expect("plan");
        let suite_root = std::path::PathBuf::from(&expanded.plan.artifact_root);
        fs::create_dir_all(&suite_root).expect("suite root");
        let planned = &expanded.plan.attempts[0];
        let planned_run_id = planned.run_id.as_deref().expect("planned run id");
        write_bound_success_attempt(planned);

        fs::write(
            suite_root.join("suite-plan.json"),
            expanded.plan.to_json().expect("plan json"),
        )
        .expect("write plan");

        let pass_summary = FaultSuiteRunSummary {
            api_version: FAULT_SUITE_RUN_API_VERSION.to_string(),
            kind: FAULT_SUITE_RUN_KIND.to_string(),
            suite: expanded.plan.suite.clone(),
            run_id: expanded.plan.run_id.clone(),
            status: SuiteRunStatus::Succeeded,
            started_at_ms: 1000,
            ended_at_ms: Some(2000),
            elapsed_seconds: Some(1),
            failures: Vec::new(),
            stop_reason: None,
            stop_on_first_failure: true,
            continue_on_severities: Vec::new(),
            max_duration_seconds: None,
            max_client_disruptions: None,
            total_client_disruptions: 0,
            attempts: vec![FaultSuiteRunAttempt {
                index: planned.index,
                run_id: planned_run_id.to_string(),
                scenario: "io-eio".to_string(),
                repetition: 1,
                status: SuiteAttemptStatus::Succeeded,
                started_at_ms: 1000,
                ended_at_ms: Some(2000),
                artifacts_dir: planned.artifacts.attempt_dir.clone(),
                expected_failure: None,
                expected_failure_matched: None,
                failure_summary: None,
                seed: Some(42),
                client_disruptions: Some(0),
                recommitted: Some(0),
                committed: Some(2),
                severity: None,
                classification: None,
                phase: None,
                s3_model_classification: None,
                run_failure_reason: None,
                responsibility_domain: None,
                evidence_classifications: None,
                error: None,
            }],
        };
        fs::write(
            suite_root.join("suite-summary.json"),
            serde_json::to_string_pretty(&pass_summary).expect("summary json"),
        )
        .expect("write summary");

        let options = CertVerdictOptions::for_fault();
        let pass = export_fault_cert_verdict(&suite_root, None, &options).expect("suite pass");
        assert_eq!(pass.status, CertVerdictStatus::Pass);
        assert_eq!(pass.summary.total_checks, 1);
        assert_eq!(pass.summary.passed, 1);
        assert_eq!(pass.summary.failed, 0);

        // INCONCLUSIVE when suite is still running with zero failures.
        let mut running_summary = pass_summary.clone();
        running_summary.status = SuiteRunStatus::Running;
        running_summary.ended_at_ms = None;
        running_summary.attempts[0].status = SuiteAttemptStatus::Running;
        fs::write(
            suite_root.join("suite-summary.json"),
            serde_json::to_string_pretty(&running_summary).expect("running json"),
        )
        .expect("write running summary");
        let running =
            export_fault_cert_verdict(&suite_root, None, &options).expect("suite running");
        assert_eq!(running.status, CertVerdictStatus::Inconclusive);

        // INCONCLUSIVE when attempt terminated solely with a verified `no_signal` failure-summary.json.
        let no_signal_file = FailureSummary::new(
            "io-eio",
            "crash-recovery-boundary",
            "no_signal",
            "fault did not inject",
        )
        .expect("no_signal failure summary")
        .with_run_id(planned_run_id);
        let case_dir = Path::new(&planned.artifacts.case_dir);
        fs::write(
            case_dir.join("failure-summary.json"),
            serde_json::to_string_pretty(&no_signal_file).expect("no_signal json"),
        )
        .expect("write no_signal failure summary");

        let mut no_signal_summary = pass_summary.clone();
        no_signal_summary.status = SuiteRunStatus::Failed;
        no_signal_summary.attempts[0].status = SuiteAttemptStatus::Failed;
        no_signal_summary.attempts[0].classification = Some("no_signal".to_string());
        no_signal_summary.failures = vec![FaultSuiteRunFailure {
            index: 1,
            kind: FaultSuiteRunFailureKind::AttemptFailure,
            reason: "fault did not inject".to_string(),
            stopped_suite: true,
            attempt_index: Some(planned.index),
            scenario: Some("io-eio".to_string()),
            repetition: Some(1),
            severity: None,
            classification: Some("no_signal".to_string()),
            phase: None,
            s3_model_classification: None,
            run_failure_reason: Some("no_signal".to_string()),
            responsibility_domain: None,
            primary_evidence_artifacts: None,
            evidence_classifications: None,
            attempt_artifacts_dir: Some(planned.artifacts.attempt_dir.clone()),
            failure_summary: None,
        }];
        fs::write(
            suite_root.join("suite-summary.json"),
            serde_json::to_string_pretty(&no_signal_summary).expect("no_signal json"),
        )
        .expect("write no_signal summary");
        let no_signal =
            export_fault_cert_verdict(&suite_root, None, &options).expect("suite no_signal");
        assert_eq!(no_signal.status, CertVerdictStatus::Inconclusive);

        // FAIL on duplicate attempt index in suite-summary.json (fail-closed tamper guard).
        let _ = fs::remove_file(case_dir.join("failure-summary.json"));
        let mut duplicate_summary = pass_summary.clone();
        duplicate_summary
            .attempts
            .push(duplicate_summary.attempts[0].clone());
        fs::write(
            suite_root.join("suite-summary.json"),
            serde_json::to_string_pretty(&duplicate_summary).expect("duplicate json"),
        )
        .expect("write duplicate summary");
        let duplicate =
            export_fault_cert_verdict(&suite_root, None, &options).expect("suite duplicate");
        assert_eq!(duplicate.status, CertVerdictStatus::Fail);
        assert!(
            duplicate
                .failures
                .iter()
                .any(|reason| reason.contains("duplicate attempt index"))
        );

        // FAIL on hard failure summary (e.g. data_corruption).
        let mut failed_summary = pass_summary;
        failed_summary.status = SuiteRunStatus::Failed;
        failed_summary.attempts[0].status = SuiteAttemptStatus::Failed;
        failed_summary.attempts[0].classification = Some("data_corruption".to_string());
        failed_summary.attempts[0].error = Some("committed object hash mismatch".to_string());
        let failure_file = FailureSummary::new(
            "io-eio",
            "checker-verdict",
            "data_corruption",
            "committed object hash mismatch",
        )
        .expect("failure summary")
        .with_run_id(planned_run_id);
        fs::write(
            case_dir.join("failure-summary.json"),
            serde_json::to_string_pretty(&failure_file).expect("failure json"),
        )
        .expect("write failure summary");
        fs::write(
            suite_root.join("suite-summary.json"),
            serde_json::to_string_pretty(&failed_summary).expect("failed json"),
        )
        .expect("write failed summary");
        let failed = export_fault_cert_verdict(&suite_root, None, &options).expect("suite failed");
        assert_eq!(failed.status, CertVerdictStatus::Fail);
        assert_eq!(failed.summary.failed, 1);
    }

    #[test]
    fn fault_cert_verdict_suite_binds_planned_run_id_and_rejects_reused_attempt_artifacts() {
        let suite = serde_yaml_ng::from_str::<FaultSuite>(
            r#"
apiVersion: rustfs.com/s3chaos/v1alpha1
kind: FaultSuite
metadata:
  name: repeat-binding-suite
scenarios:
  - name: io-eio
    repetitions: 2
"#,
        )
        .expect("suite yaml")
        .resolve()
        .expect("resolved suite");

        let dir = tempfile::tempdir().expect("tempdir");
        let mut base = FaultTestConfig::for_test("real-cluster", "fast-csi");
        base.cluster.artifacts_dir = dir.path().to_path_buf();
        let expanded = build_fault_suite_plan_expansion(suite, base, "suite-repeat-1".to_string())
            .expect("plan");
        let suite_root = std::path::PathBuf::from(&expanded.plan.artifact_root);
        fs::create_dir_all(&suite_root).expect("suite root");
        fs::write(
            suite_root.join("suite-plan.json"),
            expanded.plan.to_json().expect("plan json"),
        )
        .expect("write plan");

        let first = &expanded.plan.attempts[0];
        let second = &expanded.plan.attempts[1];
        write_bound_success_attempt(first);

        let make_attempt = |planned: &crate::fault::suite_plan::FaultSuitePlanAttempt,
                            run_id: &str,
                            artifacts_dir: &str| FaultSuiteRunAttempt {
            index: planned.index,
            run_id: run_id.to_string(),
            scenario: planned.scenario.clone(),
            repetition: planned.repetition,
            status: SuiteAttemptStatus::Succeeded,
            started_at_ms: 1000,
            ended_at_ms: Some(2000),
            artifacts_dir: artifacts_dir.to_string(),
            expected_failure: None,
            expected_failure_matched: None,
            failure_summary: None,
            seed: Some(42),
            client_disruptions: Some(0),
            recommitted: Some(0),
            committed: Some(2),
            severity: None,
            classification: None,
            phase: None,
            s3_model_classification: None,
            run_failure_reason: None,
            responsibility_domain: None,
            evidence_classifications: None,
            error: None,
        };

        let mut summary = FaultSuiteRunSummary {
            api_version: FAULT_SUITE_RUN_API_VERSION.to_string(),
            kind: FAULT_SUITE_RUN_KIND.to_string(),
            suite: expanded.plan.suite.clone(),
            run_id: expanded.plan.run_id.clone(),
            status: SuiteRunStatus::Succeeded,
            started_at_ms: 1000,
            ended_at_ms: Some(3000),
            elapsed_seconds: Some(2),
            failures: Vec::new(),
            stop_reason: None,
            stop_on_first_failure: true,
            continue_on_severities: Vec::new(),
            max_duration_seconds: None,
            max_client_disruptions: None,
            total_client_disruptions: 0,
            attempts: vec![
                make_attempt(
                    first,
                    first.run_id.as_deref().expect("first run id"),
                    &first.artifacts.attempt_dir,
                ),
                // Forged attempt 2 reusing attempt 1's run_id and artifacts_dir.
                make_attempt(
                    second,
                    first.run_id.as_deref().expect("first run id"),
                    &first.artifacts.attempt_dir,
                ),
            ],
        };
        fs::write(
            suite_root.join("suite-summary.json"),
            serde_json::to_string_pretty(&summary).expect("summary json"),
        )
        .expect("write summary");

        let options = CertVerdictOptions::for_fault();
        let reused_run =
            export_fault_cert_verdict(&suite_root, None, &options).expect("reused run verdict");
        assert_eq!(reused_run.status, CertVerdictStatus::Fail);
        assert!(
            reused_run
                .failures
                .iter()
                .any(|reason| reason.contains("does not match planned runId")),
            "{:?}",
            reused_run.failures
        );

        // Even with the right planned run_id, pointing artifacts_dir to attempt 1 must FAIL.
        summary.attempts[1].run_id = second.run_id.clone().expect("second run id");
        fs::write(
            suite_root.join("suite-summary.json"),
            serde_json::to_string_pretty(&summary).expect("summary json"),
        )
        .expect("write summary");
        let reused_dir =
            export_fault_cert_verdict(&suite_root, None, &options).expect("reused dir verdict");
        assert_eq!(reused_dir.status, CertVerdictStatus::Fail);
        assert!(
            reused_dir
                .failures
                .iter()
                .any(|reason| reason.contains("artifact path invalid")),
            "{:?}",
            reused_dir.failures
        );

        // With genuine distinct artifacts for attempt 2, both attempts PASS.
        write_bound_success_attempt(second);
        summary.attempts[1].artifacts_dir = second.artifacts.attempt_dir.clone();
        fs::write(
            suite_root.join("suite-summary.json"),
            serde_json::to_string_pretty(&summary).expect("summary json"),
        )
        .expect("write summary");
        let both_pass =
            export_fault_cert_verdict(&suite_root, None, &options).expect("both pass verdict");
        assert_eq!(both_pass.status, CertVerdictStatus::Pass);
        assert_eq!(both_pass.summary.passed, 2);
        assert_eq!(both_pass.summary.failed, 0);
    }

    #[test]
    fn fault_cert_verdict_suite_expected_failure_revalidates_full_contract_and_rejects_forgery() {
        let suite = serde_yaml_ng::from_str::<FaultSuite>(
            r#"
apiVersion: rustfs.com/s3chaos/v1alpha1
kind: FaultSuite
metadata:
  name: expected-failure-suite
scenarios:
  - name: io-eio
    expectedFailure:
      classification: data_corruption
      severity: fail_correctness
      responsibilityDomain: product
      evidenceRefs:
        - checker-report.json
        - fault-evidence.json
        - run-events.jsonl
"#,
        )
        .expect("suite yaml")
        .resolve()
        .expect("resolved suite");

        let dir = tempfile::tempdir().expect("tempdir");
        let mut base = FaultTestConfig::for_test("real-cluster", "fast-csi");
        base.cluster.artifacts_dir = dir.path().to_path_buf();
        let expanded = build_fault_suite_plan_expansion(suite, base, "suite-expfail-1".to_string())
            .expect("plan");
        let suite_root = std::path::PathBuf::from(&expanded.plan.artifact_root);
        fs::create_dir_all(&suite_root).expect("suite root");
        fs::write(
            suite_root.join("suite-plan.json"),
            expanded.plan.to_json().expect("plan json"),
        )
        .expect("write plan");

        let planned = &expanded.plan.attempts[0];
        let planned_run_id = planned.run_id.as_deref().expect("planned run id");
        let valid_summary_json = write_expected_failure_attempt_fixture(&suite_root, planned);

        let suite_summary = FaultSuiteRunSummary {
            api_version: FAULT_SUITE_RUN_API_VERSION.to_string(),
            kind: FAULT_SUITE_RUN_KIND.to_string(),
            suite: expanded.plan.suite.clone(),
            run_id: expanded.plan.run_id.clone(),
            status: SuiteRunStatus::Succeeded,
            started_at_ms: 10,
            ended_at_ms: Some(100),
            elapsed_seconds: Some(1),
            failures: Vec::new(),
            stop_reason: None,
            stop_on_first_failure: true,
            continue_on_severities: Vec::new(),
            max_duration_seconds: None,
            max_client_disruptions: None,
            total_client_disruptions: 1,
            attempts: vec![FaultSuiteRunAttempt {
                index: planned.index,
                run_id: planned_run_id.to_string(),
                scenario: planned.scenario.clone(),
                repetition: 1,
                status: SuiteAttemptStatus::ExpectedFailure,
                started_at_ms: 10,
                ended_at_ms: Some(100),
                artifacts_dir: planned.artifacts.attempt_dir.clone(),
                expected_failure: planned.expected_failure.clone(),
                expected_failure_matched: Some(true),
                failure_summary: None,
                seed: Some(42),
                client_disruptions: Some(1),
                recommitted: None,
                committed: None,
                severity: None,
                classification: Some("data_corruption".to_string()),
                phase: None,
                s3_model_classification: Some("data_corruption".to_string()),
                run_failure_reason: None,
                responsibility_domain: None,
                evidence_classifications: None,
                error: None,
            }],
        };
        fs::write(
            suite_root.join("suite-summary.json"),
            serde_json::to_string_pretty(&suite_summary).expect("summary json"),
        )
        .expect("write summary");

        let options = CertVerdictOptions::for_fault();
        let valid = export_fault_cert_verdict(&suite_root, None, &options).expect("valid verdict");
        assert_eq!(
            valid.status,
            CertVerdictStatus::Pass,
            "{:?}",
            valid.failures
        );
        assert_eq!(valid.summary.passed, 1);

        // Tamper: delete fault-evidence.json -> must FAIL (cannot shortcut on failure-summary.json alone).
        let case_dir = Path::new(&planned.artifacts.case_dir);
        fs::remove_file(case_dir.join("fault-evidence.json")).expect("remove fault evidence");
        let missing_evidence =
            export_fault_cert_verdict(&suite_root, None, &options).expect("missing evidence");
        assert_eq!(missing_evidence.status, CertVerdictStatus::Fail);
        assert_eq!(missing_evidence.summary.failed, 1);

        // Restore artifacts, then tamper failure-summary.json classification to mismatch planned contract -> FAIL.
        let mut wrong_class = valid_summary_json;
        write_expected_failure_attempt_fixture(&suite_root, planned);
        wrong_class["classification"] = serde_json::json!("committed_object_unavailable");
        wrong_class["s3_model_classification"] = serde_json::json!("committed_object_unavailable");
        wrong_class["severity"] = serde_json::json!("fail_availability");
        wrong_class["evidence_classifications"] =
            serde_json::json!(["committed_object_unavailable"]);
        fs::write(
            case_dir.join("failure-summary.json"),
            serde_json::to_string_pretty(&wrong_class).expect("wrong class json"),
        )
        .expect("write wrong classification");
        let mismatched =
            export_fault_cert_verdict(&suite_root, None, &options).expect("mismatched verdict");
        assert_eq!(mismatched.status, CertVerdictStatus::Fail);

        fs::remove_dir_all(case_dir).expect("clear expected-failure fixture");
        write_bound_success_attempt(planned);
        let mut succeeded = suite_summary;
        let attempt = &mut succeeded.attempts[0];
        attempt.status = SuiteAttemptStatus::Succeeded;
        attempt.expected_failure_matched = None;
        attempt.classification = None;
        attempt.s3_model_classification = None;
        fs::write(
            suite_root.join("suite-summary.json"),
            serde_json::to_vec(&succeeded).expect("successful attempt summary"),
        )
        .expect("write successful attempt summary");
        for filter in [None, Some(planned.scenario.as_str())] {
            let verdict = export_fault_cert_verdict(&suite_root, filter, &options)
                .expect("export unexpected success verdict");
            assert_eq!(verdict.status, CertVerdictStatus::Fail);
            assert_eq!(verdict.summary.passed, 0);
            assert_eq!(verdict.summary.failed, 1);
            assert!(verdict.failures[0].contains("data_corruption"));
        }
    }

    #[test]
    fn fault_cert_verdict_suite_no_signal_fails_closed_and_filters_scenario_failures() {
        let suite = serde_yaml_ng::from_str::<FaultSuite>(
            r#"
apiVersion: rustfs.com/s3chaos/v1alpha1
kind: FaultSuite
metadata:
  name: multi-scenario-suite
scenarios:
  - name: io-eio
  - name: network-delay
"#,
        )
        .expect("suite yaml")
        .resolve()
        .expect("resolved suite");

        let dir = tempfile::tempdir().expect("tempdir");
        let mut base = FaultTestConfig::for_test("real-cluster", "fast-csi");
        base.cluster.artifacts_dir = dir.path().to_path_buf();
        let expanded = build_fault_suite_plan_expansion(suite, base, "suite-multi-1".to_string())
            .expect("plan");
        let suite_root = std::path::PathBuf::from(&expanded.plan.artifact_root);
        fs::create_dir_all(&suite_root).expect("suite root");
        fs::write(
            suite_root.join("suite-plan.json"),
            expanded.plan.to_json().expect("plan json"),
        )
        .expect("write plan");

        let io_planned = &expanded.plan.attempts[0];
        let net_planned = &expanded.plan.attempts[1];
        let io_run_id = io_planned.run_id.as_deref().expect("io run id");
        let net_run_id = net_planned.run_id.as_deref().expect("net run id");
        write_bound_success_attempt(io_planned);
        fs::create_dir_all(&net_planned.artifacts.case_dir).expect("net case dir");

        let options = CertVerdictOptions::for_fault();

        // 1. `--scenario io-eio` passes when `network-delay` is the only failing scenario in `summary.failures`.
        let partial_fail_summary = FaultSuiteRunSummary {
            api_version: FAULT_SUITE_RUN_API_VERSION.to_string(),
            kind: FAULT_SUITE_RUN_KIND.to_string(),
            suite: expanded.plan.suite.clone(),
            run_id: expanded.plan.run_id.clone(),
            status: SuiteRunStatus::Failed,
            started_at_ms: 1000,
            ended_at_ms: Some(3000),
            elapsed_seconds: Some(2),
            failures: vec![FaultSuiteRunFailure {
                index: 1,
                kind: FaultSuiteRunFailureKind::AttemptFailure,
                reason: "network-delay failed".to_string(),
                stopped_suite: true,
                attempt_index: Some(net_planned.index),
                scenario: Some("network-delay".to_string()),
                repetition: Some(1),
                severity: None,
                classification: Some("data_corruption".to_string()),
                phase: None,
                s3_model_classification: None,
                run_failure_reason: None,
                responsibility_domain: None,
                primary_evidence_artifacts: None,
                evidence_classifications: None,
                attempt_artifacts_dir: Some(net_planned.artifacts.attempt_dir.clone()),
                failure_summary: None,
            }],
            stop_reason: None,
            stop_on_first_failure: false,
            continue_on_severities: Vec::new(),
            max_duration_seconds: None,
            max_client_disruptions: None,
            total_client_disruptions: 0,
            attempts: vec![
                FaultSuiteRunAttempt {
                    index: io_planned.index,
                    run_id: io_run_id.to_string(),
                    scenario: "io-eio".to_string(),
                    repetition: 1,
                    status: SuiteAttemptStatus::Succeeded,
                    started_at_ms: 1000,
                    ended_at_ms: Some(2000),
                    artifacts_dir: io_planned.artifacts.attempt_dir.clone(),
                    expected_failure: None,
                    expected_failure_matched: None,
                    failure_summary: None,
                    seed: Some(42),
                    client_disruptions: Some(0),
                    recommitted: Some(0),
                    committed: Some(2),
                    severity: None,
                    classification: None,
                    phase: None,
                    s3_model_classification: None,
                    run_failure_reason: None,
                    responsibility_domain: None,
                    evidence_classifications: None,
                    error: None,
                },
                FaultSuiteRunAttempt {
                    index: net_planned.index,
                    run_id: net_run_id.to_string(),
                    scenario: "network-delay".to_string(),
                    repetition: 1,
                    status: SuiteAttemptStatus::Failed,
                    started_at_ms: 2000,
                    ended_at_ms: Some(3000),
                    artifacts_dir: net_planned.artifacts.attempt_dir.clone(),
                    expected_failure: None,
                    expected_failure_matched: None,
                    failure_summary: None,
                    seed: Some(43),
                    client_disruptions: Some(0),
                    recommitted: None,
                    committed: None,
                    severity: None,
                    classification: Some("data_corruption".to_string()),
                    phase: None,
                    s3_model_classification: None,
                    run_failure_reason: None,
                    responsibility_domain: None,
                    evidence_classifications: None,
                    error: Some("hash mismatch".to_string()),
                },
            ],
        };
        fs::write(
            suite_root.join("suite-summary.json"),
            serde_json::to_string_pretty(&partial_fail_summary).expect("summary json"),
        )
        .expect("write summary");

        let full_verdict = export_fault_cert_verdict(&suite_root, None, &options).expect("full");
        assert_eq!(full_verdict.status, CertVerdictStatus::Fail);

        let filtered_pass =
            export_fault_cert_verdict(&suite_root, Some("io-eio"), &options).expect("filtered");
        assert_eq!(
            filtered_pass.status,
            CertVerdictStatus::Pass,
            "{:?}",
            filtered_pass.failures
        );
        assert_eq!(filtered_pass.summary.total_checks, 1);
        assert_eq!(filtered_pass.summary.passed, 1);
        assert_eq!(filtered_pass.summary.failed, 0);

        let filtered_fail = export_fault_cert_verdict(&suite_root, Some("network-delay"), &options)
            .expect("filtered fail");
        assert_eq!(filtered_fail.status, CertVerdictStatus::Fail);

        // 2. `no_signal` with missing failure-summary.json -> FAIL (never INCONCLUSIVE).
        let mut missing_no_signal = partial_fail_summary.clone();
        missing_no_signal.attempts[1].classification = Some("no_signal".to_string());
        missing_no_signal.attempts[1].error = None;
        missing_no_signal.failures[0].classification = Some("no_signal".to_string());
        fs::write(
            suite_root.join("suite-summary.json"),
            serde_json::to_string_pretty(&missing_no_signal).expect("missing no_signal json"),
        )
        .expect("write missing no_signal");
        let missing_verdict = export_fault_cert_verdict(&suite_root, None, &options)
            .expect("missing no_signal verdict");
        assert_eq!(missing_verdict.status, CertVerdictStatus::Fail);
        assert!(
            missing_verdict
                .failures
                .iter()
                .any(|reason| reason.contains("claimed no_signal")),
            "{:?}",
            missing_verdict.failures
        );

        // 3. `no_signal` with escaping `artifacts_dir` -> FAIL (never INCONCLUSIVE).
        let mut escaping_no_signal = missing_no_signal.clone();
        escaping_no_signal.attempts[1].artifacts_dir = "../outside".to_string();
        fs::write(
            suite_root.join("suite-summary.json"),
            serde_json::to_string_pretty(&escaping_no_signal).expect("escaping no_signal json"),
        )
        .expect("write escaping no_signal");
        let escaping_verdict = export_fault_cert_verdict(&suite_root, None, &options)
            .expect("escaping no_signal verdict");
        assert_eq!(escaping_verdict.status, CertVerdictStatus::Fail);

        // 4. `SuiteRunStatus::Failed` with one verified `no_signal` AND one real failure -> FAIL.
        let io_no_signal = FailureSummary::new(
            "io-eio",
            "crash-recovery-boundary",
            "no_signal",
            "no mutation observed",
        )
        .expect("io no_signal")
        .with_run_id(io_run_id);
        fs::write(
            Path::new(&io_planned.artifacts.case_dir).join("failure-summary.json"),
            serde_json::to_string_pretty(&io_no_signal).expect("io no_signal json"),
        )
        .expect("write io no_signal");
        let mut mixed_failure = partial_fail_summary.clone();
        mixed_failure.attempts[0].status = SuiteAttemptStatus::Failed;
        mixed_failure.attempts[0].classification = Some("no_signal".to_string());
        fs::write(
            suite_root.join("suite-summary.json"),
            serde_json::to_string_pretty(&mixed_failure).expect("mixed failure json"),
        )
        .expect("write mixed failure");
        let mixed_verdict =
            export_fault_cert_verdict(&suite_root, None, &options).expect("mixed verdict");
        assert_eq!(mixed_verdict.status, CertVerdictStatus::Fail);

        // 5. `SuiteRunStatus::Failed` with a still-running attempt -> FAIL (not downgraded to INCONCLUSIVE).
        let mut failed_with_running = partial_fail_summary;
        failed_with_running.failures.clear();
        failed_with_running.attempts[1].status = SuiteAttemptStatus::Running;
        failed_with_running.attempts[1].classification = None;
        failed_with_running.attempts[1].error = None;
        fs::write(
            suite_root.join("suite-summary.json"),
            serde_json::to_string_pretty(&failed_with_running).expect("failed running json"),
        )
        .expect("write failed running");
        let failed_running_verdict =
            export_fault_cert_verdict(&suite_root, None, &options).expect("failed running verdict");
        assert_eq!(failed_running_verdict.status, CertVerdictStatus::Fail);
    }

    #[test]
    fn fault_cert_verdict_single_run_no_signal_enforces_identity_and_projection() {
        let dir = tempfile::tempdir().expect("tempdir");
        write_success_artifacts_for_test(dir.path(), "io-eio");
        let case_name = "fault_io_eio_preserves_committed_objects";
        let case_dir = dir.path().join(case_name);
        let run_spec: FaultRunSpec = serde_json::from_str(
            &fs::read_to_string(case_dir.join("run-spec.json")).expect("run-spec"),
        )
        .expect("parse run-spec");
        let run_id = run_spec.metadata.run_id.clone();

        // Turn the run into an authenticated failed run at stage `fault-apply` (before workload).
        let events = [
            RunEvent {
                at_ms: 1,
                run_id: run_id.clone(),
                scenario: "io-eio".to_string(),
                stage: "run".to_string(),
                status: RunEventStatus::Started,
                message: "started".to_string(),
                details: None,
            },
            RunEvent {
                at_ms: 5,
                run_id: run_id.clone(),
                scenario: "io-eio".to_string(),
                stage: "fault-apply".to_string(),
                status: RunEventStatus::Failed,
                message: "no signal".to_string(),
                details: None,
            },
            RunEvent {
                at_ms: 6,
                run_id: run_id.clone(),
                scenario: "io-eio".to_string(),
                stage: "run".to_string(),
                status: RunEventStatus::Failed,
                message: "failed".to_string(),
                details: None,
            },
        ];
        fs::write(
            case_dir.join("run-events.jsonl"),
            events
                .iter()
                .map(|event| serde_json::to_string(event).expect("event"))
                .collect::<Vec<_>>()
                .join("\n"),
        )
        .expect("write failed events");
        for file in [
            "checker-report.json",
            "checker-pre-recommit-report.json",
            "recommit-report.json",
            "recovery-stability-report.json",
            "recovery-health-report.json",
            "post-recovery-write-report.json",
            "post-recovery-write-history.jsonl",
            "workload-summary.json",
            "fault-evidence.json",
        ] {
            let _ = fs::remove_file(case_dir.join(file));
        }

        let options = CertVerdictOptions::for_fault();

        // 1. Valid matching single-run `no_signal` -> INCONCLUSIVE.
        let valid_no_signal =
            FailureSummary::new("io-eio", "fault-apply", "no_signal", "fault did not inject")
                .expect("no_signal")
                .with_run_id(&run_id)
                .with_case_name(case_name);
        fs::write(
            case_dir.join("failure-summary.json"),
            serde_json::to_string_pretty(&valid_no_signal).expect("json"),
        )
        .expect("write valid no_signal");
        let valid = export_fault_cert_verdict(dir.path(), None, &options).expect("valid no_signal");
        assert_eq!(
            valid.status,
            CertVerdictStatus::Inconclusive,
            "{:?}",
            valid.failures
        );

        // 2. Missing `run_id` on single-run `no_signal` -> FAIL (fail-closed, aligned with suite).
        let missing_run_id =
            FailureSummary::new("io-eio", "fault-apply", "no_signal", "fault did not inject")
                .expect("no_signal")
                .with_case_name(case_name);
        fs::write(
            case_dir.join("failure-summary.json"),
            serde_json::to_string_pretty(&missing_run_id).expect("json"),
        )
        .expect("write missing run_id");
        let missing_verdict =
            export_fault_cert_verdict(dir.path(), None, &options).expect("missing run_id");
        assert_eq!(missing_verdict.status, CertVerdictStatus::Fail);

        // 3. Mismatched `case_name` on single-run `no_signal` -> FAIL.
        let mut wrong_case = valid_no_signal.clone();
        wrong_case.case_name = Some("wrong_case_name".to_string());
        fs::write(
            case_dir.join("failure-summary.json"),
            serde_json::to_string_pretty(&wrong_case).expect("json"),
        )
        .expect("write wrong case_name");
        let wrong_case_verdict =
            export_fault_cert_verdict(dir.path(), None, &options).expect("wrong case_name");
        assert_eq!(wrong_case_verdict.status, CertVerdictStatus::Fail);

        // 4. Invalid classification projection (`s3_model_classification` set on `no_signal`) -> FAIL.
        let mut bad_projection = serde_json::to_value(&valid_no_signal).expect("json value");
        bad_projection["s3_model_classification"] = serde_json::json!("no_signal");
        fs::write(
            case_dir.join("failure-summary.json"),
            serde_json::to_string_pretty(&bad_projection).expect("bad projection json"),
        )
        .expect("write bad projection");
        let bad_proj_verdict =
            export_fault_cert_verdict(dir.path(), None, &options).expect("bad projection");
        assert_eq!(bad_proj_verdict.status, CertVerdictStatus::Fail);
    }

    #[test]
    fn fault_cert_verdict_single_run_validates_lazyfs_powerloss_artifacts() {
        let dir = tempfile::tempdir().expect("tempdir");
        write_lazyfs_success_artifacts_for_test(dir.path());
        let options = CertVerdictOptions::for_fault();

        let pass =
            export_fault_cert_verdict(dir.path(), None, &options).expect("lazyfs cert verdict");
        assert_eq!(pass.status, CertVerdictStatus::Pass, "{:?}", pass.failures);
        assert_eq!(pass.summary.passed, 1);
        assert_eq!(pass.summary.failed, 0);
        assert!(
            pass.evidence_refs
                .iter()
                .any(|entry| entry.ends_with("lazyfs-plan.json")),
            "{:?}",
            pass.evidence_refs
        );
        assert!(
            pass.evidence_refs
                .iter()
                .any(|entry| entry.ends_with("lazyfs-active.json")),
            "{:?}",
            pass.evidence_refs
        );
        assert!(
            pass.evidence_refs
                .iter()
                .any(|entry| entry.ends_with("lazyfs-post-cleanup.json")),
            "{:?}",
            pass.evidence_refs
        );

        let catalog = crate::fault::scenarios::scenario_spec(
            crate::fault::scenarios::LAZYFS_POWERLOSS_SCENARIO,
        )
        .expect("lazyfs spec");
        let case_dir = dir.path().join(catalog.case_name);

        // Tampering fault-evidence.json `chaos_status` must fail closed as FAIL.
        let evidence_path = case_dir.join("fault-evidence.json");
        let evidence_backup = fs::read_to_string(&evidence_path).expect("read fault-evidence");
        let mut tampered_evidence: serde_json::Value =
            serde_json::from_str(&evidence_backup).expect("parse fault-evidence");
        tampered_evidence["workload_snapshots"][0]["chaos_status"]["crashTriggered"] =
            serde_json::json!(false);
        fs::write(
            &evidence_path,
            serde_json::to_string_pretty(&tampered_evidence).expect("serialize fault-evidence"),
        )
        .expect("write tampered fault-evidence");
        let tampered_evidence_verdict = export_fault_cert_verdict(dir.path(), None, &options)
            .expect("tampered chaos_status cert verdict");
        assert_eq!(tampered_evidence_verdict.status, CertVerdictStatus::Fail);
        fs::write(&evidence_path, &evidence_backup).expect("restore fault-evidence");

        // Tampering lazyfs-plan.json `mountCommand` must fail closed as FAIL.
        let plan_path = case_dir.join("lazyfs-plan.json");
        let plan_backup = fs::read_to_string(&plan_path).expect("read lazyfs-plan");
        let mut tampered_plan: serde_json::Value =
            serde_json::from_str(&plan_backup).expect("parse lazyfs-plan");
        tampered_plan["mountCommand"] = serde_json::json!(["/bin/true"]);
        fs::write(
            &plan_path,
            serde_json::to_string_pretty(&tampered_plan).expect("serialize lazyfs-plan"),
        )
        .expect("write tampered lazyfs-plan");
        let tampered_plan_verdict = export_fault_cert_verdict(dir.path(), None, &options)
            .expect("tampered plan cert verdict");
        assert_eq!(tampered_plan_verdict.status, CertVerdictStatus::Fail);
        fs::write(&plan_path, &plan_backup).expect("restore lazyfs-plan");

        // Removing lazyfs-post-cleanup.json must fail closed as FAIL.
        fs::remove_file(case_dir.join("lazyfs-post-cleanup.json"))
            .expect("remove cleanup artifact");
        let fail = export_fault_cert_verdict(dir.path(), None, &options)
            .expect("lazyfs tampered cert verdict");
        assert_eq!(fail.status, CertVerdictStatus::Fail);
        assert_eq!(fail.summary.failed, 1);
    }
}
