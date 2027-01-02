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

use crate::fault::{
    events::RunEventStatus,
    fault_lifecycle::AppliedFault,
    history::DurabilityCohort,
    pods::rustfs_pod_identities,
    recovery_health::{
        PodReadinessProbe, RECOVERY_HEALTH_ARTIFACT, RUSTFS_CONTAINER_PORT, RUSTFS_METRICS_PATH,
        RecoveryHealthBaseline, RecoveryHealthObservation, RecoveryHealthReport,
        SubsystemLivenessObservation, readiness_proxy_path,
    },
    reporting::FaultEvidence,
};
use crate::fault::{reporting::PodIdentity, workload::StagedMultipartUpload};
use crate::framework::{kubectl::Kubectl, resources};
use anyhow::{Context, Result, bail};
use std::collections::BTreeMap;
use std::time::{Duration, Instant};
use tokio::time::sleep as async_sleep;

const RECOVERY_HEALTH_POLL_INTERVAL: Duration = Duration::from_secs(2);
const READINESS_DETAIL_LIMIT: usize = 300;
/// Hard bound on one `kubectl get --raw` readiness probe, matching the admin
/// HTTP client's per-request timeout; an API server that accepts the
/// connection but never answers the Pod proxy must not stall the poll loop.
const READINESS_PROBE_TIMEOUT: Duration = Duration::from_secs(15);

use super::access::{ensure_s3_access, wait_for_ready_tenant, wait_for_stable_rustfs_pods};
use super::{
    ActiveFault, FaultRemoval, FaultRun, FaultWorkload, PreparedWorkload, ProvenTarget, now_ms,
};
use crate::fault::workload::execution::{cleanup_staged_multipart_uploads, crash_window_evidence};

impl FaultRun<'_> {
    pub(super) fn prepare_crash_boundary(
        &self,
        fault: &mut AppliedFault,
        fault_active_at_ms: u64,
    ) -> Result<()> {
        let collector = self.collector;
        let scenario = self.scenario;
        let run_id = &self.context.run_id;
        let events = &self.context.events;
        let history = &self.context.history;
        let cluster = &self.config.cluster;
        if fault.requires_recovery_boundary() {
            events.record(
                "crash-recovery-boundary",
                RunEventStatus::Started,
                "proving an acknowledged mutation and forcing the backend-owned crash boundary",
                None,
            )?;
            let crash_boundary_started_at_ms = now_ms();
            let crash_window_evidence = match crash_window_evidence(
                &history.records(),
                &scenario.name,
                run_id,
                fault_active_at_ms,
                crash_boundary_started_at_ms,
            ) {
                Ok(evidence) => evidence,
                Err(error) => {
                    self.record_failure(
                        "crash-recovery-boundary",
                        "no_signal",
                        &error,
                        None,
                        None,
                    )?;
                    return Err(error);
                }
            };
            collector.write_text(
                scenario.case_name,
                "crash-window-evidence.json",
                &serde_json::to_string_pretty(&crash_window_evidence)?,
            )?;
            if let Err(error) =
                fault.prepare_recovery_boundary(cluster.timeout, crash_boundary_started_at_ms)
            {
                self.record_failure(
                    "crash-recovery-boundary",
                    "environment_or_fault_backend",
                    &error,
                    Some(serde_json::json!({
                        "trigger_operation_id": crash_window_evidence.trigger_operation_id,
                    })),
                    Some((fault, "crash-boundary-failed")),
                )?;
                return Err(error);
            }
            events.record(
                "crash-recovery-boundary",
                RunEventStatus::Succeeded,
                "target Pod was force-deleted and the filesystem was unmounted while drop_writes remained active",
                Some(serde_json::json!({
                    "trigger_operation_id": crash_window_evidence.trigger_operation_id,
                    "ack_to_crash_boundary_ms": crash_window_evidence.ack_to_crash_boundary_ms,
                })),
            )?;
        }
        Ok(())
    }
    pub(super) fn remove_fault(&self, fault: &mut AppliedFault) -> Result<FaultRemoval> {
        let config = self.config;
        let collector = self.collector;
        let scenario = self.scenario;
        let run_id = &self.context.run_id;
        let events = &self.context.events;
        let history = &self.context.history;
        let cluster = &self.config.cluster;
        events.record(
            "fault-delete",
            RunEventStatus::Started,
            "removing applied faults",
            None,
        )?;
        let fault_delete_started_at_ms = history.mark_fault_ended_now();
        // Host-storage cleanup observations are emitted by delete.
        let recovery_started_at_ms = now_ms();
        let fault_delete_started_at = Instant::now();
        if let Err(error) = fault.delete(cluster.timeout) {
            let finalizer_recovery = match fault.recover_delete_timeout(
                &crate::fault::fault_lifecycle::FaultDeleteTimeoutRecoveryRequest {
                    config,
                    collector,
                    case_name: scenario.case_name,
                    run_id,
                    original_error: &error,
                    delete_started_at: fault_delete_started_at,
                },
            ) {
                Ok(recovery) => recovery,
                Err(recovery_error) => {
                    let _ = collector.write_text(
                        scenario.case_name,
                        "iochaos-finalizer-recovery-error.txt",
                        &format!(
                            "failed to evaluate or apply IOChaos finalizer recovery:\n{recovery_error}"
                        ),
                    );
                    None
                }
            };
            if let Some(recovery) = finalizer_recovery {
                events.record(
                    "fault-delete",
                    RunEventStatus::Succeeded,
                    "patched stuck IOChaos finalizer after recovery evidence",
                    Some(serde_json::json!({
                        "warning_artifact": recovery.warning_artifact,
                        "iochaos": recovery.resource_name,
                        "target_nodes": recovery.target_nodes,
                    })),
                )?;
            } else {
                self.record_failure(
                    "fault-delete",
                    crate::fault::fault_lifecycle::removal_failure_classification(&error),
                    &error,
                    None,
                    Some((fault, "delete-failed")),
                )?;
                return Err(error);
            }
        } else {
            events.record(
                "fault-delete",
                RunEventStatus::Succeeded,
                "applied faults were removed",
                None,
            )?;
        }
        Ok(FaultRemoval {
            fault_delete_started_at_ms,
            recovery_started_at_ms,
        })
    }
    /// Re-read the fault's own evidence once the recovery gate has passed;
    /// a failure keeps the backend's classification.
    pub(super) fn recheck_fault_after_recovery(&self, fault: &mut AppliedFault) -> Result<()> {
        if let Err(error) = fault.verify_after_recovery() {
            self.record_failure(
                "fault-recovery-recheck",
                crate::fault::fault_lifecycle::removal_failure_classification(&error),
                &error,
                None,
                Some((&*fault, "fault-recovery-recheck-failed")),
            )?;
            return Err(error);
        }
        Ok(())
    }

    pub(super) async fn recover_access(
        &self,
        prepared: &mut PreparedWorkload,
        target: &ProvenTarget,
        staged_multipart_uploads: &mut BTreeMap<usize, StagedMultipartUpload>,
    ) -> Result<(Vec<PodIdentity>, u64)> {
        let config = self.config;
        let events = &self.context.events;
        let history = &self.context.history;
        let cluster = &self.config.cluster;
        let cleanup_concurrency = self.context.workload_plan.concurrency;
        let PreparedWorkload {
            s3,
            endpoint,
            port_forward,
            prefilled: _,
        } = prepared;
        events.record(
            "tenant-recovery",
            RunEventStatus::Started,
            "waiting for Tenant readiness after fault removal",
            None,
        )?;
        history.set_durability_cohort(DurabilityCohort::PostRecovery);
        if let Err(error) = self.deadline.run(wait_for_ready_tenant(cluster)).await {
            self.record_failure(
                "tenant-recovery",
                "product_or_environment",
                &error,
                None,
                None,
            )?;
            return Err(error);
        }
        events.record(
            "tenant-recovery",
            RunEventStatus::Succeeded,
            "Tenant is Ready after fault removal",
            None,
        )?;
        events.record(
            "pod-stability-after-recovery",
            RunEventStatus::Started,
            "waiting for RustFS pods to remain stable after recovery",
            Some(serde_json::json!({
                "expected_pod_count": config.expected_rustfs_pod_count,
                "stable_window_seconds": config.rustfs_pod_stable_window.as_secs(),
            })),
        )?;
        if let Err(error) = self
            .deadline
            .run(wait_for_stable_rustfs_pods(
                cluster,
                config.expected_rustfs_pod_count,
                config.rustfs_pod_stable_window,
            ))
            .await
        {
            self.record_failure(
                "pod-stability-after-recovery",
                "product_or_environment",
                &error,
                None,
                None,
            )?;
            return Err(error);
        }
        events.record(
            "pod-stability-after-recovery",
            RunEventStatus::Succeeded,
            "RustFS pods were stable after recovery",
            None,
        )?;
        let pods_after = rustfs_pod_identities(cluster)?;
        events.record(
            "s3-access-after-recovery",
            RunEventStatus::Started,
            "checking S3 access after recovery",
            Some(serde_json::json!({ "endpoint": endpoint })),
        )?;
        if let Err(error) = self
            .deadline
            .run(ensure_s3_access(port_forward, cluster, endpoint))
            .await
        {
            self.record_failure(
                "s3-access-after-recovery",
                "product_or_environment",
                &error,
                Some(serde_json::json!({ "endpoint": endpoint })),
                None,
            )?;
            return Err(error);
        }
        events.record(
            "s3-access-after-recovery",
            RunEventStatus::Succeeded,
            "S3 endpoint is reachable after recovery",
            Some(serde_json::json!({ "endpoint": endpoint })),
        )?;
        self.require_recovery_health(endpoint, &target.health_baseline, &pods_after)
            .await?;
        cleanup_staged_multipart_uploads(
            s3,
            history,
            std::mem::take(staged_multipart_uploads),
            cleanup_concurrency,
        )
        .await
        .context("cleaning staged uploads before recovery verification")?;
        let recovery_ended_at_ms = now_ms();
        Ok((pods_after, recovery_ended_at_ms))
    }
    pub(super) fn write_recovery_evidence(
        &self,
        target: &ProvenTarget,
        active: &ActiveFault,
        workload: &FaultWorkload,
        removal: &FaultRemoval,
        recovered: &(Vec<PodIdentity>, u64),
    ) -> Result<FaultEvidence> {
        let collector = self.collector;
        let scenario = self.scenario;
        let plan = self.plan;
        let run_id = &self.context.run_id;
        let workload_plan = &self.context.workload_plan;
        let ProvenTarget {
            pods_before,
            target_proof: _,
            topology_observed_at_ms: _,
            host_storage_proof: _,
            execution_injection: _,
            health_baseline: _,
            quorum_probe_fixtures: _,
        } = target;
        let ActiveFault {
            fault,
            fault_prepare_started_at_ms,
            fault_apply_started_at_ms,
            fault_active_at_ms,
            active_snapshots,
            pods_at_fault_activation,
            active_partition_targets: _,
            active_fixed_volume_targets,
            active_fixed_volume_containers,
            quorum_activation,
            deferred_failure: _,
        } = active;
        let FaultWorkload {
            workload,
            workload_started_at_ms,
            workload_ended_at_ms,
            require_client_disruption,
            workload_snapshots,
            pods_at_workload_snapshot,
            workload_fixed_volume_targets,
            workload_fixed_volume_containers,
            quorum_health_before_workload,
            quorum_health_after_workload,
            ran_under_fault,
        } = workload;
        let FaultRemoval {
            fault_delete_started_at_ms,
            recovery_started_at_ms,
        } = removal;
        let (pods_after, recovery_ended_at_ms) = recovered;
        let evidence = FaultEvidence {
            scenario: scenario.name.clone(),
            run_id: run_id.clone(),
            backend: plan.backend_summary(),
            target: plan.target_summary(),
            injected: quorum_activation
                .as_ref()
                .is_none_or(|guard| guard.evidence().qualified),
            active_during_workload: *ran_under_fault,
            recovered: true,
            require_client_disruption: *require_client_disruption,
            client_disruptions: workload.summary.disrupted(),
            workload_plan: workload_plan.clone(),
            pods_before: pods_before.clone(),
            pods_at_fault_activation: pods_at_fault_activation.clone(),
            pods_at_workload_snapshot: pods_at_workload_snapshot.clone(),
            fixed_volume_targets_at_fault_activation: active_fixed_volume_targets
                .iter()
                .cloned()
                .collect(),
            fixed_volume_targets_at_workload_snapshot: workload_fixed_volume_targets
                .iter()
                .cloned()
                .collect(),
            fixed_volume_containers_at_fault_activation: active_fixed_volume_containers.clone(),
            fixed_volume_containers_at_workload_snapshot: workload_fixed_volume_containers.clone(),
            pods_after: pods_after.clone(),
            active_snapshots: active_snapshots.clone(),
            workload_snapshots: workload_snapshots.clone(),
            dm_recovery_snapshot: fault.recovery_dm_snapshot(),
            fault_prepare_started_at_ms: *fault_prepare_started_at_ms,
            fault_apply_started_at_ms: Some(*fault_apply_started_at_ms),
            fault_active_at_ms: Some(*fault_active_at_ms),
            workload_started_at_ms: Some(*workload_started_at_ms),
            workload_ended_at_ms: Some(*workload_ended_at_ms),
            fault_delete_started_at_ms: Some(*fault_delete_started_at_ms),
            recovery_started_at_ms: Some(*recovery_started_at_ms),
            recovery_ended_at_ms: Some(*recovery_ended_at_ms),
            quorum_health_before_workload: quorum_health_before_workload.clone(),
            quorum_health_after_workload: quorum_health_after_workload.clone(),
        };
        collector.write_text(
            scenario.case_name,
            "fault-evidence.json",
            &serde_json::to_string_pretty(&evidence)?,
        )?;
        // Artifact validation requires this event to precede the
        // post-recovery write probe's start, proving the lifecycle evidence
        // was on disk before the write gate could fail the run.
        self.context.events.record(
            "recovery-evidence",
            RunEventStatus::Succeeded,
            "fault-evidence.json persisted with the completed fault lifecycle",
            Some(serde_json::json!({
                "recovery_ended_at_ms": recovery_ended_at_ms,
            })),
        )?;
        Ok(evidence)
    }
}

impl FaultRun<'_> {
    /// Poll RustFS until it reports the pre-fault drive set fully `ok` and
    /// every Pod answers readiness, or the recovery timeout expires. The
    /// report is written on every outcome so a degraded cluster leaves the
    /// exact drive states behind as evidence.
    async fn require_recovery_health(
        &self,
        endpoint: &str,
        baseline: &RecoveryHealthBaseline,
        pods: &[PodIdentity],
    ) -> Result<()> {
        let collector = self.collector;
        let scenario = self.scenario;
        let events = &self.context.events;
        let cluster = &self.config.cluster;
        events.record(
            "recovery-health",
            RunEventStatus::Started,
            "waiting for RustFS to report every baseline drive ok and every Pod ready",
            Some(serde_json::json!({
                "expected_drives": baseline.drive_uuids.len(),
                "pods": pods.len(),
                "timeout_seconds": cluster.timeout.as_secs(),
            })),
        )?;
        let report = match self
            .deadline
            .run(observe_recovery_health(
                cluster,
                endpoint,
                baseline,
                pods,
                &self.scenario.name,
                &self.context.run_id,
                &|report| {
                    collector
                        .write_text(
                            scenario.case_name,
                            RECOVERY_HEALTH_ARTIFACT,
                            &serde_json::to_string_pretty(report)?,
                        )
                        .map(|_| ())
                },
            ))
            .await
        {
            Ok(report) => report,
            Err(error) => {
                // The harness could not observe RustFS at all (for example the
                // kube context lacks `pods/proxy`); that is not product evidence.
                self.record_failure("recovery-health", "test_or_environment", &error, None, None)?;
                return Err(error);
            }
        };
        collector.write_text(
            scenario.case_name,
            RECOVERY_HEALTH_ARTIFACT,
            &serde_json::to_string_pretty(&report)?,
        )?;
        if let Err(error) = report.require_success() {
            self.record_failure(
                "recovery-health",
                "recovery_health_degraded",
                &error,
                Some(serde_json::json!({
                    "attempts": report.attempts,
                    "violations": report.violations,
                    "unready_pods": report
                        .readiness
                        .iter()
                        .filter(|probe| !probe.ready)
                        .map(|probe| probe.pod_name.clone())
                        .collect::<Vec<_>>(),
                })),
                None,
            )?;
            return Err(error);
        }
        events.record(
            "recovery-health",
            RunEventStatus::Succeeded,
            "RustFS reports the full baseline drive set ok and every Pod ready",
            Some(serde_json::json!({
                "attempts": report.attempts,
                "first_healthy_at_ms": report.first_healthy_at_ms,
            })),
        )?;
        Ok(())
    }
}

pub(crate) async fn observe_recovery_health(
    cluster: &crate::framework::config::ClusterTestConfig,
    endpoint: &str,
    baseline: &RecoveryHealthBaseline,
    pods: &[PodIdentity],
    scenario: &str,
    run_id: &str,
    persist: &(dyn Fn(&RecoveryHealthReport) -> Result<()> + Sync),
) -> Result<RecoveryHealthReport> {
    let (admin_endpoint, _admin_forward) =
        crate::fault::runner::access::management_access(cluster, endpoint).await?;
    let (access_key, secret_key) = resources::test_credentials();
    let started_at_ms = now_ms();
    let deadline = Instant::now() + cluster.timeout;
    let poll_interval = RECOVERY_HEALTH_POLL_INTERVAL
        .min(cluster.timeout / 4)
        .max(Duration::from_millis(20));
    let mut report = RecoveryHealthReport {
        scenario: scenario.to_string(),
        run_id: run_id.to_string(),
        baseline: baseline.clone(),
        started_at_ms,
        completed_at_ms: started_at_ms,
        timeout_seconds: cluster.timeout.as_secs(),
        attempts: 0,
        first_healthy_at_ms: None,
        observation: None,
        subsystem_liveness: None,
        readiness: Vec::new(),
        violations: Vec::new(),
        passed: false,
    };
    loop {
        report.attempts += 1;
        let attempt_started_at_ms = now_ms();
        let mut violations = match crate::rustfs::read_erasure_layout(
            &admin_endpoint,
            "us-east-1",
            access_key,
            secret_key,
        )
        .await
        {
            Ok(layout) => {
                let observation = RecoveryHealthObservation::from_layout(
                    &layout,
                    attempt_started_at_ms,
                    now_ms(),
                );
                let violations = observation.violations(baseline);
                report.observation = Some(observation);
                violations
            }
            Err(error) => {
                report.observation = None;
                vec![format!("RustFS admin info unavailable: {error:#}")]
            }
        };
        let mut readiness = Vec::with_capacity(pods.len());
        for pod in pods {
            // Each probe is also capped by the remaining recovery budget so N
            // Pods cannot push one attempt past the loop's own deadline.
            let bound = probe_budget(deadline);
            readiness.push(probe_pod_readiness(cluster, &pod.name, bound).await);
        }
        report.readiness = readiness;
        if let Some(denied) = report
            .readiness
            .iter()
            .find(|probe| probe.detail.as_deref().is_some_and(readiness_probe_denied))
        {
            bail!(
                "readiness probe for Pod {} was refused by the API server rather than answered by RustFS; grant `get` on `pods/proxy` to the fault-test context: {}",
                denied.pod_name,
                denied.detail.as_deref().unwrap_or_default()
            );
        }
        violations.extend(
            report
                .readiness
                .iter()
                .filter(|probe| !probe.ready)
                .map(|probe| {
                    format!(
                        "Pod {} readiness {} failed: {}",
                        probe.pod_name,
                        probe.proxy_path,
                        probe.detail.as_deref().unwrap_or("no detail")
                    )
                }),
        );
        if pods.is_empty() {
            violations.push("no RustFS Pods to probe for readiness".to_string());
        }
        let subsystem_liveness = collect_subsystem_liveness(
            cluster,
            &admin_endpoint,
            (access_key, secret_key),
            baseline,
            pods,
            deadline,
        )
        .await;
        violations.extend(subsystem_liveness.violations());
        report.subsystem_liveness = Some(subsystem_liveness);
        violations.sort();
        report.violations = violations;
        report.completed_at_ms = now_ms();
        if report.violations.is_empty() {
            report.first_healthy_at_ms = Some(report.completed_at_ms);
            report.passed = true;
        }
        // Persist every attempt so a run cut off by the outer deadline still
        // leaves the last observed drive and subsystem states as evidence.
        persist(&report)?;
        if report.passed {
            return Ok(report);
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Ok(report);
        }
        async_sleep(poll_interval.min(remaining)).await;
    }
}

fn probe_budget(deadline: Instant) -> Duration {
    READINESS_PROBE_TIMEOUT.min(
        deadline
            .saturating_duration_since(Instant::now())
            .max(Duration::from_millis(250)),
    )
}

async fn collect_subsystem_liveness(
    cluster: &crate::framework::config::ClusterTestConfig,
    admin_endpoint: &str,
    credentials: (&str, &str),
    baseline: &RecoveryHealthBaseline,
    pods: &[PodIdentity],
    deadline: Instant,
) -> SubsystemLivenessObservation {
    let (access_key, secret_key) = credentials;
    let pod_names = pods.iter().map(|pod| pod.name.clone()).collect::<Vec<_>>();
    match crate::rustfs::read_admin_subsystem_liveness(
        admin_endpoint,
        "us-east-1",
        access_key,
        secret_key,
        &baseline.server_endpoints,
        &pod_names,
        probe_budget(deadline),
    )
    .await
    {
        crate::rustfs::AdminSubsystemLiveness::Observed(observation) => observation,
        crate::rustfs::AdminSubsystemLiveness::MrfNotExposedOnAdmin {
            scanner_recovery_state,
            kms_degraded,
            cutover_write_fence_active,
        } => {
            if pods.is_empty() {
                return SubsystemLivenessObservation {
                    mrf_checkpoint_readable: None,
                    mrf_observation_error: Some(
                        "no RustFS Pods or Admin V5 MRF endpoint available".to_string(),
                    ),
                    scanner_recovery_state,
                    kms_degraded,
                    cutover_write_fence_active,
                    ..SubsystemLivenessObservation::default()
                };
            }
            let mut scrapes = Vec::with_capacity(pods.len());
            for pod in pods {
                let proxy_path = format!(
                    "/api/v1/namespaces/{}/pods/{}:{RUSTFS_CONTAINER_PORT}/proxy{RUSTFS_METRICS_PATH}",
                    cluster.test_namespace, pod.name
                );
                let result = match Kubectl::new(cluster)
                    .command(["get", "--raw", proxy_path.as_str()])
                    .run_bounded(probe_budget(deadline))
                    .await
                {
                    Ok(output) if output.code == Some(0) => Ok(output.stdout),
                    Ok(output) => Err(truncate_detail(&format!(
                        "exit={:?} {}",
                        output.code,
                        output.stderr.trim()
                    ))),
                    Err(error) => Err(truncate_detail(&error.to_string())),
                };
                scrapes.push((pod.name.clone(), result));
            }
            let mut observation =
                SubsystemLivenessObservation::from_single_node_mrf_prometheus_scrapes(
                    &scrapes, &pod_names,
                );
            observation.scanner_recovery_state = scanner_recovery_state;
            observation.kms_degraded = kms_degraded;
            observation.cutover_write_fence_active = cutover_write_fence_active;
            observation
        }
    }
}

/// `kubectl get --raw` through the API server Pod proxy returns success only
/// for a 2xx readiness reply, so the exit status is the probe verdict. The
/// subprocess is bounded and killed on expiry so the enclosing recovery and
/// suite deadlines stay able to cancel the poll.
async fn probe_pod_readiness(
    cluster: &crate::framework::config::ClusterTestConfig,
    pod_name: &str,
    bound: Duration,
) -> PodReadinessProbe {
    let proxy_path = readiness_proxy_path(&cluster.test_namespace, pod_name);
    let observed_at_ms = now_ms();
    let (ready, detail) = match Kubectl::new(cluster)
        .command(["get", "--raw", proxy_path.as_str()])
        .run_bounded(bound)
        .await
    {
        Ok(output) if output.code == Some(0) => (true, None),
        Ok(output) => (
            false,
            Some(truncate_detail(&format!(
                "exit={:?} {}",
                output.code,
                output.stderr.trim()
            ))),
        ),
        Err(error) => (false, Some(truncate_detail(&error.to_string()))),
    };
    PodReadinessProbe {
        pod_name: pod_name.to_string(),
        proxy_path,
        ready,
        observed_at_ms,
        detail,
    }
}

/// An authorization refusal comes from the API server, not from RustFS, so it
/// must not be recorded as a degraded product.
fn readiness_probe_denied(detail: &str) -> bool {
    let lowered = detail.to_ascii_lowercase();
    lowered.contains("forbidden")
        || lowered.contains("unauthorized")
        || lowered.contains("unable to connect to the server")
        || lowered.contains("context was not found")
        || lowered.contains("failed to start command")
}

fn truncate_detail(detail: &str) -> String {
    let detail = detail.trim();
    if detail.chars().count() <= READINESS_DETAIL_LIMIT {
        return detail.to_string();
    }
    let truncated = detail
        .chars()
        .take(READINESS_DETAIL_LIMIT)
        .collect::<String>();
    format!("{truncated}...")
}

#[cfg(test)]
mod tests {
    use super::{readiness_probe_denied, truncate_detail};

    #[test]
    fn api_server_refusals_are_environment_not_product() {
        assert!(readiness_probe_denied(
            "exit=Some(1) Error from server (Forbidden): pods \"rustfs-0\" is forbidden"
        ));
        assert!(readiness_probe_denied(
            "error: You must be logged in to the server (Unauthorized)"
        ));
        assert!(!readiness_probe_denied(
            "exit=Some(1) Error from server (ServiceUnavailable): the server is currently unable to handle the request"
        ));
        assert!(readiness_probe_denied(
            "exit=Some(1) Unable to connect to the server: dial tcp 10.0.0.1:6443: i/o timeout"
        ));
        assert!(!readiness_probe_denied(
            "exit=Some(1) error: connection refused"
        ));
        // A probe cut off by its own bound is a Pod that did not answer, not
        // an API server refusal: it stays a readiness violation to re-poll.
        assert!(!readiness_probe_denied(
            "command timed out after 15s: kubectl --context c get --raw /api/v1/namespaces/ns/pods/p:9000/proxy/health/ready"
        ));
    }

    #[test]
    fn readiness_detail_is_bounded() {
        let long = "x".repeat(1000);
        let detail = truncate_detail(&long);
        assert!(detail.ends_with("..."));
        assert!(detail.chars().count() <= 303);
        assert_eq!(truncate_detail("  short  "), "short");
    }

    #[test]
    fn four_pod_recovery_poll_enforces_mrf_liveness_transitions_and_deadlines() {
        use crate::fault::recovery_health::RecoveryHealthBaseline;
        use crate::fault::reporting::PodIdentity;
        use crate::framework::{command::CommandSpec, config::E2eConfig};
        use axum::{
            Router,
            extract::State,
            http::StatusCode,
            response::{IntoResponse, Response},
            routing::get,
        };
        use std::os::unix::fs::PermissionsExt;
        use std::sync::{Arc, Mutex};
        use std::time::Duration;

        const CHILD_ENV: &str = "S3CHAOS_RECOVERY_POLL_TEST_CHILD";

        #[derive(Clone)]
        enum MockMrfMode {
            PrometheusTransitionZeroToOne,
            PrometheusPersistentZero,
            PrometheusMissingRequiredSample,
            AdminV5TransitionFalseToTrue,
        }

        struct MockState {
            mode: MockMrfMode,
            mrf_calls: usize,
        }

        fn cluster_info_json() -> String {
            serde_json::json!({
                "info": {
                    "deploymentID": "deployment-4pod",
                    "backend": {
                        "standardSCParity": 2,
                        "totalSets": [1],
                        "totalDrivesPerSet": [4],
                        "onlineDisks": 4,
                        "offlineDisks": 0,
                        "unknownDisks": 0
                    },
                    "servers": (0..4).map(|i| serde_json::json!({
                        "endpoint": format!("http://rustfs-{i}.rustfs:9000"),
                        "drives": [{
                            "uuid": format!("drive-{i}"),
                            "path": "/data/rustfs0",
                            "state": "ok",
                            "pool_index": 0,
                            "set_index": 0
                        }]
                    })).collect::<Vec<_>>()
                }
            })
            .to_string()
        }

        async fn cluster_handler() -> Response {
            (
                StatusCode::OK,
                [("content-type", "application/json")],
                cluster_info_json(),
            )
                .into_response()
        }

        async fn v5_mrf_handler(State(state): State<Arc<Mutex<MockState>>>) -> Response {
            let mut guard = state.lock().expect("mock state lock");
            match guard.mode {
                MockMrfMode::AdminV5TransitionFalseToTrue => {
                    guard.mrf_calls += 1;
                    let recovered = guard.mrf_calls >= 2;
                    let nodes = (0..4)
                        .map(|i| {
                            let readable = recovered || i != 1;
                            serde_json::json!({
                                "nodeId": format!("{:064x}", i + 1),
                                "host": format!("rustfs-{i}.rustfs:9000"),
                                "state": if readable { "ok" } else { "error" },
                                "reply": {
                                    "result": "summary",
                                    "summary": {
                                        "checkpointReadable": readable
                                    }
                                }
                            })
                        })
                        .collect::<Vec<_>>();
                    (
                        StatusCode::OK,
                        [("content-type", "application/json")],
                        serde_json::json!({
                            "expectedNodes": 4,
                            "pageComplete": true,
                            "nodes": nodes
                        })
                        .to_string(),
                    )
                        .into_response()
                }
                _ => StatusCode::NOT_FOUND.into_response(),
            }
        }

        async fn v5_scanner_handler() -> Response {
            (
                StatusCode::OK,
                [("content-type", "application/json")],
                r#"{"name":"scanner","state":"IDLE","etag":"\"1111\""}"#,
            )
                .into_response()
        }

        async fn v5_pool_maintenance_handler() -> Response {
            (
                StatusCode::OK,
                [("content-type", "application/json")],
                r#"{"name":"poolMaintenance","active":false,"pools":[],"pendingCommit":false,"etag":"\"2222\""}"#,
            )
                .into_response()
        }

        async fn v5_kms_handler() -> Response {
            (
                StatusCode::OK,
                [("content-type", "application/json")],
                r#"{"name":"kms","state":"NOT_CONFIGURED","provider":"unknown","etag":"\"3333\""}"#,
            )
                .into_response()
        }

        async fn metrics_handler(State(state): State<Arc<Mutex<MockState>>>) -> Response {
            let mut guard = state.lock().expect("mock state lock");
            guard.mrf_calls += 1;
            let call = guard.mrf_calls;
            let body = match guard.mode {
                MockMrfMode::PrometheusTransitionZeroToOne => {
                    let v2 = if call >= 2 { 1 } else { 0 };
                    format!(
                        "# TYPE rustfs_heal_mrf_checkpoint_readable gauge\n\
                         rustfs_heal_mrf_checkpoint_readable{{node=\"rustfs-0\"}} 1\n\
                         rustfs_heal_mrf_checkpoint_readable{{node=\"rustfs-1\"}} 1\n\
                         rustfs_heal_mrf_checkpoint_readable{{node=\"rustfs-2\"}} {v2}\n\
                         rustfs_heal_mrf_checkpoint_readable{{node=\"rustfs-3\"}} 1\n"
                    )
                }
                MockMrfMode::PrometheusPersistentZero => {
                    "# TYPE rustfs_heal_mrf_checkpoint_readable gauge\n\
                     rustfs_heal_mrf_checkpoint_readable{node=\"rustfs-0\"} 1\n\
                     rustfs_heal_mrf_checkpoint_readable{node=\"rustfs-1\"} 1\n\
                     rustfs_heal_mrf_checkpoint_readable{node=\"rustfs-2\"} 1\n\
                     rustfs_heal_mrf_checkpoint_readable{node=\"rustfs-3\"} 0\n"
                        .to_string()
                }
                MockMrfMode::PrometheusMissingRequiredSample => {
                    if call == 1 {
                        "# TYPE rustfs_heal_mrf_checkpoint_readable gauge\n\
                         rustfs_heal_mrf_checkpoint_readable{node=\"rustfs-0\"} 1\n\
                         rustfs_heal_mrf_checkpoint_readable{node=\"rustfs-2\"} 1\n\
                         rustfs_heal_mrf_checkpoint_readable{node=\"rustfs-3\"} 1\n"
                            .to_string()
                    } else {
                        "# unrelated metrics only\nrustfs_up 1\n".to_string()
                    }
                }
                MockMrfMode::AdminV5TransitionFalseToTrue => String::new(),
            };
            (StatusCode::OK, [("content-type", "text/plain")], body).into_response()
        }

        if std::env::var_os(CHILD_ENV).is_none() {
            let temporary = tempfile::tempdir().expect("tempdir");
            let kubectl = temporary.path().join("kubectl");
            std::fs::write(
                &kubectl,
                r#"#!/usr/bin/env python3
import os, selectors, socket, sys

args = sys.argv[1:]
if "get" in args and "--raw" in args:
    raw_idx = args.index("--raw") + 1
    path = args[raw_idx] if raw_idx < len(args) else ""
    if path.endswith("/proxy/health/ready"):
        sys.stdout.write("ok\n")
        sys.exit(0)
    sys.stderr.write(f"unexpected raw path: {path}\n")
    sys.exit(1)

if "port-forward" in args:
    mapping = args[-1]
    local_port = int(mapping.split(":", 1)[0])
    with open(os.environ["S3CHAOS_RECOVERY_POLL_TEST_CHILD"], "r", encoding="utf-8") as fh:
        target_port = int(fh.read().strip())
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", local_port))
    listener.listen(32)
    listener.setblocking(False)
    sys.stdout.write(f"Forwarding from 127.0.0.1:{local_port} -> 9001\n")
    sys.stdout.flush()
    sel = selectors.DefaultSelector()
    sel.register(listener, selectors.EVENT_READ, None)
    peers = {}

    def close_pair(sock):
        peer = peers.pop(sock, None)
        try:
            sel.unregister(sock)
        except Exception:
            pass
        try:
            sock.close()
        except Exception:
            pass
        if peer is not None:
            peers.pop(peer, None)
            try:
                sel.unregister(peer)
            except Exception:
                pass
            try:
                peer.close()
            except Exception:
                pass

    while True:
        for key, _ in sel.select(timeout=1.0):
            if key.fileobj is listener:
                client, _ = listener.accept()
                upstream = socket.create_connection(("127.0.0.1", target_port))
                client.setblocking(False)
                upstream.setblocking(False)
                peers[client] = upstream
                peers[upstream] = client
                sel.register(client, selectors.EVENT_READ, upstream)
                sel.register(upstream, selectors.EVENT_READ, client)
            else:
                src = key.fileobj
                dst = peers.get(src)
                try:
                    data = src.recv(65536)
                except BlockingIOError:
                    continue
                except OSError:
                    data = b""
                if not data or dst is None:
                    close_pair(src)
                else:
                    dst.setblocking(True)
                    try:
                        dst.sendall(data)
                        dst.setblocking(False)
                    except OSError:
                        close_pair(src)

sys.stderr.write(f"unexpected kubectl args: {args}\n")
sys.exit(2)
"#,
            )
            .expect("write fake kubectl");
            std::fs::set_permissions(&kubectl, std::fs::Permissions::from_mode(0o755))
                .expect("chmod fake kubectl");
            let port_file = temporary.path().join("mock_admin_port");
            let inherited_path = std::env::var("PATH").unwrap_or_default();
            CommandSpec::new("env")
                .args([
                    format!("PATH={}:{inherited_path}", temporary.path().display()),
                    format!("{CHILD_ENV}={}", port_file.display()),
                    std::env::current_exe()
                        .expect("current test binary")
                        .to_string_lossy()
                        .into_owned(),
                    "--exact".to_string(),
                    "fault::runner::recovery::tests::four_pod_recovery_poll_enforces_mrf_liveness_transitions_and_deadlines".to_string(),
                    "--nocapture".to_string(),
                ])
                .timeout(Duration::from_secs(20))
                .run_checked()
                .expect("isolated 4-pod recovery poll test");
            return;
        }

        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("tokio runtime");

        runtime.block_on(async {
            let state = Arc::new(Mutex::new(MockState {
                mode: MockMrfMode::PrometheusTransitionZeroToOne,
                mrf_calls: 0,
            }));
            let app = Router::new()
                .route("/rustfs/admin/v5/cluster", get(cluster_handler))
                .route("/rustfs/admin/v5/healResponsibilities", get(v5_mrf_handler))
                .route("/rustfs/admin/v5/scanner", get(v5_scanner_handler))
                .route(
                    "/rustfs/admin/v5/poolMaintenance",
                    get(v5_pool_maintenance_handler),
                )
                .route("/rustfs/admin/v5/kms", get(v5_kms_handler))
                .route("/metrics", get(metrics_handler))
                .with_state(state.clone());

            let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind mock admin server");
            let admin_port = listener.local_addr().expect("local addr").port();
            let port_file = std::env::var_os(CHILD_ENV).expect("port file path");
            std::fs::write(&port_file, admin_port.to_string()).expect("write mock admin port");
            let server = tokio::spawn(async move {
                let _ = axum::serve(listener, app).await;
            });

            let baseline = RecoveryHealthBaseline {
                observed_at_ms: 1,
                deployment_id: "deployment-4pod".to_string(),
                standard_parity: 2,
                total_sets: vec![1],
                drives_per_set: vec![4],
                server_endpoints: (0..4)
                    .map(|i| format!("http://rustfs-{i}.rustfs:9000"))
                    .collect(),
                drive_uuids: (0..4).map(|i| format!("drive-{i}")).collect(),
            };
            let pods = (0..4)
                .map(|i| PodIdentity {
                    name: format!("rustfs-{i}"),
                    uid: format!("uid-{i}"),
                })
                .collect::<Vec<_>>();

            // 1. Readiness and layout stay green while MRF Prometheus gauge transitions 0 -> 1:
            //    attempt 1 fails on rustfs-2=0 and retries; attempt 2 succeeds.
            let mut cluster = E2eConfig::defaults();
            cluster.timeout = Duration::from_secs(3);
            let persisted = Mutex::new(Vec::new());
            let report = super::observe_recovery_health(
                &cluster,
                "http://127.0.0.1:19000",
                &baseline,
                &pods,
                "pod-kill",
                "run-transition",
                &|snapshot| {
                    persisted
                        .lock()
                        .expect("persisted lock")
                        .push(snapshot.clone());
                    Ok(())
                },
            )
            .await
            .expect("0->1 recovery poll completes");
            let snapshots = persisted.into_inner().expect("snapshots");
            assert_eq!(report.attempts, 2, "must succeed on second attempt");
            assert!(report.passed);
            report
                .require_success()
                .expect("second attempt with MRF=1 across all 4 Pods passes");
            assert_eq!(snapshots.len(), 2);
            assert!(!snapshots[0].passed);
            assert_eq!(
                snapshots[0]
                    .subsystem_liveness
                    .as_ref()
                    .expect("attempt 1 liveness")
                    .mrf_unreadable_nodes,
                vec!["http://rustfs-2.rustfs:9000".to_string()]
            );

            // 2. Persistent MRF gauge 0 prevents success through the deadline even with 4 ready Pods.
            {
                let mut guard = state.lock().expect("mock state lock");
                guard.mode = MockMrfMode::PrometheusPersistentZero;
                guard.mrf_calls = 0;
            }
            cluster.timeout = Duration::from_millis(260);
            let stuck_report = super::observe_recovery_health(
                &cluster,
                "http://127.0.0.1:19000",
                &baseline,
                &pods,
                "pod-kill",
                "run-persistent-zero",
                &|_| Ok(()),
            )
            .await
            .expect("persistent-zero poll returns degraded report at deadline");
            assert!(
                stuck_report.attempts >= 2,
                "expected multiple attempts before deadline, got {}",
                stuck_report.attempts
            );
            assert!(!stuck_report.passed);
            assert!(stuck_report.first_healthy_at_ms.is_none());
            assert_eq!(
                stuck_report
                    .subsystem_liveness
                    .as_ref()
                    .expect("stuck liveness")
                    .mrf_unreadable_nodes,
                vec!["http://rustfs-3.rustfs:9000".to_string()]
            );
            assert!(stuck_report.require_success().is_err());

            // 3. Missing required MRF sample prevents success through the deadline.
            {
                let mut guard = state.lock().expect("mock state lock");
                guard.mode = MockMrfMode::PrometheusMissingRequiredSample;
                guard.mrf_calls = 0;
            }
            cluster.timeout = Duration::from_millis(260);
            let missing_report = super::observe_recovery_health(
                &cluster,
                "http://127.0.0.1:19000",
                &baseline,
                &pods,
                "pod-kill",
                "run-missing-sample",
                &|_| Ok(()),
            )
            .await
            .expect("missing-sample poll returns degraded report at deadline");
            assert!(
                missing_report.attempts >= 2,
                "expected multiple attempts before deadline, got {}",
                missing_report.attempts
            );
            assert!(!missing_report.passed);
            assert!(missing_report.first_healthy_at_ms.is_none());
            assert_eq!(
                missing_report
                    .subsystem_liveness
                    .as_ref()
                    .expect("missing liveness")
                    .mrf_missing_nodes
                    .len(),
                4
            );
            assert!(missing_report.require_success().is_err());

            // 4. Admin V5 cluster MRF summary checkpointReadable false -> true succeeds on attempt 2.
            {
                let mut guard = state.lock().expect("mock state lock");
                guard.mode = MockMrfMode::AdminV5TransitionFalseToTrue;
                guard.mrf_calls = 0;
            }
            cluster.timeout = Duration::from_secs(3);
            let v5_report = super::observe_recovery_health(
                &cluster,
                "http://127.0.0.1:19000",
                &baseline,
                &pods,
                "pod-kill",
                "run-v5-transition",
                &|_| Ok(()),
            )
            .await
            .expect("Admin V5 0->1 recovery poll completes");
            assert_eq!(v5_report.attempts, 2);
            assert!(v5_report.passed);
            v5_report
                .require_success()
                .expect("Admin V5 MRF recovery passes on second attempt");

            server.abort();
        });
    }
}
