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
        SIGNAL_REPLICATION_STARTUP_RESYNC_PENDING, SIGNAL_ROOT_RECOVERY_PENDING,
        SubsystemLivenessObservation, looks_like_prometheus_text, readiness_proxy_path,
    },
    reporting::FaultEvidence,
};
use crate::fault::{reporting::PodIdentity, workload::StagedMultipartUpload};
use crate::framework::{
    kubectl::Kubectl,
    port_forward::{PortForwardGuard, PortForwardSpec},
    resources,
};
use anyhow::{Context, Result, bail};
use std::collections::{BTreeMap, BTreeSet};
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
    let direct_pod_admin = reqwest::Url::parse(endpoint)
        .map(|url| url.host_str() != Some("127.0.0.1") && url.port() == Some(9000))
        .unwrap_or(false);
    let mut pod_admin_forwards: BTreeMap<String, (String, PortForwardGuard)> = BTreeMap::new();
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
        let mut violations = match crate::rustfs::read_erasure_layout_bounded(
            &admin_endpoint,
            "us-east-1",
            access_key,
            secret_key,
            probe_budget(deadline),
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
        let subsystem_ctx = SubsystemProbeContext {
            cluster,
            admin_endpoint: &admin_endpoint,
            direct_pod_admin,
            credentials: (access_key, secret_key),
            baseline,
            pods,
            deadline,
        };
        let subsystem_liveness =
            collect_subsystem_liveness(&subsystem_ctx, &mut pod_admin_forwards).await;
        violations.extend(subsystem_liveness.violations());
        report.subsystem_liveness = Some(subsystem_liveness);
        if Instant::now() > deadline {
            violations.push(
                "recovery health observation completed after the recovery deadline expired"
                    .to_string(),
            );
        }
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
    READINESS_PROBE_TIMEOUT.min(deadline.saturating_duration_since(Instant::now()))
}

struct SubsystemProbeContext<'a> {
    cluster: &'a crate::framework::config::ClusterTestConfig,
    admin_endpoint: &'a str,
    direct_pod_admin: bool,
    credentials: (&'a str, &'a str),
    baseline: &'a RecoveryHealthBaseline,
    pods: &'a [PodIdentity],
    deadline: Instant,
}

fn resolve_direct_pod_admin_endpoint(
    pod_name: &str,
    server_endpoints: &[String],
) -> Result<String> {
    let mut matches = server_endpoints.iter().filter_map(|raw| {
        let mut url = reqwest::Url::parse(raw).ok()?;
        let host = url.host_str()?;
        let first_label = host.split('.').next().unwrap_or(host);
        if host == pod_name || first_label == pod_name {
            url.set_port(Some(9001)).ok()?;
            Some(url.to_string().trim_end_matches('/').to_string())
        } else {
            None
        }
    });
    let Some(first) = matches.next() else {
        bail!("no baseline server endpoint matches Pod {pod_name:?}");
    };
    if matches.next().is_some() {
        bail!("multiple baseline server endpoints matched Pod {pod_name:?}");
    }
    Ok(first)
}

async fn ensure_pod_admin_endpoints(
    ctx: &SubsystemProbeContext<'_>,
    forwards: &mut BTreeMap<String, (String, PortForwardGuard)>,
    errors: &mut BTreeSet<String>,
) -> Vec<(String, String)> {
    let active_names = ctx
        .pods
        .iter()
        .map(|p| p.name.as_str())
        .collect::<BTreeSet<_>>();
    forwards.retain(|name, _| active_names.contains(name.as_str()));

    if ctx.direct_pod_admin {
        let mut resolved = Vec::with_capacity(ctx.pods.len());
        for pod in ctx.pods {
            match resolve_direct_pod_admin_endpoint(&pod.name, &ctx.baseline.server_endpoints) {
                Ok(url) => resolved.push((pod.name.clone(), url)),
                Err(error) => {
                    errors.insert(format!("Pod {} direct admin endpoint: {error:#}", pod.name));
                }
            }
        }
        return resolved;
    }

    let kubectl = Kubectl::new(ctx.cluster);
    let mut resolved = Vec::with_capacity(ctx.pods.len());
    for pod in ctx.pods {
        let needs_restart = forwards
            .get_mut(&pod.name)
            .is_none_or(|(_, guard)| guard.ensure_running().is_err());
        if needs_restart {
            forwards.remove(&pod.name);
            let remaining = ctx.deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                errors.insert(format!(
                    "Pod {} admin port-forward skipped after recovery deadline expired",
                    pod.name
                ));
                continue;
            }
            let spec = match PortForwardSpec::pod_on_available_port(
                &ctx.cluster.test_namespace,
                &pod.name,
                9001,
            ) {
                Ok(spec) => spec,
                Err(error) => {
                    errors.insert(format!(
                        "Pod {} allocate admin port-forward failed: {error:#}",
                        pod.name
                    ));
                    continue;
                }
            };
            let local_url = spec.local_base_url();
            let mut guard = match spec.start_with_temp_log(&kubectl) {
                Ok(guard) => guard,
                Err(error) => {
                    errors.insert(format!(
                        "Pod {} start admin port-forward failed: {error:#}",
                        pod.name
                    ));
                    continue;
                }
            };
            if let Err(error) = guard
                .wait_ready(ctx.deadline.saturating_duration_since(Instant::now()))
                .await
            {
                errors.insert(format!(
                    "Pod {} wait for admin port-forward failed: {error:#}",
                    pod.name
                ));
                continue;
            }
            forwards.insert(pod.name.clone(), (local_url, guard));
        }
        if let Some((url, _)) = forwards.get(&pod.name) {
            resolved.push((pod.name.clone(), url.clone()));
        }
    }
    resolved
}

async fn collect_subsystem_liveness(
    ctx: &SubsystemProbeContext<'_>,
    pod_admin_forwards: &mut BTreeMap<String, (String, PortForwardGuard)>,
) -> SubsystemLivenessObservation {
    let remaining = ctx.deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return SubsystemLivenessObservation {
            mrf_checkpoint_readable: None,
            observation_errors: vec![
                "recovery deadline elapsed before subsystem liveness probe".to_string(),
            ],
            ..SubsystemLivenessObservation::default()
        };
    }

    match tokio::time::timeout(
        remaining,
        collect_subsystem_liveness_inner(ctx, pod_admin_forwards),
    )
    .await
    {
        Ok(observation) => observation,
        Err(_) => SubsystemLivenessObservation {
            mrf_checkpoint_readable: None,
            observation_errors: vec![
                "subsystem liveness probe timed out at recovery deadline".to_string(),
            ],
            ..SubsystemLivenessObservation::default()
        },
    }
}

async fn collect_subsystem_liveness_inner(
    ctx: &SubsystemProbeContext<'_>,
    pod_admin_forwards: &mut BTreeMap<String, (String, PortForwardGuard)>,
) -> SubsystemLivenessObservation {
    let pod_names = ctx
        .pods
        .iter()
        .map(|pod| pod.name.clone())
        .collect::<Vec<_>>();
    let cluster_obs = crate::rustfs::read_cluster_subsystem_liveness(
        ctx.admin_endpoint,
        "us-east-1",
        ctx.credentials,
        &ctx.baseline.server_endpoints,
        &pod_names,
        ctx.deadline,
    )
    .await;

    match cluster_obs.mrf {
        crate::rustfs::ClusterMrfOutcome::AdminV5(mut observation) => {
            let mut errors = BTreeSet::new();
            let mut v5_failed_signals = BTreeSet::new();
            for existing in observation.observation_errors.drain(..) {
                errors.insert(existing);
            }
            match cluster_obs.root_recovery_pending {
                crate::rustfs::ProbeValue::Observed(pending) => {
                    observation.root_recovery_pending = Some(pending);
                }
                crate::rustfs::ProbeValue::Unsupported => {}
                crate::rustfs::ProbeValue::Unmounted => {
                    errors.insert(
                        "required Admin V5 backgroundHeal endpoint unavailable".to_string(),
                    );
                    v5_failed_signals.insert(SIGNAL_ROOT_RECOVERY_PENDING);
                }
                crate::rustfs::ProbeValue::Failed(err) => {
                    errors.insert(err);
                    v5_failed_signals.insert(SIGNAL_ROOT_RECOVERY_PENDING);
                }
            }
            match cluster_obs.replication_startup_resync_pending {
                crate::rustfs::ProbeValue::Observed(pending) => {
                    observation.replication_startup_resync_pending = Some(pending);
                }
                crate::rustfs::ProbeValue::Unsupported => {}
                crate::rustfs::ProbeValue::Unmounted => {
                    errors.insert(
                        "required Admin V5 replicationMetrics endpoint unavailable".to_string(),
                    );
                    v5_failed_signals.insert(SIGNAL_REPLICATION_STARTUP_RESYNC_PENDING);
                }
                crate::rustfs::ProbeValue::Failed(err) => {
                    errors.insert(err);
                    v5_failed_signals.insert(SIGNAL_REPLICATION_STARTUP_RESYNC_PENDING);
                }
            }

            let pod_endpoints =
                ensure_pod_admin_endpoints(ctx, pod_admin_forwards, &mut errors).await;
            let pod_futures = pod_endpoints.iter().map(|(pod_name, pod_url)| {
                crate::rustfs::read_pod_node_local_liveness(
                    pod_name,
                    pod_url,
                    "us-east-1",
                    ctx.credentials,
                    ctx.deadline,
                )
            });
            let (pod_reports, supplementary_prom) = tokio::join!(
                futures::future::join_all(pod_futures),
                scrape_supplementary_pod_prometheus(ctx, &pod_names),
            );
            observation.observation_errors = errors.into_iter().collect();
            crate::rustfs::aggregate_v5_pod_liveness(
                &mut observation,
                pod_reports,
                ctx.pods.len(),
                &mut v5_failed_signals,
            );
            observation.merge_supplementary_prometheus(&v5_failed_signals, supplementary_prom);
            observation
        }
        prometheus_outcome => {
            let mut observation = match prometheus_outcome {
                crate::rustfs::ClusterMrfOutcome::PrometheusComplete(obs) => obs,
                crate::rustfs::ClusterMrfOutcome::PrometheusNeedsPodScrapes(partial) => {
                    if ctx.pods.is_empty() {
                        partial.unwrap_or_else(|| SubsystemLivenessObservation {
                            mrf_checkpoint_readable: None,
                            mrf_observation_error: Some(
                                "no RustFS Pods or Admin V5 MRF endpoint available".to_string(),
                            ),
                            ..SubsystemLivenessObservation::default()
                        })
                    } else {
                        let (any_pod_metrics_ok, scrapes) = probe_all_pod_metrics_raw(ctx).await;
                        if any_pod_metrics_ok || partial.is_none() {
                            SubsystemLivenessObservation::from_single_node_mrf_prometheus_scrapes(
                                &scrapes, &pod_names,
                            )
                        } else {
                            partial.unwrap_or_default()
                        }
                    }
                }
                crate::rustfs::ClusterMrfOutcome::AdminV5(_) => unreachable!(),
            };

            let mut errors: BTreeSet<String> = observation.observation_errors.drain(..).collect();
            match cluster_obs.root_recovery_pending {
                crate::rustfs::ProbeValue::Observed(pending)
                    if observation.root_recovery_pending.is_none() =>
                {
                    observation.root_recovery_pending = Some(pending);
                    observation
                        .unsupported_signals
                        .retain(|s| s != SIGNAL_ROOT_RECOVERY_PENDING);
                }
                crate::rustfs::ProbeValue::Failed(err) => {
                    errors.insert(err);
                    observation
                        .unsupported_signals
                        .retain(|s| s != SIGNAL_ROOT_RECOVERY_PENDING);
                }
                _ => {}
            }
            match cluster_obs.replication_startup_resync_pending {
                crate::rustfs::ProbeValue::Observed(pending)
                    if observation.replication_startup_resync_pending.is_none() =>
                {
                    observation.replication_startup_resync_pending = Some(pending);
                    observation
                        .unsupported_signals
                        .retain(|s| s != SIGNAL_REPLICATION_STARTUP_RESYNC_PENDING);
                }
                crate::rustfs::ProbeValue::Failed(err) => {
                    errors.insert(err);
                    observation
                        .unsupported_signals
                        .retain(|s| s != SIGNAL_REPLICATION_STARTUP_RESYNC_PENDING);
                }
                _ => {}
            }
            observation.observation_errors = errors.into_iter().collect();
            observation
        }
    }
}

enum PodMetricsScrape {
    Mounted(String),
    UnmountedOrNonPrometheus(String),
    Failed(String),
}

fn is_transient_metrics_proxy_failure(detail: &str) -> bool {
    let lowered = detail.to_ascii_lowercase();
    lowered.contains("serviceunavailable")
        || lowered.contains("internalerror")
        || lowered.contains("internal server error")
        || lowered.contains("badgateway")
        || lowered.contains("bad gateway")
        || lowered.contains("gatewaytimeout")
        || lowered.contains("gateway timeout")
        || lowered.contains("timed out")
        || lowered.contains("timeout")
        || lowered.contains("connection refused")
        || lowered.contains("connection reset")
        || lowered.contains("status=50")
}

async fn collect_raw_pod_metrics_scrapes(
    ctx: &SubsystemProbeContext<'_>,
) -> Vec<(String, PodMetricsScrape)> {
    let futures = ctx.pods.iter().map(|pod| async move {
        let proxy_path = format!(
            "/api/v1/namespaces/{}/pods/{}:{RUSTFS_CONTAINER_PORT}/proxy{RUSTFS_METRICS_PATH}",
            ctx.cluster.test_namespace, pod.name
        );
        let outcome = match Kubectl::new(ctx.cluster)
            .command(["get", "--raw", proxy_path.as_str()])
            .run_bounded(probe_budget(ctx.deadline))
            .await
        {
            Ok(output) if output.code == Some(0) && looks_like_prometheus_text(&output.stdout) => {
                PodMetricsScrape::Mounted(output.stdout)
            }
            Ok(output) if output.code == Some(0) => PodMetricsScrape::UnmountedOrNonPrometheus(
                "non-Prometheus fallback body".to_string(),
            ),
            Ok(output) => {
                let detail =
                    truncate_detail(&format!("exit={:?} {}", output.code, output.stderr.trim()));
                if is_transient_metrics_proxy_failure(&detail) {
                    PodMetricsScrape::Failed(detail)
                } else {
                    PodMetricsScrape::UnmountedOrNonPrometheus(detail)
                }
            }
            Err(error) => PodMetricsScrape::Failed(truncate_detail(&error.to_string())),
        };
        (pod.name.clone(), outcome)
    });
    futures::future::join_all(futures).await
}

async fn probe_all_pod_metrics_raw(
    ctx: &SubsystemProbeContext<'_>,
) -> (bool, Vec<(String, std::result::Result<String, String>)>) {
    let raw = collect_raw_pod_metrics_scrapes(ctx).await;
    let any_ok = raw
        .iter()
        .any(|(_, outcome)| matches!(outcome, PodMetricsScrape::Mounted(_)));
    let scrapes = raw
        .into_iter()
        .map(|(pod, outcome)| match outcome {
            PodMetricsScrape::Mounted(body) => (pod, Ok(body)),
            PodMetricsScrape::UnmountedOrNonPrometheus(detail)
            | PodMetricsScrape::Failed(detail) => (pod, Err(detail)),
        })
        .collect();
    (any_ok, scrapes)
}

async fn scrape_supplementary_pod_prometheus(
    ctx: &SubsystemProbeContext<'_>,
    pod_names: &[String],
) -> Option<SubsystemLivenessObservation> {
    if ctx.pods.is_empty() {
        return None;
    }
    let raw = collect_raw_pod_metrics_scrapes(ctx).await;
    let any_mounted_or_failed = raw.iter().any(|(_, outcome)| {
        matches!(
            outcome,
            PodMetricsScrape::Mounted(_) | PodMetricsScrape::Failed(_)
        )
    });
    if !any_mounted_or_failed {
        return None;
    }
    let scrapes = raw
        .into_iter()
        .map(|(pod, outcome)| match outcome {
            PodMetricsScrape::Mounted(body) => (pod, Ok(body)),
            PodMetricsScrape::Failed(err) => (pod, Err(err)),
            PodMetricsScrape::UnmountedOrNonPrometheus(detail) => (
                pod,
                Err(format!(
                    "metrics endpoint unavailable while active on peer Pod(s): {detail}"
                )),
            ),
        })
        .collect::<Vec<_>>();
    Some(
        SubsystemLivenessObservation::from_single_node_supplementary_prometheus_scrapes(
            &scrapes, pod_names,
        ),
    )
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

        #[derive(Clone, Copy)]
        enum MockMrfMode {
            PrometheusTransitionZeroToOne,
            PrometheusPersistentZero,
            PrometheusMissingRequiredSample,
            PrometheusNodeLocalFallbackToPodScrapes,
            AdminV5PerPodAndClusterTransition,
            AdminV5HealthyMetricsWithIndependentStartupLatches,
            AdminV5ReplicationMetrics503ThenHealthy,
        }

        fn is_admin_v5_mode(mode: MockMrfMode) -> bool {
            matches!(
                mode,
                MockMrfMode::AdminV5PerPodAndClusterTransition
                    | MockMrfMode::AdminV5HealthyMetricsWithIndependentStartupLatches
                    | MockMrfMode::AdminV5ReplicationMetrics503ThenHealthy
            )
        }

        struct MockState {
            mode: MockMrfMode,
            mrf_calls: usize,
            pod_v5_attempt: usize,
            repl_calls: usize,
        }

        #[derive(Clone)]
        struct ServerCtx {
            pod_index: Option<usize>,
            state: Arc<Mutex<MockState>>,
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

        async fn v5_mrf_handler(State(ctx): State<ServerCtx>) -> Response {
            let mut guard = ctx.state.lock().expect("mock state lock");
            if is_admin_v5_mode(guard.mode) {
                guard.mrf_calls += 1;
                guard.pod_v5_attempt = guard.mrf_calls;
                let nodes = (0..4)
                    .map(|i| {
                        serde_json::json!({
                            "nodeId": format!("{:064x}", i + 1),
                            "host": format!("rustfs-{i}.rustfs:9000"),
                            "state": "ok",
                            "reply": {
                                "result": "summary",
                                "summary": {
                                    "checkpointReadable": true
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
            } else {
                StatusCode::NOT_FOUND.into_response()
            }
        }

        async fn v5_background_heal_handler(State(ctx): State<ServerCtx>) -> Response {
            let guard = ctx.state.lock().expect("mock state lock");
            if !is_admin_v5_mode(guard.mode) {
                return StatusCode::NOT_FOUND.into_response();
            }
            (
                StatusCode::OK,
                [("content-type", "application/json")],
                r#"{"name":"backgroundHeal","state":"IDLE","partial":false,"coverage":{"expected":"4","responded":"4","unknown":"0","reasons":[]}}"#,
            )
                .into_response()
        }

        async fn v5_replication_metrics_handler(State(ctx): State<ServerCtx>) -> Response {
            let mut guard = ctx.state.lock().expect("mock state lock");
            if !is_admin_v5_mode(guard.mode) {
                return StatusCode::NOT_FOUND.into_response();
            }
            guard.repl_calls += 1;
            if matches!(
                guard.mode,
                MockMrfMode::AdminV5ReplicationMetrics503ThenHealthy
            ) && guard.repl_calls == 1
            {
                return (
                    StatusCode::SERVICE_UNAVAILABLE,
                    [("content-type", "application/json")],
                    r#"{"code":"ServiceUnavailable","message":"replication topology reloading"}"#,
                )
                    .into_response();
            }
            (
                StatusCode::OK,
                [("content-type", "application/json")],
                r#"{"name":"replicationMetrics","sampleTime":"2026-01-03T00:00:00Z","failedCount":"0","pendingBytes":"0"}"#,
            )
                .into_response()
        }

        async fn v5_scanner_handler(
            State(ctx): State<ServerCtx>,
            axum::extract::Query(params): axum::extract::Query<
                std::collections::HashMap<String, String>,
            >,
        ) -> Response {
            let guard = ctx.state.lock().expect("mock state lock");
            if !is_admin_v5_mode(guard.mode) {
                return StatusCode::NOT_FOUND.into_response();
            }
            if params.get("view").map(String::as_str) != Some("DETAIL") {
                // Plain /scanner reports IDLE even when cycle_recovery is stuck;
                // the collector must request ?view=DETAIL.
                return (
                    StatusCode::OK,
                    [("content-type", "application/json")],
                    r#"{"name":"scanner","state":"IDLE","etag":"\"1111\""}"#,
                )
                    .into_response();
            }
            let cycle_state =
                if matches!(guard.mode, MockMrfMode::AdminV5PerPodAndClusterTransition)
                    && ctx.pod_index == Some(3)
                    && guard.pod_v5_attempt <= 1
                {
                    "cleanup-pending"
                } else {
                    "healthy"
                };
            (
                StatusCode::OK,
                [("content-type", "application/json")],
                serde_json::json!({
                    "enabled": true,
                    "cycle_recovery": { "state": cycle_state },
                    "metrics": { "usage_publication": { "class": "fresh" } }
                })
                .to_string(),
            )
                .into_response()
        }

        async fn v5_pool_maintenance_handler(State(ctx): State<ServerCtx>) -> Response {
            let guard = ctx.state.lock().expect("mock state lock");
            if !is_admin_v5_mode(guard.mode) {
                return StatusCode::NOT_FOUND.into_response();
            }
            (
                StatusCode::OK,
                [("content-type", "application/json")],
                r#"{"name":"poolMaintenance","active":false,"pools":[],"pendingCommit":false,"etag":"\"2222\""}"#,
            )
                .into_response()
        }

        async fn v5_kms_handler(State(ctx): State<ServerCtx>) -> Response {
            let guard = ctx.state.lock().expect("mock state lock");
            if !is_admin_v5_mode(guard.mode) {
                return StatusCode::NOT_FOUND.into_response();
            }
            if matches!(guard.mode, MockMrfMode::AdminV5PerPodAndClusterTransition)
                && ctx.pod_index == Some(3)
                && guard.pod_v5_attempt <= 1
            {
                return StatusCode::FORBIDDEN.into_response();
            }
            (
                StatusCode::OK,
                [("content-type", "application/json")],
                r#"{"name":"kms","state":"NOT_CONFIGURED","provider":"unknown","etag":"\"3333\""}"#,
            )
                .into_response()
        }

        async fn v5_audit_targets_handler(State(ctx): State<ServerCtx>) -> Response {
            let guard = ctx.state.lock().expect("mock state lock");
            if !is_admin_v5_mode(guard.mode) {
                return StatusCode::NOT_FOUND.into_response();
            }
            (
                StatusCode::OK,
                [("content-type", "application/json")],
                r#"{"auditTargets":[],"moduleStatus":{"state":"AVAILABLE"},"moduleEnabled":false}"#,
            )
                .into_response()
        }

        async fn metrics_handler(State(ctx): State<ServerCtx>) -> Response {
            let mut guard = ctx.state.lock().expect("mock state lock");
            if let Some(pod_idx) = ctx.pod_index {
                let body = match guard.mode {
                    MockMrfMode::AdminV5HealthyMetricsWithIndependentStartupLatches => {
                        let pending = guard.pod_v5_attempt <= 1;
                        let repl_status = if pending && pod_idx == 2 { 2 } else { 1 };
                        let root_pending = if pending && pod_idx == 1 { 1 } else { 0 };
                        let dirty_inv = if pending && pod_idx == 0 { 1 } else { 0 };
                        format!(
                            "rustfs_replication_resync_startup_background_status{{mode=\"server\"}} {repl_status}\n\
                             rustfs_heal_root_recovery_pending {root_pending}\n\
                             rustfs_scanner_dirty_journal_invalidated {dirty_inv}\n"
                        )
                    }
                    _ => {
                        let recovered = guard.mrf_calls >= 2;
                        let readable = if recovered || pod_idx != 3 { 1 } else { 0 };
                        let audit = if !recovered && pod_idx == 2 { 1 } else { 0 };
                        format!(
                            "rustfs_heal_mrf_checkpoint_readable {readable}\n\
                             rustfs_audit_degraded {audit}\n"
                        )
                    }
                };
                return (StatusCode::OK, [("content-type", "text/plain")], body).into_response();
            }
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
                MockMrfMode::PrometheusNodeLocalFallbackToPodScrapes => {
                    // Service-level /metrics only answers for rustfs-0; collector must
                    // fall back to per-Pod /proxy/metrics scrapes across all 4 Pods.
                    "rustfs_heal_mrf_checkpoint_readable 1\n\
                     rustfs_audit_degraded 0\n"
                        .to_string()
                }
                _ => String::new(),
            };
            (StatusCode::OK, [("content-type", "text/plain")], body).into_response()
        }

        if std::env::var_os(CHILD_ENV).is_none() {
            let temporary = tempfile::tempdir().expect("tempdir");
            let kubectl = temporary.path().join("kubectl");
            std::fs::write(
                &kubectl,
                r#"#!/usr/bin/env python3
import json, os, selectors, socket, sys, urllib.request

args = sys.argv[1:]
with open(os.environ["S3CHAOS_RECOVERY_POLL_TEST_CHILD"], "r", encoding="utf-8") as fh:
    cfg = json.load(fh)

if "get" in args and "--raw" in args:
    raw_idx = args.index("--raw") + 1
    path = args[raw_idx] if raw_idx < len(args) else ""
    if path.endswith("/proxy/health/ready"):
        sys.stdout.write("ok\n")
        sys.exit(0)
    if path.endswith("/proxy/metrics") and cfg.get("pod_proxy_metrics", False):
        for name, port in cfg["pods"].items():
            if f"/pods/{name}:9000/proxy/metrics" in path:
                with urllib.request.urlopen(f"http://127.0.0.1:{port}/metrics", timeout=5) as resp:
                    sys.stdout.write(resp.read().decode("utf-8"))
                sys.exit(0)
    sys.stderr.write(f"unmounted raw path: {path}\n")
    sys.exit(1)

if "port-forward" in args:
    target_resource = args[-2]
    mapping = args[-1]
    local_port = int(mapping.split(":", 1)[0])
    if target_resource.startswith("pod/"):
        pod_name = target_resource.split("/", 1)[1]
        target_port = int(cfg["pods"][pod_name])
    else:
        target_port = int(cfg["service"])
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
            let port_file = temporary.path().join("mock_admin_ports.json");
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
                .timeout(Duration::from_secs(60))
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
                pod_v5_attempt: 0,
                repl_calls: 0,
            }));

            let build_router = |pod_index: Option<usize>| {
                Router::new()
                    .route("/rustfs/admin/v5/cluster", get(cluster_handler))
                    .route("/rustfs/admin/v5/healResponsibilities", get(v5_mrf_handler))
                    .route(
                        "/rustfs/admin/v5/backgroundHeal",
                        get(v5_background_heal_handler),
                    )
                    .route(
                        "/rustfs/admin/v5/replicationMetrics",
                        get(v5_replication_metrics_handler),
                    )
                    .route("/rustfs/admin/v5/scanner", get(v5_scanner_handler))
                    .route(
                        "/rustfs/admin/v5/poolMaintenance",
                        get(v5_pool_maintenance_handler),
                    )
                    .route("/rustfs/admin/v5/kms", get(v5_kms_handler))
                    .route(
                        "/rustfs/admin/v5/auditTargets",
                        get(v5_audit_targets_handler),
                    )
                    .route("/metrics", get(metrics_handler))
                    .with_state(ServerCtx {
                        pod_index,
                        state: state.clone(),
                    })
            };

            let svc_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind service admin server");
            let svc_port = svc_listener.local_addr().expect("svc addr").port();
            let svc_app = build_router(None);
            let mut server_handles = vec![tokio::spawn(async move {
                let _ = axum::serve(svc_listener, svc_app).await;
            })];

            let mut pod_ports = serde_json::Map::new();
            for i in 0..4 {
                let pod_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                    .await
                    .expect("bind pod admin server");
                let port = pod_listener.local_addr().expect("pod addr").port();
                pod_ports.insert(format!("rustfs-{i}"), serde_json::json!(port));
                let pod_app = build_router(Some(i));
                server_handles.push(tokio::spawn(async move {
                    let _ = axum::serve(pod_listener, pod_app).await;
                }));
            }

            let port_file = std::env::var_os(CHILD_ENV).expect("port file path");
            let write_cfg = |pod_proxy_metrics: bool| {
                std::fs::write(
                    &port_file,
                    serde_json::json!({
                        "service": svc_port,
                        "pods": pod_ports,
                        "pod_proxy_metrics": pod_proxy_metrics,
                    })
                    .to_string(),
                )
                .expect("write mock port map");
            };
            write_cfg(false);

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

            // 2. Persistent MRF gauge 0 prevents success through the deadline without extending expired budgets.
            {
                let mut guard = state.lock().expect("mock state lock");
                guard.mode = MockMrfMode::PrometheusPersistentZero;
                guard.mrf_calls = 0;
            }
            cluster.timeout = Duration::from_millis(750);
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
            assert!(stuck_report.require_success().is_err());

            // 3. Missing required MRF sample prevents success through the deadline.
            {
                let mut guard = state.lock().expect("mock state lock");
                guard.mode = MockMrfMode::PrometheusMissingRequiredSample;
                guard.mrf_calls = 0;
            }
            cluster.timeout = Duration::from_millis(750);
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
            assert!(!missing_report.violations.is_empty());
            assert!(missing_report.require_success().is_err());

            // 4. Node-local service `/metrics` lacking 4-Pod coverage falls back to per-Pod `/proxy/metrics`.
            {
                let mut guard = state.lock().expect("mock state lock");
                guard.mode = MockMrfMode::PrometheusNodeLocalFallbackToPodScrapes;
                guard.mrf_calls = 0;
            }
            write_cfg(true);
            cluster.timeout = Duration::from_secs(3);
            let fallback_snapshots = Mutex::new(Vec::new());
            let fallback_report = super::observe_recovery_health(
                &cluster,
                "http://127.0.0.1:19000",
                &baseline,
                &pods,
                "pod-kill",
                "run-pod-scrape-fallback",
                &|snapshot| {
                    fallback_snapshots
                        .lock()
                        .expect("lock")
                        .push(snapshot.clone());
                    Ok(())
                },
            )
            .await
            .expect("per-Pod scrape fallback completes");
            let fb_snaps = fallback_snapshots.into_inner().expect("fb snaps");
            assert_eq!(fallback_report.attempts, 2);
            assert!(fallback_report.passed);
            fallback_report
                .require_success()
                .expect("per-Pod scrape fallback passes on attempt 2");
            assert_eq!(
                fb_snaps[0]
                    .subsystem_liveness
                    .as_ref()
                    .expect("fb attempt 1")
                    .mrf_unreadable_nodes,
                vec!["rustfs-3".to_string()]
            );
            assert_eq!(
                fb_snaps[0]
                    .subsystem_liveness
                    .as_ref()
                    .expect("fb attempt 1")
                    .audit_degraded,
                Some(true)
            );

            // 5. Stock Admin V5 cluster + per-Pod node-local liveness without per-Pod `/metrics`:
            //    attempt 1 catches rustfs-3 scanner?view=DETAIL `cleanup-pending` and KMS HTTP 403
            //    (recording 403 in `observation_errors` without fabricating `kms_degraded=Some(true)`
            //    or listing `kmsDegraded` in `unsupported_signals`); attempt 2 succeeds while leaving
            //    the 3 unexposed latches `None` and explicitly labeling them in `unsupported_signals`.
            {
                let mut guard = state.lock().expect("mock state lock");
                guard.mode = MockMrfMode::AdminV5PerPodAndClusterTransition;
                guard.mrf_calls = 0;
                guard.pod_v5_attempt = 0;
            }
            write_cfg(false);
            cluster.timeout = Duration::from_secs(5);
            let v5_snapshots = Mutex::new(Vec::new());
            let v5_report = super::observe_recovery_health(
                &cluster,
                "http://127.0.0.1:19000",
                &baseline,
                &pods,
                "pod-kill",
                "run-v5-per-pod",
                &|snapshot| {
                    v5_snapshots.lock().expect("lock").push(snapshot.clone());
                    Ok(())
                },
            )
            .await
            .expect("Admin V5 per-Pod recovery poll completes");
            let v5_snaps = v5_snapshots.into_inner().expect("v5 snaps");
            assert_eq!(v5_report.attempts, 2);
            assert!(v5_report.passed);
            v5_report
                .require_success()
                .expect("Admin V5 per-Pod recovery passes on second attempt");

            let first_v5 = v5_snaps[0]
                .subsystem_liveness
                .as_ref()
                .expect("attempt 1 v5 liveness");
            assert_eq!(
                first_v5.scanner_recovery_state.as_deref(),
                Some("cleanup-pending")
            );
            assert_eq!(
                first_v5.kms_degraded, None,
                "HTTP 403 must be recorded as an observation error rather than fabricated kms_degraded=true"
            );
            assert!(
                !first_v5
                    .unsupported_signals
                    .iter()
                    .any(|s| s == "kmsDegraded"),
                "failed KMS probe must not be mislabeled as unsupported: {:?}",
                first_v5.unsupported_signals
            );
            assert!(
                first_v5
                    .observation_errors
                    .iter()
                    .any(|err| err.contains("rustfs-3") && err.contains("unauthorized")),
                "{:?}",
                first_v5.observation_errors
            );

            let final_v5 = v5_report
                .subsystem_liveness
                .as_ref()
                .expect("final v5 liveness");
            assert_eq!(final_v5.mrf_checkpoint_readable, Some(true));
            assert_eq!(
                final_v5.root_recovery_pending, None,
                "aggregate backgroundHeal IDLE must not report rootRecoveryPending=false"
            );
            assert_eq!(
                final_v5.scanner_recovery_state.as_deref(),
                Some("healthy")
            );
            assert_eq!(
                final_v5.dirty_journal_invalidated, None,
                "usage_publication.class must not fabricate dirtyJournalInvalidated=false"
            );
            assert_eq!(
                final_v5.replication_startup_resync_pending, None,
                "aggregate replicationMetrics resource name must not report replicationStartupResyncPending=false"
            );
            assert_eq!(final_v5.audit_degraded, Some(false));
            assert_eq!(final_v5.kms_degraded, Some(false));
            assert_eq!(final_v5.cutover_write_fence_active, Some(false));
            assert!(final_v5.observation_errors.is_empty());
            assert_eq!(
                final_v5.unsupported_signals,
                vec![
                    "dirtyJournalInvalidated".to_string(),
                    "replicationStartupResyncPending".to_string(),
                    "rootRecoveryPending".to_string(),
                ]
            );

            // 6. Healthy Admin V5 `replicationMetrics` + `backgroundHeal` + `scanner?view=DETAIL`
            //    while independent per-Pod startup latches are pending (`rustfs-2` replication
            //    startup resync running=2, `rustfs-1` root recovery pending=1, `rustfs-0` dirty
            //    journal invalidated=1): attempt 1 must block on all 3 independent gates, and
            //    attempt 2 must pass once all 4 Pods report those typed gauges clear.
            {
                let mut guard = state.lock().expect("mock state lock");
                guard.mode = MockMrfMode::AdminV5HealthyMetricsWithIndependentStartupLatches;
                guard.mrf_calls = 0;
                guard.pod_v5_attempt = 0;
            }
            write_cfg(true);
            cluster.timeout = Duration::from_secs(5);
            let latch_snapshots = Mutex::new(Vec::new());
            let latch_report = super::observe_recovery_health(
                &cluster,
                "http://127.0.0.1:19000",
                &baseline,
                &pods,
                "pod-kill",
                "run-v5-independent-startup-latches",
                &|snapshot| {
                    latch_snapshots
                        .lock()
                        .expect("lock")
                        .push(snapshot.clone());
                    Ok(())
                },
            )
            .await
            .expect("independent startup latch recovery poll completes");
            let latch_snaps = latch_snapshots.into_inner().expect("latch snaps");
            assert_eq!(latch_report.attempts, 2);
            assert!(latch_report.passed);
            latch_report
                .require_success()
                .expect("passes once independent per-Pod startup latches clear");
            assert!(!latch_snaps[0].passed);
            assert!(latch_snaps[0].require_success().is_err());

            let first_latch = latch_snaps[0]
                .subsystem_liveness
                .as_ref()
                .expect("attempt 1 independent latch liveness");
            assert_eq!(first_latch.mrf_checkpoint_readable, Some(true));
            assert_eq!(first_latch.replication_startup_resync_pending, Some(true));
            assert_eq!(first_latch.root_recovery_pending, Some(true));
            assert_eq!(first_latch.dirty_journal_invalidated, Some(true));
            assert!(first_latch.unsupported_signals.is_empty());

            let final_latch = latch_report
                .subsystem_liveness
                .as_ref()
                .expect("attempt 2 independent latch liveness");
            assert_eq!(final_latch.mrf_checkpoint_readable, Some(true));
            assert_eq!(final_latch.root_recovery_pending, Some(false));
            assert_eq!(
                final_latch.scanner_recovery_state.as_deref(),
                Some("healthy")
            );
            assert_eq!(final_latch.dirty_journal_invalidated, Some(false));
            assert_eq!(final_latch.replication_startup_resync_pending, Some(false));
            assert_eq!(final_latch.audit_degraded, Some(false));
            assert_eq!(final_latch.kms_degraded, Some(false));
            assert_eq!(final_latch.cutover_write_fence_active, Some(false));
            assert!(final_latch.unsupported_signals.is_empty());
            assert!(final_latch.observation_errors.is_empty());

            // 7. Admin V5 `replicationMetrics` returning HTTP 503 is classified as an unavailable
            //    probe failure (`observation_errors`, `replication_startup_resync_pending == None`),
            //    never fabricated as `Some(true)` pending or listed in `unsupported_signals`.
            {
                let mut guard = state.lock().expect("mock state lock");
                guard.mode = MockMrfMode::AdminV5ReplicationMetrics503ThenHealthy;
                guard.mrf_calls = 0;
                guard.pod_v5_attempt = 0;
                guard.repl_calls = 0;
            }
            write_cfg(false);
            cluster.timeout = Duration::from_secs(5);
            let unavail_snapshots = Mutex::new(Vec::new());
            let unavail_report = super::observe_recovery_health(
                &cluster,
                "http://127.0.0.1:19000",
                &baseline,
                &pods,
                "pod-kill",
                "run-v5-replication-503",
                &|snapshot| {
                    unavail_snapshots
                        .lock()
                        .expect("lock")
                        .push(snapshot.clone());
                    Ok(())
                },
            )
            .await
            .expect("replicationMetrics 503->200 poll completes");
            let unavail_snaps = unavail_snapshots.into_inner().expect("unavail snaps");
            assert_eq!(unavail_report.attempts, 2);
            assert!(unavail_report.passed);
            assert!(!unavail_snaps[0].passed);
            let first_unavail = unavail_snaps[0]
                .subsystem_liveness
                .as_ref()
                .expect("attempt 1 503 liveness");
            assert_eq!(
                first_unavail.replication_startup_resync_pending, None,
                "HTTP 503 on replicationMetrics must not be reported as startup latch pending"
            );
            assert!(
                first_unavail
                    .observation_errors
                    .iter()
                    .any(|err| err.contains("replicationMetrics") && err.contains("status=503")),
                "{:?}",
                first_unavail.observation_errors
            );
            assert!(
                !first_unavail
                    .unsupported_signals
                    .iter()
                    .any(|s| s == "replicationStartupResyncPending"),
                "HTTP 503 must not be labeled an unsupported coverage gap"
            );

            for handle in server_handles {
                handle.abort();
            }
        });
    }

    #[test]
    fn live_four_node_rustfs_cluster_latch_transition_receipt() {
        use crate::fault::recovery_health::RecoveryHealthBaseline;
        use crate::fault::reporting::PodIdentity;
        use crate::framework::{command::CommandSpec, config::E2eConfig, resources};
        use sha2::{Digest, Sha256};
        use std::os::unix::fs::PermissionsExt;
        use std::path::{Path, PathBuf};
        use std::process::{Child, Command, Stdio};
        use std::sync::Mutex;
        use std::time::{Duration, Instant};

        const BINARY_ENV: &str = "S3CHAOS_LIVE_RUSTFS_BINARY";
        const RECEIPT_DIR_ENV: &str = "S3CHAOS_LIVE_RECEIPT_DIR";
        const CHILD_CFG_ENV: &str = "S3CHAOS_LIVE_CLUSTER_CHILD_CFG";

        let Some(binary_raw) = std::env::var_os(BINARY_ENV) else {
            return;
        };
        let binary = PathBuf::from(binary_raw)
            .canonicalize()
            .expect("canonicalize S3CHAOS_LIVE_RUSTFS_BINARY");

        if std::env::var_os(CHILD_CFG_ENV).is_none() {
            let temporary = tempfile::tempdir().expect("tempdir");
            let kubectl = temporary.path().join("kubectl");
            std::fs::write(
                &kubectl,
                r#"#!/usr/bin/env python3
import json, os, pathlib, selectors, socket, sys, urllib.error, urllib.request

args = sys.argv[1:]
with open(os.environ["S3CHAOS_LIVE_CLUSTER_CHILD_CFG"], "r", encoding="utf-8") as fh:
    cfg = json.load(fh)

if "get" in args and "--raw" in args:
    raw_idx = args.index("--raw") + 1
    path = args[raw_idx] if raw_idx < len(args) else ""
    for name, node in cfg["pods"].items():
        if f"/pods/{name}:9000/proxy/health/ready" in path:
            try:
                with urllib.request.urlopen(f"http://127.0.0.1:{node['io']}/health/ready", timeout=5) as resp:
                    if 200 <= resp.status < 300:
                        sys.stdout.write(resp.read().decode("utf-8", errors="replace"))
                        sys.exit(0)
                    sys.stderr.write(f"Error from server: status={resp.status}\n")
                    sys.exit(1)
            except urllib.error.HTTPError as err:
                sys.stderr.write(f"Error from server: status={err.code} {err.reason}\n")
                sys.exit(1)
            except Exception as err:
                sys.stderr.write(f"Error from server: {err}\n")
                sys.exit(1)
        if f"/pods/{name}:9000/proxy/metrics" in path:
            metrics_dir = cfg.get("metrics_dir")
            if metrics_dir:
                prom_file = pathlib.Path(metrics_dir) / f"{name}.prom"
                if prom_file.is_file():
                    sys.stdout.write(prom_file.read_text(encoding="utf-8"))
                    sys.exit(0)
                sys.stderr.write(f"Error from server (NotFound): {prom_file.name}\n")
                sys.exit(1)
            try:
                with urllib.request.urlopen(f"http://127.0.0.1:{node['io']}/metrics", timeout=5) as resp:
                    sys.stdout.write(resp.read().decode("utf-8", errors="replace"))
                    sys.exit(0)
            except urllib.error.HTTPError as err:
                label = "Forbidden" if err.code == 403 else ("NotFound" if err.code == 404 else "ServiceUnavailable")
                sys.stderr.write(f"Error from server ({label}): status={err.code}\n")
                sys.exit(1)
            except Exception as err:
                sys.stderr.write(f"Error from server (ServiceUnavailable): {err}\n")
                sys.exit(1)
    sys.stderr.write(f"Error from server (NotFound): {path}\n")
    sys.exit(1)

if "port-forward" in args:
    target_resource = args[-2]
    mapping = args[-1]
    local_port = int(mapping.split(":", 1)[0])
    if target_resource.startswith("pod/"):
        pod_name = target_resource.split("/", 1)[1]
        target_port = int(cfg["pods"][pod_name]["admin"])
    else:
        target_port = int(cfg["service_admin"])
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
        for s in (sock, peer):
            if s is not None:
                peers.pop(s, None)
                try:
                    sel.unregister(s)
                except Exception:
                    pass
                try:
                    s.close()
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
            .expect("write live kubectl shim");
            std::fs::set_permissions(&kubectl, std::fs::Permissions::from_mode(0o755))
                .expect("chmod live kubectl shim");
            let cfg_file = temporary.path().join("live_cluster_ports.json");
            let inherited_path = std::env::var("PATH").unwrap_or_default();
            let mut cmd_args = vec![
                format!("PATH={}:{inherited_path}", temporary.path().display()),
                format!("{BINARY_ENV}={}", binary.display()),
                format!("{CHILD_CFG_ENV}={}", cfg_file.display()),
            ];
            if let Some(receipt_dir) = std::env::var_os(RECEIPT_DIR_ENV) {
                cmd_args.push(format!(
                    "{RECEIPT_DIR_ENV}={}",
                    PathBuf::from(receipt_dir).display()
                ));
            }
            cmd_args.extend([
                std::env::current_exe()
                    .expect("current test binary")
                    .to_string_lossy()
                    .into_owned(),
                "--exact".to_string(),
                "fault::runner::recovery::tests::live_four_node_rustfs_cluster_latch_transition_receipt"
                    .to_string(),
                "--nocapture".to_string(),
            ]);
            CommandSpec::new("env")
                .args(cmd_args)
                .timeout(Duration::from_secs(120))
                .run_checked()
                .expect("live 4-node rustfs latch-transition harness");
            return;
        }

        struct ClusterGuard {
            children: Vec<Option<Child>>,
            chmod_restore: Option<PathBuf>,
        }

        impl Drop for ClusterGuard {
            fn drop(&mut self) {
                if let Some(path) = &self.chmod_restore {
                    let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755));
                }
                for slot in &mut self.children {
                    if let Some(child) = slot.as_mut() {
                        let _ = child.kill();
                        let _ = child.wait();
                    }
                }
            }
        }

        fn allocate_loopback_ports(count: usize) -> Vec<u16> {
            let listeners = (0..count)
                .map(|_| std::net::TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port"))
                .collect::<Vec<_>>();
            listeners
                .iter()
                .map(|l| l.local_addr().expect("local addr").port())
                .collect()
        }

        fn spawn_rustfs_node(
            binary: &Path,
            node_root: &Path,
            io_port: u16,
            admin_port: u16,
            volumes: &[String],
            credentials: (&str, &str),
        ) -> Child {
            std::fs::create_dir_all(node_root.join("logs")).expect("create node logs dir");
            Command::new(binary)
                .arg("server")
                .args(volumes)
                .current_dir(node_root)
                .env_clear()
                .env("HOME", node_root)
                .env("PATH", "/usr/bin:/bin")
                .env("RUSTFS_ADDRESS", format!("127.0.0.1:{io_port}"))
                .env("RUSTFS_CONSOLE_ENABLE", "false")
                .env("RUSTFS_CONSOLE_ADDRESS", format!("127.0.0.1:{admin_port}"))
                .env("RUSTFS_ADMIN_LEGACY_ON_S3", "false")
                .env("RUSTFS_ACCESS_KEY", credentials.0)
                .env("RUSTFS_SECRET_KEY", credentials.1)
                .env("RUSTFS_TABLE_CATALOG_BACKING", "object")
                .env("RUSTFS_UNSAFE_BYPASS_DISK_CHECK", "true")
                .env("RUSTFS_OBS_LOG_DIRECTORY", node_root.join("logs"))
                .env("RUSTFS_RUNTIME_WORKER_THREADS", "2")
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .expect("spawn rustfs server node")
        }

        let binary_bytes = std::fs::read(&binary).expect("read rustfs binary for sha256");
        let binary_sha256 = hex::encode(Sha256::digest(&binary_bytes));
        let version_out = Command::new(&binary)
            .arg("--version")
            .output()
            .expect("rustfs --version");
        let version_text = String::from_utf8_lossy(&version_out.stdout)
            .trim()
            .to_string();

        let cluster_dir = tempfile::tempdir().expect("live cluster tempdir");
        let ports = allocate_loopback_ports(8);
        let io_ports = &ports[0..4];
        let admin_ports = &ports[4..8];
        let node_roots = (0..4)
            .map(|i| {
                let root = cluster_dir.path().join(format!("node-{i}"));
                std::fs::create_dir_all(root.join("disk")).expect("create node disk");
                root
            })
            .collect::<Vec<_>>();
        let volumes = (0..4)
            .map(|i| {
                format!(
                    "http://127.0.0.1:{}{}",
                    io_ports[i],
                    node_roots[i].join("disk").display()
                )
            })
            .collect::<Vec<_>>();
        let creds = resources::test_credentials();

        let mut guard = ClusterGuard {
            children: (0..4)
                .map(|i| {
                    Some(spawn_rustfs_node(
                        &binary,
                        &node_roots[i],
                        io_ports[i],
                        admin_ports[i],
                        &volumes,
                        creds,
                    ))
                })
                .collect(),
            chmod_restore: None,
        };

        let initial_pids = guard
            .children
            .iter()
            .map(|c| c.as_ref().expect("child").id())
            .collect::<Vec<_>>();

        let cfg_path = PathBuf::from(std::env::var_os(CHILD_CFG_ENV).expect("child cfg path"));
        let write_kubectl_cfg = |metrics_dir: Option<&Path>| {
            let mut pods_map = serde_json::Map::new();
            for i in 0..4 {
                pods_map.insert(
                    format!("rustfs-{i}"),
                    serde_json::json!({
                        "io": io_ports[i],
                        "admin": admin_ports[i],
                    }),
                );
            }
            std::fs::write(
                &cfg_path,
                serde_json::json!({
                    "service_admin": admin_ports[0],
                    "pods": pods_map,
                    "metrics_dir": metrics_dir.map(|p| p.display().to_string()),
                })
                .to_string(),
            )
            .expect("write live cluster cfg");
        };
        write_kubectl_cfg(None);

        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(4)
            .enable_all()
            .build()
            .expect("tokio runtime");

        runtime.block_on(async {
            let http = reqwest::Client::builder()
                .timeout(Duration::from_secs(2))
                .build()
                .expect("http client");

            let wait_nodes_ready = |children: &mut [Option<Child>]| {
                let http = http.clone();
                let mut alive_checks = Vec::with_capacity(4);
                for (i, slot) in children.iter_mut().enumerate() {
                    let child = slot.as_mut().expect("running node");
                    assert!(
                        child.try_wait().expect("try_wait").is_none(),
                        "rustfs-{i} exited unexpectedly"
                    );
                    alive_checks.push(io_ports[i]);
                }
                async move {
                    let deadline = Instant::now() + Duration::from_secs(45);
                    for (i, port) in alive_checks.into_iter().enumerate() {
                        loop {
                            assert!(
                                Instant::now() < deadline,
                                "timed out waiting for rustfs-{i} /health/ready"
                            );
                            if let Ok(resp) = http
                                .get(format!("http://127.0.0.1:{port}/health/ready"))
                                .send()
                                .await
                                && resp.status().is_success()
                            {
                                break;
                            }
                            tokio::time::sleep(Duration::from_millis(150)).await;
                        }
                    }
                }
            };

            wait_nodes_ready(&mut guard.children).await;

            let wait_baseline_online = || async {
                let deadline = Instant::now() + Duration::from_secs(30);
                let mut last_status;
                loop {
                    match crate::rustfs::read_erasure_layout(
                        &format!("http://127.0.0.1:{}", admin_ports[0]),
                        "us-east-1",
                        creds.0,
                        creds.1,
                    )
                    .await
                    {
                        Ok(layout)
                            if layout.online_drives == 4
                                && layout.offline_drives == 0
                                && layout.unknown_drives == 0
                                && layout
                                    .servers
                                    .iter()
                                    .flat_map(|s| &s.drives)
                                    .all(|d| d.state == "ok") =>
                        {
                            return layout;
                        }
                        Ok(layout) => {
                            last_status = format!(
                                "online={} offline={} unknown={} servers={:?}",
                                layout.online_drives,
                                layout.offline_drives,
                                layout.unknown_drives,
                                layout
                                    .servers
                                    .iter()
                                    .map(|s| (
                                        &s.endpoint,
                                        s.drives.iter().map(|d| &d.state).collect::<Vec<_>>()
                                    ))
                                    .collect::<Vec<_>>()
                            );
                        }
                        Err(err) => {
                            last_status = format!("{err:#}");
                        }
                    }
                    assert!(
                        Instant::now() < deadline,
                        "timed out waiting for 4/4 online drives on live cluster; last: {last_status}"
                    );
                    tokio::time::sleep(Duration::from_millis(200)).await;
                }
            };

            let healthy_layout = wait_baseline_online().await;
            let baseline = RecoveryHealthBaseline::from_layout(&healthy_layout, super::now_ms())
                .expect("valid live 4-node baseline");
            let pods = (0..4)
                .map(|i| PodIdentity {
                    name: format!("rustfs-{i}"),
                    uid: format!("live-pod-{i}"),
                })
                .collect::<Vec<_>>();

            // Live Trial A: Kill rustfs-2, inject an unreadable (0000) MRF replay directory on
            // rustfs-2's disk before restart, wait until all 4 real nodes answer /health/ready=200
            // and 4/4 drives report "ok", prove attempt 1 blocks on mrfCheckpointReadable=false
            // on rustfs-2 while labeling the 3 unexposed stock V5 latches in unsupportedSignals,
            // then restore permissions (0755) without restarting rustfs-2 and verify live self-heal.
            {
                let mut killed = guard.children[2].take().expect("rustfs-2 running");
                killed.kill().expect("SIGKILL rustfs-2");
                let _ = killed.wait();
            }
            let mrf_dir = node_roots[2].join("disk/.rustfs.sys/buckets/.heal/mrf");
            std::fs::create_dir_all(&mrf_dir).expect("create rustfs-2 mrf dir");
            std::fs::set_permissions(&mrf_dir, std::fs::Permissions::from_mode(0o000))
                .expect("chmod 0000 rustfs-2 mrf dir");
            guard.chmod_restore = Some(mrf_dir.clone());

            let restarted_child = spawn_rustfs_node(
                &binary,
                &node_roots[2],
                io_ports[2],
                admin_ports[2],
                &volumes,
                creds,
            );
            let restarted_pid_node2 = restarted_child.id();
            guard.children[2] = Some(restarted_child);
            wait_nodes_ready(&mut guard.children).await;
            let _ = wait_baseline_online().await;

            let mut cluster = E2eConfig::defaults();
            cluster.timeout = Duration::from_secs(25);
            let trial_a_snapshots = Mutex::new(Vec::new());
            let mrf_dir_for_cb = mrf_dir.clone();
            let restored_mrf_perms = std::sync::atomic::AtomicBool::new(false);
            let trial_a_report = super::observe_recovery_health(
                &cluster,
                "http://127.0.0.1:19000",
                &baseline,
                &pods,
                "live-mrf-startup-transient-latch",
                "live-4node-trial-a",
                &|snapshot| {
                    let mut snaps = trial_a_snapshots.lock().expect("trial a lock");
                    if !restored_mrf_perms.load(std::sync::atomic::Ordering::SeqCst)
                        && snapshot
                            .subsystem_liveness
                            .as_ref()
                            .is_some_and(|l| l.mrf_checkpoint_readable == Some(false))
                    {
                        // Restore directory permissions only after an attempt observed and
                        // persisted the live unreadable MRF latch (checkpointReadable=false)
                        // while /health/ready and all 4 drives were already green.
                        std::fs::set_permissions(
                            &mrf_dir_for_cb,
                            std::fs::Permissions::from_mode(0o755),
                        )
                        .expect("restore 0755 on rustfs-2 mrf dir");
                        restored_mrf_perms.store(true, std::sync::atomic::Ordering::SeqCst);
                    }
                    snaps.push(snapshot.clone());
                    Ok(())
                },
            )
            .await
            .expect("live trial A observe_recovery_health");
            guard.chmod_restore = None;

            let a_snaps = trial_a_snapshots.into_inner().expect("trial A snapshots");
            assert!(
                trial_a_report.passed && trial_a_report.attempts >= 2,
                "expected live MRF self-heal after unreadable MRF latch blocked, got attempts={} passed={} violations={:?}",
                trial_a_report.attempts,
                trial_a_report.passed,
                trial_a_report.violations
            );
            trial_a_report
                .require_success()
                .expect("live trial A final report passes require_success");

            let a_latched = a_snaps
                .iter()
                .find(|snap| {
                    snap.subsystem_liveness
                        .as_ref()
                        .is_some_and(|l| l.mrf_checkpoint_readable == Some(false))
                })
                .expect("must observe live mrfCheckpointReadable=false snapshot before self-heal");
            assert!(!a_latched.passed);
            assert!(
                a_latched.readiness.len() == 4 && a_latched.readiness.iter().all(|r| r.ready),
                "all 4 real rustfs nodes were already /health/ready=200 while MRF latch was active"
            );
            assert_eq!(
                a_latched
                    .observation
                    .as_ref()
                    .expect("latched attempt layout")
                    .online_drives,
                4
            );
            let a_first_liveness = a_latched
                .subsystem_liveness
                .as_ref()
                .expect("latched attempt subsystem liveness");
            assert_eq!(a_first_liveness.mrf_checkpoint_readable, Some(false));
            let expected_node2 = baseline
                .server_endpoints
                .iter()
                .find(|ep| ep.ends_with(&format!(":{}", io_ports[2])))
                .cloned()
                .expect("node 2 endpoint in baseline");
            assert_eq!(a_first_liveness.mrf_unreadable_nodes, vec![expected_node2]);
            assert_eq!(
                a_first_liveness.unsupported_signals,
                vec![
                    "dirtyJournalInvalidated".to_string(),
                    "replicationStartupResyncPending".to_string(),
                    "rootRecoveryPending".to_string(),
                ]
            );

            let a_final_liveness = trial_a_report
                .subsystem_liveness
                .as_ref()
                .expect("trial A final liveness");
            assert_eq!(a_final_liveness.mrf_checkpoint_readable, Some(true));
            assert!(a_final_liveness.mrf_unreadable_nodes.is_empty());
            assert_eq!(
                a_final_liveness.scanner_recovery_state.as_deref(),
                Some("healthy")
            );
            assert_eq!(a_final_liveness.kms_degraded, Some(false));
            assert_eq!(a_final_liveness.audit_degraded, Some(false));
            assert_eq!(a_final_liveness.cutover_write_fence_active, Some(false));
            assert_eq!(a_final_liveness.root_recovery_pending, None);
            assert_eq!(a_final_liveness.dirty_journal_invalidated, None);
            assert_eq!(a_final_liveness.replication_startup_resync_pending, None);
            assert_eq!(
                a_final_liveness.unsupported_signals,
                vec![
                    "dirtyJournalInvalidated".to_string(),
                    "replicationStartupResyncPending".to_string(),
                    "rootRecoveryPending".to_string(),
                ]
            );

            // Live Trial B: Against the same 4 live running rustfs processes (answering healthy
            // V5 replicationMetrics + backgroundHeal + healResponsibilities + scanner?view=DETAIL),
            // expose per-Pod /proxy/metrics startup gauges pending on attempt 1 -> clear on attempt 2.
            let prom_dir = cluster_dir.path().join("pod-metrics");
            std::fs::create_dir_all(&prom_dir).expect("create pod-metrics dir");
            let write_pod_proms = |pending: bool| {
                for i in 0..4 {
                    let repl = if pending && i == 2 { 2 } else { 1 };
                    let root = if pending && i == 1 { 1 } else { 0 };
                    let dirty = if pending && i == 0 { 1 } else { 0 };
                    std::fs::write(
                        prom_dir.join(format!("rustfs-{i}.prom")),
                        format!(
                            "rustfs_replication_resync_startup_background_status{{mode=\"server\"}} {repl}\n\
                             rustfs_heal_root_recovery_pending {root}\n\
                             rustfs_scanner_dirty_journal_invalidated {dirty}\n"
                        ),
                    )
                    .expect("write pod prom");
                }
            };
            write_pod_proms(true);
            write_kubectl_cfg(Some(&prom_dir));

            cluster.timeout = Duration::from_secs(12);
            let trial_b_snapshots = Mutex::new(Vec::new());
            let trial_b_report = super::observe_recovery_health(
                &cluster,
                "http://127.0.0.1:19000",
                &baseline,
                &pods,
                "live-independent-startup-latches-vs-healthy-v5",
                "live-4node-trial-b",
                &|snapshot| {
                    let mut snaps = trial_b_snapshots.lock().expect("trial b lock");
                    if snaps.is_empty() {
                        write_pod_proms(false);
                    }
                    snaps.push(snapshot.clone());
                    Ok(())
                },
            )
            .await
            .expect("live trial B observe_recovery_health");

            let b_snaps = trial_b_snapshots.into_inner().expect("trial B snapshots");
            assert_eq!(trial_b_report.attempts, 2);
            assert!(trial_b_report.passed);
            trial_b_report
                .require_success()
                .expect("live trial B passes once independent startup gauges clear");
            assert!(!b_snaps[0].passed);
            let b_first_liveness = b_snaps[0]
                .subsystem_liveness
                .as_ref()
                .expect("trial B attempt 1 liveness");
            assert_eq!(b_first_liveness.mrf_checkpoint_readable, Some(true));
            assert_eq!(b_first_liveness.replication_startup_resync_pending, Some(true));
            assert_eq!(b_first_liveness.root_recovery_pending, Some(true));
            assert_eq!(b_first_liveness.dirty_journal_invalidated, Some(true));
            assert!(b_first_liveness.unsupported_signals.is_empty());

            let b_final_liveness = trial_b_report
                .subsystem_liveness
                .as_ref()
                .expect("trial B final liveness");
            assert_eq!(b_final_liveness.mrf_checkpoint_readable, Some(true));
            assert_eq!(b_final_liveness.root_recovery_pending, Some(false));
            assert_eq!(
                b_final_liveness.scanner_recovery_state.as_deref(),
                Some("healthy")
            );
            assert_eq!(b_final_liveness.dirty_journal_invalidated, Some(false));
            assert_eq!(b_final_liveness.replication_startup_resync_pending, Some(false));
            assert_eq!(b_final_liveness.audit_degraded, Some(false));
            assert_eq!(b_final_liveness.kms_degraded, Some(false));
            assert_eq!(b_final_liveness.cutover_write_fence_active, Some(false));
            assert!(b_final_liveness.unsupported_signals.is_empty());
            assert!(b_final_liveness.observation_errors.is_empty());

            if let Some(dir_raw) = std::env::var_os(RECEIPT_DIR_ENV) {
                let receipt_dir = PathBuf::from(dir_raw);
                std::fs::create_dir_all(&receipt_dir).expect("create receipt dir");
                std::fs::write(
                    receipt_dir.join("trial-a-attempt-1-recovery-health.json"),
                    serde_json::to_string_pretty(a_latched).expect("json"),
                )
                .expect("write trial A latched snapshot");
                std::fs::write(
                    receipt_dir.join("trial-a-final-recovery-health.json"),
                    serde_json::to_string_pretty(&trial_a_report).expect("json"),
                )
                .expect("write trial A final");
                std::fs::write(
                    receipt_dir.join("trial-b-attempt-1-recovery-health.json"),
                    serde_json::to_string_pretty(&b_snaps[0]).expect("json"),
                )
                .expect("write trial B attempt 1");
                std::fs::write(
                    receipt_dir.join("trial-b-final-recovery-health.json"),
                    serde_json::to_string_pretty(&trial_b_report).expect("json"),
                )
                .expect("write trial B final");
                let summary = serde_json::json!({
                    "rustfsBinary": binary.display().to_string(),
                    "rustfsBinarySha256": binary_sha256,
                    "rustfsVersion": version_text,
                    "deploymentId": baseline.deployment_id,
                    "nodes": (0..4).map(|i| serde_json::json!({
                        "pod": format!("rustfs-{i}"),
                        "ioEndpoint": format!("http://127.0.0.1:{}", io_ports[i]),
                        "adminEndpoint": format!("http://127.0.0.1:{}", admin_ports[i]),
                        "initialPid": initial_pids[i],
                        "restartedPid": (i == 2).then_some(restarted_pid_node2),
                    })).collect::<Vec<_>>(),
                    "trialA": {
                        "scenario": trial_a_report.scenario,
                        "attempts": trial_a_report.attempts,
                        "latchedAttempt": a_latched.attempts,
                        "latchedPassed": a_latched.passed,
                        "latchedViolations": a_latched.violations,
                        "finalPassed": trial_a_report.passed,
                        "unsupportedSignals": a_final_liveness.unsupported_signals,
                    },
                    "trialB": {
                        "scenario": trial_b_report.scenario,
                        "attempts": trial_b_report.attempts,
                        "attempt1Passed": b_snaps[0].passed,
                        "attempt1Violations": b_snaps[0].violations,
                        "finalPassed": trial_b_report.passed,
                        "unsupportedSignals": b_final_liveness.unsupported_signals,
                    }
                });
                std::fs::write(
                    receipt_dir.join("receipt-summary.json"),
                    serde_json::to_string_pretty(&summary).expect("json"),
                )
                .expect("write receipt summary");
            }
        });
    }
}
