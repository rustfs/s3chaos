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

use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeSet, time::Duration};

use crate::fault::{
    acknowledged_mutation::AcknowledgedMutationKind,
    config::FaultTestConfig,
    plan::FaultInjectionParameters,
    quorum::QuorumCaseClass,
    storage_recovery::StorageRecoveryCase,
    workload::{
        WorkloadHotspot, WorkloadOperationMix, WorkloadPayloadClass, WorkloadPayloadDistribution,
    },
};

pub const IO_EIO_SCENARIO: &str = "io-eio";
pub const POD_KILL_ONE_SCENARIO: &str = "pod-kill-one";
pub const POD_RESTART_STORM_SCENARIO: &str = "pod-restart-storm";
pub const NETWORK_PARTITION_ONE_SCENARIO: &str = "network-partition-one";
pub const NETWORK_PARTITION_WRITE_QUORUM_LOSS_SCENARIO: &str =
    "network-partition-write-quorum-loss";
pub const NETWORK_DELAY_SCENARIO: &str = "network-delay";
pub const NETWORK_LOSS_SCENARIO: &str = "network-loss";
pub const NETWORK_FLAKY_SCENARIO: &str = "network-flaky";
pub const NETWORK_ASYMMETRIC_PARTITION_SCENARIO: &str = "network-asymmetric-partition";
pub const NETWORK_CORRUPT_SCENARIO: &str = "network-corrupt";
pub const NETWORK_DUPLICATE_SCENARIO: &str = "network-duplicate";
pub const IO_READ_MISTAKE_SCENARIO: &str = "io-read-mistake";
pub const IO_LATENCY_SCENARIO: &str = "io-latency";
pub const DISK_FULL_SCENARIO: &str = "disk-full";
pub const IO_READ_ONLY_SCENARIO: &str = "io-read-only";
pub const IO_EIO_DURING_MULTIPART_SCENARIO: &str = "io-eio-during-multipart";
pub const POD_FAILURE_SCENARIO: &str = "pod-failure";
pub const POD_FAILURE_QUORUM_EDGE_SCENARIO: &str = "pod-failure-quorum-edge";
pub const STRESS_CPU_SCENARIO: &str = "stress-cpu";
pub const STRESS_MEMORY_SCENARIO: &str = "stress-memory";
pub const DM_FLAKEY_SCENARIO: &str = "dm-flakey";
pub const DM_DUST_SCENARIO: &str = "dm-dust";
pub const DM_DELAY_SCENARIO: &str = "dm-delay";
pub const LAZYFS_POWERLOSS_SCENARIO: &str = "lazyfs-powerloss";
pub const DM_FLAKEY_VERSIONED_HOT_SCENARIO: &str = "dm-flakey-versioned-hot";
pub const NODE_CRASH_PROXY_SCENARIO: &str = "node-crash-proxy";
pub const DM_DROP_WRITES_AFTER_ACK_PUT_SCENARIO: &str = "dm-drop-writes-after-ack-put";
pub const DM_DROP_WRITES_AFTER_ACK_OVERWRITE_SCENARIO: &str = "dm-drop-writes-after-ack-overwrite";
pub const DM_DROP_WRITES_AFTER_ACK_DELETE_MARKER_SCENARIO: &str =
    "dm-drop-writes-after-ack-delete-marker";
pub const DM_DROP_WRITES_AFTER_ACK_ZERO_BYTE_PUT_SCENARIO: &str =
    "dm-drop-writes-after-ack-zero-byte-put";
pub const DM_DROP_WRITES_AFTER_ACK_MULTIPART_COMPLETE_SCENARIO: &str =
    "dm-drop-writes-after-ack-multipart-complete";
pub const POD_CRASH_VERSIONED_HOT_SCENARIO: &str = "pod-crash-versioned-hot";
pub const WARP_UNDER_CHAOS_SCENARIO: &str = "warp-under-chaos";
pub const QUORUM_P_DM_EIO_SCENARIO: &str = "quorum-p-dm-eio";
pub const QUORUM_P_IO_FAULT_SCENARIO: &str = "quorum-p-io-fault";
pub const QUORUM_P_PLUS_ONE_IO_FAULT_SCENARIO: &str = "quorum-p-plus-one-io-fault";
pub const FRESH_VOLUME_REPLACEMENT_SCENARIO: &str = "fresh-volume-replacement";
pub const ADMIN_DECOMMISSION_SCENARIO: &str = "admin-decommission";
pub const ADMIN_REBALANCE_SCENARIO: &str = "admin-rebalance";
pub const ON_DISK_BITROT_SCENARIO: &str = "on-disk-bitrot";
pub const STALE_DISK_RETURN_DETECT_SCENARIO: &str = "stale-disk-return-detect";
pub const POD_GRACEFUL_RESTART_ONE_SCENARIO: &str = "pod-graceful-restart-one";
pub const ROLLING_RESTART_ALL_SCENARIO: &str = "rolling-restart-all";
pub const CLUSTER_COLD_RESTART_SCENARIO: &str = "cluster-cold-restart";
pub const IO_EIO_SAME_POD_TWO_VOLUMES_SCENARIO: &str = "io-eio-same-pod-two-volumes";
pub const NETWORK_PARTITION_DURING_HEAL_SCENARIO: &str = "network-partition-during-heal";
pub const CLOCK_SKEW_SCENARIO: &str = "clock-skew";
pub const CREDENTIAL_ROTATION_MID_LOAD_SCENARIO: &str = "credential-rotation-mid-load";
pub const NETWORK_SPLIT_BRAIN_SCENARIO: &str = "network-split-brain";
pub const METADATA_SHARD_CORRUPTION_SCENARIO: &str = "metadata-shard-corruption";
pub const EXPRESS_APPEND_RESET_SCENARIO: &str = "express-append-reset";
pub const EXPRESS_RENAME_KILL_SCENARIO: &str = "express-rename-kill";
pub const EXPRESS_SESSION_STORM_SCENARIO: &str = "express-session-storm";
pub const EXPRESS_ZONE_EXPAND_SCENARIO: &str = "express-zone-expand";
pub const EXPRESS_UPGRADE_SCENARIO: &str = "express-upgrade";
pub const EXPRESS_UNVERSIONED_BITROT_SCENARIO: &str = "express-unversioned-bitrot";
pub const EXPRESS_MPU_PRESSURE_SCENARIO: &str = "express-mpu-pressure";

const IOCHAOS_CRD: &str = "iochaos.chaos-mesh.org";
const PODCHAOS_CRD: &str = "podchaos.chaos-mesh.org";
const NETWORKCHAOS_CRD: &str = "networkchaos.chaos-mesh.org";
const TIMECHAOS_CRD: &str = "timechaos.chaos-mesh.org";
const STRESSCHAOS_CRD: &str = "stresschaos.chaos-mesh.org";
const DEFAULT_TARGET_PROOF: &[&str] = &[
    "run artifacts must include the selected Kubernetes object or host device identity before the fault is activated",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum FaultScenarioStatus {
    Executable,
    Planned,
}

impl FaultScenarioStatus {
    pub fn is_executable(self) -> bool {
        matches!(self, Self::Executable)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum FaultScenarioWorkloadProfile {
    Default,
    VersionedHotMutations,
    AckTriggeredQuietMutation,
    MultipartDuringFault,
    ExpressUnversioned,
}

impl FaultScenarioWorkloadProfile {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Default => "default",
            Self::VersionedHotMutations => "versioned-hot-mutations",
            Self::AckTriggeredQuietMutation => "ack-triggered-quiet-mutation",
            Self::MultipartDuringFault => "multipart-during-fault",
            Self::ExpressUnversioned => "express-unversioned",
        }
    }

    pub fn explicit_name(self) -> Option<&'static str> {
        match self {
            Self::Default => None,
            other => Some(other.as_str()),
        }
    }

    pub fn expected_versioning(self, env_value: bool) -> bool {
        if matches!(self, Self::ExpressUnversioned) {
            return false;
        }
        env_value
            || matches!(
                self,
                Self::VersionedHotMutations | Self::AckTriggeredQuietMutation
            )
    }

    fn apply_to_config(self, config: &mut FaultTestConfig) {
        match self {
            Self::Default => {}
            Self::ExpressUnversioned => {
                config.workload_versioning = false;
            }
            Self::VersionedHotMutations => {
                config.workload_versioning = true;
                config.workload_operation_mix =
                    versioned_hot_mutation_mix(config.workload.object_count);
                config.workload_payload_distribution = Some(versioned_hot_payload_distribution());
                config.workload_hotspot = Some(WorkloadHotspot {
                    object_percent: 10,
                    operation_percent: 80,
                });
            }
            Self::AckTriggeredQuietMutation => {
                config.workload_versioning = true;
            }
            Self::MultipartDuringFault => {
                // Every weight stays in 1..=100. Multipart is 10/15 of the
                // mixed phase so the fault window overlaps multipart PUTs
                // without dropping the other families the checker requires.
                config.workload_operation_mix = WorkloadOperationMix {
                    put: 1,
                    overwrite: 1,
                    get: 1,
                    list: 1,
                    delete: 1,
                    multipart: 10,
                };
            }
        }
    }
}

/// Scenarios held exactly at the read-quorum boundary: the fault must break
/// write quorum, so the mixed workload cannot carry an availability floor, but
/// every object committed before the fault must still read back with its
/// committed bytes while the fault is active. Losing those reads is a quorum
/// regression, not expected disruption.
pub fn requires_quorum_edge_read_survival(scenario: &str) -> bool {
    scenario == POD_FAILURE_QUORUM_EDGE_SCENARIO
}

/// Scenarios that keep the crashed node down after the drop_writes crash
/// boundary and prove the surviving servers keep serving before the device
/// is restored. The taint that quarantines the node keeps the replacement
/// Pod unscheduled, so no second injection is needed to hold it offline.
pub fn holds_node_down_after_crash(scenario: &str) -> bool {
    scenario == NODE_CRASH_PROXY_SCENARIO
}

pub fn acknowledged_mutation_kind(scenario: &str) -> Option<AcknowledgedMutationKind> {
    match scenario {
        DM_DROP_WRITES_AFTER_ACK_PUT_SCENARIO => Some(AcknowledgedMutationKind::Put),
        DM_DROP_WRITES_AFTER_ACK_OVERWRITE_SCENARIO => Some(AcknowledgedMutationKind::Overwrite),
        DM_DROP_WRITES_AFTER_ACK_DELETE_MARKER_SCENARIO => {
            Some(AcknowledgedMutationKind::DeleteMarker)
        }
        DM_DROP_WRITES_AFTER_ACK_ZERO_BYTE_PUT_SCENARIO => {
            Some(AcknowledgedMutationKind::ZeroBytePut)
        }
        DM_DROP_WRITES_AFTER_ACK_MULTIPART_COMPLETE_SCENARIO => {
            Some(AcknowledgedMutationKind::MultipartComplete)
        }
        _ => None,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum FaultPriority {
    P0,
    P1,
    P2,
    P3,
}

impl FaultPriority {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::P0 => "p0",
            Self::P1 => "p1",
            Self::P2 => "p2",
            Self::P3 => "p3",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum FaultBackend {
    ChaosMeshIoChaos,
    ChaosMeshPodChaos,
    ChaosMeshNetworkChaos,
    ChaosMeshTimeChaos,
    ChaosMeshStressChaos,
    DeviceMapper,
    /// Userspace FUSE page-cache amnesia fault backend (LazyFS) for proving
    /// fsync durability barriers under sudden power-loss cache drop.
    LazyFs,
    MinioWarpWithChaos,
    PlannedReliabilityWorkflow,
    /// kubectl-driven Pod lifecycle operations against the Tenant StatefulSet
    /// (graceful delete, ordered rolling restart, scale to zero and back);
    /// no Chaos Mesh CRD is involved.
    KubernetesLifecycle,
    /// Direct SSH fault backend targeting ephemeral Aliyun Spot clusters with
    /// ownership tag checks, ephemeral device whitelist, binary digest checks,
    /// bounded auto-rollback leases, and unconditional cleanup receipts.
    SshSpot,
}

impl FaultBackend {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ChaosMeshIoChaos => "chaos-mesh-io-chaos",
            Self::ChaosMeshPodChaos => "chaos-mesh-pod-chaos",
            Self::ChaosMeshNetworkChaos => "chaos-mesh-network-chaos",
            Self::ChaosMeshTimeChaos => "chaos-mesh-time-chaos",
            Self::ChaosMeshStressChaos => "chaos-mesh-stress-chaos",
            Self::DeviceMapper => "device-mapper",
            Self::LazyFs => "lazyfs",
            Self::MinioWarpWithChaos => "minio-warp-with-chaos",
            Self::PlannedReliabilityWorkflow => "planned-reliability-workflow",
            Self::KubernetesLifecycle => "kubernetes-lifecycle",
            Self::SshSpot => "ssh_spot",
        }
    }

    pub fn accepts_percent(self) -> bool {
        matches!(self, Self::ChaosMeshIoChaos | Self::MinioWarpWithChaos)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum FaultParameterSchema {
    None,
    QuorumIo,
    SamePodIo,
    IoLatency,
    NetworkDelay,
    NetworkLoss,
    NetworkCorrupt,
    NetworkDuplicate,
    /// Bursty correlated loss. Correlation is pinned high so a suite cannot
    /// collapse this scenario into steady `network-loss`.
    NetworkFlaky,
    ClockSkew,
    StressCpu,
    StressMemory,
    DmDust,
    DmDelay,
    LazyFs,
    Express,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum FaultIsolation {
    FreshTenant,
    ReusableTenant,
    DedicatedLinuxBlockDevice,
}

impl FaultIsolation {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::FreshTenant => "fresh-tenant",
            Self::ReusableTenant => "reusable-tenant",
            Self::DedicatedLinuxBlockDevice => "dedicated-linux-block-device",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum FaultImpactPolicy {
    ClientDisruptionRequired,
    ClientDisruptionOptional,
    /// The fault stays inside RustFS redundancy, so the run must prove the
    /// service kept serving: every committed object reads back while the
    /// fault is active and the mixed workload meets the configured success
    /// floor. Client disruption is evidence of a product defect, not of the
    /// fault being real.
    AvailabilityRequired,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DurabilityBugFamily {
    CommitMetadataLoss,
    DataShardLoss,
    SilentDataCorruption,
    VersionLineageLoss,
    QuorumViolation,
    RecoveryAvailabilityRegression,
    HealRegression,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DetectorQualification {
    GateCandidate,
    DiagnosticOnly,
}

pub const FAULT_DETECTOR_CONTRACT_REVISION: u8 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct FaultDetectorSpec {
    pub qualification: DetectorQualification,
    pub detects: &'static [DurabilityBugFamily],
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FaultDetectorContract {
    pub revision: u8,
    pub qualification: DetectorQualification,
    pub detects: Vec<DurabilityBugFamily>,
}

impl FaultDetectorContract {
    pub fn validate(&self) -> Result<()> {
        match self.revision {
            1 => self.validate_revision_1(),
            revision => {
                bail!("fault detector revision {revision} is unsupported; supported revisions: 1")
            }
        }
    }

    fn validate_revision_1(&self) -> Result<()> {
        ensure!(
            !self.detects.is_empty(),
            "fault detector must declare at least one durability bug family"
        );
        ensure!(
            self.detects.windows(2).all(|pair| pair[0] < pair[1]),
            "fault detector bug families must be a sorted unique canonical set"
        );
        Ok(())
    }
}

impl FaultDetectorSpec {
    const fn gate_candidate(detects: &'static [DurabilityBugFamily]) -> Self {
        Self {
            qualification: DetectorQualification::GateCandidate,
            detects,
        }
    }

    const fn diagnostic_only(detects: &'static [DurabilityBugFamily]) -> Self {
        Self {
            qualification: DetectorQualification::DiagnosticOnly,
            detects,
        }
    }

    fn validate(self, scenario: &str) -> Result<()> {
        ensure!(
            !self.detects.is_empty(),
            "fault scenario {scenario} detector must declare at least one durability bug family"
        );
        let mut normalized = self.detects.to_vec();
        normalized.sort();
        normalized.dedup();
        ensure!(
            normalized.len() == self.detects.len(),
            "fault scenario {scenario} detector contains duplicate durability bug families"
        );
        Ok(())
    }

    pub fn contract(self) -> FaultDetectorContract {
        let mut detects = self.detects.to_vec();
        detects.sort();
        detects.dedup();
        FaultDetectorContract {
            revision: FAULT_DETECTOR_CONTRACT_REVISION,
            qualification: self.qualification,
            detects,
        }
    }
}

impl FaultImpactPolicy {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ClientDisruptionRequired => "client-disruption-required",
            Self::ClientDisruptionOptional => "client-disruption-optional",
            Self::AvailabilityRequired => "availability-required",
        }
    }

    pub fn requires_client_disruption(self) -> bool {
        matches!(self, Self::ClientDisruptionRequired)
    }

    pub fn requires_availability(self) -> bool {
        matches!(self, Self::AvailabilityRequired)
    }

    /// The catalog's minimum per-family success floor for availability
    /// scenarios. Configuration may raise it for a run, never lower it, and
    /// artifact validation rejects a report that claims a lower floor.
    pub fn availability_floor_percent(self) -> Option<u8> {
        self.requires_availability()
            .then_some(AVAILABILITY_FLOOR_PERCENT)
    }
}

/// Catalog floor for `availability-required` scenarios: a pre-calibration
/// margin of one percent for port-forward reconnects. Live calibration may
/// tighten it to 100 through `RUSTFS_FAULT_TEST_MIN_AVAILABILITY_PERCENT`.
pub const AVAILABILITY_FLOOR_PERCENT: u8 = 99;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct FaultScenarioSpec {
    pub scenario: &'static str,
    pub case_name: &'static str,
    pub description: &'static str,
    pub priority: FaultPriority,
    pub backend: FaultBackend,
    pub status: FaultScenarioStatus,
    pub workload_profile: FaultScenarioWorkloadProfile,
    pub detector: FaultDetectorSpec,
    pub isolation: FaultIsolation,
    pub crds: &'static [&'static str],
    pub required_tools: &'static [&'static str],
    pub percent_supported: bool,
    pub param_schema: FaultParameterSchema,
    pub impact_policy: FaultImpactPolicy,
    pub boundary: &'static str,
    pub ci_phase: &'static str,
    pub target: &'static str,
    pub target_proof: &'static [&'static str],
    pub validation: &'static str,
    pub observability: &'static str,
    pub conflict_domain: &'static str,
}

impl FaultScenarioSpec {
    pub fn requires_static_storage(self) -> bool {
        self.isolation == FaultIsolation::DedicatedLinuxBlockDevice
    }

    pub fn requires_chaos_mesh(self) -> bool {
        !self.crds.is_empty()
    }

    pub fn requires_erasure_set_proof(self) -> bool {
        matches!(
            self.scenario,
            IO_EIO_SCENARIO
                | IO_EIO_DURING_MULTIPART_SCENARIO
                | IO_EIO_SAME_POD_TWO_VOLUMES_SCENARIO
                | NETWORK_PARTITION_WRITE_QUORUM_LOSS_SCENARIO
                | NETWORK_SPLIT_BRAIN_SCENARIO
                | POD_FAILURE_QUORUM_EDGE_SCENARIO
                | QUORUM_P_IO_FAULT_SCENARIO
                | QUORUM_P_DM_EIO_SCENARIO
                | QUORUM_P_PLUS_ONE_IO_FAULT_SCENARIO
        )
    }
}

/// Single-volume EIO scenarios whose live proof must show the fault stays
/// inside read and write quorum. `percent` on these scenarios is the IOChaos
/// sampling rate, not a count of volumes.
pub fn proves_single_volume_eio_tolerance(scenario: &str) -> bool {
    matches!(scenario, IO_EIO_SCENARIO | IO_EIO_DURING_MULTIPART_SCENARIO)
}

/// Fail closed unless two data mounts on one Pod are proven to share one
/// runtime erasure set.
pub fn assess_same_pod_two_volume_geometry(
    volumes_per_server: u32,
    distinct_data_mounts_on_pod: usize,
    shared_erasure_set: Option<bool>,
) -> Result<()> {
    ensure!(
        volumes_per_server >= 2,
        "same-pod two-volume fault fail-closed: tenant volumesPerServer is {volumes_per_server}; two volumes on one Pod are impossible"
    );
    ensure!(
        distinct_data_mounts_on_pod >= 2,
        "same-pod two-volume fault fail-closed: selected Pod exposes {distinct_data_mounts_on_pod} data mounts"
    );
    match shared_erasure_set {
        Some(true) => Ok(()),
        Some(false) => bail!(
            "same-pod two-volume fault fail-closed: the two volumes are not in one erasure set"
        ),
        None => bail!(
            "same-pod two-volume fault fail-closed: drive-to-volume binding cannot prove the two mounts share an erasure set"
        ),
    }
}

fn versioned_hot_mutation_mix(object_count: usize) -> WorkloadOperationMix {
    let mixed_count = object_count - object_count / 2;
    if mixed_count >= 10 {
        WorkloadOperationMix {
            put: 1,
            overwrite: 2,
            get: 1,
            list: 1,
            delete: 2,
            multipart: 3,
        }
    } else {
        WorkloadOperationMix::default()
    }
}

fn versioned_hot_payload_distribution() -> WorkloadPayloadDistribution {
    WorkloadPayloadDistribution {
        classes: vec![
            WorkloadPayloadClass {
                size_bytes: 4 * 1024,
                weight: 25,
            },
            WorkloadPayloadClass {
                size_bytes: 64 * 1024,
                weight: 25,
            },
            WorkloadPayloadClass {
                size_bytes: 2 * 1024 * 1024,
                weight: 30,
            },
            WorkloadPayloadClass {
                size_bytes: 8 * 1024 * 1024,
                weight: 20,
            },
        ],
    }
}

pub const FAULT_SCENARIO_CATALOG: &[FaultScenarioSpec] = &[
    FaultScenarioSpec {
        scenario: IO_EIO_SCENARIO,
        detector: FaultDetectorSpec::gate_candidate(&[
            DurabilityBugFamily::DataShardLoss,
            DurabilityBugFamily::SilentDataCorruption,
        ]),
        case_name: "fault_io_eio_preserves_committed_objects",
        description: "Inject Chaos Mesh IOChaos EIO into one RustFS data volume and verify committed S3 objects remain readable with matching hashes after recovery.",
        priority: FaultPriority::P0,
        backend: FaultBackend::ChaosMeshIoChaos,
        status: FaultScenarioStatus::Executable,
        workload_profile: FaultScenarioWorkloadProfile::Default,
        isolation: FaultIsolation::FreshTenant,
        crds: &[IOCHAOS_CRD],
        required_tools: &[],
        percent_supported: true,
        param_schema: FaultParameterSchema::None,
        impact_policy: FaultImpactPolicy::AvailabilityRequired,
        boundary: "rustfs-workload/fault-injection",
        ci_phase: "faults",
        target: "one RustFS container data volume selected by tenant label and configured RustFS volume path",
        target_proof: DEFAULT_TARGET_PROOF,
        validation: "prefill succeeds before injection, every committed object remains readable while IOChaos is active, the mixed workload meets the availability floor, committed PUTs are GET+sha256 verified after recovery, and successful GETs cannot return corrupt bytes",
        observability: "history.jsonl, workload-summary.json, checker-report.json, chaos-manifest.yaml, chaos-describe*.txt, Kubernetes snapshot artifacts",
        conflict_domain: "fresh Tenant/PVC/PV fixture and run-scoped IOChaos cleanup",
    },
    FaultScenarioSpec {
        scenario: IO_EIO_DURING_MULTIPART_SCENARIO,
        detector: FaultDetectorSpec::gate_candidate(&[
            DurabilityBugFamily::DataShardLoss,
            DurabilityBugFamily::SilentDataCorruption,
        ]),
        case_name: "fault_io_eio_during_multipart_preserves_committed_objects",
        description: "Inject Chaos Mesh IOChaos EIO into one RustFS data volume while the mixed phase is multipart-majority, and verify a faulted part upload cannot become a successful short object.",
        priority: FaultPriority::P0,
        backend: FaultBackend::ChaosMeshIoChaos,
        status: FaultScenarioStatus::Executable,
        workload_profile: FaultScenarioWorkloadProfile::MultipartDuringFault,
        isolation: FaultIsolation::FreshTenant,
        crds: &[IOCHAOS_CRD],
        required_tools: &[],
        percent_supported: true,
        param_schema: FaultParameterSchema::None,
        impact_policy: FaultImpactPolicy::AvailabilityRequired,
        boundary: "rustfs-workload/multipart-during-io-fault",
        ci_phase: "faults",
        target: "one RustFS container data volume selected by tenant label and configured RustFS volume path, exercised by multipart PUT/complete traffic",
        target_proof: DEFAULT_TARGET_PROOF,
        validation: "prefill succeeds before injection, every committed object remains readable while IOChaos is active, the mixed workload meets the availability floor, multipart completions that succeed still GET+sha256 verify, and a failed part upload is not readable as a complete object",
        observability: "history.jsonl, workload-summary.json, checker-report.json, chaos-manifest.yaml, chaos-describe*.txt, Kubernetes snapshot artifacts",
        conflict_domain: "fresh Tenant/PVC/PV fixture and run-scoped IOChaos cleanup",
    },
    FaultScenarioSpec {
        scenario: POD_KILL_ONE_SCENARIO,
        detector: FaultDetectorSpec::gate_candidate(&[
            DurabilityBugFamily::DataShardLoss,
            DurabilityBugFamily::RecoveryAvailabilityRegression,
        ]),
        case_name: "fault_pod_kill_one_preserves_committed_objects",
        description: "Inject Chaos Mesh PodChaos against one RustFS Pod and verify StatefulSet recovery preserves committed S3 objects.",
        priority: FaultPriority::P0,
        backend: FaultBackend::ChaosMeshPodChaos,
        status: FaultScenarioStatus::Executable,
        workload_profile: FaultScenarioWorkloadProfile::Default,
        isolation: FaultIsolation::ReusableTenant,
        crds: &[PODCHAOS_CRD],
        required_tools: &[],
        percent_supported: false,
        param_schema: FaultParameterSchema::None,
        impact_policy: FaultImpactPolicy::AvailabilityRequired,
        boundary: "rustfs-workload/pod-recovery",
        ci_phase: "faults",
        target: "one RustFS Pod selected by tenant label",
        target_proof: DEFAULT_TARGET_PROOF,
        validation: "the killed Pod is recreated, Tenant returns Ready, every committed object remains readable with its hash while the fault is active and the mixed workload meets the availability floor, RustFS reports every drive ok and every Pod ready after recovery, fresh post-recovery writes succeed, and committed PUTs remain readable with matching hashes",
        observability: "history.jsonl, workload-summary.json, checker-report.json, podchaos manifest/describe/yaml, Pod restart counts, current and previous RustFS logs",
        conflict_domain: "run-scoped PodChaos resource and one target Pod; can reuse a ready Tenant after the prior scenario has cleaned up",
    },
    FaultScenarioSpec {
        scenario: POD_RESTART_STORM_SCENARIO,
        detector: FaultDetectorSpec::gate_candidate(&[
            DurabilityBugFamily::DataShardLoss,
            DurabilityBugFamily::RecoveryAvailabilityRegression,
        ]),
        case_name: "fault_pod_restart_storm_preserves_committed_objects",
        description: "Hold a Chaos Mesh Schedule that SIGKILLs the highest-ordinal RustFS Pod every 15 seconds while the workload runs, and verify peers keep serving committed objects.",
        priority: FaultPriority::P1,
        backend: FaultBackend::ChaosMeshPodChaos,
        status: FaultScenarioStatus::Executable,
        workload_profile: FaultScenarioWorkloadProfile::Default,
        isolation: FaultIsolation::ReusableTenant,
        crds: &[PODCHAOS_CRD, "schedules.chaos-mesh.org"],
        required_tools: &[],
        percent_supported: false,
        param_schema: FaultParameterSchema::None,
        impact_policy: FaultImpactPolicy::AvailabilityRequired,
        boundary: "rustfs-workload/pod-restart-storm",
        ci_phase: "faults",
        target: "the highest-ordinal RustFS Pod, killed with gracePeriod 0 on a 15s Schedule for the fault window; mode one is pinned to that Pod so the port-forward target is not the victim",
        target_proof: &[
            "the Schedule manifest names exactly one RustFS Pod ordinal",
            "activation waits until that Pod's UID disappears at least once and the Schedule status field time is set",
            "the Schedule object remains armed for the workload; individual later kills are not counted",
        ],
        validation: "at least one kill of the selected Pod is observed before the workload, the Schedule stays armed while the mixed workload runs, every committed object remains readable and the workload meets the availability floor, and after the Schedule is deleted the Tenant returns Ready with committed objects intact",
        observability: "history.jsonl, workload-summary.json, checker-report.json, schedule manifest/describe/yaml, Pod UIDs, RustFS logs",
        conflict_domain: "run-scoped Schedule and the PodChaos children it owns; can reuse a ready Tenant after cleanup",
    },
    FaultScenarioSpec {
        scenario: NETWORK_PARTITION_ONE_SCENARIO,
        detector: FaultDetectorSpec::gate_candidate(&[
            DurabilityBugFamily::RecoveryAvailabilityRegression,
            DurabilityBugFamily::SilentDataCorruption,
        ]),
        case_name: "fault_network_partition_one_preserves_committed_objects",
        description: "Inject Chaos Mesh NetworkChaos that partitions one RustFS Pod from its peers and verify recovery does not lose or corrupt committed objects.",
        priority: FaultPriority::P1,
        backend: FaultBackend::ChaosMeshNetworkChaos,
        status: FaultScenarioStatus::Executable,
        workload_profile: FaultScenarioWorkloadProfile::Default,
        isolation: FaultIsolation::ReusableTenant,
        crds: &[NETWORKCHAOS_CRD],
        required_tools: &[],
        percent_supported: false,
        param_schema: FaultParameterSchema::None,
        impact_policy: FaultImpactPolicy::AvailabilityRequired,
        boundary: "rustfs-workload/network-partition",
        ci_phase: "faults",
        target: "one RustFS Pod selected by tenant label with peer traffic disrupted inside the e2e namespace",
        target_proof: DEFAULT_TARGET_PROOF,
        validation: "network disruption is active during workload, every committed object remains readable with its hash from the surviving peers and the mixed workload meets the availability floor, successful reads never return wrong hashes, committed PUTs remain readable after heal, RustFS reports every drive ok and every Pod ready, fresh post-recovery writes succeed, and Tenant recovers Ready",
        observability: "history.jsonl, workload-summary.json, checker-report.json, networkchaos manifest/describe/yaml, endpoints, events, and RustFS logs",
        conflict_domain: "run-scoped NetworkChaos resource; must not overlap with PodChaos or IOChaos in the same Tenant",
    },
    FaultScenarioSpec {
        scenario: NETWORK_ASYMMETRIC_PARTITION_SCENARIO,
        detector: FaultDetectorSpec::gate_candidate(&[
            DurabilityBugFamily::RecoveryAvailabilityRegression,
            DurabilityBugFamily::SilentDataCorruption,
        ]),
        case_name: "fault_network_asymmetric_partition_preserves_committed_objects",
        description: "Inject Chaos Mesh NetworkChaos partition with direction to, so packets from one RustFS Pod toward its peers are dropped while the reverse path stays open.",
        priority: FaultPriority::P1,
        backend: FaultBackend::ChaosMeshNetworkChaos,
        status: FaultScenarioStatus::Executable,
        workload_profile: FaultScenarioWorkloadProfile::Default,
        isolation: FaultIsolation::ReusableTenant,
        crds: &[NETWORKCHAOS_CRD],
        required_tools: &[],
        percent_supported: false,
        param_schema: FaultParameterSchema::None,
        impact_policy: FaultImpactPolicy::AvailabilityRequired,
        boundary: "rustfs-workload/network-asymmetric-partition",
        ci_phase: "faults",
        target: "one RustFS Pod selected by tenant label; only source-to-peer packets are partitioned",
        target_proof: DEFAULT_TARGET_PROOF,
        validation: "the rendered NetworkChaos uses direction to rather than both, every committed object remains readable with its hash while the one-way partition is active, the mixed workload meets the availability floor, successful reads never return wrong hashes, and Tenant recovers Ready after the partition is removed",
        observability: "history.jsonl, workload-summary.json, checker-report.json, networkchaos manifest/describe/yaml, endpoints, events, and RustFS logs",
        conflict_domain: "run-scoped NetworkChaos resource; must not overlap with PodChaos or IOChaos in the same Tenant",
    },
    FaultScenarioSpec {
        scenario: NETWORK_PARTITION_WRITE_QUORUM_LOSS_SCENARIO,
        detector: FaultDetectorSpec::gate_candidate(&[
            DurabilityBugFamily::QuorumViolation,
            DurabilityBugFamily::CommitMetadataLoss,
        ]),
        case_name: "fault_network_partition_write_quorum_loss_preserves_committed_state",
        description: "Partition two of the four RustFS Pods from all peers at once after a bounded-age RustFS admin runtime snapshot proves their server/drive membership in one symmetric erasure set, driving the cluster below write quorum while read quorum can survive, and verify committed state is intact after heal.",
        priority: FaultPriority::P1,
        backend: FaultBackend::ChaosMeshNetworkChaos,
        status: FaultScenarioStatus::Executable,
        workload_profile: FaultScenarioWorkloadProfile::Default,
        isolation: FaultIsolation::ReusableTenant,
        crds: &[NETWORKCHAOS_CRD],
        required_tools: &[],
        percent_supported: false,
        param_schema: FaultParameterSchema::None,
        impact_policy: FaultImpactPolicy::ClientDisruptionRequired,
        boundary: "rustfs-workload/network-partition-write-quorum",
        ci_phase: "faults",
        target: "exactly two RustFS Pods selected by tenant label, fully isolated from the remaining peers (and each other); actual injected source records at activation and after workload must identify servers whose runtime drive membership crosses the write-quorum boundary while retaining read quorum",
        target_proof: &[
            "live target proof must bind Tenant geometry and unique Ready Pod identities to bounded-age RustFS admin runtime set/parity and server/drive data before fault activation",
            "the selected target set must contain exactly two RustFS Pods",
        ],
        validation: "the runner stages multipart uploads before the fault, binds Tenant server/volume width and unique Ready Pod identities to RustFS admin runtime set/parity and drive-membership data fetched by a signed request no more than five seconds before fault apply, then proves the actual two-Pod partition leaves read quorum but not write quorum at activation and after workload; every PUT, DELETE, and staged multipart completion during the outage is recorded in history and must fail, time out, or remain unknown; 404 is not quorum-loss evidence; successful reads never return wrong hashes; after heal every committed object and version is re-readable with intact content (post-return zero-loss), and Tenant recovers Ready",
        observability: "history.jsonl, workload-summary.json, checker-report.json, checker-pre-recommit-report.json, networkchaos manifest/describe/yaml, endpoints, events, and RustFS logs",
        conflict_domain: "run-scoped NetworkChaos resource; must not overlap with PodChaos or IOChaos in the same Tenant",
    },
    FaultScenarioSpec {
        scenario: NETWORK_DELAY_SCENARIO,
        detector: FaultDetectorSpec::gate_candidate(&[
            DurabilityBugFamily::RecoveryAvailabilityRegression,
            DurabilityBugFamily::SilentDataCorruption,
        ]),
        case_name: "fault_network_delay_preserves_object_model",
        description: "Inject NetworkChaos delay into one RustFS Pod peer path and verify the S3 object model remains explainable.",
        priority: FaultPriority::P1,
        backend: FaultBackend::ChaosMeshNetworkChaos,
        status: FaultScenarioStatus::Executable,
        workload_profile: FaultScenarioWorkloadProfile::Default,
        isolation: FaultIsolation::ReusableTenant,
        crds: &[NETWORKCHAOS_CRD],
        required_tools: &[],
        percent_supported: false,
        param_schema: FaultParameterSchema::NetworkDelay,
        impact_policy: FaultImpactPolicy::ClientDisruptionOptional,
        boundary: "rustfs-workload/network-delay",
        ci_phase: "faults",
        target: "one RustFS Pod selected by tenant label with delayed peer traffic inside the e2e namespace",
        target_proof: DEFAULT_TARGET_PROOF,
        validation: "successful reads match a committed value, stable live keys are listed, and recovery preserves the object model",
        observability: "history.jsonl, checker reports, networkchaos manifest/describe/yaml, endpoints, events, and RustFS logs",
        conflict_domain: "run-scoped NetworkChaos resource; must not overlap with other network faults in the same Tenant",
    },
    FaultScenarioSpec {
        scenario: NETWORK_LOSS_SCENARIO,
        detector: FaultDetectorSpec::gate_candidate(&[
            DurabilityBugFamily::RecoveryAvailabilityRegression,
            DurabilityBugFamily::SilentDataCorruption,
        ]),
        case_name: "fault_network_loss_preserves_object_model",
        description: "Inject NetworkChaos packet loss into one RustFS Pod peer path and verify object-model correctness after recovery.",
        priority: FaultPriority::P1,
        backend: FaultBackend::ChaosMeshNetworkChaos,
        status: FaultScenarioStatus::Executable,
        workload_profile: FaultScenarioWorkloadProfile::Default,
        isolation: FaultIsolation::ReusableTenant,
        crds: &[NETWORKCHAOS_CRD],
        required_tools: &[],
        percent_supported: false,
        param_schema: FaultParameterSchema::NetworkLoss,
        impact_policy: FaultImpactPolicy::ClientDisruptionRequired,
        boundary: "rustfs-workload/network-loss",
        ci_phase: "faults",
        target: "one RustFS Pod selected by tenant label with lossy peer traffic inside the e2e namespace",
        target_proof: DEFAULT_TARGET_PROOF,
        validation: "successful reads match a committed value, failed operations are explainable, and recovery preserves the object model",
        observability: "history.jsonl, checker reports, networkchaos manifest/describe/yaml, endpoints, events, and RustFS logs",
        conflict_domain: "run-scoped NetworkChaos resource; must not overlap with other network faults in the same Tenant",
    },
    FaultScenarioSpec {
        scenario: NETWORK_FLAKY_SCENARIO,
        detector: FaultDetectorSpec::gate_candidate(&[
            DurabilityBugFamily::RecoveryAvailabilityRegression,
            DurabilityBugFamily::SilentDataCorruption,
        ]),
        case_name: "fault_network_flaky_preserves_object_model",
        description: "Inject bursty NetworkChaos packet loss. Correlation is required to stay at or above 75 so the loss comes in bursts, which steady network-loss does not require. One NetworkChaos accepts a single action, so this scenario does not also corrupt packets or toggle a timed on/off gate.",
        priority: FaultPriority::P1,
        backend: FaultBackend::ChaosMeshNetworkChaos,
        status: FaultScenarioStatus::Executable,
        workload_profile: FaultScenarioWorkloadProfile::Default,
        isolation: FaultIsolation::ReusableTenant,
        crds: &[NETWORKCHAOS_CRD],
        required_tools: &[],
        percent_supported: false,
        param_schema: FaultParameterSchema::NetworkFlaky,
        impact_policy: FaultImpactPolicy::ClientDisruptionOptional,
        boundary: "rustfs-workload/network-flaky",
        ci_phase: "faults",
        target: "one RustFS Pod selected by tenant label with bursty lossy peer traffic inside the e2e namespace",
        target_proof: DEFAULT_TARGET_PROOF,
        validation: "loss correlation is at least 75 and loss stays at or below 40 percent, successful reads match a committed value, and recovery preserves the object model",
        observability: "history.jsonl, checker reports, networkchaos manifest/describe/yaml, endpoints, events, and RustFS logs",
        conflict_domain: "run-scoped NetworkChaos resource; must not overlap with other network faults in the same Tenant",
    },
    FaultScenarioSpec {
        scenario: NETWORK_CORRUPT_SCENARIO,
        detector: FaultDetectorSpec::gate_candidate(&[DurabilityBugFamily::SilentDataCorruption]),
        case_name: "fault_network_corrupt_preserves_object_model",
        description: "Inject NetworkChaos packet corruption into one RustFS Pod peer path and verify successful S3 reads never return corrupt bytes.",
        priority: FaultPriority::P1,
        backend: FaultBackend::ChaosMeshNetworkChaos,
        status: FaultScenarioStatus::Executable,
        workload_profile: FaultScenarioWorkloadProfile::Default,
        isolation: FaultIsolation::ReusableTenant,
        crds: &[NETWORKCHAOS_CRD],
        required_tools: &[],
        percent_supported: false,
        param_schema: FaultParameterSchema::NetworkCorrupt,
        impact_policy: FaultImpactPolicy::AvailabilityRequired,
        boundary: "rustfs-workload/network-corrupt",
        ci_phase: "faults",
        target: "one RustFS Pod selected by tenant label with corrupted peer traffic inside the e2e namespace",
        target_proof: DEFAULT_TARGET_PROOF,
        validation: "successful reads match a committed value and recovery preserves the object model",
        observability: "history.jsonl, checker reports, networkchaos manifest/describe/yaml, endpoints, events, and RustFS logs",
        conflict_domain: "run-scoped NetworkChaos resource; must not overlap with other network faults in the same Tenant",
    },
    FaultScenarioSpec {
        scenario: NETWORK_DUPLICATE_SCENARIO,
        detector: FaultDetectorSpec::gate_candidate(&[DurabilityBugFamily::SilentDataCorruption]),
        case_name: "fault_network_duplicate_preserves_object_model",
        description: "Inject NetworkChaos packet duplication into one RustFS Pod peer path and verify object-model correctness after recovery.",
        priority: FaultPriority::P1,
        backend: FaultBackend::ChaosMeshNetworkChaos,
        status: FaultScenarioStatus::Executable,
        workload_profile: FaultScenarioWorkloadProfile::Default,
        isolation: FaultIsolation::ReusableTenant,
        crds: &[NETWORKCHAOS_CRD],
        required_tools: &[],
        percent_supported: false,
        param_schema: FaultParameterSchema::NetworkDuplicate,
        impact_policy: FaultImpactPolicy::ClientDisruptionOptional,
        boundary: "rustfs-workload/network-duplicate",
        ci_phase: "faults",
        target: "one RustFS Pod selected by tenant label with duplicated peer traffic inside the e2e namespace",
        target_proof: DEFAULT_TARGET_PROOF,
        validation: "successful reads match a committed value and recovery preserves the object model",
        observability: "history.jsonl, checker reports, networkchaos manifest/describe/yaml, endpoints, events, and RustFS logs",
        conflict_domain: "run-scoped NetworkChaos resource; must not overlap with other network faults in the same Tenant",
    },
    FaultScenarioSpec {
        scenario: IO_READ_MISTAKE_SCENARIO,
        detector: FaultDetectorSpec::gate_candidate(&[DurabilityBugFamily::SilentDataCorruption]),
        case_name: "fault_io_read_mistake_rejects_corrupt_reads",
        description: "Inject Chaos Mesh IOChaos mistake on RustFS read paths and verify RustFS never returns corrupt object bytes as successful S3 reads.",
        priority: FaultPriority::P1,
        backend: FaultBackend::ChaosMeshIoChaos,
        status: FaultScenarioStatus::Executable,
        workload_profile: FaultScenarioWorkloadProfile::Default,
        isolation: FaultIsolation::FreshTenant,
        crds: &[IOCHAOS_CRD],
        required_tools: &[],
        percent_supported: true,
        param_schema: FaultParameterSchema::None,
        impact_policy: FaultImpactPolicy::ClientDisruptionOptional,
        boundary: "rustfs-workload/data-integrity",
        ci_phase: "faults",
        target: "one RustFS data volume read path selected by tenant label and configured RustFS volume path",
        target_proof: DEFAULT_TARGET_PROOF,
        validation: "successful GET responses must match the committed hash; RustFS may fail or repair reads but must not return wrong bytes with a successful status",
        observability: "history.jsonl, checker-report.json with successful_corrupted_reads, iochaos manifest/describe/yaml, RustFS logs, events",
        conflict_domain: "fresh Tenant/PVC/PV fixture and run-scoped IOChaos mistake resource",
    },
    FaultScenarioSpec {
        scenario: IO_LATENCY_SCENARIO,
        detector: FaultDetectorSpec::gate_candidate(&[
            DurabilityBugFamily::RecoveryAvailabilityRegression,
            DurabilityBugFamily::SilentDataCorruption,
        ]),
        case_name: "fault_io_latency_preserves_object_model",
        description: "Inject Chaos Mesh IOChaos latency on RustFS data paths and verify delayed storage does not corrupt the S3 object model.",
        priority: FaultPriority::P1,
        backend: FaultBackend::ChaosMeshIoChaos,
        status: FaultScenarioStatus::Executable,
        workload_profile: FaultScenarioWorkloadProfile::Default,
        isolation: FaultIsolation::FreshTenant,
        crds: &[IOCHAOS_CRD],
        required_tools: &[],
        percent_supported: true,
        param_schema: FaultParameterSchema::IoLatency,
        impact_policy: FaultImpactPolicy::ClientDisruptionOptional,
        boundary: "rustfs-workload/storage-latency",
        ci_phase: "faults",
        target: "one RustFS data volume selected by tenant label with READ/WRITE operations delayed",
        target_proof: DEFAULT_TARGET_PROOF,
        validation: "successful reads match a committed value, timed out operations remain explainable, and recovery preserves the object model",
        observability: "history.jsonl, checker reports, iochaos manifest/describe/yaml, RustFS logs, events",
        conflict_domain: "fresh Tenant/PVC/PV fixture and run-scoped IOChaos latency resource",
    },
    FaultScenarioSpec {
        scenario: DISK_FULL_SCENARIO,
        detector: FaultDetectorSpec::gate_candidate(&[
            DurabilityBugFamily::CommitMetadataLoss,
            DurabilityBugFamily::DataShardLoss,
        ]),
        case_name: "fault_disk_full_preserves_committed_objects",
        description: "Inject ENOSPC on writes to one RustFS data volume and verify committed objects survive storage pressure and recovery.",
        priority: FaultPriority::P1,
        backend: FaultBackend::ChaosMeshIoChaos,
        status: FaultScenarioStatus::Executable,
        workload_profile: FaultScenarioWorkloadProfile::Default,
        isolation: FaultIsolation::FreshTenant,
        crds: &[IOCHAOS_CRD],
        required_tools: &[],
        percent_supported: true,
        param_schema: FaultParameterSchema::None,
        impact_policy: FaultImpactPolicy::AvailabilityRequired,
        boundary: "rustfs-workload/storage-pressure",
        ci_phase: "faults",
        target: "one RustFS data volume selected by tenant label with WRITE operations returning ENOSPC",
        target_proof: DEFAULT_TARGET_PROOF,
        validation: "new writes may fail with ENOSPC, but previously committed PUTs remain readable after IOChaos recovery",
        observability: "history.jsonl, checker-report.json, fault-evidence.json, IOChaos manifest/status, events, RustFS logs",
        conflict_domain: "fresh Tenant/PVC/PV fixture and run-scoped IOChaos cleanup without consuming node disk capacity",
    },
    FaultScenarioSpec {
        scenario: IO_READ_ONLY_SCENARIO,
        detector: FaultDetectorSpec::gate_candidate(&[
            DurabilityBugFamily::CommitMetadataLoss,
            DurabilityBugFamily::DataShardLoss,
        ]),
        case_name: "fault_io_read_only_preserves_committed_objects",
        description: "Inject IOChaos EROFS on writes to one RustFS data volume. This is the Chaos Mesh stand-in for a read-only disk; it does not remount the volume.",
        priority: FaultPriority::P1,
        backend: FaultBackend::ChaosMeshIoChaos,
        status: FaultScenarioStatus::Executable,
        workload_profile: FaultScenarioWorkloadProfile::Default,
        isolation: FaultIsolation::FreshTenant,
        crds: &[IOCHAOS_CRD],
        required_tools: &[],
        percent_supported: true,
        param_schema: FaultParameterSchema::None,
        impact_policy: FaultImpactPolicy::AvailabilityRequired,
        boundary: "rustfs-workload/read-only-volume",
        ci_phase: "faults",
        target: "one RustFS data volume selected by tenant label with WRITE operations returning EROFS",
        target_proof: DEFAULT_TARGET_PROOF,
        validation: "writes to the selected volume fail with EROFS, previously committed PUTs remain readable during the fault and after recovery, and the mixed workload meets the availability floor",
        observability: "history.jsonl, checker-report.json, fault-evidence.json, IOChaos manifest/status, events, RustFS logs",
        conflict_domain: "fresh Tenant/PVC/PV fixture and run-scoped IOChaos cleanup; does not remount a host filesystem",
    },
    FaultScenarioSpec {
        scenario: POD_FAILURE_SCENARIO,
        detector: FaultDetectorSpec::gate_candidate(&[
            DurabilityBugFamily::DataShardLoss,
            DurabilityBugFamily::RecoveryAvailabilityRegression,
        ]),
        case_name: "fault_pod_failure_preserves_object_model",
        description: "Inject Chaos Mesh PodChaos pod-failure against one RustFS Pod and verify object-model correctness after recovery.",
        priority: FaultPriority::P1,
        backend: FaultBackend::ChaosMeshPodChaos,
        status: FaultScenarioStatus::Executable,
        workload_profile: FaultScenarioWorkloadProfile::Default,
        isolation: FaultIsolation::ReusableTenant,
        crds: &[PODCHAOS_CRD],
        required_tools: &[],
        percent_supported: false,
        param_schema: FaultParameterSchema::None,
        impact_policy: FaultImpactPolicy::AvailabilityRequired,
        boundary: "rustfs-workload/pod-failure",
        ci_phase: "faults",
        target: "one RustFS Pod selected by tenant label and failed for the scenario duration",
        target_proof: DEFAULT_TARGET_PROOF,
        validation: "the failed Pod recovers, Tenant returns Ready, every committed object remains readable with its hash while one Pod is down and the mixed workload meets the availability floor, RustFS reports every drive ok and every Pod ready after recovery, fresh post-recovery writes succeed, and the S3 object model remains explainable",
        observability: "history.jsonl, checker reports, podchaos manifest/describe/yaml, Pod restart counts, current and previous RustFS logs",
        conflict_domain: "run-scoped PodChaos resource and one target Pod; can reuse a ready Tenant after the prior scenario has cleaned up",
    },
    FaultScenarioSpec {
        scenario: POD_FAILURE_QUORUM_EDGE_SCENARIO,
        detector: FaultDetectorSpec::gate_candidate(&[
            DurabilityBugFamily::QuorumViolation,
            DurabilityBugFamily::DataShardLoss,
            DurabilityBugFamily::RecoveryAvailabilityRegression,
        ]),
        case_name: "fault_pod_failure_quorum_edge_keeps_reads_and_rejects_writes",
        description: "Fail two RustFS Pods at once after a bounded-age RustFS admin runtime snapshot proves their drive membership in one symmetric erasure set leaves the surviving shards at read quorum but below write quorum (the parity boundary of a four-server EC 2+2 set; geometries where two servers are not that boundary fail closed), and verify committed reads survive while every mutation is rejected.",
        priority: FaultPriority::P0,
        backend: FaultBackend::ChaosMeshPodChaos,
        status: FaultScenarioStatus::Executable,
        workload_profile: FaultScenarioWorkloadProfile::Default,
        isolation: FaultIsolation::ReusableTenant,
        crds: &[PODCHAOS_CRD],
        required_tools: &[],
        percent_supported: false,
        param_schema: FaultParameterSchema::None,
        impact_policy: FaultImpactPolicy::ClientDisruptionRequired,
        boundary: "rustfs-workload/pod-failure-quorum-edge",
        ci_phase: "faults",
        target: "exactly two RustFS Pods selected by tenant label and failed for the scenario duration; the actual injected PodChaos records at activation and after workload must identify servers whose runtime drive membership crosses the write-quorum boundary while retaining read quorum",
        target_proof: &[
            "live target proof must bind Tenant geometry and unique Ready Pod identities to bounded-age RustFS admin runtime set/parity and server/drive data before fault activation",
            "the selected target set must contain exactly the planned number of RustFS Pods, recorded with their UIDs alongside the complete non-target Pod set",
        ],
        validation: "the runner proves the actual two-Pod failure leaves read quorum but not write quorum at activation, every committed object stays readable with its committed bytes while the Pods are down, every PUT, DELETE, and multipart completion during the outage fails, times out, or remains unknown, successful reads never return wrong hashes, and after recovery RustFS reports every drive ok, fresh post-recovery writes succeed, and the S3 object model remains explainable",
        observability: "quorum-edge-read-survival.json, target-proof.json, history.jsonl, workload-summary.json, checker reports, recovery-health.json, podchaos manifest/describe/yaml, Pod restart counts, current and previous RustFS logs",
        conflict_domain: "run-scoped PodChaos resource and two target Pods; must not overlap with IOChaos or NetworkChaos in the same Tenant",
    },
    FaultScenarioSpec {
        scenario: STRESS_CPU_SCENARIO,
        detector: FaultDetectorSpec::gate_candidate(&[
            DurabilityBugFamily::RecoveryAvailabilityRegression,
            DurabilityBugFamily::SilentDataCorruption,
        ]),
        case_name: "fault_stress_cpu_preserves_object_model",
        description: "Inject Chaos Mesh CPU StressChaos into one RustFS Pod and verify object-model correctness under resource pressure.",
        priority: FaultPriority::P1,
        backend: FaultBackend::ChaosMeshStressChaos,
        status: FaultScenarioStatus::Executable,
        workload_profile: FaultScenarioWorkloadProfile::Default,
        isolation: FaultIsolation::ReusableTenant,
        crds: &[STRESSCHAOS_CRD],
        required_tools: &[],
        percent_supported: false,
        param_schema: FaultParameterSchema::StressCpu,
        impact_policy: FaultImpactPolicy::ClientDisruptionOptional,
        boundary: "rustfs-workload/cpu-pressure",
        ci_phase: "faults",
        target: "one RustFS Pod selected by tenant label with CPU stressors",
        target_proof: DEFAULT_TARGET_PROOF,
        validation: "successful reads match a committed value and recovery preserves the object model",
        observability: "history.jsonl, checker reports, stresschaos manifest/describe/yaml, metrics-adjacent Kubernetes snapshots, events, and RustFS logs",
        conflict_domain: "run-scoped StressChaos resource; should not overlap with other stress faults in the same Tenant",
    },
    FaultScenarioSpec {
        scenario: STRESS_MEMORY_SCENARIO,
        detector: FaultDetectorSpec::gate_candidate(&[
            DurabilityBugFamily::RecoveryAvailabilityRegression,
            DurabilityBugFamily::SilentDataCorruption,
        ]),
        case_name: "fault_stress_memory_preserves_object_model",
        description: "Inject Chaos Mesh memory StressChaos into one RustFS Pod and verify object-model correctness under memory pressure.",
        priority: FaultPriority::P1,
        backend: FaultBackend::ChaosMeshStressChaos,
        status: FaultScenarioStatus::Executable,
        workload_profile: FaultScenarioWorkloadProfile::Default,
        isolation: FaultIsolation::ReusableTenant,
        crds: &[STRESSCHAOS_CRD],
        required_tools: &[],
        percent_supported: false,
        param_schema: FaultParameterSchema::StressMemory,
        impact_policy: FaultImpactPolicy::ClientDisruptionOptional,
        boundary: "rustfs-workload/memory-pressure",
        ci_phase: "faults",
        target: "one RustFS Pod selected by tenant label with memory stressors",
        target_proof: DEFAULT_TARGET_PROOF,
        validation: "successful reads match a committed value and recovery preserves the object model",
        observability: "history.jsonl, checker reports, stresschaos manifest/describe/yaml, metrics-adjacent Kubernetes snapshots, events, and RustFS logs",
        conflict_domain: "run-scoped StressChaos resource; should not overlap with other stress faults in the same Tenant",
    },
    FaultScenarioSpec {
        scenario: DM_FLAKEY_SCENARIO,
        detector: FaultDetectorSpec::gate_candidate(&[
            DurabilityBugFamily::DataShardLoss,
            DurabilityBugFamily::SilentDataCorruption,
        ]),
        case_name: "fault_dm_flakey_preserves_committed_objects",
        description: "Use a device-mapper flakey or error target for a dedicated test volume and verify RustFS handles block-device instability without data corruption.",
        priority: FaultPriority::P3,
        backend: FaultBackend::DeviceMapper,
        status: FaultScenarioStatus::Executable,
        workload_profile: FaultScenarioWorkloadProfile::Default,
        isolation: FaultIsolation::DedicatedLinuxBlockDevice,
        crds: &[],
        required_tools: &[],
        percent_supported: false,
        param_schema: FaultParameterSchema::None,
        impact_policy: FaultImpactPolicy::ClientDisruptionRequired,
        boundary: "rustfs-workload/block-device-fault",
        ci_phase: "faults",
        target: "one dedicated Linux block-device-backed PV used only by the e2e Tenant",
        target_proof: &[
            "host-storage proof must bind exact node/device/PV allowlists to the live Pod/PVC/PV/mount/mapper identities before mutation",
            "host-storage proof must record the device-mapper rollback, node-quarantine, and post-cleanup observation contract",
        ],
        validation: "committed objects remain readable after the device fault is removed, and successful reads never return corrupt bytes",
        observability: "host-storage-proof.json, host-storage-post-cleanup.json, history.jsonl, checker-report.json, dmsetup table/status, kernel logs, PV mapping, events, RustFS logs",
        conflict_domain: "dedicated Linux runner or lab host with an explicitly assigned block device; never part of shared test storage",
    },
    FaultScenarioSpec {
        scenario: DM_DUST_SCENARIO,
        detector: FaultDetectorSpec::gate_candidate(&[
            DurabilityBugFamily::DataShardLoss,
            DurabilityBugFamily::SilentDataCorruption,
        ]),
        case_name: "fault_dm_dust_bad_sectors_preserves_committed_objects",
        description: "Inject localized bad sectors via Linux dm-dust on one dedicated block-device PV, verify RustFS detects read EIO and reconstructs/remaps without silent corruption, and restore the clean linear table.",
        priority: FaultPriority::P1,
        backend: FaultBackend::DeviceMapper,
        status: FaultScenarioStatus::Executable,
        workload_profile: FaultScenarioWorkloadProfile::Default,
        isolation: FaultIsolation::DedicatedLinuxBlockDevice,
        crds: &[],
        required_tools: &[],
        percent_supported: false,
        param_schema: FaultParameterSchema::DmDust,
        impact_policy: FaultImpactPolicy::ClientDisruptionOptional,
        boundary: "rustfs-workload/block-device-bad-sectors",
        ci_phase: "faults",
        target: "one dedicated Linux block-device-backed PV with bounded non-zero bad-block offsets injected through dm-dust",
        target_proof: &[
            "host-storage proof must bind exact node/device/PV allowlists and typed dm-dust block-size/bad-block parameters to live Pod/PVC/PV/mount/mapper identities before mutation",
            "host-storage proof must record the canonical dm-dust table, disable/clearbadblocks cleanup sequence, linear rollback table, node-quarantine, and post-cleanup observation contract",
        ],
        validation: "bad-block reads fail with EIO rather than returning corrupt bytes, writes remap/heal cleanly within erasure redundancy, and committed objects remain readable with matching hashes after bad blocks are cleared and the linear recovery table is restored",
        observability: "host-storage-proof.json, host-storage-post-cleanup.json, history.jsonl, checker-report.json, dmsetup table/status, bad-block list, PV mapping, events, RustFS logs",
        conflict_domain: "dedicated Linux runner or lab host with an explicitly assigned block device; never part of shared test storage",
    },
    FaultScenarioSpec {
        scenario: DM_DELAY_SCENARIO,
        detector: FaultDetectorSpec::gate_candidate(&[
            DurabilityBugFamily::RecoveryAvailabilityRegression,
            DurabilityBugFamily::SilentDataCorruption,
        ]),
        case_name: "fault_dm_delay_gray_failure_preserves_object_model",
        description: "Inject bounded read/write latency into one dedicated Linux block-device PV via dm-delay to model a gray-failure slow disk, verify RustFS keeps the S3 object model consistent, and restore the clean linear table.",
        priority: FaultPriority::P1,
        backend: FaultBackend::DeviceMapper,
        status: FaultScenarioStatus::Executable,
        workload_profile: FaultScenarioWorkloadProfile::Default,
        isolation: FaultIsolation::DedicatedLinuxBlockDevice,
        crds: &[],
        required_tools: &[],
        percent_supported: false,
        param_schema: FaultParameterSchema::DmDelay,
        impact_policy: FaultImpactPolicy::ClientDisruptionOptional,
        boundary: "rustfs-workload/block-device-gray-failure-delay",
        ci_phase: "faults",
        target: "one dedicated Linux block-device-backed PV subjected to bounded dm-delay read/write tail latency",
        target_proof: &[
            "host-storage proof must bind exact node/device/PV allowlists and bounded dm-delay parameters to live Pod/PVC/PV/mount/mapper identities before mutation",
            "host-storage proof must record the canonical dm-delay table, linear rollback table, node-quarantine, and post-cleanup observation contract",
        ],
        validation: "successful reads match a committed value under slow-disk tail latency, timed out mutations remain explainable, and all committed objects verify after the linear recovery table is restored",
        observability: "host-storage-proof.json, host-storage-post-cleanup.json, history.jsonl, checker-report.json, dmsetup table/status, PV mapping, events, RustFS logs",
        conflict_domain: "dedicated Linux runner or lab host with an explicitly assigned block device; never part of shared test storage",
    },
    FaultScenarioSpec {
        scenario: LAZYFS_POWERLOSS_SCENARIO,
        detector: FaultDetectorSpec::gate_candidate(&[
            DurabilityBugFamily::CommitMetadataLoss,
            DurabilityBugFamily::DataShardLoss,
            DurabilityBugFamily::VersionLineageLoss,
        ]),
        case_name: "fault_lazyfs_powerloss_amnesia_preserves_fsynced_commits",
        description: "Interpose a LazyFS userspace FUSE page cache on one dedicated storage mount and trigger sudden unsynced cache drop via the crash FIFO to prove RustFS fsync durability barriers hold under power-loss amnesia.",
        priority: FaultPriority::P0,
        backend: FaultBackend::LazyFs,
        status: FaultScenarioStatus::Executable,
        workload_profile: FaultScenarioWorkloadProfile::VersionedHotMutations,
        isolation: FaultIsolation::DedicatedLinuxBlockDevice,
        crds: &[],
        required_tools: &[],
        percent_supported: false,
        param_schema: FaultParameterSchema::LazyFs,
        impact_policy: FaultImpactPolicy::ClientDisruptionOptional,
        boundary: "rustfs-workload/lazyfs-unsynced-cache-amnesia",
        ci_phase: "faults",
        target: "one dedicated LazyFS FUSE-mounted PV with bounded page cache and validated crash FIFO path",
        target_proof: &[
            "host-storage plan must bind exact node, mount path, backing root directory, and validated crash FIFO path before activation",
            "LazyFS must be configured with dropUnsyncedOnCrash=true so acknowledged mutations survive only if fsynced to backing storage before cache amnesia",
        ],
        validation: "after unsynced page-cache drop via the crash FIFO and Pod restart, every acknowledged versioned object and delete marker remains readable with its committed hash and no torn metadata or silent corruption occurs",
        observability: "run-spec.json/yaml, workload-plan.json, history.jsonl, checker-report.json, lazyfs config and crash-fifo telemetry, Pod UID transition, events, RustFS logs",
        conflict_domain: "dedicated Linux host with an explicitly assigned LazyFS FUSE mount and backing directory; never part of shared test storage",
    },
    FaultScenarioSpec {
        scenario: DM_FLAKEY_VERSIONED_HOT_SCENARIO,
        detector: FaultDetectorSpec::diagnostic_only(&[
            DurabilityBugFamily::CommitMetadataLoss,
            DurabilityBugFamily::VersionLineageLoss,
        ]),
        case_name: "fault_dm_flakey_versioned_hot_preserves_version_lineage",
        description: "Exercise a single-volume soft-power-loss durability proxy: silently drop block writes, crash the owning Pod, unmount to discard cached state, restore and remount the device, then verify versioned hot-key lineage after recovery.",
        priority: FaultPriority::P1,
        backend: FaultBackend::DeviceMapper,
        status: FaultScenarioStatus::Executable,
        workload_profile: FaultScenarioWorkloadProfile::VersionedHotMutations,
        isolation: FaultIsolation::DedicatedLinuxBlockDevice,
        crds: &[],
        required_tools: &[],
        percent_supported: false,
        param_schema: FaultParameterSchema::None,
        impact_policy: FaultImpactPolicy::ClientDisruptionOptional,
        boundary: "rustfs-workload/single-volume-soft-power-loss",
        ci_phase: "faults",
        target: "one dedicated Linux block-device-backed PV used only by the e2e Tenant, with versioned S3 mutations concentrated on hot keys",
        target_proof: &[
            "host-storage proof must bind exact node/device/PV allowlists and rollback/quarantine/post-cleanup contracts before mutation",
            "dmsetup table/status must prove an always-down flakey drop_writes table on the dedicated mapped device",
            "the owning Pod must be force-deleted while drop_writes remains active and the filesystem must be unmounted before the healthy table is restored",
            "the mapped filesystem must pass its offline read-only checker, be remounted, and have a changed owning Pod identity before recovery verification",
            "run-spec workload.versioning must be true and workload.hotspot must be present",
        ],
        validation: "the crash window contains at least one versioned mutation acknowledged while drop_writes is active; after forced Pod loss, unmount, healthy-table restore and remount, all committed object versions are re-read by versionId, delete markers remain latest, and successful reads never return corrupt bytes; because only one EC volume is lost this is a negative-control proxy, not quorum-loss proof",
        observability: "run-spec.json/yaml, host-storage-proof.json, host-storage-post-cleanup.json, dm-filesystem-check.json, workload-plan.json, history.jsonl, crash-window-evidence.json, dm-crash-boundary.json, dm-crash-recovered.json, checker-report.json, dmsetup table/status, mount identity, Pod UID transition, events, RustFS logs",
        conflict_domain: "dedicated Linux runner or lab host with an explicitly assigned block device; never part of shared test storage",
    },
    FaultScenarioSpec {
        scenario: NODE_CRASH_PROXY_SCENARIO,
        detector: FaultDetectorSpec::diagnostic_only(&[
            DurabilityBugFamily::CommitMetadataLoss,
            DurabilityBugFamily::RecoveryAvailabilityRegression,
            DurabilityBugFamily::HealRegression,
        ]),
        case_name: "fault_node_crash_proxy_keeps_serving_and_recovers_the_node",
        description: "Node-level soft-power-loss proxy: silently drop the node's block writes under versioned load, force-delete its RustFS Pod and unmount to discard cached state, keep the node quarantined so the server stays down while the survivors must keep serving reads and fresh writes, then restore the device and require every drive back ok with the object model intact.",
        priority: FaultPriority::P0,
        backend: FaultBackend::DeviceMapper,
        status: FaultScenarioStatus::Executable,
        workload_profile: FaultScenarioWorkloadProfile::VersionedHotMutations,
        isolation: FaultIsolation::DedicatedLinuxBlockDevice,
        crds: &[],
        required_tools: &[],
        percent_supported: false,
        param_schema: FaultParameterSchema::None,
        impact_policy: FaultImpactPolicy::ClientDisruptionOptional,
        boundary: "rustfs-workload/node-soft-power-loss",
        ci_phase: "faults",
        target: "the one RustFS server whose only data volume is the dedicated device-mapper PV: its writes are dropped, its Pod is force-deleted, and its node stays tainted while the other servers serve",
        target_proof: &[
            "host-storage proof must bind exact node/device/PV allowlists and rollback/quarantine/post-cleanup contracts before mutation",
            "dmsetup table/status must prove the drop_writes table stayed active until the owning Pod was force-deleted and the filesystem unmounted",
            "node-down-hold.json must sample the target Pod unready and off the quarantined node for the whole hold, with no gap longer than the sampling bound",
            "run-events.jsonl must order the crash boundary, the node-down hold, and fault removal",
        ],
        validation: "the crash window contains an acknowledged versioned mutation while drop_writes is active; after the crash boundary the node stays down for at least the minimum hold, and only then must every prefilled object the workload never touched read back with its committed bytes and a fresh PUT/GET/LIST/DELETE/multipart probe succeed through a surviving server, with the node still down; after the healthy table is restored, the filesystem check passes, RustFS reports every drive ok and every Pod ready, fresh post-recovery writes succeed, and every committed version is re-read; because one EC volume is lost this remains a durability negative-control proxy, while the node-down availability contract is a real gate",
        observability: "node-down-hold.json, node-down-write-report.json, node-down-write-history.jsonl, host-storage-proof.json, host-storage-post-cleanup.json, dm-filesystem-check.json, crash-window-evidence.json, dm-crash-boundary.json, dm-crash-recovered.json, recovery-health.json, history.jsonl, checker-report.json, dmsetup table/status, Pod UID transition, events, RustFS logs",
        conflict_domain: "dedicated Linux runner or lab host with an explicitly assigned block device; the quarantined node must not host anything else the run depends on",
    },
    FaultScenarioSpec {
        scenario: DM_DROP_WRITES_AFTER_ACK_PUT_SCENARIO,
        detector: FaultDetectorSpec::gate_candidate(&[
            DurabilityBugFamily::CommitMetadataLoss,
            DurabilityBugFamily::DataShardLoss,
        ]),
        case_name: "fault_dm_drop_writes_after_ack_put_preserves_commit",
        description: "Commit one new versioned object, activate block-level drop_writes only after its successful ACK, crash the owning Pod, and verify the acknowledged version survives recovery.",
        priority: FaultPriority::P0,
        backend: FaultBackend::DeviceMapper,
        status: FaultScenarioStatus::Executable,
        workload_profile: FaultScenarioWorkloadProfile::AckTriggeredQuietMutation,
        isolation: FaultIsolation::DedicatedLinuxBlockDevice,
        crds: &[],
        required_tools: &[],
        percent_supported: false,
        param_schema: FaultParameterSchema::None,
        impact_policy: FaultImpactPolicy::ClientDisruptionOptional,
        boundary: "rustfs-workload/ack-triggered-soft-power-loss",
        ci_phase: "faults",
        target: "one dedicated Linux block-device-backed PV; one quiet versioned PUT arms drop_writes only after a definite ACK",
        target_proof: &[
            "host-storage proof must bind the exact node, device, PV, Pod, mount, mapper and recovery table before the trigger mutation",
            "fault preparation and its refreshed host-storage proof must complete before the trigger ACK",
            "the trigger PUT must have a 2xx status, non-null version ID, and an ACK-to-fault interval within maxAckToFaultMs",
            "the owning Pod must be force-deleted and the filesystem unmounted while drop_writes remains active",
            "the recovered filesystem must pass its offline read-only checker before remount and verification",
        ],
        validation: "the exact acknowledged PUT version remains readable with its committed hash after crash recovery; missing or ambiguous ACK identity is a harness failure, never PASS",
        observability: "ack-to-fault-evidence.json, history.jsonl, dm-crash-boundary.json, dm-crash-recovered.json, dm-filesystem-check.json, checker reports, host-storage proof/cleanup, events, RustFS logs",
        conflict_domain: "dedicated Linux runner or lab host with an explicitly assigned block device; never part of shared test storage",
    },
    FaultScenarioSpec {
        scenario: DM_DROP_WRITES_AFTER_ACK_OVERWRITE_SCENARIO,
        detector: FaultDetectorSpec::gate_candidate(&[
            DurabilityBugFamily::CommitMetadataLoss,
            DurabilityBugFamily::VersionLineageLoss,
        ]),
        case_name: "fault_dm_drop_writes_after_ack_overwrite_preserves_lineage",
        description: "Overwrite one pre-existing versioned object, activate block-level drop_writes only after the overwrite ACK, crash the owning Pod, and verify both versions remain coherent.",
        priority: FaultPriority::P0,
        backend: FaultBackend::DeviceMapper,
        status: FaultScenarioStatus::Executable,
        workload_profile: FaultScenarioWorkloadProfile::AckTriggeredQuietMutation,
        isolation: FaultIsolation::DedicatedLinuxBlockDevice,
        crds: &[],
        required_tools: &[],
        percent_supported: false,
        param_schema: FaultParameterSchema::None,
        impact_policy: FaultImpactPolicy::ClientDisruptionOptional,
        boundary: "rustfs-workload/ack-triggered-soft-power-loss",
        ci_phase: "faults",
        target: "one dedicated Linux block-device-backed PV; one quiet versioned overwrite arms drop_writes only after a definite ACK",
        target_proof: &[
            "host-storage proof must bind the exact node, device, PV, Pod, mount, mapper and recovery table before the trigger mutation",
            "fault preparation and its refreshed host-storage proof must complete before the trigger ACK",
            "the overwrite target must have a committed baseline version before target proof",
            "the trigger overwrite must have a 2xx status, non-null version ID, and an ACK-to-fault interval within maxAckToFaultMs",
            "the recovered filesystem must pass its offline read-only checker before remount and verification",
        ],
        validation: "the acknowledged overwrite is latest with its committed hash and the baseline version remains addressable after recovery",
        observability: "ack-to-fault-evidence.json, history.jsonl, dm-crash-boundary.json, dm-crash-recovered.json, dm-filesystem-check.json, checker reports, host-storage proof/cleanup, events, RustFS logs",
        conflict_domain: "dedicated Linux runner or lab host with an explicitly assigned block device; never part of shared test storage",
    },
    FaultScenarioSpec {
        scenario: DM_DROP_WRITES_AFTER_ACK_DELETE_MARKER_SCENARIO,
        detector: FaultDetectorSpec::gate_candidate(&[
            DurabilityBugFamily::CommitMetadataLoss,
            DurabilityBugFamily::VersionLineageLoss,
        ]),
        case_name: "fault_dm_drop_writes_after_ack_delete_marker_preserves_tombstone",
        description: "Create one versioned object, ACK its delete marker, activate drop_writes, crash the owning Pod, and verify the acknowledged tombstone remains latest.",
        priority: FaultPriority::P0,
        backend: FaultBackend::DeviceMapper,
        status: FaultScenarioStatus::Executable,
        workload_profile: FaultScenarioWorkloadProfile::AckTriggeredQuietMutation,
        isolation: FaultIsolation::DedicatedLinuxBlockDevice,
        crds: &[],
        required_tools: &[],
        percent_supported: false,
        param_schema: FaultParameterSchema::None,
        impact_policy: FaultImpactPolicy::ClientDisruptionOptional,
        boundary: "rustfs-workload/ack-triggered-soft-power-loss",
        ci_phase: "faults",
        target: "one dedicated Linux block-device-backed PV; one quiet versioned DELETE marker arms drop_writes only after a definite ACK",
        target_proof: &[
            "host-storage proof must bind the exact node, device, PV, Pod, mount, mapper and recovery table before the trigger mutation",
            "fault preparation and its refreshed host-storage proof must complete before the trigger ACK",
            "the delete target must have a committed baseline version before target proof",
            "the trigger DELETE must prove is-delete-marker, a non-null version ID, and an ACK-to-fault interval within maxAckToFaultMs",
            "the recovered filesystem must pass its offline read-only checker before remount and verification",
        ],
        validation: "the acknowledged delete marker remains latest, an unversioned GET stays absent, and the prior version remains addressable after recovery",
        observability: "ack-to-fault-evidence.json, history.jsonl, dm-crash-boundary.json, dm-crash-recovered.json, dm-filesystem-check.json, checker reports, host-storage proof/cleanup, events, RustFS logs",
        conflict_domain: "dedicated Linux runner or lab host with an explicitly assigned block device; never part of shared test storage",
    },
    FaultScenarioSpec {
        scenario: DM_DROP_WRITES_AFTER_ACK_ZERO_BYTE_PUT_SCENARIO,
        detector: FaultDetectorSpec::gate_candidate(&[
            DurabilityBugFamily::CommitMetadataLoss,
            DurabilityBugFamily::VersionLineageLoss,
        ]),
        case_name: "fault_dm_drop_writes_after_ack_zero_byte_put_preserves_metadata",
        description: "Commit one zero-byte versioned object, activate drop_writes only after its ACK, crash the owning Pod, and verify the metadata-only version survives.",
        priority: FaultPriority::P0,
        backend: FaultBackend::DeviceMapper,
        status: FaultScenarioStatus::Executable,
        workload_profile: FaultScenarioWorkloadProfile::AckTriggeredQuietMutation,
        isolation: FaultIsolation::DedicatedLinuxBlockDevice,
        crds: &[],
        required_tools: &[],
        percent_supported: false,
        param_schema: FaultParameterSchema::None,
        impact_policy: FaultImpactPolicy::ClientDisruptionOptional,
        boundary: "rustfs-workload/ack-triggered-soft-power-loss",
        ci_phase: "faults",
        target: "one dedicated Linux block-device-backed PV; one quiet zero-byte versioned PUT arms drop_writes only after a definite ACK",
        target_proof: &[
            "host-storage proof must bind the exact node, device, PV, Pod, mount, mapper and recovery table before the trigger mutation",
            "fault preparation and its refreshed host-storage proof must complete before the trigger ACK",
            "the trigger PUT must record size zero, a 2xx status, non-null version ID, and an ACK-to-fault interval within maxAckToFaultMs",
            "the owning Pod must be force-deleted and the filesystem unmounted while drop_writes remains active",
            "the recovered filesystem must pass its offline read-only checker before remount and verification",
        ],
        validation: "the exact acknowledged zero-byte version remains latest and readable as an empty object after crash recovery",
        observability: "ack-to-fault-evidence.json, history.jsonl, dm-crash-boundary.json, dm-crash-recovered.json, dm-filesystem-check.json, checker reports, host-storage proof/cleanup, events, RustFS logs",
        conflict_domain: "dedicated Linux runner or lab host with an explicitly assigned block device; never part of shared test storage",
    },
    FaultScenarioSpec {
        scenario: DM_DROP_WRITES_AFTER_ACK_MULTIPART_COMPLETE_SCENARIO,
        detector: FaultDetectorSpec::gate_candidate(&[
            DurabilityBugFamily::CommitMetadataLoss,
            DurabilityBugFamily::DataShardLoss,
            DurabilityBugFamily::VersionLineageLoss,
        ]),
        case_name: "fault_dm_drop_writes_after_ack_multipart_complete_preserves_commit",
        description: "Stage one multipart upload, activate drop_writes only after CompleteMultipartUpload ACK, crash the owning Pod, and verify the acknowledged version survives.",
        priority: FaultPriority::P0,
        backend: FaultBackend::DeviceMapper,
        status: FaultScenarioStatus::Executable,
        workload_profile: FaultScenarioWorkloadProfile::AckTriggeredQuietMutation,
        isolation: FaultIsolation::DedicatedLinuxBlockDevice,
        crds: &[],
        required_tools: &[],
        percent_supported: false,
        param_schema: FaultParameterSchema::None,
        impact_policy: FaultImpactPolicy::ClientDisruptionOptional,
        boundary: "rustfs-workload/ack-triggered-soft-power-loss",
        ci_phase: "faults",
        target: "one dedicated Linux block-device-backed PV; pre-staged parts and one quiet CompleteMultipartUpload arm drop_writes only after a definite ACK",
        target_proof: &[
            "host-storage proof must bind the exact node, device, PV, Pod, mount, mapper and recovery table before the trigger mutation",
            "fault preparation and its refreshed host-storage proof must complete before the trigger ACK",
            "multipart create and part uploads must finish before target proof; only CompleteMultipartUpload may occur in the ACK trigger interval",
            "the completion must have a 2xx status, non-null version ID, and an ACK-to-fault interval within maxAckToFaultMs",
            "the recovered filesystem must pass its offline read-only checker before remount and verification",
        ],
        validation: "the exact acknowledged multipart version remains readable with the committed full-object hash after crash recovery",
        observability: "ack-to-fault-evidence.json, history.jsonl, dm-crash-boundary.json, dm-crash-recovered.json, dm-filesystem-check.json, checker reports, host-storage proof/cleanup, events, RustFS logs",
        conflict_domain: "dedicated Linux runner or lab host with an explicitly assigned block device; never part of shared test storage",
    },
    FaultScenarioSpec {
        scenario: POD_CRASH_VERSIONED_HOT_SCENARIO,
        detector: FaultDetectorSpec::diagnostic_only(&[
            DurabilityBugFamily::VersionLineageLoss,
            DurabilityBugFamily::RecoveryAvailabilityRegression,
        ]),
        case_name: "fault_pod_crash_versioned_hot_preserves_version_lineage",
        description: "Negative-control recovery test: kill one RustFS Pod while forcing versioned hot-key overwrite/delete/MPU checks; single-Pod loss stays within EC redundancy, so a green run validates recovery plumbing but is not physical-durability evidence.",
        priority: FaultPriority::P1,
        backend: FaultBackend::ChaosMeshPodChaos,
        status: FaultScenarioStatus::Executable,
        workload_profile: FaultScenarioWorkloadProfile::VersionedHotMutations,
        isolation: FaultIsolation::ReusableTenant,
        crds: &[PODCHAOS_CRD],
        required_tools: &[],
        percent_supported: false,
        param_schema: FaultParameterSchema::None,
        impact_policy: FaultImpactPolicy::ClientDisruptionOptional,
        boundary: "rustfs-workload/versioned-pod-recovery",
        ci_phase: "faults",
        target: "one RustFS Pod selected by tenant label, with versioned S3 mutations concentrated on hot keys during pod restart",
        target_proof: &[
            "podchaos manifest/describe output must identify exactly one selected RustFS Pod",
            "the selected Pod UID must disappear and its replacement UID or restart evidence must be recorded",
            "run-spec workload.versioning must be true and workload.hotspot must be present",
        ],
        validation: "the killed Pod is recreated, Tenant returns Ready, all committed object versions are re-read by versionId, delete markers remain latest for deleted keys, hot overwrite/delete/MPU operations are exercised, and successful reads never return corrupt bytes",
        observability: "run-spec.json/yaml, workload-plan.json, history.jsonl, workload-summary.json, checker-report.json, podchaos manifest/describe/yaml, Pod restart counts, current and previous RustFS logs",
        conflict_domain: "run-scoped PodChaos resource and one target Pod; can reuse a ready Tenant after prior scenario cleanup",
    },
    FaultScenarioSpec {
        scenario: WARP_UNDER_CHAOS_SCENARIO,
        detector: FaultDetectorSpec::diagnostic_only(&[
            DurabilityBugFamily::RecoveryAvailabilityRegression,
        ]),
        case_name: "fault_warp_under_chaos_reports_performance_separately",
        description: "Run MinIO Warp during a selected chaos scenario while keeping performance output separate from the correctness verdict.",
        priority: FaultPriority::P3,
        backend: FaultBackend::MinioWarpWithChaos,
        status: FaultScenarioStatus::Executable,
        workload_profile: FaultScenarioWorkloadProfile::Default,
        isolation: FaultIsolation::FreshTenant,
        crds: &[IOCHAOS_CRD],
        required_tools: &["warp"],
        percent_supported: true,
        param_schema: FaultParameterSchema::None,
        impact_policy: FaultImpactPolicy::ClientDisruptionOptional,
        boundary: "rustfs-workload/performance-under-chaos",
        ci_phase: "faults",
        target: "RustFS S3 endpoint under an explicitly selected fault backend",
        target_proof: DEFAULT_TARGET_PROOF,
        validation: "Warp throughput or latency changes are reported separately; correctness still comes only from history and checker reports",
        observability: "warp-powerloss-metrics.json, warp report, history.jsonl, checker-report.json, selected chaos manifest/describe/yaml, RustFS logs",
        conflict_domain: "performance-only run with isolated bucket prefix and no shared correctness threshold",
    },
    FaultScenarioSpec {
        scenario: QUORUM_P_DM_EIO_SCENARIO,
        detector: FaultDetectorSpec::gate_candidate(&[
            DurabilityBugFamily::DataShardLoss,
            DurabilityBugFamily::SilentDataCorruption,
        ]),
        case_name: "fault_quorum_p_dm_eio_preserves_read_quorum",
        description: "Hold two explicitly approved dm devices at continuous block EIO in one proven EC 2+2 set, independently calibrate uncached reads, and retain the strict payload P-boundary S3 oracle.",
        priority: FaultPriority::P0,
        backend: FaultBackend::DeviceMapper,
        status: FaultScenarioStatus::Executable,
        workload_profile: FaultScenarioWorkloadProfile::Default,
        isolation: FaultIsolation::DedicatedLinuxBlockDevice,
        crds: &[],
        required_tools: &[],
        percent_supported: false,
        param_schema: FaultParameterSchema::QuorumIo,
        impact_policy: FaultImpactPolicy::ClientDisruptionOptional,
        boundary: "rustfs-reliability/quorum-targeting",
        ci_phase: "faults",
        target: "two dedicated approved block devices carrying payload shards in one runtime-proven EC 2+2 set",
        target_proof: &[
            "artifact must prove erasure-set topology and P value before fault activation",
            "artifact must bind every candidate and selected Pod/container/PVC/PV/mount to exactly one RustFS drive UUID in the same set",
            "artifact must prove the complete non-target drive set",
            "each exact approved device must return EIO to repeated uncached block reads under a continuous read/write error table before and after the workload",
        ],
        validation: "the stable typed cohort remains readable at P failed volumes; each mutation must fail without a success ACK when its write quorum exceeds the remaining shard count, and permitted writes must not leave half-committed versions",
        observability: "runtime topology and volume binding proof, exact per-device host proofs, direct I/O calibration, dm tables, rollback and cleanup, workload history, checker reports, RustFS logs",
        conflict_domain: "dedicated static-PV Tenant with two exclusive host/device/PV mutation leases; no concurrent fault or storage workflow",
    },
    FaultScenarioSpec {
        scenario: QUORUM_P_IO_FAULT_SCENARIO,
        detector: FaultDetectorSpec::gate_candidate(&[
            DurabilityBugFamily::DataShardLoss,
            DurabilityBugFamily::SilentDataCorruption,
        ]),
        case_name: "fault_quorum_p_io_fault_preserves_read_quorum",
        description: "Inject storage faults into the runtime-derived read tolerance P for one typed payload or metadata quorum case and verify the boundary without corrupt reads.",
        priority: FaultPriority::P0,
        backend: FaultBackend::ChaosMeshIoChaos,
        status: FaultScenarioStatus::Executable,
        workload_profile: FaultScenarioWorkloadProfile::Default,
        isolation: FaultIsolation::FreshTenant,
        crds: &[IOCHAOS_CRD],
        required_tools: &[],
        percent_supported: false,
        param_schema: FaultParameterSchema::QuorumIo,
        impact_policy: FaultImpactPolicy::ClientDisruptionOptional,
        boundary: "rustfs-reliability/quorum-targeting",
        ci_phase: "faults",
        target: "the runtime-derived read tolerance P for payload or metadata volumes in one RustFS erasure set",
        target_proof: &[
            "artifact must prove erasure-set topology and P value before fault activation",
            "artifact must bind every candidate and selected Pod/container/PVC/PV/mount to exactly one RustFS drive UUID in the same set",
            "artifact must prove the complete non-target drive set",
            "a run-owned write canary in every controller-selected volume must independently return EIO before the typed S3 oracle starts",
        ],
        validation: "the stable typed cohort remains readable at P failed volumes; each mutation must fail without a success ACK when its write quorum exceeds the remaining shard count, and permitted writes must not leave half-committed versions",
        observability: "runtime topology and volume binding proof, actual IOChaos controller targets, quorum-fault-activation.json canary results and cleanup, workload history, checker reports, RustFS logs",
        conflict_domain: "fresh Tenant with topology-owned volume selection; must not share erasure-set targeting with other active faults",
    },
    FaultScenarioSpec {
        scenario: QUORUM_P_PLUS_ONE_IO_FAULT_SCENARIO,
        detector: FaultDetectorSpec::gate_candidate(&[
            DurabilityBugFamily::QuorumViolation,
            DurabilityBugFamily::CommitMetadataLoss,
        ]),
        case_name: "fault_quorum_p_plus_one_io_fault_rejects_past_write_quorum",
        description: "Inject storage faults into the runtime-derived read tolerance P+1 for one typed payload or metadata quorum case and verify operations fail cleanly past quorum.",
        priority: FaultPriority::P0,
        backend: FaultBackend::ChaosMeshIoChaos,
        status: FaultScenarioStatus::Executable,
        workload_profile: FaultScenarioWorkloadProfile::Default,
        isolation: FaultIsolation::FreshTenant,
        crds: &[IOCHAOS_CRD],
        required_tools: &[],
        percent_supported: false,
        param_schema: FaultParameterSchema::QuorumIo,
        impact_policy: FaultImpactPolicy::ClientDisruptionRequired,
        boundary: "rustfs-reliability/quorum-targeting",
        ci_phase: "faults",
        target: "the runtime-derived read tolerance P+1 for payload or metadata volumes in one RustFS erasure set",
        target_proof: &[
            "artifact must prove erasure-set topology, P value, and P+1 target count before fault activation",
            "artifact must bind every candidate and selected Pod/container/PVC/PV/mount to exactly one RustFS drive UUID in the same set",
            "artifact must prove the complete non-target drive set",
            "a run-owned write canary in every controller-selected volume must independently return EIO before the typed S3 oracle starts",
        ],
        validation: "P+1 rejects every mutation whose write quorum exceeds the remaining shard count, deriving PUT, DELETE marker, and multipart completion expectations separately from proven runtime geometry; prior committed versions remain readable after recovery and no successful read returns corrupt bytes",
        observability: "runtime topology and volume binding proof, actual IOChaos controller targets, quorum-fault-activation.json canary results and cleanup, workload history, checker reports, RustFS logs",
        conflict_domain: "fresh Tenant with topology-owned volume selection; must not share erasure-set targeting with other active faults",
    },
    FaultScenarioSpec {
        scenario: FRESH_VOLUME_REPLACEMENT_SCENARIO,
        detector: FaultDetectorSpec::gate_candidate(&[
            DurabilityBugFamily::DataShardLoss,
            DurabilityBugFamily::HealRegression,
        ]),
        case_name: "fault_fresh_volume_replacement_heals_empty_disk",
        description: "Fresh-volume replacement flow: replace one RustFS volume with a proven empty generation, observe RustFS automatic replacement or admin-deep heal, and force reads through the replacement.",
        priority: FaultPriority::P0,
        backend: FaultBackend::PlannedReliabilityWorkflow,
        status: FaultScenarioStatus::Executable,
        workload_profile: FaultScenarioWorkloadProfile::VersionedHotMutations,
        isolation: FaultIsolation::DedicatedLinuxBlockDevice,
        crds: &[IOCHAOS_CRD],
        required_tools: &[],
        percent_supported: false,
        param_schema: FaultParameterSchema::None,
        impact_policy: FaultImpactPolicy::ClientDisruptionRequired,
        boundary: "rustfs-reliability/volume-replacement",
        ci_phase: "faults",
        target: "one RustFS PVC/PV replaced by a fresh empty volume and the owning Pod restarted",
        target_proof: &[
            "artifact must prove old PVC/PV identity and replacement PVC/PV identity",
            "artifact must prove the replacement volume starts empty before RustFS can access it",
            "artifact must bind automatic replacement or admin-deep progress to the replacement drive and erasure set",
            "artifact must leave exactly read quorum online so every successful verification read requires the repaired drive",
            "current force-read adapter supports exactly one RustFS volume per server; multi-volume server topology must fail closed until per-volume runtime targeting is implemented",
        ],
        validation: "RustFS reformats or adopts the fresh volume safely, the selected heal mode converges, forced reads prove data exists on the replacement, all committed object versions remain readable, and deleted keys do not resurrect",
        observability: "disk-generation-proof.json, heal-summary.json, heal-progress.jsonl, version-shard-mapping.json, force-read-proof.json, workload history, checker reports, RustFS logs",
        conflict_domain: "fresh Tenant/PVC/PV fixture; replacement must never target shared or pre-existing storage",
    },
    FaultScenarioSpec {
        scenario: ADMIN_DECOMMISSION_SCENARIO,
        detector: FaultDetectorSpec::gate_candidate(&[
            DurabilityBugFamily::DataShardLoss,
            DurabilityBugFamily::HealRegression,
        ]),
        case_name: "fault_admin_decommission_preserves_object_model",
        description: "Scenario-owned RustFS admin flow: decommission the named, populated source pool under one finite, byte-bounded, version-aware S3 workload.",
        priority: FaultPriority::P1,
        backend: FaultBackend::PlannedReliabilityWorkflow,
        status: FaultScenarioStatus::Planned,
        workload_profile: FaultScenarioWorkloadProfile::VersionedHotMutations,
        isolation: FaultIsolation::FreshTenant,
        crds: &[],
        required_tools: &[],
        percent_supported: false,
        param_schema: FaultParameterSchema::None,
        impact_policy: FaultImpactPolicy::ClientDisruptionOptional,
        boundary: "rustfs-reliability/admin-decommission",
        ci_phase: "planned",
        target: "the RustFS runtime pool whose exact cmdline matches the decommission-target endpoint set owned by the fresh Tenant UID",
        target_proof: &[
            "admin-topology-proof.json must bind each named pool and fresh Tenant UID endpoint set to exactly one RustFS runtime pool ID/cmdline without relying on spec array order",
            "preflight and a fresh pools/list observation immediately before start must prove the same healthy idle pool identities, no concurrent decommission/rebalance, and remaining capacity covering 130% of target used bytes plus the bounded workload budget",
            "raw Tenant GETs, Kubernetes context/cluster/service UID port-forward identity, and pre/post /rustfs/admin/v5/cluster?view=DETAIL deploymentID observations must bind every exact start/status request and pool list to one RustFS deployment",
            "the complete finite workload-plan.json must derive a conservative byte bound that charges every PUT, hot-key overwrite version, multipart completion, and aborted multipart body",
            "admin-decommission-overlap.json must bind the exact workload history sequence to a target status request interval and at least one S3 operation interval that overlap the operation window",
        ],
        validation: "decommission reaches successful completion without failed moves or cancellation, before/after topology proves the target absent or terminal, and bounded S3 history/checker evidence preserves the committed object model",
        observability: "admin-topology-proof.json, admin-operation.json, monotonic admin-operation-progress.jsonl, admin-decommission-transcript.json, workload history, checker reports, RustFS logs",
        conflict_domain: "fresh multi-pool Tenant fixture; must not decommission shared or pre-existing resources",
    },
    FaultScenarioSpec {
        scenario: ADMIN_REBALANCE_SCENARIO,
        detector: FaultDetectorSpec::gate_candidate(&[
            DurabilityBugFamily::DataShardLoss,
            DurabilityBugFamily::HealRegression,
        ]),
        case_name: "fault_admin_rebalance_preserves_object_model",
        description: "Scenario-owned RustFS admin flow: rebalance a staged two-pool Tenant under one finite, byte-bounded, version-aware S3 workload.",
        priority: FaultPriority::P1,
        backend: FaultBackend::PlannedReliabilityWorkflow,
        status: FaultScenarioStatus::Planned,
        workload_profile: FaultScenarioWorkloadProfile::VersionedHotMutations,
        isolation: FaultIsolation::FreshTenant,
        crds: &[],
        required_tools: &[],
        percent_supported: false,
        param_schema: FaultParameterSchema::None,
        impact_policy: FaultImpactPolicy::ClientDisruptionOptional,
        boundary: "rustfs-reliability/admin-rebalance",
        ci_phase: "planned",
        target: "the exact RustFS runtime pool topology of a fresh multi-pool fault-test Tenant",
        target_proof: &[
            "admin-topology-proof.json must bind each named pool and fresh Tenant UID endpoint set to exactly one RustFS runtime pool ID/cmdline without relying on spec array order",
            "preflight and a fresh pools/list observation immediately before start must prove the same healthy idle pool identities, sufficient bounded-workload capacity, and no concurrent decommission/rebalance",
            "raw Tenant GETs, Kubernetes context/cluster/service UID port-forward identity, and pre/post /rustfs/admin/v5/cluster?view=DETAIL deploymentID observations must bind every start/status request and pool list to one RustFS deployment",
            "the complete finite workload-plan.json must derive a conservative byte bound that charges every PUT, hot-key overwrite version, multipart completion, and aborted multipart body",
            "admin-rebalance-overlap.json must bind the exact workload history sequence to a rebalance status request interval and at least one S3 operation interval that overlap the operation window",
        ],
        validation: "every participating rebalance pool reaches successful completion, nonparticipants remain terminal, no stop/error/cleanup warning occurs, pool identities remain stable before/after, and bounded S3 history/checker evidence preserves the committed object model",
        observability: "admin-topology-proof.json, admin-operation.json, monotonic admin-operation-progress.jsonl, workload history, checker reports, RustFS logs",
        conflict_domain: "fresh Tenant topology owned by the test run; must not rebalance shared resources",
    },
    FaultScenarioSpec {
        scenario: ON_DISK_BITROT_SCENARIO,
        detector: FaultDetectorSpec::gate_candidate(&[
            DurabilityBugFamily::SilentDataCorruption,
            DurabilityBugFamily::HealRegression,
        ]),
        case_name: "fault_on_disk_bitrot_is_rejected_and_healed",
        description: "On-disk bitrot flow: inspect one non-inline shard through the fenced storage helper, apply a receipt-derived reversible mutation, verify corrupt bytes are rejected, observe scanner or admin-deep heal, and require the repaired shard for the final read.",
        priority: FaultPriority::P0,
        backend: FaultBackend::PlannedReliabilityWorkflow,
        status: FaultScenarioStatus::Executable,
        workload_profile: FaultScenarioWorkloadProfile::VersionedHotMutations,
        isolation: FaultIsolation::DedicatedLinuxBlockDevice,
        crds: &[IOCHAOS_CRD],
        required_tools: &[],
        percent_supported: false,
        param_schema: FaultParameterSchema::None,
        impact_policy: FaultImpactPolicy::ClientDisruptionRequired,
        boundary: "rustfs-reliability/on-disk-bitrot",
        ci_phase: "faults",
        target: "one shard file on one dedicated host volume, selected after mapping an object version to its on-disk shard",
        target_proof: &[
            "target proof must bind Tenant/PV/Pod/node/drive identity, the Kubernetes Lease generation, and the long-lived host flock before inspection or mutation",
            "selection evidence must bind an explicit versionId and non-inline xl.meta inspection receipt to the exact part; the controller cannot supply an arbitrary shard path",
            "mutation evidence must record the durable journal, controlled byte range, preimage and readback sha256, and the corruption-window GET must retain the same exact active cohort",
            "scanner evidence must prove an interval after mutation without admin heal, while admin-deep evidence must own and bind the exact start/status/cancel token and HealResultItem",
            "post-heal inspection, fresh mapping, cleanup receipt, and a second exact-quorum versionId GET must prove that every successful final read requires the repaired drive",
            "only one-volume-per-server topology with a dedicated object and host volume is qualified; unsupported layouts fail closed",
        ],
        validation: "corrupt shard reads are rejected or repaired without returning bad bytes, the selected heal mode repairs the shard, forced reads match committed object hashes, and committed versions remain readable after repair",
        observability: "storage target proof, selection/mutation/corruption-window/heal/cleanup receipts, durable heal progress and failure reasons, exact-cohort manifests, version/delete-marker sets, workload history, checker reports, post-write report, RustFS logs",
        conflict_domain: "dedicated host volume and object prefix owned by the test run; must never mutate shared data",
    },
    FaultScenarioSpec {
        scenario: STALE_DISK_RETURN_DETECT_SCENARIO,
        detector: FaultDetectorSpec::gate_candidate(&[
            DurabilityBugFamily::CommitMetadataLoss,
            DurabilityBugFamily::VersionLineageLoss,
        ]),
        case_name: "fault_stale_disk_return_preserves_latest_versions",
        description: "Planned stale-generation flow: detach one proven disk generation, commit overwrites and delete markers while it is absent, reattach that exact generation, and include dangling cleanup in the same recovery verdict.",
        priority: FaultPriority::P0,
        backend: FaultBackend::PlannedReliabilityWorkflow,
        status: FaultScenarioStatus::Planned,
        workload_profile: FaultScenarioWorkloadProfile::VersionedHotMutations,
        isolation: FaultIsolation::DedicatedLinuxBlockDevice,
        crds: &[],
        required_tools: &[],
        percent_supported: false,
        param_schema: FaultParameterSchema::None,
        impact_policy: FaultImpactPolicy::ClientDisruptionOptional,
        boundary: "rustfs-reliability/stale-disk-return",
        ci_phase: "planned",
        target: "one dedicated RustFS volume generation detached and later reattached to the same proven logical slot",
        target_proof: &[
            "artifact must bind the detached and returned PV, device, filesystem, and RustFS drive identities to the same storage generation",
            "artifact must bind raw Local PV/PVC/Pod/Node and helper/runtime/mount-namespace generations, run bounded exact-mountpoint host sampling from detach through mutations, and bracket every committed mutation ACK with absent samples",
            "the workload and recovery recommit must preserve one real-time mutation order per object key and record monotonic begin/end event sequences; an ambiguous delete makes the exact latest-state proof inconclusive, while ambiguous data writes are resolved through exact version listing and content probes",
            "post-return checking must bind the immutable workload prefix plus its exact read-only GET/LIST suffix and reject any concurrent or later PUT, DELETE, or multipart completion",
            "artifact must classify the complete pre-cleanup inventory as committed, recoverable-unknown, or uncommitted-dangling and retain both protected classes",
        ],
        validation: "after the stale generation rejoins, latest version IDs and delete markers never roll back, successful reads match committed hashes, and dangling cleanup does not delete recoverable committed fragments",
        observability: "disk-generation-proof.json, shard-inventory-before.json, shard-inventory-after.json, dangling-cleanup-proof.json, workload history, version-aware checker reports, Kubernetes snapshots, RustFS logs",
        conflict_domain: "dedicated host volume and fresh Tenant owned by the run; no other fault or cleanup may touch the detached generation",
    },
    FaultScenarioSpec {
        scenario: POD_GRACEFUL_RESTART_ONE_SCENARIO,
        detector: FaultDetectorSpec::gate_candidate(&[
            DurabilityBugFamily::CommitMetadataLoss,
            DurabilityBugFamily::RecoveryAvailabilityRegression,
        ]),
        case_name: "fault_pod_graceful_restart_one_exits_cleanly_and_preserves_committed_objects",
        description: "Delete one RustFS Pod with its default grace period while the workload runs (the delete is issued only after the first fault-phase S3 request has started, so SIGTERM lands under load) and verify RustFS exits cleanly within the grace period, the StatefulSet replacement becomes Ready without container restarts, and committed S3 objects survive.",
        priority: FaultPriority::P0,
        backend: FaultBackend::KubernetesLifecycle,
        status: FaultScenarioStatus::Executable,
        workload_profile: FaultScenarioWorkloadProfile::Default,
        isolation: FaultIsolation::ReusableTenant,
        crds: &[],
        required_tools: &[],
        percent_supported: false,
        param_schema: FaultParameterSchema::None,
        impact_policy: FaultImpactPolicy::AvailabilityRequired,
        boundary: "rustfs-workload/graceful-pod-restart",
        ci_phase: "faults",
        target: "the highest-ordinal RustFS Pod of the Tenant StatefulSet, deleted with its default terminationGracePeriodSeconds",
        target_proof: &[
            "target-proof.json must bind every RustFS Pod to exactly one controlling StatefulSet with its UID, replica count, grace period, and PVC retention policy before the delete",
            "pod-lifecycle-evidence.json must record the deleted Pod's old and new UID, restart counts, the API server deletion timestamp, and the RustFS container's final terminated exit code, reason, and timestamps",
        ],
        validation: "the RustFS container exits with code 0 within terminationGracePeriodSeconds of the graceful delete (a SIGKILL at grace expiry is a product failure classified graceful_shutdown_failed), the replacement Pod reaches Ready with zero container restarts, every committed object remains readable during the restart and the mixed workload meets the availability floor, RustFS reports every drive ok and every Pod ready after recovery, fresh post-recovery writes succeed, and committed PUTs remain readable with matching hashes",
        observability: "pod-lifecycle-evidence.json, pod-lifecycle-watch.json, history.jsonl, workload-summary.json, availability-report.json, checker-report.json, recovery-health.json, StatefulSet and Pod snapshots, RustFS logs",
        conflict_domain: "one Tenant StatefulSet Pod; can reuse a ready Tenant after the prior scenario has cleaned up",
    },
    FaultScenarioSpec {
        scenario: ROLLING_RESTART_ALL_SCENARIO,
        detector: FaultDetectorSpec::gate_candidate(&[
            DurabilityBugFamily::CommitMetadataLoss,
            DurabilityBugFamily::RecoveryAvailabilityRegression,
        ]),
        case_name: "fault_rolling_restart_all_keeps_serving_and_preserves_committed_objects",
        description: "Restart every RustFS Pod one at a time from the highest ordinal down with default grace periods while the workload runs, waiting for each replacement to become Ready, and verify every Pod exits cleanly, the service keeps serving, and committed objects survive.",
        priority: FaultPriority::P0,
        backend: FaultBackend::KubernetesLifecycle,
        status: FaultScenarioStatus::Executable,
        workload_profile: FaultScenarioWorkloadProfile::Default,
        isolation: FaultIsolation::ReusableTenant,
        crds: &[],
        required_tools: &[],
        percent_supported: false,
        param_schema: FaultParameterSchema::None,
        impact_policy: FaultImpactPolicy::AvailabilityRequired,
        boundary: "rustfs-workload/rolling-restart",
        ci_phase: "faults",
        target: "every RustFS Pod of the Tenant StatefulSet, deleted one at a time with the default grace period in descending ordinal order while the workload runs; with a port-forward endpoint all client traffic is pinned to the smallest-name Pod, which is restarted only after the workload",
        target_proof: &[
            "target-proof.json must bind every RustFS Pod to exactly one controlling StatefulSet with its UID, replica count, grace period, and PVC retention policy before the first delete",
            "pod-lifecycle-evidence.json must record every Pod's old and new UID, restart counts, deletion timestamp, and the RustFS container's final terminated state, and must mark the Pod restarted after the workload when a port-forward endpoint was pinned to it",
        ],
        validation: "every RustFS container exits with code 0 within its grace period, every replacement reaches Ready with zero container restarts before the next Pod is deleted, the StatefulSet UID is unchanged, every committed object remains readable during the rollout and the mixed workload meets the availability floor, RustFS reports every drive ok and every Pod ready after recovery, fresh post-recovery writes succeed, and committed PUTs remain readable with matching hashes",
        observability: "pod-lifecycle-evidence.json, pod-lifecycle-watch.json, history.jsonl, workload-summary.json, availability-report.json, checker-report.json, recovery-health.json, StatefulSet and Pod snapshots, RustFS logs",
        conflict_domain: "every Tenant StatefulSet Pod in sequence; can reuse a ready Tenant after the prior scenario has cleaned up",
    },
    FaultScenarioSpec {
        scenario: CLUSTER_COLD_RESTART_SCENARIO,
        detector: FaultDetectorSpec::gate_candidate(&[
            DurabilityBugFamily::CommitMetadataLoss,
            DurabilityBugFamily::RecoveryAvailabilityRegression,
        ]),
        case_name: "fault_cluster_cold_restart_recovers_and_preserves_committed_objects",
        description: "Pause the RustFS operator, scale the fresh Tenant StatefulSet to zero, drain every Pod before the workload starts, hold the total outage while the workload runs, scale back to the full replica count, resume the operator, and verify every Pod exited cleanly, the cluster comes back healthy, and committed objects survive; SIGTERM under load is covered by the other two lifecycle scenarios.",
        priority: FaultPriority::P0,
        backend: FaultBackend::KubernetesLifecycle,
        status: FaultScenarioStatus::Executable,
        workload_profile: FaultScenarioWorkloadProfile::Default,
        // kubectl scale leaves kubectl-scale co-owning spec.replicas of the
        // fixture StatefulSet (server-side apply field management); only a
        // fixture the next run recreates may carry that residue.
        isolation: FaultIsolation::FreshTenant,
        crds: &[],
        required_tools: &[],
        percent_supported: false,
        param_schema: FaultParameterSchema::None,
        impact_policy: FaultImpactPolicy::ClientDisruptionRequired,
        boundary: "rustfs-workload/cluster-cold-restart",
        ci_phase: "faults",
        target: "the whole fresh Tenant StatefulSet (podManagementPolicy Parallel, claims retained on scale-down) scaled to zero replicas and back, with the RustFS operator Deployment named by RUSTFS_FAULT_TEST_OPERATOR_DEPLOYMENT paused so its server-side apply cannot race or conflict with the scale",
        target_proof: &[
            "target-proof.json must bind every RustFS Pod to exactly one controlling StatefulSet with its UID, replica count, grace period, and a PVC retention policy that retains claims on scale-down",
            "pod-lifecycle-evidence.json must record the operator pause and resume, every spec.replicas sample taken while the outage was held, every Pod's terminated state, and the new Pod UIDs after scale-up",
        ],
        validation: "every RustFS container exits with code 0 within its grace period on scale-down, spec.replicas stays zero and no RustFS Pod exists for the whole workload so every workload operation fails (any success proves the outage was not held), after scale-up every Pod reaches Ready with zero container restarts, RustFS reports every drive ok and every Pod ready, fresh post-recovery writes succeed, and committed PUTs remain readable with matching hashes",
        observability: "pod-lifecycle-evidence.json, pod-lifecycle-watch.json, history.jsonl, workload-summary.json, checker-report.json, recovery-health.json, StatefulSet, Pod and operator Deployment snapshots, RustFS logs",
        conflict_domain: "the whole Tenant StatefulSet plus the RustFS operator Deployment while paused; nothing else may reconcile the Tenant during the run",
    },
    FaultScenarioSpec {
        scenario: IO_EIO_SAME_POD_TWO_VOLUMES_SCENARIO,
        detector: FaultDetectorSpec::gate_candidate(&[
            DurabilityBugFamily::DataShardLoss,
            DurabilityBugFamily::QuorumViolation,
        ]),
        case_name: "fault_io_eio_same_pod_two_volumes_preserves_committed_objects",
        description: "Inject sustained EIO into two distinct PVC-backed data mounts on one RustFS Pod, after authenticated runtime drive paths prove both mounts belong to one erasure set with sufficient read and write redundancy, and verify committed objects remain available and survive recovery.",
        priority: FaultPriority::P1,
        backend: FaultBackend::ChaosMeshIoChaos,
        status: FaultScenarioStatus::Executable,
        workload_profile: FaultScenarioWorkloadProfile::Default,
        isolation: FaultIsolation::FreshTenant,
        crds: &[IOCHAOS_CRD],
        required_tools: &[],
        percent_supported: false,
        param_schema: FaultParameterSchema::SamePodIo,
        impact_policy: FaultImpactPolicy::AvailabilityRequired,
        boundary: "rustfs-reliability/same-pod-two-volumes",
        ci_phase: "faults",
        target: "two data volumes on one RustFS Pod inside one erasure set",
        target_proof: &[
            "fail closed when volumesPerServer is below 2",
            "fail closed when the selected Pod does not expose two data mounts",
            "authenticated RustFS drive paths bind both distinct mounts and PVC/PVs to distinct healthy UUIDs in the same erasure set",
            "two IOChaos resources name the same proven Pod and each volume independently returns read/write/fsync/rename/unlink EIO",
        ],
        validation: "two proven same-Pod volumes remain unavailable throughout the workload; every committed object remains readable, the mixed workload meets its availability floor, both IOChaos resources and owned probes are cleaned up, recovered drives are healthy, fresh writes succeed, and all committed objects pass the final checker",
        observability: "target-proof.json, two IOChaos manifests and runtime snapshots, quorum-fault-activation.json, quorum-runtime-provenance.json, independent filesystem probe receipts, availability-report.json, recovery-health.json, checker-report.json",
        conflict_domain: "fresh Tenant geometry; must not be treated as two Pods or as quorum-p targeting",
    },
    FaultScenarioSpec {
        scenario: NETWORK_PARTITION_DURING_HEAL_SCENARIO,
        detector: FaultDetectorSpec::gate_candidate(&[DurabilityBugFamily::HealRegression]),
        case_name: "fault_network_partition_during_heal_recovers_replacement",
        description: "Replace one run-owned Local PV, start a scoped AdminDeep heal, observe progressing nonterminal work, partition the replacement Pod from its peers, restore connectivity, and prove heal convergence and repaired-drive-dependent version reads.",
        priority: FaultPriority::P1,
        backend: FaultBackend::PlannedReliabilityWorkflow,
        status: FaultScenarioStatus::Executable,
        workload_profile: FaultScenarioWorkloadProfile::VersionedHotMutations,
        isolation: FaultIsolation::DedicatedLinuxBlockDevice,
        crds: &[IOCHAOS_CRD, NETWORKCHAOS_CRD],
        required_tools: &[],
        percent_supported: false,
        param_schema: FaultParameterSchema::None,
        impact_policy: FaultImpactPolicy::ClientDisruptionOptional,
        boundary: "rustfs-reliability/partition-during-heal",
        ci_phase: "faults",
        target: "the replacement Pod in a run-owned Local-PV Tenant, isolated from its exact complementary peer set only while the owned heal is progressing",
        target_proof: &[
            "a heal-progress sample from before the partition must show in-flight rebuild work",
            "the empty replacement generation and owned AdminDeep token must bind the progressing heal to the target drive and erasure set",
            "pinned disjoint source/peer selectors, controller snapshots and Pod-network probes must prove the partition and subsequent restoration on unchanged Pod generations",
            "a nonterminal heal response and exact-version S3 probes must overlap the active partition; an already completed or zero-progress heal fails qualification",
        ],
        validation: "owned heal progresses before and remains active during the proved partition, then reaches successful completion after connectivity is restored; repaired-drive-dependent reads, all committed versions and post-recovery writes pass",
        observability: "heal-partition-proof.json, raw owned heal transcript, heal-progress.jsonl, generation/mapping/force-read receipts, network controller and connectivity observations, history and final checker",
        conflict_domain: "must not run beside another heal or network fault in the same Tenant",
    },
    FaultScenarioSpec {
        scenario: CLOCK_SKEW_SCENARIO,
        detector: FaultDetectorSpec::diagnostic_only(&[
            DurabilityBugFamily::RecoveryAvailabilityRegression,
        ]),
        case_name: "fault_clock_skew_preserves_committed_objects",
        description: "Shift CLOCK_REALTIME in one running RustFS container through TimeChaos, prove the process clock changed through fresh direct HTTP responses, and verify committed state after restoration.",
        priority: FaultPriority::P2,
        backend: FaultBackend::ChaosMeshTimeChaos,
        status: FaultScenarioStatus::Executable,
        workload_profile: FaultScenarioWorkloadProfile::Default,
        isolation: FaultIsolation::ReusableTenant,
        crds: &[TIMECHAOS_CRD],
        required_tools: &[],
        percent_supported: false,
        param_schema: FaultParameterSchema::ClockSkew,
        impact_policy: FaultImpactPolicy::ClientDisruptionOptional,
        boundary: "rustfs-workload/clock-skew",
        ci_phase: "faults",
        target: "one RustFS Pod clock, offset without touching the Kubernetes node clock",
        target_proof: &[
            "the actuator must prove the offset applies to the already-running RustFS process",
            "the node and control-plane clocks stay unchanged",
        ],
        validation: "the exact RustFS container remains running with its original UID and containerID, fresh HTTP Date observations match the bounded offset during load and return to baseline after deletion, a control Pod clock stays unchanged, and the common recovery health and object checker pass",
        observability: "clock-skew.json, timechaos controller snapshots, direct Pod HTTP Date observations, history.jsonl, recovery-health.json, checker reports",
        conflict_domain: "one Pod clock; never the host or API server clock",
    },
    FaultScenarioSpec {
        scenario: CREDENTIAL_ROTATION_MID_LOAD_SCENARIO,
        detector: FaultDetectorSpec::diagnostic_only(&[
            DurabilityBugFamily::RecoveryAvailabilityRegression,
        ]),
        case_name: "fault_credential_rotation_mid_load_preserves_committed_versions",
        description: "Rotate a fresh run-owned built-in IAM user's secret during bounded S3 writes, prove old-secret rejection and new-secret access on every RustFS Pod, and verify committed versions. Requires the RustFS set-user-secret-key admin API.",
        priority: FaultPriority::P2,
        backend: FaultBackend::PlannedReliabilityWorkflow,
        status: FaultScenarioStatus::Executable,
        workload_profile: FaultScenarioWorkloadProfile::Default,
        isolation: FaultIsolation::FreshTenant,
        crds: &[],
        required_tools: &[],
        percent_supported: false,
        param_schema: FaultParameterSchema::None,
        impact_policy: FaultImpactPolicy::ClientDisruptionOptional,
        boundary: "rustfs-workload/credential-rotation",
        ci_phase: "faults",
        target: "one newly created built-in IAM user with a policy limited to the run-owned bucket",
        target_proof: &[
            "the IAM user and bucket policy are absent before creation and belong to the fresh Tenant",
            "old and new credential aliases share one generated access key; secrets remain in memory",
            "S3 request history overlaps the actual set-user-secret-key request interval",
            "each RustFS Pod rejects the old secret and serves matching bytes with the new secret",
        ],
        validation: "actual secret rotation overlaps bounded S3 requests, old credentials are rejected on every Pod, new credentials commit PUT/GET/overwrite/DELETE probes, every committed version and delete marker passes the existing checker, and owned IAM fixtures are removed",
        observability: "credential-rotation.json, history.jsonl, admin-workflow.json, recovery-health.json, checker-report.json",
        conflict_domain: "fresh Tenant and one run-owned IAM identity; no shared credentials are modified",
    },
    FaultScenarioSpec {
        scenario: NETWORK_SPLIT_BRAIN_SCENARIO,
        detector: FaultDetectorSpec::gate_candidate(&[
            DurabilityBugFamily::QuorumViolation,
            DurabilityBugFamily::CommitMetadataLoss,
        ]),
        case_name: "fault_network_split_brain_preserves_committed_state",
        description: "Partition four runtime-proven symmetric RustFS servers into two internally connected pairs, prove the bidirectional cut with container network probes, and check per-side S3 outcomes and recovery consistency.",
        priority: FaultPriority::P1,
        backend: FaultBackend::ChaosMeshNetworkChaos,
        status: FaultScenarioStatus::Executable,
        workload_profile: FaultScenarioWorkloadProfile::Default,
        isolation: FaultIsolation::ReusableTenant,
        crds: &[NETWORKCHAOS_CRD],
        required_tools: &[],
        percent_supported: false,
        param_schema: FaultParameterSchema::None,
        impact_policy: FaultImpactPolicy::ClientDisruptionRequired,
        boundary: "rustfs-workload/network-split-brain",
        ci_phase: "faults",
        target: "two disjoint RustFS Pod pairs, with intra-pair traffic left intact",
        target_proof: &[
            "source and target selectors must be complements proven from the live Ready Pod set",
            "intra-pair connectivity must be shown separately from the cut",
        ],
        validation: "live erasure membership proves both pairs retain read quorum and lose write quorum, every ordered intra-pair TCP/HTTP probe succeeds and cross-pair TCP connections time out under the controller-proven fault, each pair is exercised through a pinned S3 endpoint, all acknowledged reads match committed bytes, and recovery health plus the common object checker pass",
        observability: "network-split-brain.json, networkchaos manifest and controller snapshots, per-side S3 operation IDs in history.jsonl, recovery-health.json, checker reports",
        conflict_domain: "run-scoped NetworkChaos; must not overlap the single-Pod or write-quorum partition scenarios",
    },
    FaultScenarioSpec {
        scenario: METADATA_SHARD_CORRUPTION_SCENARIO,
        detector: FaultDetectorSpec::gate_candidate(&[
            DurabilityBugFamily::CommitMetadataLoss,
            DurabilityBugFamily::SilentDataCorruption,
        ]),
        case_name: "fault_metadata_shard_corruption_recovers_exact_version_metadata",
        description: "Corrupt the XL2 header of the receipt-selected object xl.meta on one owned drive, require an exact read-quorum GET to reject the corruption, and prove admin deep heal repairs the metadata and preserves object versions and delete markers.",
        priority: FaultPriority::P1,
        backend: FaultBackend::PlannedReliabilityWorkflow,
        status: FaultScenarioStatus::Executable,
        workload_profile: FaultScenarioWorkloadProfile::Default,
        isolation: FaultIsolation::DedicatedLinuxBlockDevice,
        crds: &[IOCHAOS_CRD],
        required_tools: &[],
        percent_supported: false,
        param_schema: FaultParameterSchema::None,
        impact_policy: FaultImpactPolicy::ClientDisruptionRequired,
        boundary: "rustfs-reliability/metadata-shard-corruption",
        ci_phase: "storage-recovery",
        target: "one metadata file on one dedicated host volume, never an arbitrary operator-supplied path",
        target_proof: &[
            "selection must bind a version and an xl metadata receipt before any byte change",
            "the mutation must be journaled and reversible",
            "the metadata receipt must name xl.meta and bind its device, inode, size, and original digest; selected object part bytes must remain unchanged",
        ],
        validation: "a fixed header-byte mutation must survive fsync and readback, an exact-quorum read must cleanly reject the confirmed version while corruption is active, admin deep heal must repair the original metadata digest, the selected object part remains unchanged, final exact-version reads and full version/delete-marker checks succeed, and receipt-bound helper cleanup releases the owned Lease",
        observability: "metadata-selection.json, metadata-mutation.json, metadata-corruption-window.json, metadata-heal.json, metadata-heal-progress.jsonl, metadata-cleanup.json, metadata-workflow.json, final checker and post-recovery write reports",
        conflict_domain: "dedicated host volume owned by the run; must not mutate shared metadata",
    },
    FaultScenarioSpec {
        scenario: EXPRESS_APPEND_RESET_SCENARIO,
        detector: FaultDetectorSpec::gate_candidate(&[
            DurabilityBugFamily::CommitMetadataLoss,
            DurabilityBugFamily::SilentDataCorruption,
            DurabilityBugFamily::HealRegression,
        ]),
        case_name: "fault_express_append_reset_preserves_atomic_offsets",
        description: "CHAOS-01: Inject mid-stream TCP reset and post-commit response drop during S3 Express native offset appends across SSE-S3 and SSE-KMS with heal overlay, verifying retry semantics, staging cleanup, and unique encryption attempts.",
        priority: FaultPriority::P0,
        backend: FaultBackend::SshSpot,
        status: FaultScenarioStatus::Executable,
        workload_profile: FaultScenarioWorkloadProfile::ExpressUnversioned,
        isolation: FaultIsolation::FreshTenant,
        crds: &[],
        required_tools: &[],
        percent_supported: false,
        param_schema: FaultParameterSchema::Express,
        impact_policy: FaultImpactPolicy::ClientDisruptionRequired,
        boundary: "rustfs-express/append-reset",
        ci_phase: "express-faults",
        target: "unversioned S3 Express directory bucket zonal append streams on Kubernetes or ssh_spot nodes",
        target_proof: &[
            "injector receipt, server observation, and overlapping append attempts must prove both mid-stream TCP reset and post-commit response drop hit",
            "both SSE-S3 and SSE-KMS variants must prove unique encryption attempt identity across retries and resets",
        ],
        validation: "mid-stream reset preserves original bytes and allows same-offset retry with different content once; post-commit response drop preserves delta and rejects same-offset non-empty retry with InvalidWriteOffset; heal overlay leaves zero staging shards and matching SHA-256, CRC64NVME, and cross-segment Range bytes",
        observability: "express-fault-evidence.json, express-verdict.json, express-cleanup-receipt.json, history.jsonl, run-events.jsonl",
        conflict_domain: "run-scoped S3 Express directory bucket and bounded ssh_spot/Kubernetes fault lease",
    },
    FaultScenarioSpec {
        scenario: EXPRESS_RENAME_KILL_SCENARIO,
        detector: FaultDetectorSpec::gate_candidate(&[
            DurabilityBugFamily::CommitMetadataLoss,
            DurabilityBugFamily::DataShardLoss,
            DurabilityBugFamily::SilentDataCorruption,
        ]),
        case_name: "fault_express_rename_kill_preserves_atomic_zero_copy_rename",
        description: "CHAOS-02: SIGKILL the coordinator pre-commit and post-commit during S3 Express RenameObject across same-set, cross-set, cross-pool A1/A2, and missing-target same/cross index shards with source recreation and client-token replay.",
        priority: FaultPriority::P0,
        backend: FaultBackend::SshSpot,
        status: FaultScenarioStatus::Executable,
        workload_profile: FaultScenarioWorkloadProfile::ExpressUnversioned,
        isolation: FaultIsolation::FreshTenant,
        crds: &[],
        required_tools: &[],
        percent_supported: false,
        param_schema: FaultParameterSchema::Express,
        impact_policy: FaultImpactPolicy::ClientDisruptionRequired,
        boundary: "rustfs-express/rename-kill",
        ci_phase: "express-faults",
        target: "S3 Express rename coordinator node/Pod and physical placement pairs across A1/A2 pools",
        target_proof: &[
            "coordinator PID/UID change must be proven at both post-prepare/pre-commit and post-commit/pre-response boundaries",
            "request and physical I/O trace must prove zero payload bytes copied during RenameObject",
        ],
        validation: "old destination follows exact commit decision, recreated source generation is never falsely deleted, client-token replay preserves decision and rejects altered params, mtime/ETag/checksum/decryption remain identical, and single-page LIST has zero double-key anomalies",
        observability: "express-fault-evidence.json, express-verdict.json, express-cleanup-receipt.json, history.jsonl, run-events.jsonl",
        conflict_domain: "run-scoped S3 Express directory bucket and coordinator process kill lease",
    },
    FaultScenarioSpec {
        scenario: EXPRESS_SESSION_STORM_SCENARIO,
        detector: FaultDetectorSpec::gate_candidate(&[
            DurabilityBugFamily::RecoveryAvailabilityRegression,
        ]),
        case_name: "fault_express_session_storm_enforces_revocation_and_renewal",
        description: "CHAOS-03: Drive 64 S3 Express clients across two 5-minute CreateSession TTLs while isolating one node's policy sync, revoking a user, publishing explicit Deny, and rotating the signing key.",
        priority: FaultPriority::P0,
        backend: FaultBackend::SshSpot,
        status: FaultScenarioStatus::Executable,
        workload_profile: FaultScenarioWorkloadProfile::ExpressUnversioned,
        isolation: FaultIsolation::FreshTenant,
        crds: &[],
        required_tools: &[],
        percent_supported: false,
        param_schema: FaultParameterSchema::Express,
        impact_policy: FaultImpactPolicy::ClientDisruptionRequired,
        boundary: "rustfs-express/session-storm",
        ci_phase: "express-faults",
        target: "S3 Express CreateSession auth plane and one policy-sync isolated node/Pod",
        target_proof: &[
            "policy-sync isolation receipt and confirmed revocation/deny/key-rotation intervals must overlap active 64-client session refreshes",
            "all artifacts and traces must pass strict secret and session-token redaction checks",
        ],
        validation: "zero post-revocation old-credential successes across all nodes including the isolated node, healthy clients renew across >= 2 TTL crossings, and peak issuance QPS, retries, and recovery latency are recorded",
        observability: "express-fault-evidence.json, express-verdict.json, express-cleanup-receipt.json, history.jsonl, run-events.jsonl",
        conflict_domain: "run-scoped S3 Express IAM user/policy and bounded policy-sync partition lease",
    },
    FaultScenarioSpec {
        scenario: EXPRESS_ZONE_EXPAND_SCENARIO,
        detector: FaultDetectorSpec::gate_candidate(&[
            DurabilityBugFamily::QuorumViolation,
            DurabilityBugFamily::RecoveryAvailabilityRegression,
        ]),
        case_name: "fault_express_zone_expand_enforces_az_isolation",
        description: "CHAOS-04: Expand an S3 Express cluster to A1+A2+B1 pools across AZ-A and AZ-B, isolate B1 and A1 separately, trigger scan/heal/decommission, and verify zero cross-AZ data/lock/RPC leakage and last-pool decommission refusal.",
        priority: FaultPriority::P0,
        backend: FaultBackend::SshSpot,
        status: FaultScenarioStatus::Executable,
        workload_profile: FaultScenarioWorkloadProfile::ExpressUnversioned,
        isolation: FaultIsolation::FreshTenant,
        crds: &[],
        required_tools: &[],
        percent_supported: false,
        param_schema: FaultParameterSchema::Express,
        impact_policy: FaultImpactPolicy::ClientDisruptionRequired,
        boundary: "rustfs-express/zone-expand",
        ci_phase: "express-faults",
        target: "multi-AZ pool topology A1/A2 (AZ-A) and B1 (AZ-B) under separate pool isolation",
        target_proof: &[
            "physical zone mapping, inter-node RPC trace, lock domain trace, and on-disk object inventory must prove AZ ownership for index, data, log, lock, and bucket metadata",
        ],
        validation: "AZ-A serves R/W when B1 is isolated and AZ-A quorum/lease holds, AZ-A quorum loss never falls back to B1, B1 rejects AZ-A bucket access, zero cross-AZ data/lock RPCs occur, and decommissioning the last serving pool is refused",
        observability: "express-fault-evidence.json, express-verdict.json, express-cleanup-receipt.json, history.jsonl, run-events.jsonl",
        conflict_domain: "dedicated multi-pool A1+A2+B1 cluster and bounded partition lease",
    },
    FaultScenarioSpec {
        scenario: EXPRESS_UPGRADE_SCENARIO,
        detector: FaultDetectorSpec::gate_candidate(&[
            DurabilityBugFamily::CommitMetadataLoss,
            DurabilityBugFamily::QuorumViolation,
            DurabilityBugFamily::RecoveryAvailabilityRegression,
        ]),
        case_name: "fault_express_upgrade_enforces_capability_gate_and_rejoin_fence",
        description: "CHAOS-05: Stage Old -> CompatRead -> Candidate rollout, refuse new Express writes before full quorum upgrade, persist activation across rolling and full restarts, reject old-node rejoin, and preserve general-purpose control data.",
        priority: FaultPriority::P0,
        backend: FaultBackend::SshSpot,
        status: FaultScenarioStatus::Executable,
        workload_profile: FaultScenarioWorkloadProfile::ExpressUnversioned,
        isolation: FaultIsolation::FreshTenant,
        crds: &[],
        required_tools: &[],
        percent_supported: false,
        param_schema: FaultParameterSchema::Express,
        impact_policy: FaultImpactPolicy::ClientDisruptionRequired,
        boundary: "rustfs-express/upgrade",
        ci_phase: "express-faults",
        target: "mixed-version cluster nodes transitioning through CAP_S3_EXPRESS_DIRECTORY_READ_V1 and CAP_S3_EXPRESS_DIRECTORY_WRITE_V1",
        target_proof: &[
            "per-node binary SHA-256 digests and capability advertisements must prove Old, CompatRead, and Candidate rollout stages",
        ],
        validation: "directory writes are rejected while any member lacks compat-read quorum, activation persists across rolling and full restarts, old-node rejoin is rejected without takeover, and general-purpose control objects and IAM remain intact",
        observability: "express-fault-evidence.json, express-verdict.json, express-cleanup-receipt.json, history.jsonl, run-events.jsonl",
        conflict_domain: "dedicated staged-upgrade cluster with pinned old/compat/candidate binaries",
    },
    FaultScenarioSpec {
        scenario: EXPRESS_UNVERSIONED_BITROT_SCENARIO,
        detector: FaultDetectorSpec::gate_candidate(&[
            DurabilityBugFamily::DataShardLoss,
            DurabilityBugFamily::SilentDataCorruption,
            DurabilityBugFamily::HealRegression,
        ]),
        case_name: "fault_express_unversioned_bitrot_recovers_single_and_rejects_exceed_parity",
        description: "CHAOS-06: Locate a confirmed unversioned appended S3 Express object by (bucket_instance_id, object_id, content_gen, drive_uuid, shard_proof), inject single-shard corruption (heals cleanly) and >parity corruption (must error, never silent garbage), then restore and deep-verify every drive.",
        priority: FaultPriority::P0,
        backend: FaultBackend::SshSpot,
        status: FaultScenarioStatus::Executable,
        workload_profile: FaultScenarioWorkloadProfile::ExpressUnversioned,
        isolation: FaultIsolation::DedicatedLinuxBlockDevice,
        crds: &[],
        required_tools: &[],
        percent_supported: false,
        param_schema: FaultParameterSchema::Express,
        impact_policy: FaultImpactPolicy::ClientDisruptionRequired,
        boundary: "rustfs-express/unversioned-bitrot",
        ci_phase: "storage-recovery",
        target: "whitelisted ephemeral data disks holding confirmed unversioned S3 Express appended object shards",
        target_proof: &[
            "unversioned Express inspector must bind (bucket_instance_id, object_id, content_gen, drive_uuid, shard_proof) and stop cleanly on any unknown layout",
            "ephemeral device whitelist must reject root OS disks and require a bounded <=90m single-scenario suite",
        ],
        validation: "single-shard corruption heals to exact full SHA-256, CRC64NVME, and cross-segment Range match; >parity corruption returns an explicit read error with zero silent garbage; restoring repairable quorum passes per-drive deep verification",
        observability: "express-fault-evidence.json, express-verdict.json, express-cleanup-receipt.json, history.jsonl, run-events.jsonl",
        conflict_domain: "dedicated ephemeral test disks owned by a single-repetition <=90m run",
    },
    FaultScenarioSpec {
        scenario: EXPRESS_MPU_PRESSURE_SCENARIO,
        detector: FaultDetectorSpec::gate_candidate(&[
            DurabilityBugFamily::CommitMetadataLoss,
            DurabilityBugFamily::DataShardLoss,
            DurabilityBugFamily::SilentDataCorruption,
        ]),
        case_name: "fault_express_mpu_pressure_preserves_appendable_objects_and_clean_gc",
        description: "CHAOS-07: Race concurrent S3 Express CompleteMultipartUpload, AbortMultipartUpload, and lifecycle expiry sweep under disk-full (ENOSPC) and single-disk EIO injection.",
        priority: FaultPriority::P0,
        backend: FaultBackend::SshSpot,
        status: FaultScenarioStatus::Executable,
        workload_profile: FaultScenarioWorkloadProfile::ExpressUnversioned,
        isolation: FaultIsolation::FreshTenant,
        crds: &[],
        required_tools: &[],
        percent_supported: false,
        param_schema: FaultParameterSchema::Express,
        impact_policy: FaultImpactPolicy::ClientDisruptionRequired,
        boundary: "rustfs-express/mpu-pressure",
        ci_phase: "express-faults",
        target: "S3 Express multipart upload path on whitelisted ephemeral data disk under ENOSPC and single-disk EIO",
        target_proof: &[
            "injector receipts must prove both ENOSPC and single-disk EIO overlapped concurrent Complete, Abort, and expiry sweep",
        ],
        validation: "completed MPU objects keep contiguous parts and remain appendable via x-amz-write-offset-bytes, failed paths expose zero partial objects, GC reclaims only expired/aborted uploads, and the empty directory bucket deletes cleanly",
        observability: "express-fault-evidence.json, express-verdict.json, express-cleanup-receipt.json, history.jsonl, run-events.jsonl",
        conflict_domain: "run-scoped S3 Express directory bucket and whitelisted ephemeral test disk",
    },
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FaultScenario {
    pub name: String,
    pub case_name: &'static str,
    pub duration: Duration,
    pub percent: u8,
    pub object_count: usize,
}

impl FaultScenario {
    pub fn from_config(config: &FaultTestConfig) -> Result<Self> {
        Self::from_config_with_planned_qualification(config, false, false)
    }

    pub(crate) fn from_config_for_execution(config: &FaultTestConfig) -> Result<Self> {
        ensure!(
            !(config.qualify_planned_admin && config.qualify_planned_storage),
            "planned admin and storage qualification cannot be enabled together"
        );
        if config.qualify_planned_storage
            || matches!(
                config.scenario.as_str(),
                FRESH_VOLUME_REPLACEMENT_SCENARIO
                    | ON_DISK_BITROT_SCENARIO
                    | NETWORK_PARTITION_DURING_HEAL_SCENARIO
                    | METADATA_SHARD_CORRUPTION_SCENARIO
            )
        {
            ensure!(
                config.destructive_enabled,
                "storage recovery requires RUSTFS_FAULT_TEST_DESTRUCTIVE=1"
            );
            let case = config
                .storage_recovery_case
                .context("storage recovery requires RUSTFS_FAULT_TEST_STORAGE_RECOVERY_CASE")?;
            ensure!(
                case.scenario() == config.scenario,
                "planned storage qualification case {} does not belong to exact scenario {}",
                case.as_str(),
                config.scenario
            );
        }
        if matches!(
            config.scenario.as_str(),
            ON_DISK_BITROT_SCENARIO | METADATA_SHARD_CORRUPTION_SCENARIO
        ) {
            ensure!(
                config.storage_recovery_target_config.is_some(),
                "on-disk-bitrot requires RUSTFS_FAULT_TEST_STORAGE_RECOVERY_TARGET_CONFIG"
            );
        }
        Self::from_config_with_planned_qualification(
            config,
            config.qualify_planned_admin,
            config.qualify_planned_storage,
        )
    }

    fn from_config_with_planned_qualification(
        config: &FaultTestConfig,
        allow_planned_admin: bool,
        allow_planned_storage: bool,
    ) -> Result<Self> {
        let spec = scenario_spec(&config.scenario)?;
        if matches!(
            spec.scenario,
            FRESH_VOLUME_REPLACEMENT_SCENARIO
                | ON_DISK_BITROT_SCENARIO
                | NETWORK_PARTITION_DURING_HEAL_SCENARIO
                | METADATA_SHARD_CORRUPTION_SCENARIO
        ) {
            ensure!(
                config
                    .storage_recovery_case
                    .is_some_and(|case| case.scenario() == spec.scenario),
                "storage recovery requires an exact matching RUSTFS_FAULT_TEST_STORAGE_RECOVERY_CASE"
            );
        }
        let admin_qualification_allowed = allow_planned_admin
            && matches!(
                spec.scenario,
                ADMIN_DECOMMISSION_SCENARIO | ADMIN_REBALANCE_SCENARIO
            )
            && spec.backend == FaultBackend::PlannedReliabilityWorkflow;
        let storage_qualification_allowed = allow_planned_storage
            && matches!(
                spec.scenario,
                FRESH_VOLUME_REPLACEMENT_SCENARIO
                    | ON_DISK_BITROT_SCENARIO
                    | NETWORK_PARTITION_DURING_HEAL_SCENARIO
                    | METADATA_SHARD_CORRUPTION_SCENARIO
                    | STALE_DISK_RETURN_DETECT_SCENARIO
            )
            && config
                .storage_recovery_case
                .is_some_and(|case| case.scenario() == spec.scenario)
            && (!matches!(
                spec.scenario,
                ON_DISK_BITROT_SCENARIO | METADATA_SHARD_CORRUPTION_SCENARIO
            ) || config.storage_recovery_target_config.is_some())
            && spec.backend == FaultBackend::PlannedReliabilityWorkflow;
        if allow_planned_admin {
            ensure!(
                admin_qualification_allowed,
                "planned admin qualification is restricted to the exact admin-decommission and admin-rebalance scenarios"
            );
        }
        if allow_planned_storage {
            ensure!(
                storage_qualification_allowed,
                "planned storage qualification requires an exact supported scenario/case and its target configuration"
            );
        }
        ensure!(
            spec.status.is_executable()
                || admin_qualification_allowed
                || storage_qualification_allowed,
            "fault scenario {:?} is cataloged as {:?} but is not executable yet; case {}, backend {:?}, validation: {}",
            config.scenario,
            spec.status,
            spec.case_name,
            spec.backend,
            spec.validation
        );
        ensure!(
            (1..=100).contains(&config.percent),
            "RUSTFS_FAULT_TEST_PERCENT must be in 1..=100, got {}",
            config.percent
        );
        ensure!(
            config.duration > Duration::ZERO,
            "RUSTFS_FAULT_TEST_DURATION_SECONDS must be greater than zero"
        );
        if spec.backend == FaultBackend::MinioWarpWithChaos {
            // Warp is followed by an S3 access wait and the correctness workload.
            // Reserve headroom here; the runtime active-state check remains the
            // authority because setup and workload time depend on the target.
            ensure!(
                config.warp_duration > Duration::ZERO
                    && config
                        .duration
                        .checked_sub(config.cluster.timeout)
                        .is_some_and(|remaining| config.warp_duration < remaining),
                "RUSTFS_FAULT_TEST_WARP_DURATION_SECONDS must be positive and leave more than RUSTFS_FAULT_TEST_TIMEOUT_SECONDS ({}s) inside the fault duration ({}s) for post-Warp operations; shorten Warp or increase faultDuration",
                config.cluster.timeout.as_secs(),
                config.duration.as_secs()
            );
        }
        config.workload.validate()?;
        config.workload_operation_mix.validate()?;
        if let Some(payload_distribution) = &config.workload_payload_distribution {
            payload_distribution.validate()?;
        }
        if let Some(hotspot) = config.workload_hotspot {
            hotspot.validate()?;
        }
        let mixed_count = config.workload.object_count - config.workload.object_count / 2;
        let total_weight = config.workload_operation_mix.total_weight();
        ensure!(
            mixed_count as u64 >= total_weight,
            "workload operationWeights total {} requires at least that many mixed-workload objects, got {}",
            total_weight,
            mixed_count
        );
        ensure!(
            !config.percent_overridden || spec.percent_supported,
            "RUSTFS_FAULT_TEST_PERCENT only applies to percent-based IOChaos scenarios; scenario {:?} targets {:?} with a fixed target count",
            spec.scenario,
            spec.backend
        );
        ensure!(
            acknowledged_mutation_kind(spec.scenario).is_none()
                || !config.require_client_disruption,
            "ACK-triggered quiet mutation scenarios cannot require client disruption because no S3 traffic is issued after fault activation"
        );

        Ok(Self {
            name: spec.scenario.to_string(),
            case_name: spec.case_name,
            duration: config.duration,
            percent: config.percent,
            object_count: config.workload.object_count,
        })
    }

    pub fn prefill_count(&self) -> usize {
        self.object_count / 2
    }

    pub fn mixed_workload_count(&self) -> usize {
        self.object_count - self.prefill_count()
    }
}

pub fn scenario_catalog() -> &'static [FaultScenarioSpec] {
    FAULT_SCENARIO_CATALOG
}

pub fn executable_scenario_catalog() -> impl Iterator<Item = &'static FaultScenarioSpec> {
    FAULT_SCENARIO_CATALOG
        .iter()
        .filter(|scenario| scenario.status.is_executable())
}

pub fn scenario_catalog_json() -> Result<String> {
    for spec in scenario_catalog() {
        spec.detector.validate(spec.scenario)?;
    }
    Ok(serde_json::to_string_pretty(scenario_catalog())?)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
enum PlannedQualificationKind {
    Admin,
    Storage,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
struct PlannedQualificationCaseSpec {
    qualification_case: &'static str,
    scenario: &'static str,
    kind: PlannedQualificationKind,
    storage_recovery_case: Option<&'static str>,
}

fn planned_qualification_catalog() -> Result<Vec<PlannedQualificationCaseSpec>> {
    let mut cases = vec![
        PlannedQualificationCaseSpec {
            qualification_case: ADMIN_DECOMMISSION_SCENARIO,
            scenario: ADMIN_DECOMMISSION_SCENARIO,
            kind: PlannedQualificationKind::Admin,
            storage_recovery_case: None,
        },
        PlannedQualificationCaseSpec {
            qualification_case: ADMIN_REBALANCE_SCENARIO,
            scenario: ADMIN_REBALANCE_SCENARIO,
            kind: PlannedQualificationKind::Admin,
            storage_recovery_case: None,
        },
    ];
    cases.extend(
        StorageRecoveryCase::ALL
            .into_iter()
            .map(|case| PlannedQualificationCaseSpec {
                qualification_case: case.as_str(),
                scenario: case.scenario(),
                kind: PlannedQualificationKind::Storage,
                storage_recovery_case: Some(case.as_str()),
            }),
    );
    for qualification in &cases {
        let scenario = scenario_spec(qualification.scenario)?;
        ensure!(
            scenario.backend == FaultBackend::PlannedReliabilityWorkflow,
            "qualification case {:?} is not bound to a reliability workflow scenario",
            qualification.qualification_case
        );
    }
    let unique_cases = cases
        .iter()
        .map(|qualification| qualification.qualification_case)
        .collect::<BTreeSet<_>>();
    ensure!(
        unique_cases.len() == cases.len(),
        "qualification catalog contains duplicate cases"
    );
    Ok(cases)
}

pub fn planned_qualification_catalog_json() -> Result<String> {
    Ok(serde_json::to_string_pretty(
        &planned_qualification_catalog()?,
    )?)
}

pub fn apply_catalog_defaults(config: &mut FaultTestConfig) -> Result<()> {
    let spec = scenario_spec(&config.scenario)?;
    spec.workload_profile.apply_to_config(config);
    config.workload_versioning =
        expected_workload_versioning_for_scenario(&config.scenario, config.workload_versioning)?;
    if let Some(case) = StorageRecoveryCase::default_for_scenario(&config.scenario) {
        config.storage_recovery_case.get_or_insert(case);
    }
    if matches!(
        config.scenario.as_str(),
        QUORUM_P_IO_FAULT_SCENARIO | QUORUM_P_PLUS_ONE_IO_FAULT_SCENARIO | QUORUM_P_DM_EIO_SCENARIO
    ) && matches!(
        config.scenario_parameters,
        FaultInjectionParameters::Default
    ) {
        config.scenario_parameters = FaultInjectionParameters::QuorumIo {
            class: QuorumCaseClass::Payload,
        };
    }
    if matches!(
        config.scenario.as_str(),
        QUORUM_P_IO_FAULT_SCENARIO | QUORUM_P_PLUS_ONE_IO_FAULT_SCENARIO | QUORUM_P_DM_EIO_SCENARIO
    ) {
        match config.scenario_parameters {
            FaultInjectionParameters::QuorumIo {
                class: QuorumCaseClass::Payload,
            } => config.workload_directory_marker_percent = 0,
            FaultInjectionParameters::QuorumIo {
                class: QuorumCaseClass::Metadata,
            } => {
                // Make the typed metadata case deterministic: every prefilled
                // key is a zero-byte directory marker, so the P-boundary read
                // oracle cannot pass on a payload object or become vacuous.
                config.workload_directory_marker_percent = 100;
                config.workload_operation_mix = WorkloadOperationMix {
                    put: 1,
                    overwrite: 2,
                    get: 1,
                    list: 1,
                    delete: 4,
                    multipart: 1,
                };
            }
            _ => {}
        }
    }
    if matches!(
        config.scenario.as_str(),
        ADMIN_DECOMMISSION_SCENARIO | ADMIN_REBALANCE_SCENARIO
    ) {
        // The staged single-pool prefill includes a deterministic zero-byte
        // cohort before the mixed workload starts on the two-pool topology.
        config.workload_directory_marker_percent = 100;
    }
    Ok(())
}

pub fn expected_workload_versioning_for_scenario(scenario: &str, env_value: bool) -> Result<bool> {
    let spec = scenario_spec(scenario)?;
    Ok(spec.workload_profile.expected_versioning(env_value)
        || matches!(
            scenario,
            QUORUM_P_IO_FAULT_SCENARIO
                | QUORUM_P_PLUS_ONE_IO_FAULT_SCENARIO
                | QUORUM_P_DM_EIO_SCENARIO
                | CREDENTIAL_ROTATION_MID_LOAD_SCENARIO
                | METADATA_SHARD_CORRUPTION_SCENARIO
        ))
}

pub(in crate::fault) fn requires_prefault_multipart_staging(scenario: &str) -> bool {
    matches!(
        scenario,
        NETWORK_PARTITION_WRITE_QUORUM_LOSS_SCENARIO
            | NETWORK_SPLIT_BRAIN_SCENARIO
            | POD_FAILURE_QUORUM_EDGE_SCENARIO
            | QUORUM_P_IO_FAULT_SCENARIO
            | QUORUM_P_DM_EIO_SCENARIO
            | QUORUM_P_PLUS_ONE_IO_FAULT_SCENARIO
    )
}

pub fn scenario_spec(name: &str) -> Result<&'static FaultScenarioSpec> {
    let spec = FAULT_SCENARIO_CATALOG
        .iter()
        .find(|scenario| scenario.scenario == name)
        .ok_or_else(|| {
            let supported = FAULT_SCENARIO_CATALOG
                .iter()
                .map(|scenario| scenario.scenario)
                .collect::<Vec<_>>()
                .join(", ");
            anyhow::anyhow!("unsupported fault scenario {name:?}; catalog contains: {supported}")
        })?;
    spec.detector.validate(spec.scenario)?;
    Ok(spec)
}

#[cfg(test)]
mod tests {
    use super::NETWORK_SPLIT_BRAIN_SCENARIO;
    use super::{
        ADMIN_DECOMMISSION_SCENARIO, ADMIN_REBALANCE_SCENARIO, CLUSTER_COLD_RESTART_SCENARIO,
        DISK_FULL_SCENARIO, DM_DROP_WRITES_AFTER_ACK_DELETE_MARKER_SCENARIO,
        DM_DROP_WRITES_AFTER_ACK_MULTIPART_COMPLETE_SCENARIO,
        DM_DROP_WRITES_AFTER_ACK_OVERWRITE_SCENARIO, DM_DROP_WRITES_AFTER_ACK_PUT_SCENARIO,
        DM_DROP_WRITES_AFTER_ACK_ZERO_BYTE_PUT_SCENARIO, DM_FLAKEY_VERSIONED_HOT_SCENARIO,
        DetectorQualification, DurabilityBugFamily, FRESH_VOLUME_REPLACEMENT_SCENARIO,
        FaultDetectorContract, FaultParameterSchema, FaultScenario, FaultScenarioStatus,
        FaultScenarioWorkloadProfile, IO_EIO_DURING_MULTIPART_SCENARIO, IO_EIO_SCENARIO,
        IO_LATENCY_SCENARIO, IO_READ_ONLY_SCENARIO, IOCHAOS_CRD,
        NETWORK_ASYMMETRIC_PARTITION_SCENARIO, NETWORK_CORRUPT_SCENARIO, NETWORK_DELAY_SCENARIO,
        NETWORK_PARTITION_ONE_SCENARIO, NETWORK_PARTITION_WRITE_QUORUM_LOSS_SCENARIO,
        ON_DISK_BITROT_SCENARIO, POD_CRASH_VERSIONED_HOT_SCENARIO,
        POD_FAILURE_QUORUM_EDGE_SCENARIO, POD_FAILURE_SCENARIO, POD_GRACEFUL_RESTART_ONE_SCENARIO,
        POD_KILL_ONE_SCENARIO, POD_RESTART_STORM_SCENARIO, QUORUM_P_DM_EIO_SCENARIO,
        QUORUM_P_IO_FAULT_SCENARIO, QUORUM_P_PLUS_ONE_IO_FAULT_SCENARIO,
        ROLLING_RESTART_ALL_SCENARIO, STALE_DISK_RETURN_DETECT_SCENARIO, WARP_UNDER_CHAOS_SCENARIO,
        acknowledged_mutation_kind, apply_catalog_defaults, assess_same_pod_two_volume_geometry,
        executable_scenario_catalog, expected_workload_versioning_for_scenario,
        planned_qualification_catalog_json, requires_prefault_multipart_staging, scenario_catalog,
        scenario_catalog_json, scenario_spec,
    };
    use crate::fault::acknowledged_mutation::AcknowledgedMutationKind;
    use crate::fault::config::{FaultTestConfig, FaultWorkloadProfile};
    use crate::fault::plan::FaultInjectionParameters;
    use crate::fault::quorum::QuorumCaseClass;
    use crate::fault::workload::{
        WorkloadHotspot, WorkloadOperationMix, WorkloadPayloadClass, WorkloadPayloadDistribution,
    };
    use std::time::Duration;

    #[test]
    fn default_fault_scenario_is_io_eio_with_split_workload() {
        let config = FaultTestConfig::for_test("real-cluster", "fast-csi");
        let scenario = FaultScenario::from_config(&config).expect("valid scenario");

        assert_eq!(scenario.name, IO_EIO_SCENARIO);
        assert_eq!(
            scenario.case_name,
            "fault_io_eio_preserves_committed_objects"
        );
        assert_eq!(scenario.duration, Duration::from_secs(7200));
        assert_eq!(scenario.percent, 20);
        assert_eq!(scenario.prefill_count(), 20000);
        assert_eq!(scenario.mixed_workload_count(), 20000);
    }

    #[test]
    fn non_warp_scenario_ignores_ambient_warp_duration() {
        let mut config = FaultTestConfig::for_test("real-cluster", "fast-csi");
        config.duration = Duration::from_secs(60);
        config.warp_duration = Duration::MAX;
        assert!(FaultScenario::from_config(&config).is_ok());
    }

    #[test]
    fn unsupported_fault_scenario_is_rejected() {
        let mut config = FaultTestConfig::for_test("real-cluster", "fast-csi");
        config.scenario = "operator-restart".to_string();

        assert!(FaultScenario::from_config(&config).is_err());
    }

    #[test]
    fn workload_concurrency_must_fit_the_object_count() {
        let mut config = FaultTestConfig::for_test("real-cluster", "fast-csi");
        config.workload = FaultWorkloadProfile {
            object_count: 4,
            concurrency: 5,
        };

        assert!(FaultScenario::from_config(&config).is_err());
    }

    #[test]
    fn fixed_target_scenarios_reject_percent_override() {
        let mut config = FaultTestConfig::for_test("real-cluster", "fast-csi");
        config.scenario = POD_KILL_ONE_SCENARIO.to_string();
        config.percent = 50;
        config.percent_overridden = true;

        assert!(FaultScenario::from_config(&config).is_err());
    }

    #[test]
    fn executable_cataloged_fault_scenarios_are_selectable() {
        for spec in executable_scenario_catalog() {
            let mut config = FaultTestConfig::for_test("real-cluster", "fast-csi");
            config.scenario = spec.scenario.to_string();
            config.storage_recovery_case = crate::fault::storage_recovery::StorageRecoveryCase::ALL
                .into_iter()
                .find(|case| case.scenario() == spec.scenario);
            apply_catalog_defaults(&mut config).expect("catalog defaults");

            assert_eq!(spec.status, FaultScenarioStatus::Executable);
            assert!(
                FaultScenario::from_config(&config).is_ok(),
                "{} should be selectable through the real-cluster fault-test entrypoint",
                spec.scenario
            );
        }

        assert_eq!(executable_scenario_catalog().count(), 54);
        assert_eq!(scenario_catalog().len(), 57);
        assert_eq!(
            scenario_catalog()
                .iter()
                .filter(|scenario| scenario.status == FaultScenarioStatus::Planned)
                .count(),
            3
        );
    }

    #[test]
    fn planned_cataloged_fault_scenarios_are_not_selectable() {
        let planned = scenario_catalog()
            .iter()
            .find(|scenario| scenario.status == FaultScenarioStatus::Planned)
            .expect("planned catalog entry");
        let mut config = FaultTestConfig::for_test("real-cluster", "fast-csi");
        config.scenario = planned.scenario.to_string();

        let error = FaultScenario::from_config(&config).expect_err("planned scenario");

        assert!(error.to_string().contains("not executable yet"));
        assert_eq!(planned.status, FaultScenarioStatus::Planned);
        assert_eq!(
            scenario_spec(STALE_DISK_RETURN_DETECT_SCENARIO)
                .expect("planned stale-disk scenario")
                .status,
            FaultScenarioStatus::Planned
        );
    }

    #[test]
    fn planned_admin_qualification_requires_the_dedicated_entrypoint_and_flag() {
        let mut config = FaultTestConfig::for_test("real-cluster", "fast-csi");
        config.qualify_planned_admin = true;

        for scenario in [ADMIN_DECOMMISSION_SCENARIO, ADMIN_REBALANCE_SCENARIO] {
            config.scenario = scenario.to_string();
            assert!(FaultScenario::from_config(&config).is_err());
            assert!(FaultScenario::from_config_for_execution(&config).is_ok());
        }

        config.scenario = STALE_DISK_RETURN_DETECT_SCENARIO.to_string();
        assert!(FaultScenario::from_config_for_execution(&config).is_err());
    }

    #[test]
    fn planned_storage_qualification_requires_exact_destructive_case() {
        let mut config = FaultTestConfig::for_test("real-cluster", "local-static");
        config.scenario = super::FRESH_VOLUME_REPLACEMENT_SCENARIO.to_string();
        config.qualify_planned_storage = true;
        config.storage_recovery_case = Some(
            crate::fault::storage_recovery::StorageRecoveryCase::FreshVolumeReplacementAdminDeep,
        );

        assert!(FaultScenario::from_config(&config).is_ok());
        assert!(FaultScenario::from_config_for_execution(&config).is_err());
        config.destructive_enabled = true;
        assert!(FaultScenario::from_config_for_execution(&config).is_ok());

        config.storage_recovery_case =
            Some(crate::fault::storage_recovery::StorageRecoveryCase::OnDiskBitrotAdminDeep);
        assert!(FaultScenario::from_config_for_execution(&config).is_err());
    }

    #[test]
    fn executable_storage_cases_keep_exact_case_and_destructive_gates() {
        for case in crate::fault::storage_recovery::StorageRecoveryCase::ALL {
            if case.scenario() == STALE_DISK_RETURN_DETECT_SCENARIO {
                continue;
            }
            let mut config = FaultTestConfig::for_test("real-cluster", "local-static");
            config.scenario = case.scenario().to_string();
            assert!(FaultScenario::from_config(&config).is_err());
            config.storage_recovery_case = Some(case);
            assert!(FaultScenario::from_config(&config).is_ok());
            assert!(FaultScenario::from_config_for_execution(&config).is_err());
            config.destructive_enabled = true;
            assert!(!config.qualify_planned_storage);
            if matches!(
                case.scenario(),
                ON_DISK_BITROT_SCENARIO | super::METADATA_SHARD_CORRUPTION_SCENARIO
            ) {
                assert!(FaultScenario::from_config_for_execution(&config).is_err());
                config.storage_recovery_target_config = Some("/secure/target.json".into());
            }
            assert!(FaultScenario::from_config_for_execution(&config).is_ok());
            config.storage_recovery_case =
                Some(crate::fault::storage_recovery::StorageRecoveryCase::StaleDiskReturn);
            assert!(FaultScenario::from_config_for_execution(&config).is_err());
        }
    }

    #[test]
    fn planned_storage_catalog_declares_runtime_chaos_dependencies() {
        assert_eq!(
            scenario_spec(FRESH_VOLUME_REPLACEMENT_SCENARIO)
                .expect("fresh-volume scenario")
                .crds,
            &[IOCHAOS_CRD]
        );
        assert_eq!(
            scenario_spec(ON_DISK_BITROT_SCENARIO)
                .expect("bitrot scenario")
                .crds,
            &[IOCHAOS_CRD]
        );
        assert!(
            scenario_spec(STALE_DISK_RETURN_DETECT_SCENARIO)
                .expect("stale-disk scenario")
                .crds
                .is_empty()
        );
    }

    #[test]
    fn planned_qualification_catalog_is_closed_and_derived_from_typed_cases() {
        let catalog = serde_json::from_str::<serde_json::Value>(
            &planned_qualification_catalog_json().expect("qualification catalog"),
        )
        .expect("qualification catalog JSON");
        assert_eq!(
            catalog,
            serde_json::json!([
                {
                    "qualificationCase": "admin-decommission",
                    "scenario": "admin-decommission",
                    "kind": "admin",
                    "storageRecoveryCase": null
                },
                {
                    "qualificationCase": "admin-rebalance",
                    "scenario": "admin-rebalance",
                    "kind": "admin",
                    "storageRecoveryCase": null
                },
                {
                    "qualificationCase": "fresh-volume-replacement-automatic-replacement",
                    "scenario": "fresh-volume-replacement",
                    "kind": "storage",
                    "storageRecoveryCase": "fresh-volume-replacement-automatic-replacement"
                },
                {
                    "qualificationCase": "fresh-volume-replacement-admin-deep",
                    "scenario": "fresh-volume-replacement",
                    "kind": "storage",
                    "storageRecoveryCase": "fresh-volume-replacement-admin-deep"
                },
                {
                    "qualificationCase": "network-partition-during-heal-admin-deep",
                    "scenario": "network-partition-during-heal",
                    "kind": "storage",
                    "storageRecoveryCase": "network-partition-during-heal-admin-deep"
                },
                {
                    "qualificationCase": "on-disk-bitrot-automatic-scanner",
                    "scenario": "on-disk-bitrot",
                    "kind": "storage",
                    "storageRecoveryCase": "on-disk-bitrot-automatic-scanner"
                },
                {
                    "qualificationCase": "on-disk-bitrot-admin-deep",
                    "scenario": "on-disk-bitrot",
                    "kind": "storage",
                    "storageRecoveryCase": "on-disk-bitrot-admin-deep"
                },
                {
                    "qualificationCase": "metadata-shard-corruption-admin-deep",
                    "scenario": "metadata-shard-corruption",
                    "kind": "storage",
                    "storageRecoveryCase": "metadata-shard-corruption-admin-deep"
                },
                {
                    "qualificationCase": "stale-disk-return",
                    "scenario": "stale-disk-return-detect",
                    "kind": "storage",
                    "storageRecoveryCase": "stale-disk-return"
                }
            ])
        );
    }

    #[test]
    fn planned_storage_qualification_is_exact_and_separate_from_admin() {
        let mut config = FaultTestConfig::for_test("real-cluster", "fast-csi");
        config.scenario = ON_DISK_BITROT_SCENARIO.to_string();
        config.qualify_planned_storage = true;
        config.storage_recovery_target_config = Some("/secure/target.json".into());
        config.storage_recovery_case =
            Some(crate::fault::storage_recovery::StorageRecoveryCase::OnDiskBitrotAutomaticScanner);

        assert!(FaultScenario::from_config(&config).is_ok());
        assert!(FaultScenario::from_config_for_execution(&config).is_err());
        config.destructive_enabled = true;
        assert!(FaultScenario::from_config_for_execution(&config).is_ok());

        config.storage_recovery_case = Some(
            crate::fault::storage_recovery::StorageRecoveryCase::FreshVolumeReplacementAdminDeep,
        );
        assert!(FaultScenario::from_config_for_execution(&config).is_err());

        config.storage_recovery_case =
            Some(crate::fault::storage_recovery::StorageRecoveryCase::OnDiskBitrotAdminDeep);
        config.qualify_planned_admin = true;
        assert!(FaultScenario::from_config_for_execution(&config).is_err());
    }

    #[test]
    fn versioned_hot_mutation_profile_updates_runtime_config() {
        let mut config = FaultTestConfig::for_test("real-cluster", "fast-csi");
        config.scenario = POD_CRASH_VERSIONED_HOT_SCENARIO.to_string();

        apply_catalog_defaults(&mut config).expect("catalog defaults");

        assert!(config.workload_versioning);
        assert_eq!(
            config.workload_operation_mix,
            WorkloadOperationMix {
                put: 1,
                overwrite: 2,
                get: 1,
                list: 1,
                delete: 2,
                multipart: 3,
            }
        );
        assert_eq!(
            config.workload_hotspot,
            Some(WorkloadHotspot {
                object_percent: 10,
                operation_percent: 80,
            })
        );
        assert_eq!(
            config.workload_payload_distribution,
            Some(WorkloadPayloadDistribution {
                classes: vec![
                    WorkloadPayloadClass {
                        size_bytes: 4 * 1024,
                        weight: 25,
                    },
                    WorkloadPayloadClass {
                        size_bytes: 64 * 1024,
                        weight: 25,
                    },
                    WorkloadPayloadClass {
                        size_bytes: 2 * 1024 * 1024,
                        weight: 30,
                    },
                    WorkloadPayloadClass {
                        size_bytes: 8 * 1024 * 1024,
                        weight: 20,
                    },
                ],
            })
        );
        assert!(FaultScenario::from_config(&config).is_ok());
    }

    #[test]
    fn versioned_hot_mutation_profile_keeps_small_rehearsals_valid() {
        let mut config = FaultTestConfig::for_test("real-cluster", "fast-csi");
        config.scenario = DM_FLAKEY_VERSIONED_HOT_SCENARIO.to_string();
        config.workload = FaultWorkloadProfile::new(12, 2).expect("small workload");

        apply_catalog_defaults(&mut config).expect("catalog defaults");

        assert!(config.workload_versioning);
        assert_eq!(
            config.workload_operation_mix,
            WorkloadOperationMix::default()
        );
        assert!(FaultScenario::from_config(&config).is_ok());
    }

    #[test]
    fn planned_admin_cases_use_versioned_zero_byte_prefill() {
        for scenario in [ADMIN_DECOMMISSION_SCENARIO, ADMIN_REBALANCE_SCENARIO] {
            let mut config = FaultTestConfig::for_test("real-cluster", "fast-csi");
            config.scenario = scenario.to_string();

            apply_catalog_defaults(&mut config).expect("admin defaults");

            assert!(config.workload_versioning);
            assert_eq!(config.workload_directory_marker_percent, 100);
            assert_eq!(
                scenario_spec(scenario).expect("admin scenario").status,
                FaultScenarioStatus::Planned
            );
        }
    }

    #[test]
    fn catalog_versioning_expectation_includes_scenario_defaults() {
        assert!(
            expected_workload_versioning_for_scenario(POD_CRASH_VERSIONED_HOT_SCENARIO, false)
                .expect("scenario")
        );
        assert!(
            expected_workload_versioning_for_scenario(
                DM_DROP_WRITES_AFTER_ACK_ZERO_BYTE_PUT_SCENARIO,
                false,
            )
            .expect("ACK scenario")
        );
        assert!(
            expected_workload_versioning_for_scenario(IO_EIO_SCENARIO, true).expect("scenario")
        );
        assert!(
            expected_workload_versioning_for_scenario(QUORUM_P_IO_FAULT_SCENARIO, false)
                .expect("scenario")
        );
        assert!(
            !expected_workload_versioning_for_scenario(IO_EIO_SCENARIO, false).expect("scenario")
        );
        assert_eq!(
            scenario_spec(POD_CRASH_VERSIONED_HOT_SCENARIO)
                .expect("scenario")
                .workload_profile,
            FaultScenarioWorkloadProfile::VersionedHotMutations
        );
    }

    #[test]
    fn catalog_defaults_and_offline_versioning_agree_for_every_scenario() {
        for scenario in super::FAULT_SCENARIO_CATALOG {
            for env_value in [false, true] {
                let mut config = FaultTestConfig::for_test("real-cluster", "fast-csi");
                config.scenario = scenario.scenario.to_string();
                config.workload_versioning = env_value;
                apply_catalog_defaults(&mut config).expect("catalog defaults");
                assert_eq!(
                    config.workload_versioning,
                    expected_workload_versioning_for_scenario(scenario.scenario, env_value)
                        .expect("offline versioning"),
                    "scenario {} with environment versioning {env_value}",
                    scenario.scenario
                );
                if scenario.scenario == super::METADATA_SHARD_CORRUPTION_SCENARIO {
                    assert!(config.workload_versioning);
                }
            }
        }
    }

    #[test]
    fn ack_triggered_family_has_five_typed_catalog_cases() {
        let cases = [
            (
                DM_DROP_WRITES_AFTER_ACK_PUT_SCENARIO,
                AcknowledgedMutationKind::Put,
            ),
            (
                DM_DROP_WRITES_AFTER_ACK_OVERWRITE_SCENARIO,
                AcknowledgedMutationKind::Overwrite,
            ),
            (
                DM_DROP_WRITES_AFTER_ACK_DELETE_MARKER_SCENARIO,
                AcknowledgedMutationKind::DeleteMarker,
            ),
            (
                DM_DROP_WRITES_AFTER_ACK_ZERO_BYTE_PUT_SCENARIO,
                AcknowledgedMutationKind::ZeroBytePut,
            ),
            (
                DM_DROP_WRITES_AFTER_ACK_MULTIPART_COMPLETE_SCENARIO,
                AcknowledgedMutationKind::MultipartComplete,
            ),
        ];
        for (scenario, expected) in cases {
            let spec = scenario_spec(scenario).expect("ACK catalog case");
            assert_eq!(acknowledged_mutation_kind(scenario), Some(expected));
            assert_eq!(spec.status, FaultScenarioStatus::Executable);
            assert_eq!(spec.backend, super::FaultBackend::DeviceMapper);
            assert_eq!(
                spec.workload_profile,
                FaultScenarioWorkloadProfile::AckTriggeredQuietMutation
            );
        }
    }

    #[test]
    fn write_quorum_cases_stage_multipart_before_fault_activation() {
        assert!(requires_prefault_multipart_staging(
            NETWORK_PARTITION_WRITE_QUORUM_LOSS_SCENARIO
        ));
        assert!(requires_prefault_multipart_staging(
            POD_FAILURE_QUORUM_EDGE_SCENARIO
        ));
        assert!(!requires_prefault_multipart_staging(POD_FAILURE_SCENARIO));
        assert!(requires_prefault_multipart_staging(
            QUORUM_P_PLUS_ONE_IO_FAULT_SCENARIO
        ));
        assert!(requires_prefault_multipart_staging(
            QUORUM_P_IO_FAULT_SCENARIO
        ));
    }

    #[test]
    fn catalog_declares_typed_parameter_schema() {
        assert_eq!(
            scenario_spec(NETWORK_DELAY_SCENARIO)
                .expect("network delay")
                .param_schema,
            FaultParameterSchema::NetworkDelay
        );
        assert_eq!(
            scenario_spec(IO_LATENCY_SCENARIO)
                .expect("io latency")
                .param_schema,
            FaultParameterSchema::IoLatency
        );
        assert_eq!(
            scenario_spec(IO_EIO_SCENARIO).expect("io eio").param_schema,
            FaultParameterSchema::None
        );
        for scenario in [
            QUORUM_P_IO_FAULT_SCENARIO,
            QUORUM_P_PLUS_ONE_IO_FAULT_SCENARIO,
        ] {
            assert_eq!(
                scenario_spec(scenario)
                    .expect("quorum scenario")
                    .param_schema,
                FaultParameterSchema::QuorumIo
            );
        }
    }

    #[test]
    fn metadata_quorum_defaults_exercise_versioned_metadata_mutations() {
        let mut config = FaultTestConfig::for_test("real-cluster", "fast-csi");
        config.scenario = QUORUM_P_PLUS_ONE_IO_FAULT_SCENARIO.to_string();
        config.scenario_parameters = FaultInjectionParameters::QuorumIo {
            class: QuorumCaseClass::Metadata,
        };

        apply_catalog_defaults(&mut config).expect("quorum metadata defaults");

        assert!(config.workload_versioning);
        assert_eq!(config.workload_directory_marker_percent, 100);
        assert_eq!(
            config.workload_operation_mix,
            WorkloadOperationMix {
                put: 1,
                overwrite: 2,
                get: 1,
                list: 1,
                delete: 4,
                multipart: 1,
            }
        );

        let mut payload = FaultTestConfig::for_test("real-cluster", "fast-csi");
        payload.scenario = QUORUM_P_IO_FAULT_SCENARIO.to_string();
        payload.workload_directory_marker_percent = 100;
        payload.scenario_parameters = FaultInjectionParameters::QuorumIo {
            class: QuorumCaseClass::Payload,
        };
        apply_catalog_defaults(&mut payload).expect("quorum payload defaults");
        assert_eq!(payload.workload_directory_marker_percent, 0);
    }

    #[test]
    fn same_pod_two_volume_geometry_fails_closed() {
        assert!(assess_same_pod_two_volume_geometry(1, 2, Some(true)).is_err());
        assert!(assess_same_pod_two_volume_geometry(2, 1, Some(true)).is_err());
        assert!(assess_same_pod_two_volume_geometry(2, 2, Some(false)).is_err());
        assert!(assess_same_pod_two_volume_geometry(2, 2, None).is_err());
        assert!(assess_same_pod_two_volume_geometry(2, 2, Some(true)).is_ok());
    }

    #[test]
    fn multipart_fault_profile_weights_multipart_without_dropping_families() {
        let mut config = FaultTestConfig::for_test("real-cluster", "fast-csi");
        config.scenario = IO_EIO_DURING_MULTIPART_SCENARIO.to_string();
        apply_catalog_defaults(&mut config).expect("catalog defaults");
        assert_eq!(config.workload_operation_mix.multipart, 10);
        assert!(config.workload_operation_mix.total_weight() > 10);
    }

    #[test]
    fn catalog_explicitly_identifies_erasure_set_proof_scenarios() {
        let requiring_proof = scenario_catalog()
            .iter()
            .filter(|scenario| scenario.requires_erasure_set_proof())
            .map(|scenario| scenario.scenario)
            .collect::<Vec<_>>();

        assert_eq!(
            requiring_proof,
            vec![
                IO_EIO_SCENARIO,
                IO_EIO_DURING_MULTIPART_SCENARIO,
                NETWORK_PARTITION_WRITE_QUORUM_LOSS_SCENARIO,
                POD_FAILURE_QUORUM_EDGE_SCENARIO,
                QUORUM_P_DM_EIO_SCENARIO,
                QUORUM_P_IO_FAULT_SCENARIO,
                QUORUM_P_PLUS_ONE_IO_FAULT_SCENARIO,
                super::IO_EIO_SAME_POD_TWO_VOLUMES_SCENARIO,
                NETWORK_SPLIT_BRAIN_SCENARIO,
            ]
        );
    }

    #[test]
    fn fault_scenario_catalog_has_unique_clear_and_observable_cases() {
        let mut names = std::collections::HashSet::new();
        let mut case_names = std::collections::HashSet::new();

        for scenario in scenario_catalog() {
            assert!(names.insert(scenario.scenario));
            assert!(case_names.insert(scenario.case_name));
            assert!(!scenario.description.is_empty());
            scenario
                .detector
                .validate(scenario.scenario)
                .expect("valid detector contract");
            assert_eq!(
                scenario.percent_supported,
                scenario.backend.accepts_percent()
                    && !matches!(
                        scenario.param_schema,
                        FaultParameterSchema::QuorumIo | FaultParameterSchema::SamePodIo
                    )
            );
            assert!(!scenario.boundary.is_empty());
            assert!(!scenario.ci_phase.is_empty());
            assert!(!scenario.target.is_empty());
            assert!(!scenario.target_proof.is_empty());
            assert!(!scenario.validation.is_empty());
            assert!(!scenario.observability.is_empty());
            assert!(!scenario.conflict_domain.is_empty());
        }
    }

    #[test]
    fn single_component_faults_require_availability() {
        for name in [
            IO_EIO_SCENARIO,
            IO_EIO_DURING_MULTIPART_SCENARIO,
            IO_READ_ONLY_SCENARIO,
            POD_KILL_ONE_SCENARIO,
            POD_RESTART_STORM_SCENARIO,
            POD_FAILURE_SCENARIO,
            NETWORK_PARTITION_ONE_SCENARIO,
            NETWORK_ASYMMETRIC_PARTITION_SCENARIO,
            NETWORK_CORRUPT_SCENARIO,
            DISK_FULL_SCENARIO,
        ] {
            let spec = scenario_spec(name).expect("scenario");
            assert_eq!(
                spec.impact_policy,
                super::FaultImpactPolicy::AvailabilityRequired,
                "{name}"
            );
            assert!(!spec.impact_policy.requires_client_disruption());
            assert!(spec.impact_policy.requires_availability());
        }
        // Faults that must break clients keep their disruption requirement.
        for name in [
            NETWORK_PARTITION_WRITE_QUORUM_LOSS_SCENARIO,
            QUORUM_P_PLUS_ONE_IO_FAULT_SCENARIO,
        ] {
            let spec = scenario_spec(name).expect("scenario");
            assert!(spec.impact_policy.requires_client_disruption(), "{name}");
            assert!(!spec.impact_policy.requires_availability(), "{name}");
        }
        assert_eq!(
            super::FaultImpactPolicy::AvailabilityRequired.as_str(),
            "availability-required"
        );
    }

    #[test]
    fn quorum_edge_pod_failure_breaks_writes_but_must_keep_reads() {
        let spec = scenario_spec(POD_FAILURE_QUORUM_EDGE_SCENARIO).expect("scenario");
        assert_eq!(spec.status, FaultScenarioStatus::Executable);
        assert_eq!(spec.backend, super::FaultBackend::ChaosMeshPodChaos);
        assert_eq!(spec.priority, super::FaultPriority::P0);
        assert!(spec.requires_erasure_set_proof());
        // Write quorum is gone, so no availability floor can apply to the
        // mixed workload, but the committed cohort must still read back.
        assert!(spec.impact_policy.requires_client_disruption());
        assert!(!spec.impact_policy.requires_availability());
        assert!(spec.impact_policy.availability_floor_percent().is_none());
        assert!(super::requires_quorum_edge_read_survival(
            POD_FAILURE_QUORUM_EDGE_SCENARIO
        ));
        for other in [
            POD_FAILURE_SCENARIO,
            NETWORK_PARTITION_WRITE_QUORUM_LOSS_SCENARIO,
            QUORUM_P_IO_FAULT_SCENARIO,
        ] {
            assert!(!super::requires_quorum_edge_read_survival(other), "{other}");
        }
    }

    #[test]
    fn lifecycle_scenarios_use_the_kubectl_backend_without_chaos_mesh() {
        for name in [
            POD_GRACEFUL_RESTART_ONE_SCENARIO,
            ROLLING_RESTART_ALL_SCENARIO,
            CLUSTER_COLD_RESTART_SCENARIO,
        ] {
            let spec = scenario_spec(name).expect("lifecycle scenario");
            assert_eq!(spec.status, FaultScenarioStatus::Executable, "{name}");
            assert_eq!(
                spec.backend,
                super::FaultBackend::KubernetesLifecycle,
                "{name}"
            );
            assert!(!spec.requires_chaos_mesh(), "{name}");
            assert!(!spec.requires_static_storage(), "{name}");
            assert!(!spec.percent_supported, "{name}");
            assert_eq!(spec.priority, super::FaultPriority::P0, "{name}");
        }
        // The fault-test script's Chaos Mesh gate keys off these fields.
        let json: serde_json::Value =
            serde_json::from_str(&scenario_catalog_json().expect("catalog json")).expect("json");
        let lifecycle_entries = json
            .as_array()
            .expect("array")
            .iter()
            .filter(|entry| entry["backend"] == "kubernetes-lifecycle")
            .collect::<Vec<_>>();
        assert_eq!(lifecycle_entries.len(), 3);
        for entry in lifecycle_entries {
            assert_eq!(entry["crds"], serde_json::json!([]), "{entry}");
            assert_eq!(entry["required_tools"], serde_json::json!([]), "{entry}");
        }
        assert_eq!(
            scenario_spec(CLUSTER_COLD_RESTART_SCENARIO)
                .expect("scenario")
                .isolation,
            super::FaultIsolation::FreshTenant,
            "the scale residue must not survive into another scenario"
        );
        assert_eq!(
            scenario_spec(ROLLING_RESTART_ALL_SCENARIO)
                .expect("scenario")
                .isolation,
            super::FaultIsolation::ReusableTenant
        );
        assert!(
            scenario_spec(POD_GRACEFUL_RESTART_ONE_SCENARIO)
                .expect("scenario")
                .impact_policy
                .requires_availability()
        );
        assert!(
            scenario_spec(ROLLING_RESTART_ALL_SCENARIO)
                .expect("scenario")
                .impact_policy
                .requires_availability()
        );
        // A held total outage must disrupt clients; availability cannot be
        // claimed for a cluster with zero Pods.
        assert!(
            scenario_spec(CLUSTER_COLD_RESTART_SCENARIO)
                .expect("scenario")
                .impact_policy
                .requires_client_disruption()
        );
        assert_eq!(
            super::FaultBackend::KubernetesLifecycle.as_str(),
            "kubernetes-lifecycle"
        );
        assert!(!super::FaultBackend::KubernetesLifecycle.accepts_percent());
    }

    #[test]
    fn catalog_marks_negative_controls_as_diagnostic_only() {
        for name in [
            DM_FLAKEY_VERSIONED_HOT_SCENARIO,
            POD_CRASH_VERSIONED_HOT_SCENARIO,
            WARP_UNDER_CHAOS_SCENARIO,
        ] {
            let detector = scenario_spec(name).expect("scenario").detector;
            assert_eq!(
                detector.qualification,
                DetectorQualification::DiagnosticOnly
            );
            assert!(!detector.detects.is_empty());
        }
        assert!(
            scenario_spec(DM_FLAKEY_VERSIONED_HOT_SCENARIO)
                .expect("scenario")
                .detector
                .detects
                .contains(&DurabilityBugFamily::CommitMetadataLoss)
        );
    }

    #[test]
    fn detector_contract_keeps_revision_one_and_rejects_unknown_revisions() {
        let revision_one = FaultDetectorContract {
            revision: 1,
            qualification: DetectorQualification::GateCandidate,
            detects: vec![DurabilityBugFamily::SilentDataCorruption],
        };
        revision_one
            .validate()
            .expect("revision 1 remains supported");

        let unknown = FaultDetectorContract {
            revision: 2,
            ..revision_one
        };
        let error = unknown.validate().expect_err("unknown revision");
        assert!(error.to_string().contains("supported revisions: 1"));
    }

    #[test]
    fn catalog_exports_machine_readable_json() {
        let json = scenario_catalog_json().expect("catalog json");
        let value: serde_json::Value = serde_json::from_str(&json).expect("valid json");

        assert!(value.as_array().expect("array").len() >= 10);
        assert!(json.contains("\"scenario\": \"io-eio\""));
        assert!(json.contains("\"scenario\": \"quorum-p-io-fault\""));
        assert!(json.contains("\"status\": \"planned\""));
        assert!(json.contains("\"workload_profile\""));
        assert!(json.contains("\"target_proof\""));
        assert!(json.contains("\"crds\""));
        assert!(json.contains("\"impact_policy\""));
        assert!(json.contains("\"impact_policy\": \"availability-required\""));
        assert!(json.contains("\"qualification\": \"gate-candidate\""));
        assert!(json.contains("\"data-shard-loss\""));
    }
}
