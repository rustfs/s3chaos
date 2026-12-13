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
use std::collections::BTreeSet;
use std::time::Duration;

use crate::fault::{
    admin_topology::{AdminTopologyKind, AdminTopologyPlan},
    config::{DEFAULT_RUSTFS_VOLUME_PATH, FaultTestConfig, validate_rustfs_volume_path},
    express_scenarios::{ExpressCaseId, ExpressExecutionPlan, ExpressScenarioParams},
    quorum::{ErasureSetShape, MAX_ERASURE_SET_SHARDS, QuorumCaseClass, QuorumVolumeBoundary},
    scenarios::{
        ADMIN_DECOMMISSION_SCENARIO, ADMIN_REBALANCE_SCENARIO, CLOCK_SKEW_SCENARIO,
        CLUSTER_COLD_RESTART_SCENARIO, CREDENTIAL_ROTATION_MID_LOAD_SCENARIO, DISK_FULL_SCENARIO,
        DM_DELAY_SCENARIO, DM_DROP_WRITES_AFTER_ACK_DELETE_MARKER_SCENARIO,
        DM_DROP_WRITES_AFTER_ACK_MULTIPART_COMPLETE_SCENARIO,
        DM_DROP_WRITES_AFTER_ACK_OVERWRITE_SCENARIO, DM_DROP_WRITES_AFTER_ACK_PUT_SCENARIO,
        DM_DROP_WRITES_AFTER_ACK_ZERO_BYTE_PUT_SCENARIO, DM_DUST_SCENARIO, DM_FLAKEY_SCENARIO,
        DM_FLAKEY_VERSIONED_HOT_SCENARIO, EXPRESS_APPEND_RESET_SCENARIO,
        EXPRESS_MPU_PRESSURE_SCENARIO, EXPRESS_RENAME_KILL_SCENARIO,
        EXPRESS_SESSION_STORM_SCENARIO, EXPRESS_UNVERSIONED_BITROT_SCENARIO,
        EXPRESS_UPGRADE_SCENARIO, EXPRESS_ZONE_EXPAND_SCENARIO, FRESH_VOLUME_REPLACEMENT_SCENARIO,
        FaultBackend, FaultParameterSchema, FaultScenario, FaultScenarioSpec,
        IO_EIO_DURING_MULTIPART_SCENARIO, IO_EIO_SAME_POD_TWO_VOLUMES_SCENARIO, IO_EIO_SCENARIO,
        IO_LATENCY_SCENARIO, IO_READ_MISTAKE_SCENARIO, IO_READ_ONLY_SCENARIO,
        LAZYFS_POWERLOSS_SCENARIO, METADATA_SHARD_CORRUPTION_SCENARIO,
        NETWORK_ASYMMETRIC_PARTITION_SCENARIO, NETWORK_CORRUPT_SCENARIO, NETWORK_DELAY_SCENARIO,
        NETWORK_DUPLICATE_SCENARIO, NETWORK_FLAKY_SCENARIO, NETWORK_LOSS_SCENARIO,
        NETWORK_PARTITION_DURING_HEAL_SCENARIO, NETWORK_PARTITION_ONE_SCENARIO,
        NETWORK_PARTITION_WRITE_QUORUM_LOSS_SCENARIO, NETWORK_SPLIT_BRAIN_SCENARIO,
        NODE_CRASH_PROXY_SCENARIO, ON_DISK_BITROT_SCENARIO, POD_CRASH_VERSIONED_HOT_SCENARIO,
        POD_FAILURE_QUORUM_EDGE_SCENARIO, POD_FAILURE_SCENARIO, POD_GRACEFUL_RESTART_ONE_SCENARIO,
        POD_KILL_ONE_SCENARIO, POD_RESTART_STORM_SCENARIO, QUORUM_P_DM_EIO_SCENARIO,
        QUORUM_P_IO_FAULT_SCENARIO, QUORUM_P_PLUS_ONE_IO_FAULT_SCENARIO,
        ROLLING_RESTART_ALL_SCENARIO, STALE_DISK_RETURN_DETECT_SCENARIO, STRESS_CPU_SCENARIO,
        STRESS_MEMORY_SCENARIO, WARP_UNDER_CHAOS_SCENARIO, scenario_spec,
    },
    storage_recovery::StorageRecoveryCase,
};

pub const DEFAULT_RUSTFS_DATA_VOLUME: &str = DEFAULT_RUSTFS_VOLUME_PATH;

/// Pod count the write-quorum-loss partition isolates. Meaningful only on the
/// runtime-proven tenant topology (4 symmetric servers in one erasure set):
/// isolating 2 of 4 servers removes half the drives, so the data+1 write quorum
/// is unreachable while the data read quorum can still be served by the
/// surviving half. The runner preflight derives exact shard counts and rejects
/// other topologies instead of letting the count silently lose that meaning.
pub const WRITE_QUORUM_LOSS_PARTITION_TARGETS: u32 = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FaultWorkloadMode {
    S3Mixed,
    S3MixedWithWarp,
    AckTriggeredQuietMutation,
    CredentialRotation,
    S3ExpressUnversioned,
}

/// The top-level execution route for a fault-test scenario.
///
/// `FaultPlan` remains the injection contract. Admin reliability cases use a
/// distinct plan so neither the runner nor persisted artifacts need to invent
/// a no-op fault merely to enter the common test lifecycle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExecutionPlan {
    Injection(FaultPlan),
    Admin(AdminExecutionPlan),
    CredentialRotation(CredentialRotationExecutionPlan),
    StorageRecovery(StorageRecoveryExecutionPlan),
    Express(ExpressExecutionPlan),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ExecutionKind {
    Injection,
    Admin,
    CredentialRotation,
    StorageRecovery,
    Express,
}

impl ExecutionKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Injection => "injection",
            Self::Admin => "admin",
            Self::CredentialRotation => "credential-rotation",
            Self::StorageRecovery => "storage-recovery",
            Self::Express => "express",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdminExecutionPlan {
    pub scenario: String,
    pub case_name: &'static str,
    pub workload_mode: FaultWorkloadMode,
    pub operation_timeout: Duration,
    pub topology: AdminTopologyPlan,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CredentialRotationExecutionPlan {
    pub scenario: String,
    pub case_name: &'static str,
    pub operation_timeout: Duration,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StorageRecoveryExecutionPlan {
    pub scenario: String,
    pub case_name: &'static str,
    pub workload_mode: FaultWorkloadMode,
    pub operation_timeout: Duration,
    pub case: StorageRecoveryCase,
}

impl ExecutionPlan {
    pub fn from_scenario_with_options(
        scenario: &FaultScenario,
        spec: &FaultScenarioSpec,
        options: FaultPlanOptions,
    ) -> Result<Self> {
        match scenario.name.as_str() {
            CREDENTIAL_ROTATION_MID_LOAD_SCENARIO => {
                ensure!(
                    spec.scenario == scenario.name
                        && spec.backend == FaultBackend::PlannedReliabilityWorkflow
                        && matches!(
                            options.scenario_parameters,
                            FaultInjectionParameters::Default
                        ),
                    "credential rotation requires its exact scenario and default parameters"
                );
                ensure!(
                    scenario.object_count >= 4,
                    "credential rotation requires at least four workload objects"
                );
                Ok(Self::CredentialRotation(CredentialRotationExecutionPlan {
                    scenario: scenario.name.clone(),
                    case_name: scenario.case_name,
                    operation_timeout: scenario.duration,
                }))
            }
            FRESH_VOLUME_REPLACEMENT_SCENARIO
            | ON_DISK_BITROT_SCENARIO
            | NETWORK_PARTITION_DURING_HEAL_SCENARIO
            | METADATA_SHARD_CORRUPTION_SCENARIO
            | STALE_DISK_RETURN_DETECT_SCENARIO => {
                ensure!(
                    spec.backend == FaultBackend::PlannedReliabilityWorkflow,
                    "storage-recovery scenario {} must use the planned reliability workflow backend",
                    scenario.name
                );
                ensure!(
                    matches!(
                        options.scenario_parameters,
                        FaultInjectionParameters::Default
                    ),
                    "storage-recovery scenario {} does not accept fault-injection parameters",
                    scenario.name
                );
                let case = options.storage_recovery_case.context(
                    "RUSTFS_FAULT_TEST_STORAGE_RECOVERY_CASE is required for storage recovery",
                )?;
                ensure!(
                    case.scenario() == scenario.name,
                    "storage-recovery case {} does not belong to scenario {}",
                    case.as_str(),
                    scenario.name
                );
                Ok(Self::StorageRecovery(StorageRecoveryExecutionPlan {
                    scenario: scenario.name.clone(),
                    case_name: scenario.case_name,
                    workload_mode: FaultWorkloadMode::S3Mixed,
                    operation_timeout: scenario.duration,
                    case,
                }))
            }
            ADMIN_DECOMMISSION_SCENARIO | ADMIN_REBALANCE_SCENARIO => {
                ensure!(
                    spec.backend == FaultBackend::PlannedReliabilityWorkflow,
                    "admin scenario {} must use the planned reliability workflow backend",
                    scenario.name
                );
                ensure!(
                    scenario.name == spec.scenario,
                    "admin scenario/spec mismatch: scenario={}, spec={}",
                    scenario.name,
                    spec.scenario
                );
                ensure!(
                    matches!(
                        options.scenario_parameters,
                        FaultInjectionParameters::Default
                    ),
                    "admin scenario {} does not accept fault-injection parameters",
                    scenario.name
                );
                Ok(Self::Admin(AdminExecutionPlan {
                    scenario: scenario.name.clone(),
                    case_name: scenario.case_name,
                    workload_mode: FaultWorkloadMode::S3Mixed,
                    operation_timeout: scenario.duration,
                    topology: AdminTopologyPlan::for_scenario(&scenario.name)?,
                }))
            }
            EXPRESS_APPEND_RESET_SCENARIO
            | EXPRESS_RENAME_KILL_SCENARIO
            | EXPRESS_SESSION_STORM_SCENARIO
            | EXPRESS_ZONE_EXPAND_SCENARIO
            | EXPRESS_UPGRADE_SCENARIO
            | EXPRESS_UNVERSIONED_BITROT_SCENARIO
            | EXPRESS_MPU_PRESSURE_SCENARIO => {
                ensure!(
                    scenario.name == spec.scenario,
                    "express scenario/spec mismatch: scenario={}, spec={}",
                    scenario.name,
                    spec.scenario
                );
                let case_id = ExpressCaseId::for_scenario(&scenario.name)
                    .context("missing Express case id")?;
                let params = match &options.scenario_parameters {
                    FaultInjectionParameters::Default => ExpressScenarioParams::default(),
                    FaultInjectionParameters::Express(params) => params.clone(),
                    other => bail!(
                        "express scenario {} requires default or kind=express params, got {:?}",
                        scenario.name,
                        other
                    ),
                };
                params.validate_for_scenario(&scenario.name)?;
                Ok(Self::Express(ExpressExecutionPlan {
                    scenario: scenario.name.clone(),
                    case_id,
                    case_name: scenario.case_name,
                    backend: params.backend,
                    operation_timeout: scenario.duration,
                    params,
                }))
            }
            _ => {
                FaultPlan::from_scenario_with_options(scenario, spec, options).map(Self::Injection)
            }
        }
    }

    pub fn kind(&self) -> ExecutionKind {
        match self {
            Self::Injection(_) => ExecutionKind::Injection,
            Self::Admin(_) => ExecutionKind::Admin,
            Self::CredentialRotation(_) => ExecutionKind::CredentialRotation,
            Self::StorageRecovery(_) => ExecutionKind::StorageRecovery,
            Self::Express(_) => ExecutionKind::Express,
        }
    }

    pub fn scenario(&self) -> &str {
        match self {
            Self::Injection(plan) => &plan.scenario,
            Self::Admin(plan) => &plan.scenario,
            Self::CredentialRotation(plan) => &plan.scenario,
            Self::StorageRecovery(plan) => &plan.scenario,
            Self::Express(plan) => &plan.scenario,
        }
    }

    pub fn case_name(&self) -> &'static str {
        match self {
            Self::Injection(plan) => plan.case_name,
            Self::Admin(plan) => plan.case_name,
            Self::CredentialRotation(plan) => plan.case_name,
            Self::StorageRecovery(plan) => plan.case_name,
            Self::Express(plan) => plan.case_name,
        }
    }

    pub fn workload_mode(&self) -> FaultWorkloadMode {
        match self {
            Self::Injection(plan) => plan.workload_mode,
            Self::Admin(plan) => plan.workload_mode,
            Self::CredentialRotation(_) => FaultWorkloadMode::CredentialRotation,
            Self::StorageRecovery(plan) => plan.workload_mode,
            Self::Express(_) => FaultWorkloadMode::S3ExpressUnversioned,
        }
    }

    pub fn injection(&self) -> Option<&FaultPlan> {
        match self {
            Self::Injection(plan) => Some(plan),
            Self::Admin(_)
            | Self::CredentialRotation(_)
            | Self::StorageRecovery(_)
            | Self::Express(_) => None,
        }
    }

    pub fn admin(&self) -> Option<&AdminExecutionPlan> {
        match self {
            Self::Injection(_) => None,
            Self::Admin(plan) => Some(plan),
            Self::StorageRecovery(_) => None,
            Self::CredentialRotation(_) => None,
            Self::Express(_) => None,
        }
    }

    pub fn storage_recovery(&self) -> Option<&StorageRecoveryExecutionPlan> {
        match self {
            Self::StorageRecovery(plan) => Some(plan),
            Self::Injection(_)
            | Self::Admin(_)
            | Self::CredentialRotation(_)
            | Self::Express(_) => None,
        }
    }

    pub fn express(&self) -> Option<&ExpressExecutionPlan> {
        match self {
            Self::Express(plan) => Some(plan),
            Self::Injection(_)
            | Self::Admin(_)
            | Self::CredentialRotation(_)
            | Self::StorageRecovery(_) => None,
        }
    }

    pub fn requires_static_storage(&self) -> bool {
        matches!(self, Self::StorageRecovery(_))
            || self
                .express()
                .is_some_and(|plan| plan.scenario == EXPRESS_UNVERSIONED_BITROT_SCENARIO)
            || self
                .injection()
                .is_some_and(FaultPlan::requires_static_storage)
    }

    pub fn backend_summary(&self) -> String {
        match self {
            Self::Injection(plan) => plan.backend_summary(),
            Self::Admin(_) | Self::CredentialRotation(_) | Self::StorageRecovery(_) => {
                FaultBackend::PlannedReliabilityWorkflow
                    .as_str()
                    .to_string()
            }
            Self::Express(plan) => plan.backend.as_str().to_string(),
        }
    }

    pub fn target_summary(&self) -> String {
        match self {
            Self::Injection(plan) => plan.target_summary(),
            Self::Admin(plan) => match plan.topology.kind {
                AdminTopologyKind::Decommission => format!(
                    "owned admin pool {}",
                    plan.topology
                        .target_pool_name
                        .as_deref()
                        .expect("decommission plan has a target pool")
                ),
                AdminTopologyKind::Rebalance => "owned two-pool admin topology".to_string(),
            },
            Self::StorageRecovery(plan) => {
                format!("owned storage recovery case {}", plan.case.as_str())
            }
            Self::CredentialRotation(_) => "owned built-in IAM user secret".to_string(),
            Self::Express(plan) => format!(
                "{} ({}) via {}",
                plan.case_id.code(),
                plan.scenario,
                plan.backend.as_str()
            ),
        }
    }
}

impl FaultWorkloadMode {
    pub fn runs_warp(self) -> bool {
        matches!(self, Self::S3MixedWithWarp)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FaultKind {
    RustfsVolumeIoError,
    RustfsVolumeLatency,
    RustfsVolumeReadMistake,
    RustfsVolumeEnospc,
    RustfsVolumeErofs,
    RustfsServerPodKill,
    RustfsServerPodKillStorm,
    RustfsServerPodFailure,
    RustfsServerNetworkPartition,
    RustfsServerNetworkSplitBrain,
    RustfsServerClockSkew,
    RustfsServerNetworkAsymmetricPartition,
    RustfsServerNetworkDelay,
    RustfsServerNetworkLoss,
    RustfsServerNetworkFlaky,
    RustfsServerNetworkCorrupt,
    RustfsServerNetworkDuplicate,
    RustfsServerCpuStress,
    RustfsServerMemoryStress,
    RustfsBlockDeviceFlakey,
    RustfsBlockDeviceDropWritesCrash,
    RustfsBlockDeviceDust,
    RustfsBlockDeviceDelay,
    RustfsLazyFsPowerloss,
    RustfsServerPodGracefulRestart,
    RustfsServerRollingRestart,
    RustfsServerColdRestart,
}

impl FaultKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::RustfsVolumeIoError => "rustfs_volume_io_error",
            Self::RustfsVolumeLatency => "rustfs_volume_latency",
            Self::RustfsVolumeReadMistake => "rustfs_volume_read_mistake",
            Self::RustfsVolumeEnospc => "rustfs_volume_enospc",
            Self::RustfsVolumeErofs => "rustfs_volume_erofs",
            Self::RustfsServerPodKill => "rustfs_server_pod_kill",
            Self::RustfsServerPodKillStorm => "rustfs_server_pod_kill_storm",
            Self::RustfsServerPodFailure => "rustfs_server_pod_failure",
            Self::RustfsServerNetworkPartition => "rustfs_server_network_partition",
            Self::RustfsServerNetworkSplitBrain => "rustfs_server_network_split_brain",
            Self::RustfsServerClockSkew => "rustfs_server_clock_skew",
            Self::RustfsServerNetworkAsymmetricPartition => {
                "rustfs_server_network_asymmetric_partition"
            }
            Self::RustfsServerNetworkDelay => "rustfs_server_network_delay",
            Self::RustfsServerNetworkLoss => "rustfs_server_network_loss",
            Self::RustfsServerNetworkFlaky => "rustfs_server_network_flaky",
            Self::RustfsServerNetworkCorrupt => "rustfs_server_network_corrupt",
            Self::RustfsServerNetworkDuplicate => "rustfs_server_network_duplicate",
            Self::RustfsServerCpuStress => "rustfs_server_cpu_stress",
            Self::RustfsServerMemoryStress => "rustfs_server_memory_stress",
            Self::RustfsBlockDeviceFlakey => "rustfs_block_device_flakey",
            Self::RustfsBlockDeviceDropWritesCrash => "rustfs_block_device_drop_writes_crash",
            Self::RustfsBlockDeviceDust => "rustfs_block_device_dust",
            Self::RustfsBlockDeviceDelay => "rustfs_block_device_delay",
            Self::RustfsLazyFsPowerloss => "rustfs_lazyfs_powerloss",
            Self::RustfsServerPodGracefulRestart => "rustfs_server_pod_graceful_restart",
            Self::RustfsServerRollingRestart => "rustfs_server_rolling_restart",
            Self::RustfsServerColdRestart => "rustfs_server_cold_restart",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FaultTarget {
    RustfsVolume {
        path: String,
    },
    RustfsServerPod,
    RustfsServerPeerNetwork,
    RustfsServerResource,
    DedicatedBlockDevice,
    /// Dedicated host LazyFS FUSE mount over an explicitly assigned backing directory.
    DedicatedLazyFsMount,
    /// The whole Tenant StatefulSet: every RustFS server Pod in turn or at
    /// once. Plans select it as `FixedTargets(1)`, meaning one StatefulSet;
    /// the Pod set is proven live from that StatefulSet at apply time.
    RustfsServerStatefulSet,
}

impl FaultTarget {
    pub fn summary(&self) -> String {
        match self {
            Self::RustfsVolume { path } => format!("one RustFS volume at {path}"),
            Self::RustfsServerPod => "one RustFS server Pod".to_string(),
            Self::RustfsServerPeerNetwork => {
                "one RustFS server Pod partitioned from its peers".to_string()
            }
            Self::RustfsServerResource => {
                "one RustFS server Pod under resource pressure".to_string()
            }
            Self::DedicatedBlockDevice => "one dedicated block-device-backed PV".to_string(),
            Self::DedicatedLazyFsMount => "one dedicated LazyFS FUSE-backed PV mount".to_string(),
            Self::RustfsServerStatefulSet => {
                "every RustFS server Pod of the Tenant StatefulSet".to_string()
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FaultSelection {
    Percent(u8),
    FixedTargets(u32),
    RuntimeQuorum(QuorumVolumeBoundary),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VolumeTargetSelection {
    One,
    FixedTargets(u32),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VolumeFaultTargeting {
    pub target_selection: VolumeTargetSelection,
    pub io_sampling_percent: u8,
}

impl VolumeFaultTargeting {
    fn from_legacy_selection(selection: FaultSelection) -> Self {
        match selection {
            FaultSelection::Percent(percent) => Self {
                target_selection: VolumeTargetSelection::One,
                io_sampling_percent: percent,
            },
            FaultSelection::FixedTargets(count) => Self {
                target_selection: VolumeTargetSelection::FixedTargets(count),
                io_sampling_percent: 100,
            },
            FaultSelection::RuntimeQuorum(_) => {
                unreachable!("runtime quorum selection must be resolved before rendering")
            }
        }
    }
}

impl FaultSelection {
    pub fn kind(self) -> &'static str {
        match self {
            Self::Percent(_) => "percent",
            Self::FixedTargets(_) => "fixed-targets",
            Self::RuntimeQuorum(_) => "runtime-quorum",
        }
    }

    pub fn value(self) -> u32 {
        match self {
            Self::Percent(percent) => u32::from(percent),
            Self::FixedTargets(count) => count,
            Self::RuntimeQuorum(boundary) => u32::from(boundary.beyond_read_tolerance),
        }
    }

    pub fn summary(self) -> String {
        match self {
            Self::Percent(percent) => format!("{percent}%"),
            Self::FixedTargets(count) => format!("{count} target(s)"),
            Self::RuntimeQuorum(boundary) => format!(
                "runtime {} read tolerance{}",
                match boundary.class {
                    QuorumCaseClass::Payload => "payload",
                    QuorumCaseClass::Metadata => "metadata",
                },
                if boundary.beyond_read_tolerance {
                    " + 1"
                } else {
                    ""
                }
            ),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, PartialOrd, Ord)]
#[serde(rename_all = "kebab-case")]
pub enum IoMethod {
    Read,
    Write,
}

impl IoMethod {
    pub fn as_chaos_mesh_method(self) -> &'static str {
        match self {
            Self::Read => "READ",
            Self::Write => "WRITE",
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", tag = "kind", deny_unknown_fields)]
pub enum FaultInjectionParameters {
    #[default]
    Default,
    QuorumIo {
        class: QuorumCaseClass,
    },
    SamePodIo {
        #[serde(rename = "secondVolumePath")]
        second_volume_path: String,
    },
    IoLatency {
        delay: String,
        methods: Vec<IoMethod>,
    },
    NetworkDelay {
        latency: String,
        jitter: String,
        #[serde(rename = "correlationPercent")]
        correlation_percent: u8,
    },
    NetworkLoss {
        #[serde(rename = "lossPercent")]
        loss_percent: u8,
        #[serde(rename = "correlationPercent")]
        correlation_percent: u8,
    },
    NetworkCorrupt {
        #[serde(rename = "corruptPercent")]
        corrupt_percent: u8,
        #[serde(rename = "correlationPercent")]
        correlation_percent: u8,
    },
    NetworkDuplicate {
        #[serde(rename = "duplicatePercent")]
        duplicate_percent: u8,
        #[serde(rename = "correlationPercent")]
        correlation_percent: u8,
    },
    NetworkFlaky {
        #[serde(rename = "lossPercent")]
        loss_percent: u8,
        #[serde(rename = "correlationPercent")]
        correlation_percent: u8,
    },
    ClockSkew {
        #[serde(rename = "offsetSeconds")]
        offset_seconds: i64,
    },
    StressCpu {
        workers: u32,
        load: u8,
    },
    StressMemory {
        workers: u32,
        size: String,
    },
    DmDust {
        #[serde(rename = "badBlocks")]
        bad_blocks: Vec<u64>,
        #[serde(rename = "blockSizeBytes")]
        block_size_bytes: u32,
        #[serde(rename = "clearOnWrite")]
        clear_on_write: bool,
        #[serde(rename = "failReadOnBadBlock")]
        fail_read_on_bad_block: bool,
    },
    DmDelay {
        #[serde(rename = "readDelayMs")]
        read_delay_ms: u32,
        #[serde(rename = "writeDelayMs")]
        write_delay_ms: u32,
    },
    LazyFs {
        #[serde(rename = "cacheSizeMb")]
        cache_size_mb: u32,
        #[serde(rename = "dropUnsyncedOnCrash")]
        drop_unsynced_on_crash: bool,
        #[serde(rename = "triggerAfterMs")]
        trigger_after_ms: u64,
        #[serde(rename = "crashFifoPath")]
        crash_fifo_path: String,
    },
    Express(ExpressScenarioParams),
}

pub const MAX_DM_DUST_BAD_BLOCKS: usize = 64;
pub const MAX_DM_DUST_BLOCK_OFFSET: u64 = u64::MAX / 8;
pub const MAX_DM_DELAY_MS: u32 = 10_000;
pub const MIN_LAZYFS_CACHE_SIZE_MB: u32 = 16;
pub const MAX_LAZYFS_CACHE_SIZE_MB: u32 = 4_096;
pub const MIN_LAZYFS_TRIGGER_AFTER_MS: u64 = 100;
pub const MAX_LAZYFS_TRIGGER_AFTER_MS: u64 = 300_000;
pub const DEFAULT_LAZYFS_CRASH_FIFO_PATH: &str = "/run/s3chaos/lazyfs-crash.fifo";

impl FaultInjectionParameters {
    pub fn resolve_for_kind(&self, kind: FaultKind) -> Result<Self> {
        let resolved = if matches!(self, Self::Default) {
            Self::default_for_kind(kind)
        } else {
            self.clone()
        };
        resolved.validate_for_kind(kind)?;
        Ok(resolved)
    }

    pub fn validate_for_scenario(&self, scenario: &str) -> Result<()> {
        self.validate_for_schema(scenario_spec(scenario)?.param_schema)
    }

    pub fn validate_explicit_for_schema(&self, schema: FaultParameterSchema) -> Result<()> {
        ensure!(
            !matches!(self, Self::Default),
            "params.kind=default is implicit; omit params or set a supported typed params kind"
        );
        self.validate_for_schema(schema)
    }

    pub fn validate_for_schema(&self, schema: FaultParameterSchema) -> Result<()> {
        if matches!(self, Self::Default) {
            return Ok(());
        }
        let kind = match schema {
            FaultParameterSchema::QuorumIo => {
                ensure!(
                    matches!(self, Self::QuorumIo { .. }),
                    "quorum IO scenarios require params.kind=quorumIo"
                );
                return Ok(());
            }
            FaultParameterSchema::SamePodIo => {
                let Self::SamePodIo { second_volume_path } = self else {
                    bail!("same-Pod IO scenario requires params.kind=samePodIo")
                };
                return validate_rustfs_volume_path(second_volume_path);
            }
            FaultParameterSchema::IoLatency => FaultKind::RustfsVolumeLatency,
            FaultParameterSchema::NetworkDelay => FaultKind::RustfsServerNetworkDelay,
            FaultParameterSchema::NetworkLoss => FaultKind::RustfsServerNetworkLoss,
            FaultParameterSchema::NetworkCorrupt => FaultKind::RustfsServerNetworkCorrupt,
            FaultParameterSchema::NetworkDuplicate => FaultKind::RustfsServerNetworkDuplicate,
            FaultParameterSchema::NetworkFlaky => FaultKind::RustfsServerNetworkFlaky,
            FaultParameterSchema::ClockSkew => FaultKind::RustfsServerClockSkew,
            FaultParameterSchema::StressCpu => FaultKind::RustfsServerCpuStress,
            FaultParameterSchema::StressMemory => FaultKind::RustfsServerMemoryStress,
            FaultParameterSchema::DmDust => FaultKind::RustfsBlockDeviceDust,
            FaultParameterSchema::DmDelay => FaultKind::RustfsBlockDeviceDelay,
            FaultParameterSchema::LazyFs => FaultKind::RustfsLazyFsPowerloss,
            FaultParameterSchema::Express => {
                let Self::Express(params) = self else {
                    bail!("S3 Express scenarios require params.kind=express")
                };
                return params.validate();
            }
            FaultParameterSchema::None => bail!("scenario does not support typed params yet"),
        };
        self.validate_for_kind(kind)
    }

    pub fn io_latency(&self) -> Result<(String, Vec<String>)> {
        match self {
            Self::IoLatency { delay, methods } => Ok((
                delay.clone(),
                methods
                    .iter()
                    .map(|method| method.as_chaos_mesh_method().to_string())
                    .collect(),
            )),
            other => bail!("expected ioLatency parameters, got {:?}", other),
        }
    }

    pub fn quorum_case(&self) -> Result<QuorumCaseClass> {
        match self {
            Self::QuorumIo { class } => Ok(*class),
            other => bail!("expected quorumIo parameters, got {:?}", other),
        }
    }

    pub fn network_delay(&self) -> Result<(String, String, u8)> {
        match self {
            Self::NetworkDelay {
                latency,
                jitter,
                correlation_percent,
            } => Ok((latency.clone(), jitter.clone(), *correlation_percent)),
            other => bail!("expected networkDelay parameters, got {:?}", other),
        }
    }

    pub fn network_loss(&self) -> Result<(u8, u8)> {
        match self {
            Self::NetworkLoss {
                loss_percent,
                correlation_percent,
            } => Ok((*loss_percent, *correlation_percent)),
            other => bail!("expected networkLoss parameters, got {:?}", other),
        }
    }

    pub fn network_corrupt(&self) -> Result<(u8, u8)> {
        match self {
            Self::NetworkCorrupt {
                corrupt_percent,
                correlation_percent,
            } => Ok((*corrupt_percent, *correlation_percent)),
            other => bail!("expected networkCorrupt parameters, got {:?}", other),
        }
    }

    pub fn network_duplicate(&self) -> Result<(u8, u8)> {
        match self {
            Self::NetworkDuplicate {
                duplicate_percent,
                correlation_percent,
            } => Ok((*duplicate_percent, *correlation_percent)),
            other => bail!("expected networkDuplicate parameters, got {:?}", other),
        }
    }

    pub fn network_flaky(&self) -> Result<(u8, u8)> {
        match self {
            Self::NetworkFlaky {
                loss_percent,
                correlation_percent,
            } => Ok((*loss_percent, *correlation_percent)),
            other => bail!("expected networkFlaky parameters, got {:?}", other),
        }
    }

    pub fn stress_cpu(&self) -> Result<(u32, u8)> {
        match self {
            Self::StressCpu { workers, load } => Ok((*workers, *load)),
            other => bail!("expected stressCpu parameters, got {:?}", other),
        }
    }

    pub fn clock_offset_seconds(&self) -> Result<i64> {
        match self {
            Self::ClockSkew { offset_seconds } => Ok(*offset_seconds),
            other => bail!("expected clockSkew parameters, got {:?}", other),
        }
    }

    pub fn stress_memory(&self) -> Result<(u32, String)> {
        match self {
            Self::StressMemory { workers, size } => Ok((*workers, size.clone())),
            other => bail!("expected stressMemory parameters, got {:?}", other),
        }
    }

    pub fn dm_dust(&self) -> Result<(&[u64], u32, bool, bool)> {
        match self {
            Self::DmDust {
                bad_blocks,
                block_size_bytes,
                clear_on_write,
                fail_read_on_bad_block,
            } => Ok((
                bad_blocks.as_slice(),
                *block_size_bytes,
                *clear_on_write,
                *fail_read_on_bad_block,
            )),
            other => bail!("expected dmDust parameters, got {:?}", other),
        }
    }

    pub fn dm_delay(&self) -> Result<(u32, u32)> {
        match self {
            Self::DmDelay {
                read_delay_ms,
                write_delay_ms,
            } => Ok((*read_delay_ms, *write_delay_ms)),
            other => bail!("expected dmDelay parameters, got {:?}", other),
        }
    }

    pub fn lazyfs(&self) -> Result<(u32, bool, u64, &str)> {
        match self {
            Self::LazyFs {
                cache_size_mb,
                drop_unsynced_on_crash,
                trigger_after_ms,
                crash_fifo_path,
            } => Ok((
                *cache_size_mb,
                *drop_unsynced_on_crash,
                *trigger_after_ms,
                crash_fifo_path.as_str(),
            )),
            other => bail!("expected lazyFs parameters, got {:?}", other),
        }
    }

    fn default_for_kind(kind: FaultKind) -> Self {
        match kind {
            FaultKind::RustfsVolumeLatency => Self::IoLatency {
                delay: "250ms".to_string(),
                methods: vec![IoMethod::Read, IoMethod::Write],
            },
            FaultKind::RustfsServerNetworkDelay => Self::NetworkDelay {
                latency: "200ms".to_string(),
                jitter: "50ms".to_string(),
                correlation_percent: 25,
            },
            FaultKind::RustfsServerNetworkLoss => Self::NetworkLoss {
                loss_percent: 25,
                correlation_percent: 25,
            },
            FaultKind::RustfsServerNetworkCorrupt => Self::NetworkCorrupt {
                corrupt_percent: 5,
                correlation_percent: 25,
            },
            FaultKind::RustfsServerNetworkDuplicate => Self::NetworkDuplicate {
                duplicate_percent: 10,
                correlation_percent: 25,
            },
            FaultKind::RustfsServerNetworkFlaky => Self::NetworkFlaky {
                loss_percent: 10,
                correlation_percent: 90,
            },
            FaultKind::RustfsServerClockSkew => Self::ClockSkew {
                offset_seconds: 120,
            },
            FaultKind::RustfsServerCpuStress => Self::StressCpu {
                workers: 1,
                load: 80,
            },
            FaultKind::RustfsServerMemoryStress => Self::StressMemory {
                workers: 1,
                size: "512MiB".to_string(),
            },
            FaultKind::RustfsBlockDeviceDust => Self::DmDust {
                bad_blocks: vec![16, 32, 64, 128],
                block_size_bytes: 4096,
                clear_on_write: true,
                fail_read_on_bad_block: true,
            },
            FaultKind::RustfsBlockDeviceDelay => Self::DmDelay {
                read_delay_ms: 150,
                write_delay_ms: 250,
            },
            FaultKind::RustfsLazyFsPowerloss => Self::LazyFs {
                cache_size_mb: 256,
                drop_unsynced_on_crash: true,
                trigger_after_ms: 5_000,
                crash_fifo_path: DEFAULT_LAZYFS_CRASH_FIFO_PATH.to_string(),
            },
            _ => Self::Default,
        }
    }

    fn validate_for_kind(&self, kind: FaultKind) -> Result<()> {
        match (kind, self) {
            (FaultKind::RustfsServerClockSkew, Self::ClockSkew { offset_seconds }) => {
                ensure!(
                    (60..=600).contains(&offset_seconds.unsigned_abs()),
                    "params.offsetSeconds must have an absolute value between 60 and 600"
                );
                Ok(())
            }
            (_, Self::Default) => Ok(()),
            (FaultKind::RustfsVolumeIoError, Self::SamePodIo { second_volume_path }) => {
                validate_rustfs_volume_path(second_volume_path)
            }
            (FaultKind::RustfsVolumeIoError, Self::QuorumIo { .. }) => Ok(()),
            (FaultKind::RustfsVolumeLatency, Self::IoLatency { delay, methods }) => {
                validate_duration_token("params.delay", delay, false, 60_000)?;
                validate_io_methods(methods)?;
                Ok(())
            }
            (
                FaultKind::RustfsServerNetworkDelay,
                Self::NetworkDelay {
                    latency,
                    jitter,
                    correlation_percent,
                },
            ) => {
                validate_duration_token("params.latency", latency, false, 60_000)?;
                validate_duration_token("params.jitter", jitter, true, 60_000)?;
                validate_correlation(*correlation_percent)?;
                Ok(())
            }
            (
                FaultKind::RustfsServerNetworkLoss,
                Self::NetworkLoss {
                    loss_percent,
                    correlation_percent,
                },
            ) => {
                validate_percent("params.lossPercent", *loss_percent)?;
                validate_correlation(*correlation_percent)?;
                Ok(())
            }
            (
                FaultKind::RustfsServerNetworkCorrupt,
                Self::NetworkCorrupt {
                    corrupt_percent,
                    correlation_percent,
                },
            ) => {
                validate_percent("params.corruptPercent", *corrupt_percent)?;
                validate_correlation(*correlation_percent)?;
                Ok(())
            }
            (
                FaultKind::RustfsServerNetworkDuplicate,
                Self::NetworkDuplicate {
                    duplicate_percent,
                    correlation_percent,
                },
            ) => {
                validate_percent("params.duplicatePercent", *duplicate_percent)?;
                validate_correlation(*correlation_percent)?;
                Ok(())
            }
            (
                FaultKind::RustfsServerNetworkFlaky,
                Self::NetworkFlaky {
                    loss_percent,
                    correlation_percent,
                },
            ) => {
                ensure!(
                    (1..=40).contains(loss_percent),
                    "params.lossPercent for bursty loss must be between 1 and 40"
                );
                ensure!(
                    (75..=100).contains(correlation_percent),
                    "params.correlationPercent for bursty loss must be between 75 and 100"
                );
                Ok(())
            }
            (FaultKind::RustfsServerCpuStress, Self::StressCpu { workers, load }) => {
                validate_workers(*workers)?;
                ensure!(
                    (1..=100).contains(load),
                    "params.load must be between 1 and 100"
                );
                Ok(())
            }
            (FaultKind::RustfsServerMemoryStress, Self::StressMemory { workers, size }) => {
                validate_workers(*workers)?;
                validate_memory_size(size)?;
                Ok(())
            }
            (
                FaultKind::RustfsBlockDeviceDust,
                Self::DmDust {
                    bad_blocks,
                    block_size_bytes,
                    clear_on_write,
                    fail_read_on_bad_block,
                },
            ) => validate_dm_dust_params(
                bad_blocks,
                *block_size_bytes,
                *clear_on_write,
                *fail_read_on_bad_block,
            ),
            (
                FaultKind::RustfsBlockDeviceDelay,
                Self::DmDelay {
                    read_delay_ms,
                    write_delay_ms,
                },
            ) => validate_dm_delay_params(*read_delay_ms, *write_delay_ms),
            (
                FaultKind::RustfsLazyFsPowerloss,
                Self::LazyFs {
                    cache_size_mb,
                    drop_unsynced_on_crash,
                    trigger_after_ms,
                    crash_fifo_path,
                },
            ) => validate_lazyfs_params(
                *cache_size_mb,
                *drop_unsynced_on_crash,
                *trigger_after_ms,
                crash_fifo_path,
            ),
            _ => bail!(
                "parameters kind {:?} is not supported by fault kind {}",
                self,
                kind.as_str()
            ),
        }
    }
}

fn validate_io_methods(methods: &[IoMethod]) -> Result<()> {
    ensure!(!methods.is_empty(), "params.methods must not be empty");
    let unique = methods.iter().copied().collect::<BTreeSet<_>>();
    ensure!(
        unique.len() == methods.len(),
        "params.methods must not contain duplicates"
    );
    Ok(())
}

fn validate_duration_token(field: &str, value: &str, allow_zero: bool, max_ms: u64) -> Result<u64> {
    let value = value.trim();
    ensure!(!value.is_empty(), "{field} must not be empty");
    let (digits, multiplier) = if let Some(digits) = value.strip_suffix("ms") {
        (digits, 1)
    } else if let Some(digits) = value.strip_suffix('s') {
        (digits, 1_000)
    } else {
        bail!("{field} must use ms or s units, got {value:?}");
    };
    let amount = digits
        .parse::<u64>()
        .map_err(|error| anyhow::anyhow!("parse {field} {value:?}: {error}"))?;
    ensure!(
        allow_zero || amount > 0,
        "{field} must be greater than zero"
    );
    let millis = amount
        .checked_mul(multiplier)
        .ok_or_else(|| anyhow::anyhow!("{field} overflowed"))?;
    ensure!(millis <= max_ms, "{field} must be <= {max_ms}ms");
    Ok(millis)
}

fn validate_percent(field: &str, value: u8) -> Result<()> {
    ensure!(
        (1..=100).contains(&value),
        "{field} must be between 1 and 100"
    );
    Ok(())
}

fn validate_correlation(value: u8) -> Result<()> {
    ensure!(
        value <= 100,
        "params.correlationPercent must be between 0 and 100"
    );
    Ok(())
}

fn validate_workers(value: u32) -> Result<()> {
    ensure!(
        (1..=16).contains(&value),
        "params.workers must be between 1 and 16"
    );
    Ok(())
}

fn validate_memory_size(value: &str) -> Result<()> {
    let value = value.trim();
    let mib = if let Some(amount) = value.strip_suffix("MiB") {
        amount
            .parse::<u64>()
            .map_err(|error| anyhow::anyhow!("parse params.size {value:?}: {error}"))?
    } else if let Some(amount) = value.strip_suffix("GiB") {
        amount
            .parse::<u64>()
            .map_err(|error| anyhow::anyhow!("parse params.size {value:?}: {error}"))?
            .checked_mul(1024)
            .ok_or_else(|| anyhow::anyhow!("params.size overflowed"))?
    } else {
        bail!("params.size must use MiB or GiB units, got {value:?}");
    };
    ensure!(
        (64..=8192).contains(&mib),
        "params.size must be between 64MiB and 8192MiB"
    );
    Ok(())
}

pub(crate) fn validate_dm_dust_params(
    bad_blocks: &[u64],
    block_size_bytes: u32,
    clear_on_write: bool,
    fail_read_on_bad_block: bool,
) -> Result<()> {
    ensure!(
        matches!(block_size_bytes, 512 | 4096),
        "params.blockSizeBytes for dm-dust must be 512 or 4096, got {block_size_bytes}"
    );
    ensure!(
        !bad_blocks.is_empty(),
        "params.badBlocks for dm-dust must contain at least one non-zero block offset"
    );
    ensure!(
        bad_blocks.len() <= MAX_DM_DUST_BAD_BLOCKS,
        "params.badBlocks for dm-dust must contain at most {MAX_DM_DUST_BAD_BLOCKS} offsets, got {}",
        bad_blocks.len()
    );
    let mut unique = BTreeSet::new();
    for &block in bad_blocks {
        ensure!(
            block > 0,
            "params.badBlocks for dm-dust must not target block 0 (protects superblock/partition header)"
        );
        ensure!(
            block <= MAX_DM_DUST_BLOCK_OFFSET,
            "params.badBlocks offset {block} exceeds maximum safe dm-dust offset {MAX_DM_DUST_BLOCK_OFFSET}"
        );
        ensure!(
            unique.insert(block),
            "params.badBlocks for dm-dust must not contain duplicate offset {block}"
        );
    }
    ensure!(
        clear_on_write,
        "params.clearOnWrite for dm-dust must be true: Linux dm-dust always remaps/clears bad blocks on write and cannot disable clear-on-write"
    );
    ensure!(
        fail_read_on_bad_block,
        "params.failReadOnBadBlock must be true so dm-dust activates bad-block read failures"
    );
    Ok(())
}

pub(crate) fn validate_dm_delay_params(read_delay_ms: u32, write_delay_ms: u32) -> Result<()> {
    ensure!(
        read_delay_ms <= MAX_DM_DELAY_MS,
        "params.readDelayMs must be <= {MAX_DM_DELAY_MS}, got {read_delay_ms}"
    );
    ensure!(
        write_delay_ms <= MAX_DM_DELAY_MS,
        "params.writeDelayMs must be <= {MAX_DM_DELAY_MS}, got {write_delay_ms}"
    );
    ensure!(
        read_delay_ms > 0 || write_delay_ms > 0,
        "at least one of params.readDelayMs or params.writeDelayMs must be greater than zero"
    );
    Ok(())
}

pub(crate) fn validate_lazyfs_params(
    cache_size_mb: u32,
    drop_unsynced_on_crash: bool,
    trigger_after_ms: u64,
    crash_fifo_path: &str,
) -> Result<()> {
    ensure!(
        (MIN_LAZYFS_CACHE_SIZE_MB..=MAX_LAZYFS_CACHE_SIZE_MB).contains(&cache_size_mb),
        "params.cacheSizeMb for lazyfs must be between {MIN_LAZYFS_CACHE_SIZE_MB} and {MAX_LAZYFS_CACHE_SIZE_MB}, got {cache_size_mb}"
    );
    ensure!(
        drop_unsynced_on_crash,
        "params.dropUnsyncedOnCrash must be true for lazyfs power-loss amnesia verification"
    );
    ensure!(
        (MIN_LAZYFS_TRIGGER_AFTER_MS..=MAX_LAZYFS_TRIGGER_AFTER_MS).contains(&trigger_after_ms),
        "params.triggerAfterMs for lazyfs must be between {MIN_LAZYFS_TRIGGER_AFTER_MS} and {MAX_LAZYFS_TRIGGER_AFTER_MS}, got {trigger_after_ms}"
    );
    validate_lazyfs_crash_fifo_path(crash_fifo_path)
}

pub(crate) fn validate_lazyfs_crash_fifo_path(path: &str) -> Result<()> {
    const ALLOWED_PREFIXES: &[&str] = &["/run/s3chaos/", "/var/run/s3chaos/", "/tmp/s3chaos/"];
    ensure!(
        ALLOWED_PREFIXES
            .iter()
            .any(|prefix| path.starts_with(prefix)),
        "params.crashFifoPath must live under /run/s3chaos/, /var/run/s3chaos/, or /tmp/s3chaos/, got {path:?}"
    );
    ensure!(
        !path.ends_with('/'),
        "params.crashFifoPath must name a FIFO file, not a directory"
    );
    ensure!(
        path.bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'/' | b'.' | b'_' | b'-')),
        "params.crashFifoPath contains unsupported characters: {path:?}"
    );
    ensure!(
        path.split('/')
            .skip(1)
            .all(|component| !component.is_empty() && component != "." && component != ".."),
        "params.crashFifoPath must be a normalized path without empty, '.', or '..' components"
    );
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FaultInjection {
    kind: FaultKind,
    backend: FaultBackend,
    target: FaultTarget,
    selection: FaultSelection,
    duration: Duration,
    parameters: FaultInjectionParameters,
    volume_targeting: Option<VolumeFaultTargeting>,
    pinned_pod: Option<String>,
}

impl FaultInjection {
    pub fn new(
        kind: FaultKind,
        backend: FaultBackend,
        target: FaultTarget,
        selection: FaultSelection,
        duration: Duration,
    ) -> Result<Self> {
        Self::new_with_parameters(
            kind,
            backend,
            target,
            selection,
            duration,
            FaultInjectionParameters::Default,
        )
    }

    pub fn new_with_parameters(
        kind: FaultKind,
        backend: FaultBackend,
        target: FaultTarget,
        selection: FaultSelection,
        duration: Duration,
        parameters: FaultInjectionParameters,
    ) -> Result<Self> {
        ensure!(
            fault_kind_accepts_backend(kind, backend),
            "fault kind {} cannot run with backend {:?}",
            kind.as_str(),
            backend
        );
        ensure!(
            fault_kind_accepts_selection(kind, selection),
            "fault kind {} cannot run with selection {:?}",
            kind.as_str(),
            selection
        );
        ensure!(
            fault_kind_accepts_target(kind, &target),
            "fault kind {} cannot run with target {:?}",
            kind.as_str(),
            target
        );
        if let FaultTarget::RustfsVolume { path } = &target {
            validate_rustfs_volume_path(path)?;
        }
        ensure!(duration > Duration::ZERO, "fault duration must be positive");
        let parameters = parameters.resolve_for_kind(kind)?;
        let volume_targeting = matches!(target, FaultTarget::RustfsVolume { .. })
            .then(|| match selection {
                FaultSelection::RuntimeQuorum(_) => None,
                other => Some(VolumeFaultTargeting::from_legacy_selection(other)),
            })
            .flatten();

        Ok(Self {
            kind,
            backend,
            target,
            selection,
            duration,
            parameters,
            volume_targeting,
            pinned_pod: None,
        })
    }

    pub fn kind(&self) -> FaultKind {
        self.kind
    }

    pub fn backend(&self) -> FaultBackend {
        self.backend
    }

    pub fn target(&self) -> &FaultTarget {
        &self.target
    }

    pub fn target_summary(&self) -> String {
        if let FaultInjectionParameters::SamePodIo { second_volume_path } = &self.parameters
            && let FaultTarget::RustfsVolume { path } = &self.target
        {
            return format!("two RustFS volumes at {path} and {second_volume_path} on one Pod");
        }
        if self.kind == FaultKind::RustfsServerNetworkSplitBrain {
            return "two internally connected RustFS Pod pairs".to_string();
        }
        match (&self.target, self.selection) {
            (FaultTarget::RustfsVolume { path }, FaultSelection::FixedTargets(count)) => {
                format!("{count} RustFS volume target(s) at {path}")
            }
            (FaultTarget::RustfsVolume { path }, FaultSelection::RuntimeQuorum(boundary)) => {
                format!(
                    "{} at {path}",
                    FaultSelection::RuntimeQuorum(boundary).summary()
                )
            }
            _ => self.target.summary(),
        }
    }

    pub fn selection(&self) -> FaultSelection {
        self.selection
    }

    pub fn percent(&self) -> Result<u8> {
        match self.selection {
            FaultSelection::Percent(percent) => Ok(percent),
            other => bail!(
                "fault kind {} requires a percent selection, got {:?}",
                self.kind.as_str(),
                other
            ),
        }
    }

    pub fn duration(&self) -> Duration {
        self.duration
    }

    pub fn parameters(&self) -> &FaultInjectionParameters {
        &self.parameters
    }

    pub fn volume_targeting(&self) -> Result<VolumeFaultTargeting> {
        self.volume_targeting.with_context(|| {
            format!(
                "fault kind {} does not have RustFS volume targeting",
                self.kind.as_str()
            )
        })
    }

    pub fn rustfs_volume_path(&self) -> Result<&str> {
        match &self.target {
            FaultTarget::RustfsVolume { path } => Ok(path),
            other => bail!(
                "fault kind {} requires a RustFS volume target, got {:?}",
                self.kind.as_str(),
                other
            ),
        }
    }

    pub(crate) fn pin_same_pod(&self, pod: &str) -> Result<Self> {
        ensure!(
            matches!(self.parameters, FaultInjectionParameters::SamePodIo { .. })
                && !pod.is_empty(),
            "same-Pod volume injection lacks its typed target"
        );
        let mut resolved = self.clone();
        resolved.pinned_pod = Some(pod.to_string());
        Ok(resolved)
    }

    pub(crate) fn pinned_pod(&self) -> Option<&str> {
        self.pinned_pod.as_deref()
    }

    pub(crate) fn same_pod_volume_paths(&self) -> Result<[&str; 2]> {
        let FaultInjectionParameters::SamePodIo { second_volume_path } = &self.parameters else {
            bail!("same-Pod volume injection lacks its two paths")
        };
        let first = self.rustfs_volume_path()?;
        ensure!(
            first != second_volume_path,
            "same-Pod volume paths must be distinct"
        );
        ensure!(
            [first, second_volume_path.as_str()].iter().all(|path| path
                .split('/')
                .skip(1)
                .all(|component| !component.is_empty() && component != "." && component != "..")),
            "same-Pod volume paths must be normalized mount paths"
        );
        Ok([first, second_volume_path])
    }

    pub fn resolve_runtime_quorum(&self, shape: &ErasureSetShape) -> Result<Self> {
        let FaultSelection::RuntimeQuorum(boundary) = self.selection else {
            bail!("fault selection is not a runtime quorum boundary")
        };
        let count = boundary.target_count(shape)?;
        Self::new_with_parameters(
            self.kind,
            self.backend,
            self.target.clone(),
            FaultSelection::FixedTargets(count),
            self.duration,
            self.parameters.clone(),
        )
    }
}

fn fault_kind_accepts_backend(kind: FaultKind, backend: FaultBackend) -> bool {
    matches!(
        (kind, backend),
        (
            FaultKind::RustfsVolumeIoError,
            FaultBackend::ChaosMeshIoChaos
                | FaultBackend::MinioWarpWithChaos
                | FaultBackend::DeviceMapper
        ) | (
            FaultKind::RustfsVolumeLatency
                | FaultKind::RustfsVolumeReadMistake
                | FaultKind::RustfsVolumeEnospc
                | FaultKind::RustfsVolumeErofs,
            FaultBackend::ChaosMeshIoChaos
        ) | (
            FaultKind::RustfsServerPodKill
                | FaultKind::RustfsServerPodKillStorm
                | FaultKind::RustfsServerPodFailure,
            FaultBackend::ChaosMeshPodChaos
        ) | (
            FaultKind::RustfsServerNetworkPartition
                | FaultKind::RustfsServerNetworkSplitBrain
                | FaultKind::RustfsServerNetworkAsymmetricPartition
                | FaultKind::RustfsServerNetworkDelay
                | FaultKind::RustfsServerNetworkLoss
                | FaultKind::RustfsServerNetworkFlaky
                | FaultKind::RustfsServerNetworkCorrupt
                | FaultKind::RustfsServerNetworkDuplicate,
            FaultBackend::ChaosMeshNetworkChaos
        ) | (
            FaultKind::RustfsServerClockSkew,
            FaultBackend::ChaosMeshTimeChaos
        ) | (
            FaultKind::RustfsServerCpuStress | FaultKind::RustfsServerMemoryStress,
            FaultBackend::ChaosMeshStressChaos
        ) | (
            FaultKind::RustfsBlockDeviceFlakey
                | FaultKind::RustfsBlockDeviceDropWritesCrash
                | FaultKind::RustfsBlockDeviceDust
                | FaultKind::RustfsBlockDeviceDelay,
            FaultBackend::DeviceMapper
        ) | (FaultKind::RustfsLazyFsPowerloss, FaultBackend::LazyFs)
            | (
                FaultKind::RustfsServerPodGracefulRestart
                    | FaultKind::RustfsServerRollingRestart
                    | FaultKind::RustfsServerColdRestart,
                FaultBackend::KubernetesLifecycle
            )
    )
}

fn fault_kind_accepts_selection(kind: FaultKind, selection: FaultSelection) -> bool {
    match kind {
        FaultKind::RustfsVolumeIoError
        | FaultKind::RustfsVolumeLatency
        | FaultKind::RustfsVolumeReadMistake
        | FaultKind::RustfsVolumeEnospc
        | FaultKind::RustfsVolumeErofs => match selection {
            FaultSelection::Percent(percent) => (1..=100).contains(&percent),
            // RustFS supports erasure sets up to 16 shards. Exact candidate
            // availability is proved at preflight and actual selection is
            // proved at runtime, so the typed selector can cover that full
            // supported width without an unrelated eight-target cutoff.
            FaultSelection::FixedTargets(count) => (1..=MAX_ERASURE_SET_SHARDS).contains(&count),
            FaultSelection::RuntimeQuorum(_) => kind == FaultKind::RustfsVolumeIoError,
        },
        // NetworkPartition has its own fixed-count renderer. The cap is a
        // sanity bound, and the topology preconditions (which counts actually
        // break quorum) are enforced by the scenario's runner preflight.
        FaultKind::RustfsServerNetworkPartition => match selection {
            FaultSelection::FixedTargets(count) => (1..=8).contains(&count),
            FaultSelection::Percent(_) => false,
            FaultSelection::RuntimeQuorum(_) => false,
        },
        FaultKind::RustfsServerNetworkSplitBrain => selection == FaultSelection::FixedTargets(2),
        // PodChaos pod-failure renders the declared count, so the quorum-edge
        // scenario can take P servers offline at the same instant. The cap is
        // a sanity bound; which counts actually cross the quorum boundary is
        // proved by the scenario's runtime topology proof.
        FaultKind::RustfsServerPodFailure => match selection {
            FaultSelection::FixedTargets(count) => (1..=MAX_ERASURE_SET_SHARDS).contains(&count),
            FaultSelection::Percent(_) => false,
            FaultSelection::RuntimeQuorum(_) => false,
        },
        // Every other kind is rendered single-target (`mode: one`) and never
        // reads the count. Accepting FixedTargets(n > 1) here would let a plan
        // declare an n-pod blast radius that the backend silently narrows to
        // one — a weaker fault than requested, i.e. a false sense of coverage.
        FaultKind::RustfsServerPodKill
        | FaultKind::RustfsServerClockSkew
        | FaultKind::RustfsServerPodKillStorm
        | FaultKind::RustfsServerNetworkAsymmetricPartition
        | FaultKind::RustfsServerNetworkDelay
        | FaultKind::RustfsServerNetworkLoss
        | FaultKind::RustfsServerNetworkFlaky
        | FaultKind::RustfsServerNetworkCorrupt
        | FaultKind::RustfsServerNetworkDuplicate
        | FaultKind::RustfsServerCpuStress
        | FaultKind::RustfsServerMemoryStress
        | FaultKind::RustfsBlockDeviceFlakey
        | FaultKind::RustfsBlockDeviceDropWritesCrash
        | FaultKind::RustfsBlockDeviceDust
        | FaultKind::RustfsBlockDeviceDelay
        | FaultKind::RustfsLazyFsPowerloss => match selection {
            FaultSelection::FixedTargets(count) => count == 1,
            FaultSelection::Percent(_) => false,
            FaultSelection::RuntimeQuorum(_) => false,
        },
        // One Pod, or one whole StatefulSet: the backend proves the exact
        // Pod set at apply time from the live StatefulSet.
        FaultKind::RustfsServerPodGracefulRestart
        | FaultKind::RustfsServerRollingRestart
        | FaultKind::RustfsServerColdRestart => match selection {
            FaultSelection::FixedTargets(count) => count == 1,
            FaultSelection::Percent(_) => false,
            FaultSelection::RuntimeQuorum(_) => false,
        },
    }
}

fn fault_kind_accepts_target(kind: FaultKind, target: &FaultTarget) -> bool {
    match kind {
        FaultKind::RustfsVolumeIoError
        | FaultKind::RustfsVolumeLatency
        | FaultKind::RustfsVolumeReadMistake
        | FaultKind::RustfsVolumeEnospc
        | FaultKind::RustfsVolumeErofs => matches!(target, FaultTarget::RustfsVolume { .. }),
        FaultKind::RustfsServerPodKill
        | FaultKind::RustfsServerClockSkew
        | FaultKind::RustfsServerPodKillStorm
        | FaultKind::RustfsServerPodFailure => {
            matches!(target, FaultTarget::RustfsServerPod)
        }
        FaultKind::RustfsServerNetworkPartition
        | FaultKind::RustfsServerNetworkSplitBrain
        | FaultKind::RustfsServerNetworkAsymmetricPartition
        | FaultKind::RustfsServerNetworkDelay
        | FaultKind::RustfsServerNetworkLoss
        | FaultKind::RustfsServerNetworkFlaky
        | FaultKind::RustfsServerNetworkCorrupt
        | FaultKind::RustfsServerNetworkDuplicate => {
            matches!(target, FaultTarget::RustfsServerPeerNetwork)
        }
        FaultKind::RustfsServerCpuStress | FaultKind::RustfsServerMemoryStress => {
            matches!(target, FaultTarget::RustfsServerResource)
        }
        FaultKind::RustfsBlockDeviceFlakey
        | FaultKind::RustfsBlockDeviceDropWritesCrash
        | FaultKind::RustfsBlockDeviceDust
        | FaultKind::RustfsBlockDeviceDelay => {
            matches!(target, FaultTarget::DedicatedBlockDevice)
        }
        FaultKind::RustfsLazyFsPowerloss => {
            matches!(target, FaultTarget::DedicatedLazyFsMount)
        }
        FaultKind::RustfsServerPodGracefulRestart => {
            matches!(target, FaultTarget::RustfsServerPod)
        }
        FaultKind::RustfsServerRollingRestart | FaultKind::RustfsServerColdRestart => {
            matches!(target, FaultTarget::RustfsServerStatefulSet)
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FaultPlan {
    pub scenario: String,
    pub case_name: &'static str,
    pub workload_mode: FaultWorkloadMode,
    fault: FaultInjection,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FaultPlanOptions {
    pub rustfs_volume_path: String,
    pub scenario_parameters: FaultInjectionParameters,
    pub storage_recovery_case: Option<StorageRecoveryCase>,
}

impl FaultPlanOptions {
    pub fn from_config(config: &FaultTestConfig) -> Self {
        Self {
            rustfs_volume_path: config.rustfs_volume_path.clone(),
            scenario_parameters: config.scenario_parameters.clone(),
            storage_recovery_case: config.storage_recovery_case,
        }
    }
}

impl Default for FaultPlanOptions {
    fn default() -> Self {
        Self {
            rustfs_volume_path: DEFAULT_RUSTFS_DATA_VOLUME.to_string(),
            scenario_parameters: FaultInjectionParameters::Default,
            storage_recovery_case: None,
        }
    }
}

impl FaultPlan {
    pub fn new(
        scenario: impl Into<String>,
        case_name: &'static str,
        workload_mode: FaultWorkloadMode,
        faults: Vec<FaultInjection>,
    ) -> Result<Self> {
        ensure!(
            !faults.is_empty(),
            "fault plan must contain at least one fault"
        );
        ensure!(
            faults.len() == 1,
            "composite fault plans require an explicit composition policy before they can be executed safely"
        );

        Ok(Self {
            scenario: scenario.into(),
            case_name,
            workload_mode,
            fault: faults.into_iter().next().expect("validated single fault"),
        })
    }

    pub fn from_scenario(scenario: &FaultScenario, spec: &FaultScenarioSpec) -> Result<Self> {
        Self::from_scenario_with_options(scenario, spec, FaultPlanOptions::default())
    }

    pub fn from_scenario_with_options(
        scenario: &FaultScenario,
        spec: &FaultScenarioSpec,
        options: FaultPlanOptions,
    ) -> Result<Self> {
        ensure!(
            scenario.name == spec.scenario,
            "fault scenario/spec mismatch: scenario={}, spec={}",
            scenario.name,
            spec.scenario
        );

        let workload_mode =
            if crate::fault::scenarios::acknowledged_mutation_kind(&scenario.name).is_some() {
                FaultWorkloadMode::AckTriggeredQuietMutation
            } else if spec.backend == FaultBackend::MinioWarpWithChaos {
                FaultWorkloadMode::S3MixedWithWarp
            } else {
                FaultWorkloadMode::S3Mixed
            };
        let fault = match scenario.name.as_str() {
            IO_EIO_SAME_POD_TWO_VOLUMES_SCENARIO => {
                let parameters = if matches!(
                    options.scenario_parameters,
                    FaultInjectionParameters::Default
                ) {
                    FaultInjectionParameters::SamePodIo {
                        second_volume_path: "/data/rustfs1".to_string(),
                    }
                } else {
                    options.scenario_parameters.clone()
                };
                parameters.validate_for_schema(FaultParameterSchema::SamePodIo)?;
                let fault = FaultInjection::new_with_parameters(
                    FaultKind::RustfsVolumeIoError,
                    spec.backend,
                    FaultTarget::RustfsVolume {
                        path: options.rustfs_volume_path.clone(),
                    },
                    FaultSelection::FixedTargets(1),
                    scenario.duration,
                    parameters,
                )?;
                fault.same_pod_volume_paths()?;
                fault
            }
            IO_EIO_SCENARIO | IO_EIO_DURING_MULTIPART_SCENARIO => volume_fault(
                FaultKind::RustfsVolumeIoError,
                spec,
                scenario,
                &options.rustfs_volume_path,
                &options.scenario_parameters,
            )?,
            POD_KILL_ONE_SCENARIO | POD_CRASH_VERSIONED_HOT_SCENARIO => FaultInjection::new(
                FaultKind::RustfsServerPodKill,
                spec.backend,
                FaultTarget::RustfsServerPod,
                FaultSelection::FixedTargets(1),
                scenario.duration,
            )?,
            POD_RESTART_STORM_SCENARIO => FaultInjection::new(
                FaultKind::RustfsServerPodKillStorm,
                spec.backend,
                FaultTarget::RustfsServerPod,
                FaultSelection::FixedTargets(1),
                scenario.duration,
            )?,
            POD_FAILURE_SCENARIO => FaultInjection::new(
                FaultKind::RustfsServerPodFailure,
                spec.backend,
                FaultTarget::RustfsServerPod,
                FaultSelection::FixedTargets(1),
                scenario.duration,
            )?,
            POD_FAILURE_QUORUM_EDGE_SCENARIO => FaultInjection::new(
                FaultKind::RustfsServerPodFailure,
                spec.backend,
                FaultTarget::RustfsServerPod,
                // Same boundary as the write-quorum partition: the runtime
                // proof verifies that failing these servers removes enough
                // shards to break write quorum while preserving read quorum,
                // and any other layout fails closed.
                FaultSelection::FixedTargets(WRITE_QUORUM_LOSS_PARTITION_TARGETS),
                scenario.duration,
            )?,
            NETWORK_PARTITION_ONE_SCENARIO => FaultInjection::new(
                FaultKind::RustfsServerNetworkPartition,
                spec.backend,
                FaultTarget::RustfsServerPeerNetwork,
                FaultSelection::FixedTargets(1),
                scenario.duration,
            )?,
            NETWORK_SPLIT_BRAIN_SCENARIO => FaultInjection::new(
                FaultKind::RustfsServerNetworkSplitBrain,
                spec.backend,
                FaultTarget::RustfsServerPeerNetwork,
                FaultSelection::FixedTargets(2),
                scenario.duration,
            )?,
            CLOCK_SKEW_SCENARIO => FaultInjection::new_with_parameters(
                FaultKind::RustfsServerClockSkew,
                spec.backend,
                FaultTarget::RustfsServerPod,
                FaultSelection::FixedTargets(1),
                scenario.duration,
                options.scenario_parameters.clone(),
            )?,
            NETWORK_ASYMMETRIC_PARTITION_SCENARIO => FaultInjection::new(
                FaultKind::RustfsServerNetworkAsymmetricPartition,
                spec.backend,
                FaultTarget::RustfsServerPeerNetwork,
                FaultSelection::FixedTargets(1),
                scenario.duration,
            )?,
            NETWORK_FLAKY_SCENARIO => network_fault(
                FaultKind::RustfsServerNetworkFlaky,
                spec,
                scenario,
                &options.scenario_parameters,
            )?,
            NETWORK_PARTITION_WRITE_QUORUM_LOSS_SCENARIO => FaultInjection::new(
                FaultKind::RustfsServerNetworkPartition,
                spec.backend,
                FaultTarget::RustfsServerPeerNetwork,
                // The runtime proof verifies that two of the four symmetric
                // servers remove enough shards to break write quorum while
                // preserving read quorum; other layouts fail closed.
                FaultSelection::FixedTargets(WRITE_QUORUM_LOSS_PARTITION_TARGETS),
                scenario.duration,
            )?,
            NETWORK_DELAY_SCENARIO => network_fault(
                FaultKind::RustfsServerNetworkDelay,
                spec,
                scenario,
                &options.scenario_parameters,
            )?,
            NETWORK_LOSS_SCENARIO => network_fault(
                FaultKind::RustfsServerNetworkLoss,
                spec,
                scenario,
                &options.scenario_parameters,
            )?,
            NETWORK_CORRUPT_SCENARIO => network_fault(
                FaultKind::RustfsServerNetworkCorrupt,
                spec,
                scenario,
                &options.scenario_parameters,
            )?,
            NETWORK_DUPLICATE_SCENARIO => network_fault(
                FaultKind::RustfsServerNetworkDuplicate,
                spec,
                scenario,
                &options.scenario_parameters,
            )?,
            IO_READ_MISTAKE_SCENARIO => volume_fault(
                FaultKind::RustfsVolumeReadMistake,
                spec,
                scenario,
                &options.rustfs_volume_path,
                &options.scenario_parameters,
            )?,
            IO_LATENCY_SCENARIO => volume_fault(
                FaultKind::RustfsVolumeLatency,
                spec,
                scenario,
                &options.rustfs_volume_path,
                &options.scenario_parameters,
            )?,
            DISK_FULL_SCENARIO => volume_fault(
                FaultKind::RustfsVolumeEnospc,
                spec,
                scenario,
                &options.rustfs_volume_path,
                &options.scenario_parameters,
            )?,
            IO_READ_ONLY_SCENARIO => volume_fault(
                FaultKind::RustfsVolumeErofs,
                spec,
                scenario,
                &options.rustfs_volume_path,
                &options.scenario_parameters,
            )?,
            STRESS_CPU_SCENARIO => resource_fault(
                FaultKind::RustfsServerCpuStress,
                spec,
                scenario,
                &options.scenario_parameters,
            )?,
            STRESS_MEMORY_SCENARIO => resource_fault(
                FaultKind::RustfsServerMemoryStress,
                spec,
                scenario,
                &options.scenario_parameters,
            )?,
            DM_FLAKEY_SCENARIO => FaultInjection::new(
                FaultKind::RustfsBlockDeviceFlakey,
                spec.backend,
                FaultTarget::DedicatedBlockDevice,
                FaultSelection::FixedTargets(1),
                scenario.duration,
            )?,
            DM_DUST_SCENARIO => FaultInjection::new_with_parameters(
                FaultKind::RustfsBlockDeviceDust,
                spec.backend,
                FaultTarget::DedicatedBlockDevice,
                FaultSelection::FixedTargets(1),
                scenario.duration,
                options.scenario_parameters.clone(),
            )?,
            DM_DELAY_SCENARIO => FaultInjection::new_with_parameters(
                FaultKind::RustfsBlockDeviceDelay,
                spec.backend,
                FaultTarget::DedicatedBlockDevice,
                FaultSelection::FixedTargets(1),
                scenario.duration,
                options.scenario_parameters.clone(),
            )?,
            LAZYFS_POWERLOSS_SCENARIO => FaultInjection::new_with_parameters(
                FaultKind::RustfsLazyFsPowerloss,
                spec.backend,
                FaultTarget::DedicatedLazyFsMount,
                FaultSelection::FixedTargets(1),
                scenario.duration,
                options.scenario_parameters.clone(),
            )?,
            DM_FLAKEY_VERSIONED_HOT_SCENARIO
            | NODE_CRASH_PROXY_SCENARIO
            | DM_DROP_WRITES_AFTER_ACK_PUT_SCENARIO
            | DM_DROP_WRITES_AFTER_ACK_OVERWRITE_SCENARIO
            | DM_DROP_WRITES_AFTER_ACK_DELETE_MARKER_SCENARIO
            | DM_DROP_WRITES_AFTER_ACK_ZERO_BYTE_PUT_SCENARIO
            | DM_DROP_WRITES_AFTER_ACK_MULTIPART_COMPLETE_SCENARIO => FaultInjection::new(
                FaultKind::RustfsBlockDeviceDropWritesCrash,
                spec.backend,
                FaultTarget::DedicatedBlockDevice,
                FaultSelection::FixedTargets(1),
                scenario.duration,
            )?,
            WARP_UNDER_CHAOS_SCENARIO => volume_fault(
                FaultKind::RustfsVolumeIoError,
                spec,
                scenario,
                &options.rustfs_volume_path,
                &options.scenario_parameters,
            )?,
            QUORUM_P_IO_FAULT_SCENARIO
            | QUORUM_P_PLUS_ONE_IO_FAULT_SCENARIO
            | QUORUM_P_DM_EIO_SCENARIO => {
                let parameters = match options.scenario_parameters {
                    FaultInjectionParameters::Default => FaultInjectionParameters::QuorumIo {
                        class: QuorumCaseClass::Payload,
                    },
                    ref parameters => parameters.clone(),
                };
                let class = parameters.quorum_case()?;
                ensure!(
                    scenario.name != QUORUM_P_DM_EIO_SCENARIO || class == QuorumCaseClass::Payload,
                    "continuous dm EIO reference supports only the payload P boundary"
                );
                FaultInjection::new_with_parameters(
                    FaultKind::RustfsVolumeIoError,
                    spec.backend,
                    FaultTarget::RustfsVolume {
                        path: options.rustfs_volume_path.clone(),
                    },
                    FaultSelection::RuntimeQuorum(QuorumVolumeBoundary {
                        class,
                        beyond_read_tolerance: scenario.name == QUORUM_P_PLUS_ONE_IO_FAULT_SCENARIO,
                    }),
                    scenario.duration,
                    parameters,
                )?
            }
            POD_GRACEFUL_RESTART_ONE_SCENARIO => FaultInjection::new(
                FaultKind::RustfsServerPodGracefulRestart,
                spec.backend,
                FaultTarget::RustfsServerPod,
                FaultSelection::FixedTargets(1),
                scenario.duration,
            )?,
            ROLLING_RESTART_ALL_SCENARIO => FaultInjection::new(
                FaultKind::RustfsServerRollingRestart,
                spec.backend,
                FaultTarget::RustfsServerStatefulSet,
                FaultSelection::FixedTargets(1),
                scenario.duration,
            )?,
            CLUSTER_COLD_RESTART_SCENARIO => FaultInjection::new(
                FaultKind::RustfsServerColdRestart,
                spec.backend,
                FaultTarget::RustfsServerStatefulSet,
                FaultSelection::FixedTargets(1),
                scenario.duration,
            )?,
            other => bail!("scenario {other:?} has no fault plan mapping"),
        };

        Self::new(
            scenario.name.clone(),
            scenario.case_name,
            workload_mode,
            vec![fault],
        )
    }

    pub fn fault(&self) -> &FaultInjection {
        &self.fault
    }

    pub fn faults(&self) -> &[FaultInjection] {
        std::slice::from_ref(&self.fault)
    }

    pub fn required_backends(&self) -> Vec<FaultBackend> {
        vec![self.fault.backend()]
    }

    pub fn requires_static_storage(&self) -> bool {
        matches!(
            self.fault.backend(),
            FaultBackend::DeviceMapper | FaultBackend::LazyFs
        )
    }

    pub fn backend_summary(&self) -> String {
        format!("{:?}", self.fault.backend())
    }

    pub fn target_summary(&self) -> String {
        format!(
            "{} via {}",
            self.fault.target_summary(),
            self.fault.selection().summary()
        )
    }
}

fn volume_fault(
    kind: FaultKind,
    spec: &FaultScenarioSpec,
    scenario: &FaultScenario,
    volume_path: &str,
    parameters: &FaultInjectionParameters,
) -> Result<FaultInjection> {
    FaultInjection::new_with_parameters(
        kind,
        spec.backend,
        FaultTarget::RustfsVolume {
            path: volume_path.to_string(),
        },
        FaultSelection::Percent(scenario.percent),
        scenario.duration,
        parameters.resolve_for_kind(kind)?,
    )
}

fn network_fault(
    kind: FaultKind,
    spec: &FaultScenarioSpec,
    scenario: &FaultScenario,
    parameters: &FaultInjectionParameters,
) -> Result<FaultInjection> {
    FaultInjection::new_with_parameters(
        kind,
        spec.backend,
        FaultTarget::RustfsServerPeerNetwork,
        FaultSelection::FixedTargets(1),
        scenario.duration,
        parameters.resolve_for_kind(kind)?,
    )
}

fn resource_fault(
    kind: FaultKind,
    spec: &FaultScenarioSpec,
    scenario: &FaultScenario,
    parameters: &FaultInjectionParameters,
) -> Result<FaultInjection> {
    FaultInjection::new_with_parameters(
        kind,
        spec.backend,
        FaultTarget::RustfsServerResource,
        FaultSelection::FixedTargets(1),
        scenario.duration,
        parameters.resolve_for_kind(kind)?,
    )
}

#[cfg(test)]
mod tests {
    use super::{
        DEFAULT_RUSTFS_DATA_VOLUME, ExecutionKind, ExecutionPlan, FaultInjection,
        FaultInjectionParameters, FaultKind, FaultPlan, FaultPlanOptions, FaultSelection,
        FaultTarget, FaultWorkloadMode,
    };
    use crate::fault::scenarios::{
        CLOCK_SKEW_SCENARIO, DM_DELAY_SCENARIO, DM_DUST_SCENARIO, LAZYFS_POWERLOSS_SCENARIO,
        NETWORK_SPLIT_BRAIN_SCENARIO,
    };
    use crate::fault::{
        config::FaultTestConfig,
        quorum::{ErasureSetShape, QuorumCaseClass, QuorumVolumeBoundary},
        scenarios::{
            ADMIN_DECOMMISSION_SCENARIO, ADMIN_REBALANCE_SCENARIO,
            DM_DROP_WRITES_AFTER_ACK_DELETE_MARKER_SCENARIO,
            DM_DROP_WRITES_AFTER_ACK_MULTIPART_COMPLETE_SCENARIO,
            DM_DROP_WRITES_AFTER_ACK_OVERWRITE_SCENARIO, DM_DROP_WRITES_AFTER_ACK_PUT_SCENARIO,
            DM_DROP_WRITES_AFTER_ACK_ZERO_BYTE_PUT_SCENARIO, DM_FLAKEY_VERSIONED_HOT_SCENARIO,
            FaultBackend, FaultParameterSchema, FaultScenario, WARP_UNDER_CHAOS_SCENARIO,
            executable_scenario_catalog, scenario_spec,
        },
    };
    use std::time::Duration;

    #[test]
    fn scenario_plan_maps_io_eio_to_rustfs_volume_fault() {
        let config = FaultTestConfig::for_test("real-cluster", "fast-csi");
        let scenario = FaultScenario::from_config(&config).expect("scenario");
        let spec = scenario_spec(&scenario.name).expect("spec");

        let plan = FaultPlan::from_scenario(&scenario, spec).expect("plan");

        assert_eq!(plan.workload_mode, FaultWorkloadMode::S3Mixed);
        assert_eq!(
            plan.required_backends(),
            vec![FaultBackend::ChaosMeshIoChaos]
        );
        assert_eq!(plan.faults().len(), 1);
        assert_eq!(plan.faults()[0].kind(), FaultKind::RustfsVolumeIoError);
        assert_eq!(
            plan.faults()[0].target(),
            &FaultTarget::RustfsVolume {
                path: DEFAULT_RUSTFS_DATA_VOLUME.to_string()
            }
        );
    }

    #[test]
    fn lifecycle_scenarios_map_to_the_kubectl_backend_and_statefulset_targets() {
        use crate::fault::scenarios::{
            CLUSTER_COLD_RESTART_SCENARIO, POD_GRACEFUL_RESTART_ONE_SCENARIO,
            ROLLING_RESTART_ALL_SCENARIO,
        };
        for (name, kind, target) in [
            (
                POD_GRACEFUL_RESTART_ONE_SCENARIO,
                FaultKind::RustfsServerPodGracefulRestart,
                FaultTarget::RustfsServerPod,
            ),
            (
                ROLLING_RESTART_ALL_SCENARIO,
                FaultKind::RustfsServerRollingRestart,
                FaultTarget::RustfsServerStatefulSet,
            ),
            (
                CLUSTER_COLD_RESTART_SCENARIO,
                FaultKind::RustfsServerColdRestart,
                FaultTarget::RustfsServerStatefulSet,
            ),
        ] {
            let mut config = FaultTestConfig::for_test("real-cluster", "fast-csi");
            config.scenario = name.to_string();
            let scenario = FaultScenario::from_config(&config).expect("scenario");
            let spec = scenario_spec(name).expect("spec");
            let plan = FaultPlan::from_scenario(&scenario, spec).expect("plan");
            assert_eq!(plan.workload_mode, FaultWorkloadMode::S3Mixed, "{name}");
            assert_eq!(
                plan.required_backends(),
                vec![FaultBackend::KubernetesLifecycle],
                "{name}"
            );
            assert!(!plan.requires_static_storage());
            assert_eq!(plan.faults()[0].kind(), kind, "{name}");
            assert_eq!(plan.faults()[0].target(), &target, "{name}");
            assert_eq!(
                plan.faults()[0].selection(),
                FaultSelection::FixedTargets(1)
            );
            // Lifecycle kinds never run through a Chaos Mesh backend or with a
            // blast radius other than the proven StatefulSet.
            assert!(
                FaultInjection::new(
                    kind,
                    FaultBackend::ChaosMeshPodChaos,
                    target.clone(),
                    FaultSelection::FixedTargets(1),
                    Duration::from_secs(60),
                )
                .is_err()
            );
            assert!(
                FaultInjection::new(
                    kind,
                    FaultBackend::KubernetesLifecycle,
                    target,
                    FaultSelection::Percent(100),
                    Duration::from_secs(60),
                )
                .is_err()
            );
        }
        assert!(
            FaultInjection::new(
                FaultKind::RustfsServerRollingRestart,
                FaultBackend::KubernetesLifecycle,
                FaultTarget::RustfsServerPod,
                FaultSelection::FixedTargets(1),
                Duration::from_secs(60),
            )
            .is_err()
        );
    }

    #[test]
    fn warp_scenario_keeps_performance_mode_out_of_fault_kind() {
        let mut config = FaultTestConfig::for_test("real-cluster", "fast-csi");
        config.scenario = WARP_UNDER_CHAOS_SCENARIO.to_string();
        let scenario = FaultScenario::from_config(&config).expect("scenario");
        let spec = scenario_spec(&scenario.name).expect("spec");

        let plan = FaultPlan::from_scenario(&scenario, spec).expect("plan");

        assert!(plan.workload_mode.runs_warp());
        assert_eq!(plan.faults()[0].kind(), FaultKind::RustfsVolumeIoError);
        assert_eq!(
            plan.required_backends(),
            vec![FaultBackend::MinioWarpWithChaos]
        );
    }

    #[test]
    fn versioned_dm_scenario_uses_drop_writes_crash_semantics() {
        let mut config = FaultTestConfig::for_test("real-cluster", "fast-csi");
        config.scenario = DM_FLAKEY_VERSIONED_HOT_SCENARIO.to_string();
        let scenario = FaultScenario::from_config(&config).expect("scenario");
        let spec = scenario_spec(&scenario.name).expect("spec");

        let plan = FaultPlan::from_scenario(&scenario, spec).expect("plan");

        assert_eq!(
            plan.faults()[0].kind(),
            FaultKind::RustfsBlockDeviceDropWritesCrash
        );
        assert_eq!(plan.required_backends(), vec![FaultBackend::DeviceMapper]);
    }

    #[test]
    fn ack_triggered_cases_share_one_typed_backend_plan() {
        let mut config = FaultTestConfig::for_test("real-cluster", "rustfs-fault-dm");
        for name in [
            DM_DROP_WRITES_AFTER_ACK_PUT_SCENARIO,
            DM_DROP_WRITES_AFTER_ACK_OVERWRITE_SCENARIO,
            DM_DROP_WRITES_AFTER_ACK_DELETE_MARKER_SCENARIO,
            DM_DROP_WRITES_AFTER_ACK_ZERO_BYTE_PUT_SCENARIO,
            DM_DROP_WRITES_AFTER_ACK_MULTIPART_COMPLETE_SCENARIO,
        ] {
            config.scenario = name.to_string();
            let scenario = FaultScenario::from_config(&config).expect("scenario");
            let spec = scenario_spec(name).expect("spec");
            let plan = FaultPlan::from_scenario(&scenario, spec).expect("plan");

            assert_eq!(
                plan.workload_mode,
                FaultWorkloadMode::AckTriggeredQuietMutation
            );
            assert_eq!(plan.required_backends(), vec![FaultBackend::DeviceMapper]);
            assert_eq!(
                plan.faults()[0].kind(),
                FaultKind::RustfsBlockDeviceDropWritesCrash
            );
            assert_eq!(
                plan.faults()[0].selection(),
                FaultSelection::FixedTargets(1)
            );
            assert_eq!(
                plan.faults()[0].parameters(),
                &FaultInjectionParameters::Default,
                "{name} must not encode its mutation kind in backend parameters"
            );
        }
    }

    #[test]
    fn every_cataloged_scenario_has_one_current_execution_plan() {
        let mut config = FaultTestConfig::for_test("real-cluster", "fast-csi");

        for spec in executable_scenario_catalog() {
            config.scenario = spec.scenario.to_string();
            config.storage_recovery_case = crate::fault::storage_recovery::StorageRecoveryCase::ALL
                .into_iter()
                .find(|case| case.scenario() == spec.scenario);
            let scenario = FaultScenario::from_config(&config).expect("scenario");
            let execution = ExecutionPlan::from_scenario_with_options(
                &scenario,
                spec,
                FaultPlanOptions::from_config(&config),
            )
            .expect("execution plan");
            if let Some(case) = config.storage_recovery_case {
                assert_eq!(execution.kind(), ExecutionKind::StorageRecovery);
                assert_eq!(
                    execution.storage_recovery().expect("storage plan").case,
                    case
                );
                assert!(execution.requires_static_storage());
                assert!(execution.injection().is_none());
            } else if spec.scenario
                == crate::fault::scenarios::CREDENTIAL_ROTATION_MID_LOAD_SCENARIO
            {
                assert_eq!(execution.kind(), ExecutionKind::CredentialRotation);
                assert!(execution.injection().is_none());
                assert!(!execution.requires_static_storage());
            } else if let Some(case) =
                crate::fault::express_scenarios::ExpressCaseId::for_scenario(spec.scenario)
            {
                assert_eq!(execution.kind(), ExecutionKind::Express);
                assert_eq!(execution.express().expect("express plan").case_id, case);
                assert_eq!(
                    execution.requires_static_storage(),
                    spec.requires_static_storage()
                );
                assert!(execution.injection().is_none());
            } else {
                let plan = execution.injection().expect("injection plan");
                assert_eq!(
                    plan.faults().len(),
                    1,
                    "{} should remain an independent single-fault scenario",
                    spec.scenario
                );
                assert_parameters_match_catalog_schema(
                    spec.scenario,
                    plan.faults()[0].parameters(),
                    spec.param_schema,
                );
            }
        }
    }

    fn assert_parameters_match_catalog_schema(
        scenario: &str,
        parameters: &FaultInjectionParameters,
        schema: FaultParameterSchema,
    ) {
        match schema {
            FaultParameterSchema::None => assert_eq!(
                parameters,
                &FaultInjectionParameters::Default,
                "{scenario} should not expose typed fault parameters"
            ),
            _ => parameters
                .validate_for_schema(schema)
                .unwrap_or_else(|error| {
                    panic!(
                        "{scenario} catalog schema {schema:?} does not match plan parameters {parameters:?}: {error}"
                    )
                }),
        }
    }

    #[test]
    fn plan_rejects_multi_faults_without_composition_policy() {
        let first = FaultInjection::new(
            FaultKind::RustfsVolumeIoError,
            FaultBackend::ChaosMeshIoChaos,
            FaultTarget::RustfsVolume {
                path: DEFAULT_RUSTFS_DATA_VOLUME.to_string(),
            },
            FaultSelection::Percent(20),
            Duration::from_secs(60),
        )
        .expect("first fault");
        let second = FaultInjection::new(
            FaultKind::RustfsServerNetworkPartition,
            FaultBackend::ChaosMeshNetworkChaos,
            FaultTarget::RustfsServerPeerNetwork,
            FaultSelection::FixedTargets(1),
            Duration::from_secs(60),
        )
        .expect("second fault");

        let result = FaultPlan::new(
            "composite",
            "fault_composite",
            FaultWorkloadMode::S3Mixed,
            vec![first, second],
        );

        assert!(result.is_err());
    }

    #[test]
    fn fault_injection_rejects_backend_kind_mismatch() {
        let result = FaultInjection::new(
            FaultKind::RustfsVolumeIoError,
            FaultBackend::ChaosMeshNetworkChaos,
            FaultTarget::RustfsVolume {
                path: DEFAULT_RUSTFS_DATA_VOLUME.to_string(),
            },
            FaultSelection::Percent(20),
            Duration::from_secs(60),
        );

        assert!(result.is_err());
    }

    #[test]
    fn multi_target_selection_is_limited_to_rendered_fault_families() {
        // NetworkPartition accepts the same bounded fixed-count selector.
        for (count, ok) in [(1u32, true), (2, true), (8, true), (0, false), (9, false)] {
            let result = FaultInjection::new(
                FaultKind::RustfsServerNetworkPartition,
                FaultBackend::ChaosMeshNetworkChaos,
                FaultTarget::RustfsServerPeerNetwork,
                FaultSelection::FixedTargets(count),
                Duration::from_secs(60),
            );
            assert_eq!(
                result.is_ok(),
                ok,
                "partition FixedTargets({count}) acceptance mismatch"
            );
        }

        for kind in [
            FaultKind::RustfsVolumeIoError,
            FaultKind::RustfsVolumeLatency,
            FaultKind::RustfsVolumeReadMistake,
            FaultKind::RustfsVolumeEnospc,
        ] {
            for (count, ok) in [
                (1u32, true),
                (2, true),
                (8, true),
                (16, true),
                (0, false),
                (17, false),
            ] {
                let result = FaultInjection::new(
                    kind,
                    FaultBackend::ChaosMeshIoChaos,
                    FaultTarget::RustfsVolume {
                        path: DEFAULT_RUSTFS_DATA_VOLUME.to_string(),
                    },
                    FaultSelection::FixedTargets(count),
                    Duration::from_secs(60),
                );
                assert_eq!(
                    result.is_ok(),
                    ok,
                    "volume {kind:?} FixedTargets({count}) acceptance mismatch"
                );
            }
        }

        // Every other pod/network kind still renders `mode: one` and ignores
        // the count, so a multi-target selection must be rejected instead of
        // silently narrowing the declared blast radius to a single Pod.
        let multi_pod_kill = FaultInjection::new(
            FaultKind::RustfsServerPodKill,
            FaultBackend::ChaosMeshPodChaos,
            FaultTarget::RustfsServerPod,
            FaultSelection::FixedTargets(2),
            Duration::from_secs(60),
        );
        assert!(
            multi_pod_kill.is_err(),
            "multi-target pod kill must stay rejected until its render honors the count"
        );
    }

    #[test]
    fn fixed_volume_injection_separates_target_count_from_io_sampling() {
        let fault = FaultInjection::new(
            FaultKind::RustfsVolumeIoError,
            FaultBackend::ChaosMeshIoChaos,
            FaultTarget::RustfsVolume {
                path: DEFAULT_RUSTFS_DATA_VOLUME.to_string(),
            },
            FaultSelection::FixedTargets(3),
            Duration::from_secs(60),
        )
        .expect("fixed volume injection");
        let plan = FaultPlan::new(
            "io-eio",
            "fault_case",
            FaultWorkloadMode::S3Mixed,
            vec![fault],
        )
        .expect("fixed volume plan");

        let [fault] = plan.faults() else {
            panic!("fixed volume plan must contain one typed fault")
        };
        assert_eq!(fault.kind(), FaultKind::RustfsVolumeIoError);
        assert_eq!(fault.selection(), FaultSelection::FixedTargets(3));
        assert_eq!(
            fault.volume_targeting().expect("volume targeting"),
            super::VolumeFaultTargeting {
                target_selection: super::VolumeTargetSelection::FixedTargets(3),
                io_sampling_percent: 100,
            }
        );
        assert_eq!(
            fault.target_summary(),
            "3 RustFS volume target(s) at /data/rustfs0"
        );
    }

    #[test]
    fn dm_quorum_reference_requires_static_storage_and_payload_class() {
        let mut config = FaultTestConfig::for_test("real-cluster", "dedicated-static");
        config.scenario = super::QUORUM_P_DM_EIO_SCENARIO.into();
        let scenario = FaultScenario::from_config(&config).unwrap();
        let spec = scenario_spec(&scenario.name).unwrap();
        let plan = FaultPlan::from_scenario(&scenario, spec).unwrap();
        assert!(plan.requires_static_storage());
        assert_eq!(plan.faults()[0].backend(), FaultBackend::DeviceMapper);
        config.scenario_parameters = FaultInjectionParameters::QuorumIo {
            class: QuorumCaseClass::Metadata,
        };
        let result = FaultScenario::from_config(&config).and_then(|scenario| {
            FaultPlan::from_scenario_with_options(
                &scenario,
                spec,
                FaultPlanOptions::from_config(&config),
            )
        });
        assert!(result.is_err());
    }

    #[test]
    fn runtime_quorum_selection_resolves_without_changing_the_semantic_plan() {
        let boundary = QuorumVolumeBoundary {
            class: QuorumCaseClass::Metadata,
            beyond_read_tolerance: true,
        };
        let semantic = FaultInjection::new_with_parameters(
            FaultKind::RustfsVolumeIoError,
            FaultBackend::ChaosMeshIoChaos,
            FaultTarget::RustfsVolume {
                path: DEFAULT_RUSTFS_DATA_VOLUME.to_string(),
            },
            FaultSelection::RuntimeQuorum(boundary),
            Duration::from_secs(60),
            FaultInjectionParameters::QuorumIo {
                class: QuorumCaseClass::Metadata,
            },
        )
        .expect("semantic quorum injection");
        let shape =
            ErasureSetShape::from_runtime_single_set(8, 1, &[1], &[8], 2).expect("runtime shape");

        let resolved = semantic
            .resolve_runtime_quorum(&shape)
            .expect("resolved quorum injection");

        assert_eq!(
            semantic.selection(),
            FaultSelection::RuntimeQuorum(boundary)
        );
        assert_eq!(resolved.selection(), FaultSelection::FixedTargets(5));
        assert_eq!(resolved.parameters(), semantic.parameters());
        assert_eq!(resolved.kind(), semantic.kind());
        assert_eq!(resolved.target(), semantic.target());
    }

    #[test]
    fn write_quorum_loss_scenario_plans_multi_target_partition() {
        let mut config = FaultTestConfig::for_test("real-cluster", "fast-csi");
        config.scenario = super::NETWORK_PARTITION_WRITE_QUORUM_LOSS_SCENARIO.to_string();
        let scenario = FaultScenario::from_config(&config).expect("scenario should resolve");
        let spec = scenario_spec(&scenario.name).expect("catalog spec");
        let plan = FaultPlan::from_scenario(&scenario, spec).expect("plan should build");

        let faults = plan.faults();
        assert_eq!(faults.len(), 1);
        assert_eq!(faults[0].kind(), FaultKind::RustfsServerNetworkPartition);
        assert_eq!(
            faults[0].selection(),
            FaultSelection::FixedTargets(super::WRITE_QUORUM_LOSS_PARTITION_TARGETS),
            "the quorum-loss plan must declare the two-server blast radius"
        );
    }

    #[test]
    fn quorum_edge_scenario_plans_multi_target_pod_failure() {
        let mut config = FaultTestConfig::for_test("real-cluster", "fast-csi");
        config.scenario = super::POD_FAILURE_QUORUM_EDGE_SCENARIO.to_string();
        let scenario = FaultScenario::from_config(&config).expect("scenario should resolve");
        let spec = scenario_spec(&scenario.name).expect("catalog spec");
        let plan = FaultPlan::from_scenario(&scenario, spec).expect("plan should build");

        let faults = plan.faults();
        assert_eq!(faults.len(), 1);
        assert_eq!(faults[0].kind(), FaultKind::RustfsServerPodFailure);
        assert_eq!(faults[0].target(), &FaultTarget::RustfsServerPod);
        assert_eq!(
            faults[0].selection(),
            FaultSelection::FixedTargets(super::WRITE_QUORUM_LOSS_PARTITION_TARGETS),
            "the quorum-edge plan must declare the same P-server blast radius"
        );
        // The single-Pod scenario keeps its one-target radius.
        let mut single = FaultTestConfig::for_test("real-cluster", "fast-csi");
        single.scenario = super::POD_FAILURE_SCENARIO.to_string();
        let single_scenario = FaultScenario::from_config(&single).expect("scenario");
        let single_spec = scenario_spec(&single_scenario.name).expect("catalog spec");
        let single_plan =
            FaultPlan::from_scenario(&single_scenario, single_spec).expect("plan should build");
        assert_eq!(
            single_plan.fault().selection(),
            FaultSelection::FixedTargets(1)
        );
    }

    #[test]
    fn fault_injection_new_resolves_default_parameters_for_parameterized_kind() {
        let injection = FaultInjection::new(
            FaultKind::RustfsServerNetworkDelay,
            FaultBackend::ChaosMeshNetworkChaos,
            FaultTarget::RustfsServerPeerNetwork,
            FaultSelection::FixedTargets(1),
            Duration::from_secs(60),
        )
        .expect("network delay fault");

        assert_eq!(
            injection.parameters(),
            &FaultInjectionParameters::NetworkDelay {
                latency: "200ms".to_string(),
                jitter: "50ms".to_string(),
                correlation_percent: 25,
            }
        );
    }

    #[test]
    fn fixed_target_faults_reject_percent_selection() {
        let result = FaultInjection::new(
            FaultKind::RustfsServerPodKill,
            FaultBackend::ChaosMeshPodChaos,
            FaultTarget::RustfsServerPod,
            FaultSelection::Percent(20),
            Duration::from_secs(60),
        );

        assert!(result.is_err());
    }

    #[test]
    fn fault_injection_rejects_kind_target_mismatch() {
        let result = FaultInjection::new(
            FaultKind::RustfsServerPodKill,
            FaultBackend::ChaosMeshPodChaos,
            FaultTarget::RustfsVolume {
                path: DEFAULT_RUSTFS_DATA_VOLUME.to_string(),
            },
            FaultSelection::FixedTargets(1),
            Duration::from_secs(60),
        );

        assert!(result.is_err());
    }

    #[test]
    fn admin_scenarios_have_a_distinct_execution_plan_without_faults() {
        for name in [ADMIN_REBALANCE_SCENARIO, ADMIN_DECOMMISSION_SCENARIO] {
            let spec = scenario_spec(name).expect("catalog spec");
            let scenario = FaultScenario {
                name: name.to_string(),
                case_name: spec.case_name,
                duration: Duration::from_secs(60),
                percent: 1,
                object_count: 40,
            };

            let plan = ExecutionPlan::from_scenario_with_options(
                &scenario,
                spec,
                FaultPlanOptions::default(),
            )
            .expect("admin execution plan");

            assert_eq!(plan.kind(), ExecutionKind::Admin);
            assert!(plan.injection().is_none());
            assert_eq!(plan.scenario(), name);
            assert!(!plan.target_summary().is_empty());
        }
    }

    #[test]
    fn admin_plan_rejects_injection_parameters() {
        let spec = scenario_spec(ADMIN_REBALANCE_SCENARIO).expect("catalog spec");
        let scenario = FaultScenario {
            name: ADMIN_REBALANCE_SCENARIO.to_string(),
            case_name: spec.case_name,
            duration: Duration::from_secs(60),
            percent: 1,
            object_count: 40,
        };
        let error = ExecutionPlan::from_scenario_with_options(
            &scenario,
            spec,
            FaultPlanOptions {
                scenario_parameters: FaultInjectionParameters::NetworkLoss {
                    loss_percent: 1,
                    correlation_percent: 0,
                },
                ..FaultPlanOptions::default()
            },
        )
        .expect_err("admin plan must not hide injection parameters");

        assert!(error.to_string().contains("does not accept"));
    }

    #[test]
    fn clock_skew_parameters_and_scope_are_bounded_before_rendering() {
        for offset in [-600, -120, -60, 60, 120, 600] {
            FaultInjectionParameters::ClockSkew {
                offset_seconds: offset,
            }
            .validate_for_scenario(CLOCK_SKEW_SCENARIO)
            .expect("bounded offset");
        }
        for offset in [i64::MIN, -601, -59, 0, 59, 601] {
            assert!(
                FaultInjectionParameters::ClockSkew {
                    offset_seconds: offset
                }
                .validate_for_scenario(CLOCK_SKEW_SCENARIO)
                .is_err()
            );
        }
        assert!(
            FaultInjectionParameters::ClockSkew {
                offset_seconds: 120
            }
            .validate_for_scenario(NETWORK_SPLIT_BRAIN_SCENARIO)
            .is_err()
        );
        let injection = FaultInjection::new(
            FaultKind::RustfsServerClockSkew,
            FaultBackend::ChaosMeshTimeChaos,
            FaultTarget::RustfsServerPod,
            FaultSelection::FixedTargets(1),
            Duration::from_secs(60),
        )
        .expect("clock injection");
        assert_eq!(
            injection
                .parameters()
                .clock_offset_seconds()
                .expect("offset"),
            120
        );
        for count in [0, 2, 4] {
            assert!(
                FaultInjection::new(
                    FaultKind::RustfsServerClockSkew,
                    FaultBackend::ChaosMeshTimeChaos,
                    FaultTarget::RustfsServerPod,
                    FaultSelection::FixedTargets(count),
                    Duration::from_secs(60)
                )
                .is_err()
            );
        }
        let json = serde_json::to_value(FaultInjectionParameters::ClockSkew {
            offset_seconds: -120,
        })
        .expect("json");
        assert_eq!(
            json,
            serde_json::json!({"kind": "clockSkew", "offsetSeconds": -120})
        );
        for count in [1, 3, 4] {
            assert!(
                FaultInjection::new(
                    FaultKind::RustfsServerNetworkSplitBrain,
                    FaultBackend::ChaosMeshNetworkChaos,
                    FaultTarget::RustfsServerPeerNetwork,
                    FaultSelection::FixedTargets(count),
                    Duration::from_secs(60)
                )
                .is_err()
            );
        }
    }

    #[test]
    fn dm_dust_parameters_enforce_bounds_and_reject_unsafe_offsets() {
        let valid = FaultInjectionParameters::DmDust {
            bad_blocks: vec![8, 64, 512],
            block_size_bytes: 4096,
            clear_on_write: true,
            fail_read_on_bad_block: true,
        };
        valid
            .validate_for_scenario(DM_DUST_SCENARIO)
            .expect("valid dm-dust params");
        assert!(valid.validate_for_scenario(DM_DELAY_SCENARIO).is_err());

        // Block size 512 is also valid with clearOnWrite=true.
        FaultInjectionParameters::DmDust {
            bad_blocks: vec![1],
            block_size_bytes: 512,
            clear_on_write: true,
            fail_read_on_bad_block: true,
        }
        .validate_for_scenario(DM_DUST_SCENARIO)
        .expect("512-byte dm-dust block size");

        // Linux dm-dust cannot disable clear-on-write, so clearOnWrite=false must fail closed.
        let clear_on_write_err = FaultInjectionParameters::DmDust {
            bad_blocks: vec![16],
            block_size_bytes: 4096,
            clear_on_write: false,
            fail_read_on_bad_block: true,
        }
        .validate_for_scenario(DM_DUST_SCENARIO)
        .expect_err("clearOnWrite=false must be rejected");
        assert!(
            clear_on_write_err.to_string().contains("clearOnWrite"),
            "{clear_on_write_err:#}"
        );

        // Reject invalid block sizes, block 0, empty list, duplicates, over-bound list, and no-op read flag.
        let invalid_cases = [
            FaultInjectionParameters::DmDust {
                bad_blocks: vec![16],
                block_size_bytes: 1024,
                clear_on_write: true,
                fail_read_on_bad_block: true,
            },
            FaultInjectionParameters::DmDust {
                bad_blocks: vec![],
                block_size_bytes: 4096,
                clear_on_write: true,
                fail_read_on_bad_block: true,
            },
            FaultInjectionParameters::DmDust {
                bad_blocks: vec![0, 16],
                block_size_bytes: 4096,
                clear_on_write: true,
                fail_read_on_bad_block: true,
            },
            FaultInjectionParameters::DmDust {
                bad_blocks: vec![16, 16],
                block_size_bytes: 4096,
                clear_on_write: true,
                fail_read_on_bad_block: true,
            },
            FaultInjectionParameters::DmDust {
                bad_blocks: (1..=(super::MAX_DM_DUST_BAD_BLOCKS as u64 + 1)).collect(),
                block_size_bytes: 4096,
                clear_on_write: true,
                fail_read_on_bad_block: true,
            },
            FaultInjectionParameters::DmDust {
                bad_blocks: vec![16],
                block_size_bytes: 4096,
                clear_on_write: true,
                fail_read_on_bad_block: false,
            },
            FaultInjectionParameters::DmDust {
                bad_blocks: vec![u64::MAX],
                block_size_bytes: 4096,
                clear_on_write: true,
                fail_read_on_bad_block: true,
            },
        ];
        for invalid in invalid_cases {
            assert!(
                invalid.validate_for_scenario(DM_DUST_SCENARIO).is_err(),
                "expected dm-dust rejection for {invalid:?}"
            );
        }

        // Default resolution produces safe non-empty defaults.
        let injection = FaultInjection::new(
            FaultKind::RustfsBlockDeviceDust,
            FaultBackend::DeviceMapper,
            FaultTarget::DedicatedBlockDevice,
            FaultSelection::FixedTargets(1),
            Duration::from_secs(60),
        )
        .expect("default dm-dust injection");
        let (blocks, block_size, clear_on_write, fail_read) =
            injection.parameters().dm_dust().expect("dmDust params");
        assert!(!blocks.is_empty());
        assert_eq!(block_size, 4096);
        assert!(clear_on_write);
        assert!(fail_read);
    }

    #[test]
    fn dm_delay_parameters_require_bounded_positive_latency() {
        for (read_ms, write_ms) in [(1, 0), (0, 1), (250, 500), (10_000, 10_000)] {
            FaultInjectionParameters::DmDelay {
                read_delay_ms: read_ms,
                write_delay_ms: write_ms,
            }
            .validate_for_scenario(DM_DELAY_SCENARIO)
            .expect("valid dm-delay params");
        }
        for (read_ms, write_ms) in [(0, 0), (10_001, 0), (0, 10_001), (10_001, 10_001)] {
            assert!(
                FaultInjectionParameters::DmDelay {
                    read_delay_ms: read_ms,
                    write_delay_ms: write_ms,
                }
                .validate_for_scenario(DM_DELAY_SCENARIO)
                .is_err(),
                "expected dm-delay rejection for ({read_ms}, {write_ms})"
            );
        }
        assert!(
            FaultInjectionParameters::DmDelay {
                read_delay_ms: 100,
                write_delay_ms: 100,
            }
            .validate_for_scenario(DM_DUST_SCENARIO)
            .is_err()
        );
    }

    #[test]
    fn lazyfs_parameters_enforce_amnesia_and_safe_fifo_paths() {
        let valid = FaultInjectionParameters::LazyFs {
            cache_size_mb: 256,
            drop_unsynced_on_crash: true,
            trigger_after_ms: 5_000,
            crash_fifo_path: "/run/s3chaos/lazyfs-crash.fifo".to_string(),
        };
        valid
            .validate_for_scenario(LAZYFS_POWERLOSS_SCENARIO)
            .expect("valid lazyfs params");

        let invalid_cases = [
            // drop_unsynced_on_crash must be true
            FaultInjectionParameters::LazyFs {
                cache_size_mb: 256,
                drop_unsynced_on_crash: false,
                trigger_after_ms: 5_000,
                crash_fifo_path: "/run/s3chaos/lazyfs-crash.fifo".to_string(),
            },
            // cache_size_mb out of bounds
            FaultInjectionParameters::LazyFs {
                cache_size_mb: 8,
                drop_unsynced_on_crash: true,
                trigger_after_ms: 5_000,
                crash_fifo_path: "/run/s3chaos/lazyfs-crash.fifo".to_string(),
            },
            FaultInjectionParameters::LazyFs {
                cache_size_mb: 8192,
                drop_unsynced_on_crash: true,
                trigger_after_ms: 5_000,
                crash_fifo_path: "/run/s3chaos/lazyfs-crash.fifo".to_string(),
            },
            // trigger_after_ms out of bounds
            FaultInjectionParameters::LazyFs {
                cache_size_mb: 256,
                drop_unsynced_on_crash: true,
                trigger_after_ms: 50,
                crash_fifo_path: "/run/s3chaos/lazyfs-crash.fifo".to_string(),
            },
            FaultInjectionParameters::LazyFs {
                cache_size_mb: 256,
                drop_unsynced_on_crash: true,
                trigger_after_ms: 300_001,
                crash_fifo_path: "/run/s3chaos/lazyfs-crash.fifo".to_string(),
            },
            // unsafe FIFO paths (outside s3chaos dir, traversal, shell injection, directory)
            FaultInjectionParameters::LazyFs {
                cache_size_mb: 256,
                drop_unsynced_on_crash: true,
                trigger_after_ms: 5_000,
                crash_fifo_path: "/etc/passwd".to_string(),
            },
            FaultInjectionParameters::LazyFs {
                cache_size_mb: 256,
                drop_unsynced_on_crash: true,
                trigger_after_ms: 5_000,
                crash_fifo_path: "/run/s3chaos/../etc/shadow".to_string(),
            },
            FaultInjectionParameters::LazyFs {
                cache_size_mb: 256,
                drop_unsynced_on_crash: true,
                trigger_after_ms: 5_000,
                crash_fifo_path: "/run/s3chaos/crash;rm -rf /".to_string(),
            },
            FaultInjectionParameters::LazyFs {
                cache_size_mb: 256,
                drop_unsynced_on_crash: true,
                trigger_after_ms: 5_000,
                crash_fifo_path: "/run/s3chaos/".to_string(),
            },
        ];
        for invalid in invalid_cases {
            assert!(
                invalid
                    .validate_for_scenario(LAZYFS_POWERLOSS_SCENARIO)
                    .is_err(),
                "expected lazyfs rejection for {invalid:?}"
            );
        }

        let plan = FaultPlan::from_scenario_with_options(
            &FaultScenario {
                name: LAZYFS_POWERLOSS_SCENARIO.to_string(),
                case_name: "fault_lazyfs_powerloss_amnesia_preserves_fsynced_commits",
                duration: Duration::from_secs(300),
                percent: 20,
                object_count: 64,
            },
            scenario_spec(LAZYFS_POWERLOSS_SCENARIO).expect("lazyfs spec"),
            FaultPlanOptions {
                scenario_parameters: valid,
                ..FaultPlanOptions::default()
            },
        )
        .expect("lazyfs plan");
        assert!(plan.requires_static_storage());
        assert_eq!(plan.required_backends(), vec![FaultBackend::LazyFs]);
        assert_eq!(plan.fault().kind(), FaultKind::RustfsLazyFsPowerloss);
        assert_eq!(plan.fault().target(), &FaultTarget::DedicatedLazyFsMount);
    }
}
