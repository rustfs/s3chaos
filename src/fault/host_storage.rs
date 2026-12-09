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
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

use crate::fault::plan::{
    FaultInjectionParameters, validate_dm_delay_params, validate_dm_dust_params,
    validate_lazyfs_params,
};

pub const HOST_STORAGE_PROOF_SCHEMA_VERSION: u8 = 3;
pub const HOST_STORAGE_PROOF_ARTIFACT: &str = "host-storage-proof.json";
pub const HOST_STORAGE_CLEANUP_ARTIFACT: &str = "host-storage-post-cleanup.json";
pub const DM_FILESYSTEM_CHECK_ARTIFACT: &str = "dm-filesystem-check.json";
pub const LAZYFS_PLAN_ARTIFACT: &str = "lazyfs-plan.json";
pub const LAZYFS_ACTIVE_ARTIFACT: &str = "lazyfs-active.json";
pub const LAZYFS_CLEANUP_ARTIFACT: &str = "lazyfs-post-cleanup.json";
pub(crate) const DM_FILESYSTEM_CHECK_SCHEMA_VERSION: u8 = 1;
pub const HOST_STORAGE_PROOF_MAX_AGE_MS: u64 = 60_000;

const DM_FLAKEY_KIND: &str = "rustfs_block_device_flakey";
const DM_DROP_WRITES_KIND: &str = "rustfs_block_device_drop_writes_crash";
pub const DM_DUST_KIND: &str = "rustfs_block_device_dust";
pub const DM_DELAY_KIND: &str = "rustfs_block_device_delay";
pub const LAZYFS_POWERLOSS_KIND: &str = "rustfs_lazyfs_powerloss";
pub const DM_QUORUM_EIO_KIND: &str = "rustfs_block_device_quorum_eio";
pub const DM_STALE_RETURN_KIND: &str = "rustfs_block_device_stale_return";
const DM_CRASH_TAINT_KEY: &str = "s3chaos.rustfs.com/dm-crash";
const READ_ONLY_PREFLIGHT_SCOPE: &str = "read-only Kubernetes and host metadata observation plus proof artifact write; no disk, PV, PVC, object, or power mutation";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum HostStorageProofStatus {
    Satisfied,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HostStorageAllowlist {
    pub nodes: Vec<String>,
    pub devices: Vec<String>,
    pub persistent_volumes: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostStorageMutationIntent {
    pub scenario: String,
    pub fault_name: String,
    pub fault_kind: String,
    pub run_id: String,
    pub context: String,
    pub namespace: String,
    pub tenant: String,
    pub observer_namespace: String,
    pub observer_pod: String,
    pub backend_specific_destructive_opt_in: bool,
    pub allowlist: HostStorageAllowlist,
    pub fault_table: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HostStoragePersistentVolumeClaimRef {
    pub namespace: String,
    pub name: String,
    pub uid: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HostStorageNodeSelector {
    pub key: String,
    pub operator: String,
    pub values: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct DmFilesystemCheck {
    pub(crate) schema_version: u8,
    pub(crate) scenario: String,
    pub(crate) fault_name: String,
    pub(crate) run_id: String,
    pub(crate) node: String,
    pub(crate) persistent_volume: String,
    pub(crate) mapper_name: String,
    pub(crate) logical_device: String,
    pub(crate) canonical_device: String,
    pub(crate) mount_path: String,
    pub(crate) filesystem: String,
    pub(crate) checker: String,
    pub(crate) arguments: Vec<String>,
    pub(crate) started_at_ms: u64,
    pub(crate) completed_at_ms: u64,
    pub(crate) exit_code: Option<i32>,
    pub(crate) stdout: String,
    pub(crate) stderr: String,
    pub(crate) clean: bool,
    pub(crate) mounted_for_recovery: bool,
    pub(crate) unmounted_for_check: bool,
    pub(crate) remounted_after_check: bool,
    pub(crate) remounted_at_ms: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostStorageTargetObservation {
    pub node: String,
    pub node_uid: String,
    pub node_labels: BTreeMap<String, String>,
    pub pod: String,
    pub pod_uid: String,
    pub volume_name: String,
    pub persistent_volume_claim: String,
    pub persistent_volume_claim_uid: String,
    pub persistent_volume_claim_phase: String,
    pub persistent_volume: String,
    pub persistent_volume_uid: String,
    pub persistent_volume_phase: String,
    pub persistent_volume_claim_ref: HostStoragePersistentVolumeClaimRef,
    pub node_selector: HostStorageNodeSelector,
    pub container_mount_path: String,
    pub persistent_volume_path: String,
    pub mapper_name: String,
    pub logical_device: String,
    pub canonical_device: String,
    pub mount_source: String,
    pub mount_canonical_source: String,
    pub filesystem: String,
    pub recovery_table: String,
    pub observed_at_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HostStorageProvenTarget {
    pub node: String,
    pub node_uid: String,
    pub node_labels: BTreeMap<String, String>,
    pub pod: String,
    pub pod_uid: String,
    pub volume_name: String,
    pub persistent_volume_claim: String,
    pub persistent_volume_claim_uid: String,
    pub persistent_volume_claim_phase: String,
    pub persistent_volume: String,
    pub persistent_volume_uid: String,
    pub persistent_volume_phase: String,
    pub persistent_volume_claim_ref: HostStoragePersistentVolumeClaimRef,
    pub node_selector: HostStorageNodeSelector,
    pub container_mount_path: String,
    pub persistent_volume_path: String,
    pub mapper_name: String,
    pub logical_device: String,
    pub canonical_device: String,
    pub mount_source: String,
    pub mount_canonical_source: String,
    pub filesystem: String,
    pub recovery_table_sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeviceMapperRollbackContract {
    pub mapper_name: String,
    pub suspend_mode: String,
    pub recovery_table: String,
    pub recovery_table_sha256: String,
    pub resume_without_udev_sync: bool,
    pub commands: DeviceMapperRollbackCommands,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeviceMapperRollbackCommands {
    pub suspend: Vec<String>,
    pub load: Vec<String>,
    pub resume: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeviceMapperTableContract {
    pub start_sector: u64,
    pub length_sectors: u64,
    pub backing_device: String,
    pub backing_offset_sector: u64,
    pub recovery_table: String,
    pub recovery_table_sha256: String,
    pub fault_table: String,
    pub fault_table_sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HostStorageQuarantineContract {
    pub node: String,
    pub taint_key: String,
    pub effect: String,
    pub required_on_rollback_failure: bool,
    pub suspend_mapper: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HostStoragePostCleanupContract {
    pub require_recovery_table_match: bool,
    pub require_mount_device_match: bool,
    pub require_filesystem_mounted: bool,
    pub require_quarantine_absent: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HostStorageRecoveryContract {
    pub rollback: DeviceMapperRollbackContract,
    pub quarantine: HostStorageQuarantineContract,
    pub post_cleanup: HostStoragePostCleanupContract,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HostStorageMutationProof {
    pub schema_version: u8,
    pub status: HostStorageProofStatus,
    pub generated_at_ms: u64,
    pub scenario: String,
    pub fault_name: String,
    pub fault_kind: String,
    pub run_id: String,
    pub context: String,
    pub namespace: String,
    pub tenant: String,
    pub observer_namespace: String,
    pub observer_pod: String,
    pub backend: String,
    pub backend_specific_destructive_opt_in: bool,
    pub preflight_side_effects: String,
    pub allowlist: HostStorageAllowlist,
    pub target: HostStorageProvenTarget,
    pub tables: DeviceMapperTableContract,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fault_parameters: Option<FaultInjectionParameters>,
    pub recovery: HostStorageRecoveryContract,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HostStoragePostCleanupObservation {
    pub schema_version: u8,
    pub scenario: String,
    pub fault_name: String,
    pub run_id: String,
    pub observed_at_ms: u64,
    pub node: String,
    pub persistent_volume: String,
    pub mapper_name: String,
    pub logical_device: String,
    pub canonical_device: String,
    pub mount_canonical_source: String,
    pub filesystem_mounted: bool,
    pub node_quarantined: bool,
    pub recovery_table_sha256: String,
}

impl HostStorageMutationProof {
    pub fn prove_device_mapper(
        intent: HostStorageMutationIntent,
        observation: HostStorageTargetObservation,
    ) -> Result<Self> {
        Self::prove_device_mapper_with_parameters(
            intent,
            observation,
            FaultInjectionParameters::Default,
        )
    }

    pub fn prove_device_mapper_with_parameters(
        intent: HostStorageMutationIntent,
        observation: HostStorageTargetObservation,
        parameters: FaultInjectionParameters,
    ) -> Result<Self> {
        ensure!(
            intent.backend_specific_destructive_opt_in,
            "device-mapper mutation requires RUSTFS_FAULT_TEST_DEVICE_MAPPER_DESTRUCTIVE=1"
        );
        ensure_supported_dm_kind(&intent.fault_kind)?;
        validate_observation(&observation)?;
        require_exact_singleton("host node", &intent.allowlist.nodes, &observation.node)?;
        require_exact_singleton(
            "host device",
            &intent.allowlist.devices,
            &observation.logical_device,
        )?;
        require_exact_singleton(
            "PersistentVolume",
            &intent.allowlist.persistent_volumes,
            &observation.persistent_volume,
        )?;
        ensure!(
            observation.persistent_volume_claim_ref.namespace == intent.namespace
                && observation.persistent_volume_claim_ref.name
                    == observation.persistent_volume_claim
                && observation.persistent_volume_claim_ref.uid
                    == observation.persistent_volume_claim_uid,
            "PersistentVolume claimRef does not bind the observed PVC identity and namespace"
        );

        let fault_parameters = match intent.fault_kind.as_str() {
            DM_DUST_KIND | DM_DELAY_KIND => Some(parameters),
            _ => {
                ensure!(
                    matches!(parameters, FaultInjectionParameters::Default),
                    "fault kind {:?} does not accept typed device-mapper fault parameters",
                    intent.fault_kind
                );
                None
            }
        };
        let tables = canonical_table_contract(
            &intent.fault_kind,
            &observation.recovery_table,
            intent.fault_table.as_deref(),
            fault_parameters.as_ref(),
        )?;
        let recovery_table_sha256 = tables.recovery_table_sha256.clone();
        let target = HostStorageProvenTarget {
            node: observation.node,
            node_uid: observation.node_uid,
            node_labels: observation.node_labels,
            pod: observation.pod,
            pod_uid: observation.pod_uid,
            volume_name: observation.volume_name,
            persistent_volume_claim: observation.persistent_volume_claim,
            persistent_volume_claim_uid: observation.persistent_volume_claim_uid,
            persistent_volume_claim_phase: observation.persistent_volume_claim_phase,
            persistent_volume: observation.persistent_volume,
            persistent_volume_uid: observation.persistent_volume_uid,
            persistent_volume_phase: observation.persistent_volume_phase,
            persistent_volume_claim_ref: observation.persistent_volume_claim_ref,
            node_selector: observation.node_selector,
            container_mount_path: observation.container_mount_path,
            persistent_volume_path: observation.persistent_volume_path,
            mapper_name: observation.mapper_name,
            logical_device: observation.logical_device,
            canonical_device: observation.canonical_device,
            mount_source: observation.mount_source,
            mount_canonical_source: observation.mount_canonical_source,
            filesystem: observation.filesystem,
            recovery_table_sha256: recovery_table_sha256.clone(),
        };
        let recovery = canonical_recovery_contract(&intent.fault_kind, &target, &tables)?;
        let proof = Self {
            schema_version: HOST_STORAGE_PROOF_SCHEMA_VERSION,
            status: HostStorageProofStatus::Satisfied,
            generated_at_ms: observation.observed_at_ms,
            scenario: intent.scenario,
            fault_name: intent.fault_name,
            fault_kind: intent.fault_kind,
            run_id: intent.run_id,
            context: intent.context,
            namespace: intent.namespace,
            tenant: intent.tenant,
            observer_namespace: intent.observer_namespace,
            observer_pod: intent.observer_pod,
            backend: "device-mapper".to_string(),
            backend_specific_destructive_opt_in: true,
            preflight_side_effects: READ_ONLY_PREFLIGHT_SCOPE.to_string(),
            allowlist: intent.allowlist,
            target,
            tables,
            fault_parameters,
            recovery,
        };
        proof.validate()?;
        Ok(proof)
    }

    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.schema_version == HOST_STORAGE_PROOF_SCHEMA_VERSION,
            "unsupported host-storage proof schema version {}",
            self.schema_version
        );
        ensure!(self.status == HostStorageProofStatus::Satisfied);
        ensure!(
            self.backend == "device-mapper" && self.backend_specific_destructive_opt_in,
            "host-storage proof lacks the device-mapper destructive opt-in"
        );
        ensure!(
            self.preflight_side_effects == READ_ONLY_PREFLIGHT_SCOPE,
            "host-storage proof does not declare the side-effect-free preflight scope"
        );
        for (label, value) in [
            ("scenario", self.scenario.as_str()),
            ("fault name", self.fault_name.as_str()),
            ("run id", self.run_id.as_str()),
            ("context", self.context.as_str()),
            ("namespace", self.namespace.as_str()),
            ("tenant", self.tenant.as_str()),
            ("observer namespace", self.observer_namespace.as_str()),
            ("observer Pod", self.observer_pod.as_str()),
        ] {
            ensure!(
                !value.trim().is_empty(),
                "host-storage proof {label} is empty"
            );
        }
        ensure!(
            self.observer_namespace != self.namespace,
            "host observer must be outside the disposable fault Tenant namespace"
        );
        ensure_supported_dm_kind(&self.fault_kind)?;
        validate_proven_target(&self.target)?;
        ensure!(
            self.target.persistent_volume_claim_ref.namespace == self.namespace,
            "proven PersistentVolume claimRef namespace does not match the run namespace"
        );
        require_exact_singleton("host node", &self.allowlist.nodes, &self.target.node)?;
        require_exact_singleton(
            "host device",
            &self.allowlist.devices,
            &self.target.logical_device,
        )?;
        require_exact_singleton(
            "PersistentVolume",
            &self.allowlist.persistent_volumes,
            &self.target.persistent_volume,
        )?;
        let canonical_tables = canonical_table_contract(
            &self.fault_kind,
            &self.tables.recovery_table,
            Some(&self.tables.fault_table),
            self.fault_parameters.as_ref(),
        )?;
        ensure!(
            self.tables == canonical_tables
                && self.target.recovery_table_sha256 == self.tables.recovery_table_sha256,
            "host-storage device-mapper table contract is not canonical"
        );
        ensure!(
            self.recovery
                == canonical_recovery_contract(&self.fault_kind, &self.target, &self.tables)?,
            "host-storage recovery/quarantine/cleanup contract is not canonical"
        );
        Ok(())
    }

    pub fn require_fresh_at(&self, fault_apply_started_at_ms: u64) -> Result<()> {
        ensure!(
            self.generated_at_ms > 0 && self.generated_at_ms <= fault_apply_started_at_ms,
            "host-storage proof timestamp is after fault apply or is missing"
        );
        ensure!(
            fault_apply_started_at_ms - self.generated_at_ms <= HOST_STORAGE_PROOF_MAX_AGE_MS,
            "host-storage proof is older than {}ms at fault apply",
            HOST_STORAGE_PROOF_MAX_AGE_MS
        );
        Ok(())
    }

    pub fn require_generated_during_apply(
        &self,
        fault_apply_started_at_ms: u64,
        fault_active_at_ms: u64,
    ) -> Result<()> {
        ensure!(
            self.generated_at_ms >= fault_apply_started_at_ms,
            "final host-storage proof predates the apply-time re-observation"
        );
        self.require_fresh_at(fault_active_at_ms)
    }

    pub fn require_apply_observation(
        &self,
        observation: &HostStorageTargetObservation,
    ) -> Result<()> {
        validate_observation(observation)?;
        ensure!(
            self.target.node == observation.node
                && self.target.node_uid == observation.node_uid
                && self.target.node_labels == observation.node_labels
                && self.target.pod == observation.pod
                && self.target.pod_uid == observation.pod_uid
                && self.target.volume_name == observation.volume_name
                && self.target.persistent_volume_claim == observation.persistent_volume_claim
                && self.target.persistent_volume_claim_uid
                    == observation.persistent_volume_claim_uid
                && self.target.persistent_volume_claim_phase
                    == observation.persistent_volume_claim_phase
                && self.target.persistent_volume == observation.persistent_volume
                && self.target.persistent_volume_uid == observation.persistent_volume_uid
                && self.target.persistent_volume_phase == observation.persistent_volume_phase
                && self.target.persistent_volume_claim_ref
                    == observation.persistent_volume_claim_ref
                && self.target.node_selector == observation.node_selector
                && self.target.container_mount_path == observation.container_mount_path
                && self.target.persistent_volume_path == observation.persistent_volume_path
                && self.target.mapper_name == observation.mapper_name
                && self.target.logical_device == observation.logical_device
                && self.target.canonical_device == observation.canonical_device
                && self.target.mount_source == observation.mount_source
                && self.target.mount_canonical_source == observation.mount_canonical_source
                && self.target.filesystem == observation.filesystem
                && self.target.recovery_table_sha256
                    == normalized_dm_table_sha256(&observation.recovery_table)?,
            "device-mapper target changed between host-storage preflight and fault apply"
        );
        Ok(())
    }

    pub fn refresh_for_apply(&self, observation: HostStorageTargetObservation) -> Result<Self> {
        self.validate()?;
        self.require_apply_observation(&observation)?;
        let refreshed = Self::prove_device_mapper_with_parameters(
            HostStorageMutationIntent {
                scenario: self.scenario.clone(),
                fault_name: self.fault_name.clone(),
                fault_kind: self.fault_kind.clone(),
                run_id: self.run_id.clone(),
                context: self.context.clone(),
                namespace: self.namespace.clone(),
                tenant: self.tenant.clone(),
                observer_namespace: self.observer_namespace.clone(),
                observer_pod: self.observer_pod.clone(),
                backend_specific_destructive_opt_in: self.backend_specific_destructive_opt_in,
                allowlist: self.allowlist.clone(),
                fault_table: (self.fault_kind == DM_FLAKEY_KIND)
                    .then(|| self.tables.fault_table.clone()),
            },
            observation,
            self.fault_parameters
                .clone()
                .unwrap_or(FaultInjectionParameters::Default),
        )?;
        ensure!(
            refreshed.target == self.target
                && refreshed.tables == self.tables
                && refreshed.fault_parameters == self.fault_parameters
                && refreshed.recovery == self.recovery,
            "host-storage authorization changed while refreshing the apply observation"
        );
        Ok(refreshed)
    }

    pub fn validate_post_cleanup(
        &self,
        observation: &HostStoragePostCleanupObservation,
    ) -> Result<()> {
        ensure!(observation.schema_version == 1);
        ensure!(
            observation.scenario == self.scenario
                && observation.fault_name == self.fault_name
                && observation.run_id == self.run_id
                && observation.node == self.target.node
                && observation.persistent_volume == self.target.persistent_volume
                && observation.mapper_name == self.target.mapper_name
                && observation.logical_device == self.target.logical_device
                && observation.canonical_device == self.target.canonical_device
                && observation.mount_canonical_source == self.target.mount_canonical_source,
            "post-cleanup host-storage observation does not match its preflight proof"
        );
        ensure!(
            observation.observed_at_ms >= self.generated_at_ms,
            "post-cleanup host-storage observation predates preflight"
        );
        ensure!(
            observation.recovery_table_sha256 == self.target.recovery_table_sha256,
            "post-cleanup device-mapper table does not match the preflight recovery table"
        );
        ensure!(
            observation.filesystem_mounted && !observation.node_quarantined,
            "post-cleanup observation must prove the filesystem is mounted and node quarantine is absent"
        );
        Ok(())
    }
}

pub fn normalized_dm_table_sha256(table: &str) -> Result<String> {
    let recovery = parse_linear_table(table)?;
    Ok(table_sha256(&recovery.canonical))
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedDmTable {
    start_sector: u64,
    length_sectors: u64,
    backing_device: String,
    backing_offset_sector: u64,
    canonical: String,
}

fn canonical_table_contract(
    fault_kind: &str,
    recovery_table: &str,
    configured_fault_table: Option<&str>,
    fault_parameters: Option<&FaultInjectionParameters>,
) -> Result<DeviceMapperTableContract> {
    let recovery = parse_linear_table(recovery_table)?;
    let fault_table = match fault_kind {
        DM_FLAKEY_KIND => parse_error_flakey_table(
            configured_fault_table
                .ok_or_else(|| anyhow::anyhow!("dm-flakey requires an explicit fault table"))?,
            &recovery,
        )?,
        DM_DROP_WRITES_KIND => {
            let expected = drop_writes_table(&recovery);
            if let Some(configured) = configured_fault_table {
                ensure!(
                    normalize_table(configured) == expected,
                    "drop_writes fault table is not the canonical table derived from recovery state"
                );
            }
            expected
        }
        DM_DUST_KIND => {
            let Some(FaultInjectionParameters::DmDust {
                bad_blocks,
                block_size_bytes,
                clear_on_write,
                fail_read_on_bad_block,
            }) = fault_parameters
            else {
                bail!("dm-dust requires typed DmDust fault parameters");
            };
            validate_dm_dust_params(
                bad_blocks,
                *block_size_bytes,
                *clear_on_write,
                *fail_read_on_bad_block,
            )?;
            validate_dm_dust_geometry(bad_blocks, *block_size_bytes, &recovery)?;
            let expected = dust_table(&recovery, *block_size_bytes);
            if let Some(configured) = configured_fault_table {
                ensure!(
                    normalize_table(configured) == expected,
                    "dm-dust fault table is not the canonical table derived from recovery state and typed parameters"
                );
            }
            expected
        }
        DM_DELAY_KIND => {
            let Some(FaultInjectionParameters::DmDelay {
                read_delay_ms,
                write_delay_ms,
            }) = fault_parameters
            else {
                bail!("dm-delay requires typed DmDelay fault parameters");
            };
            validate_dm_delay_params(*read_delay_ms, *write_delay_ms)?;
            let expected = delay_table(&recovery, *read_delay_ms, *write_delay_ms);
            if let Some(configured) = configured_fault_table {
                ensure!(
                    normalize_table(configured) == expected,
                    "dm-delay fault table is not the canonical table derived from recovery state and typed parameters"
                );
            }
            expected
        }
        DM_STALE_RETURN_KIND | DM_QUORUM_EIO_KIND => {
            let expected = format!(
                "{} {} flakey {} {} 0 86400 2 error_reads error_writes",
                recovery.start_sector,
                recovery.length_sectors,
                recovery.backing_device,
                recovery.backing_offset_sector
            );
            if let Some(configured) = configured_fault_table {
                ensure!(
                    normalize_table(configured) == expected,
                    "stale-return fault table is not the continuous EIO table derived from recovery state"
                );
            }
            expected
        }
        other => bail!("fault kind {other:?} is not a supported device-mapper mutation"),
    };
    Ok(DeviceMapperTableContract {
        start_sector: recovery.start_sector,
        length_sectors: recovery.length_sectors,
        backing_device: recovery.backing_device,
        backing_offset_sector: recovery.backing_offset_sector,
        recovery_table_sha256: table_sha256(&recovery.canonical),
        recovery_table: recovery.canonical,
        fault_table_sha256: table_sha256(&fault_table),
        fault_table,
    })
}

fn validate_dm_dust_geometry(
    bad_blocks: &[u64],
    block_size_bytes: u32,
    recovery: &ParsedDmTable,
) -> Result<()> {
    let sectors_per_block = u64::from(block_size_bytes / 512);
    ensure!(
        recovery.length_sectors.is_multiple_of(sectors_per_block),
        "dm-dust backing length {} sectors is not aligned to {block_size_bytes}-byte blocks",
        recovery.length_sectors
    );
    let total_blocks = recovery.length_sectors / sectors_per_block;
    for &block in bad_blocks {
        ensure!(
            block < total_blocks,
            "dm-dust bad block offset {block} is out of bounds for device with {total_blocks} blocks of {block_size_bytes} bytes"
        );
    }
    Ok(())
}

fn dust_table(recovery: &ParsedDmTable, block_size_bytes: u32) -> String {
    format!(
        "{} {} dust {} {} {}",
        recovery.start_sector,
        recovery.length_sectors,
        recovery.backing_device,
        recovery.backing_offset_sector,
        block_size_bytes
    )
}

fn delay_table(recovery: &ParsedDmTable, read_delay_ms: u32, write_delay_ms: u32) -> String {
    format!(
        "{} {} delay {} {} {} {} {} {}",
        recovery.start_sector,
        recovery.length_sectors,
        recovery.backing_device,
        recovery.backing_offset_sector,
        read_delay_ms,
        recovery.backing_device,
        recovery.backing_offset_sector,
        write_delay_ms
    )
}

fn parse_linear_table(table: &str) -> Result<ParsedDmTable> {
    let fields = table.split_whitespace().collect::<Vec<_>>();
    ensure!(
        fields.len() == 5 && fields[2] == "linear",
        "device-mapper recovery table must be one linear segment in '<start> <length> linear <backing> <offset>' form"
    );
    let start_sector = parse_sector(fields[0], "start")?;
    let length_sectors = parse_sector(fields[1], "length")?;
    ensure!(
        length_sectors > 0,
        "device-mapper table length must be positive"
    );
    let backing_device = parse_backing_device(fields[3])?;
    let backing_offset_sector = parse_sector(fields[4], "backing offset")?;
    let canonical =
        format!("{start_sector} {length_sectors} linear {backing_device} {backing_offset_sector}");
    Ok(ParsedDmTable {
        start_sector,
        length_sectors,
        backing_device,
        backing_offset_sector,
        canonical,
    })
}

fn parse_error_flakey_table(table: &str, recovery: &ParsedDmTable) -> Result<String> {
    let fields = table.split_whitespace().collect::<Vec<_>>();
    ensure!(
        fields.len() == 7 && fields[2] == "flakey" && fields[5] == "1" && fields[6] == "15",
        "dm-flakey table must use exactly '<start> <length> flakey <backing> <offset> 1 15'"
    );
    require_matching_geometry(fields.as_slice(), recovery)?;
    Ok(format!(
        "{} {} flakey {} {} 1 15",
        recovery.start_sector,
        recovery.length_sectors,
        recovery.backing_device,
        recovery.backing_offset_sector
    ))
}

fn require_matching_geometry(fields: &[&str], recovery: &ParsedDmTable) -> Result<()> {
    let start_sector = parse_sector(fields[0], "fault start")?;
    let length_sectors = parse_sector(fields[1], "fault length")?;
    let backing_device = parse_backing_device(fields[3])?;
    let backing_offset_sector = parse_sector(fields[4], "fault backing offset")?;
    ensure!(
        start_sector == recovery.start_sector
            && length_sectors == recovery.length_sectors
            && backing_device == recovery.backing_device
            && backing_offset_sector == recovery.backing_offset_sector,
        "fault table geometry/backing device must exactly match the active recovery table"
    );
    Ok(())
}

fn parse_sector(value: &str, label: &str) -> Result<u64> {
    value
        .parse::<u64>()
        .map_err(|_| anyhow::anyhow!("device-mapper {label} sector is not an unsigned integer"))
}

fn parse_backing_device(value: &str) -> Result<String> {
    let device_number = value.split_once(':').is_some_and(|(major, minor)| {
        !major.is_empty()
            && !minor.is_empty()
            && major.chars().all(|ch| ch.is_ascii_digit())
            && minor.chars().all(|ch| ch.is_ascii_digit())
    });
    ensure!(
        (value.starts_with("/dev/") && value.len() > "/dev/".len()) || device_number,
        "device-mapper backing device must be an absolute /dev path or major:minor number"
    );
    Ok(value.to_string())
}

fn normalize_table(table: &str) -> String {
    table.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn table_sha256(table: &str) -> String {
    format!("{:x}", Sha256::digest(table.as_bytes()))
}

fn drop_writes_table(recovery: &ParsedDmTable) -> String {
    format!(
        "{} {} flakey {} {} 0 86400 1 drop_writes",
        recovery.start_sector,
        recovery.length_sectors,
        recovery.backing_device,
        recovery.backing_offset_sector
    )
}

fn validate_observation(observation: &HostStorageTargetObservation) -> Result<()> {
    for (label, value) in [
        ("node", observation.node.as_str()),
        ("node UID", observation.node_uid.as_str()),
        ("pod", observation.pod.as_str()),
        ("pod UID", observation.pod_uid.as_str()),
        ("volume name", observation.volume_name.as_str()),
        ("PVC", observation.persistent_volume_claim.as_str()),
        ("PVC UID", observation.persistent_volume_claim_uid.as_str()),
        (
            "PVC phase",
            observation.persistent_volume_claim_phase.as_str(),
        ),
        ("PV", observation.persistent_volume.as_str()),
        ("PV UID", observation.persistent_volume_uid.as_str()),
        ("PV phase", observation.persistent_volume_phase.as_str()),
        (
            "PV claimRef namespace",
            observation.persistent_volume_claim_ref.namespace.as_str(),
        ),
        (
            "PV claimRef name",
            observation.persistent_volume_claim_ref.name.as_str(),
        ),
        (
            "PV claimRef UID",
            observation.persistent_volume_claim_ref.uid.as_str(),
        ),
        (
            "container mount path",
            observation.container_mount_path.as_str(),
        ),
        ("PV path", observation.persistent_volume_path.as_str()),
        ("mapper name", observation.mapper_name.as_str()),
        ("logical device", observation.logical_device.as_str()),
        ("canonical device", observation.canonical_device.as_str()),
        ("mount source", observation.mount_source.as_str()),
        (
            "canonical mount source",
            observation.mount_canonical_source.as_str(),
        ),
        ("filesystem", observation.filesystem.as_str()),
        ("recovery table", observation.recovery_table.as_str()),
    ] {
        ensure!(
            !value.trim().is_empty(),
            "observed host-storage {label} is empty"
        );
    }
    ensure!(
        observation.logical_device == format!("/dev/mapper/{}", observation.mapper_name),
        "logical device does not match the device-mapper target name"
    );
    ensure!(
        observation.canonical_device == observation.mount_canonical_source,
        "mounted device does not resolve to the selected device-mapper target"
    );
    ensure!(
        observation.persistent_volume_claim_phase == "Bound"
            && observation.persistent_volume_phase == "Bound",
        "host-storage observation requires Bound PVC and PV phases"
    );
    validate_node_selector(&observation.node_selector, &observation.node_labels)?;
    ensure!(
        observation.observed_at_ms > 0,
        "host-storage observation timestamp is missing"
    );
    Ok(())
}

fn validate_proven_target(target: &HostStorageProvenTarget) -> Result<()> {
    ensure!(
        target.logical_device == format!("/dev/mapper/{}", target.mapper_name)
            && target.canonical_device == target.mount_canonical_source,
        "host-storage proven device identity is inconsistent"
    );
    for (label, value) in [
        ("node", target.node.as_str()),
        ("node UID", target.node_uid.as_str()),
        ("pod", target.pod.as_str()),
        ("pod UID", target.pod_uid.as_str()),
        ("volume name", target.volume_name.as_str()),
        ("PVC", target.persistent_volume_claim.as_str()),
        ("PVC UID", target.persistent_volume_claim_uid.as_str()),
        ("PVC phase", target.persistent_volume_claim_phase.as_str()),
        ("PV", target.persistent_volume.as_str()),
        ("PV UID", target.persistent_volume_uid.as_str()),
        ("PV phase", target.persistent_volume_phase.as_str()),
        (
            "PV claimRef namespace",
            target.persistent_volume_claim_ref.namespace.as_str(),
        ),
        (
            "PV claimRef name",
            target.persistent_volume_claim_ref.name.as_str(),
        ),
        (
            "PV claimRef UID",
            target.persistent_volume_claim_ref.uid.as_str(),
        ),
        ("container mount path", target.container_mount_path.as_str()),
        ("PV path", target.persistent_volume_path.as_str()),
        ("mapper name", target.mapper_name.as_str()),
        ("logical device", target.logical_device.as_str()),
        ("canonical device", target.canonical_device.as_str()),
        ("mount source", target.mount_source.as_str()),
        ("filesystem", target.filesystem.as_str()),
        ("recovery table hash", target.recovery_table_sha256.as_str()),
    ] {
        ensure!(
            !value.trim().is_empty(),
            "proven host-storage {label} is empty"
        );
    }
    ensure_sha256("proven recovery table", &target.recovery_table_sha256)?;
    ensure!(
        target.persistent_volume_claim_ref.name == target.persistent_volume_claim
            && target.persistent_volume_claim_ref.uid == target.persistent_volume_claim_uid,
        "proven PersistentVolume claimRef does not match the PVC identity"
    );
    ensure!(
        target.persistent_volume_claim_phase == "Bound"
            && target.persistent_volume_phase == "Bound",
        "host-storage proven target requires Bound PVC and PV phases"
    );
    validate_node_selector(&target.node_selector, &target.node_labels)?;
    Ok(())
}

fn validate_node_selector(
    selector: &HostStorageNodeSelector,
    node_labels: &BTreeMap<String, String>,
) -> Result<()> {
    let hostname = node_labels
        .get("kubernetes.io/hostname")
        .context("host-storage Node labels lack kubernetes.io/hostname")?;
    ensure!(
        !hostname.trim().is_empty(),
        "host-storage Node hostname label is empty"
    );
    ensure!(
        selector.key == "kubernetes.io/hostname"
            && selector.operator == "In"
            && selector.values.len() == 1
            && selector.values.first() == Some(hostname),
        "host-storage PV node selector must exactly match the proven Node kubernetes.io/hostname label {hostname:?}"
    );
    Ok(())
}

fn canonical_recovery_contract(
    fault_kind: &str,
    target: &HostStorageProvenTarget,
    tables: &DeviceMapperTableContract,
) -> Result<HostStorageRecoveryContract> {
    let suspend_mode = match fault_kind {
        DM_FLAKEY_KIND | DM_DUST_KIND | DM_DELAY_KIND | DM_STALE_RETURN_KIND
        | DM_QUORUM_EIO_KIND => "noflush",
        DM_DROP_WRITES_KIND => "nolockfs",
        other => bail!("fault kind {other:?} is not a host-storage mutation"),
    };
    Ok(HostStorageRecoveryContract {
        rollback: DeviceMapperRollbackContract {
            mapper_name: target.mapper_name.clone(),
            suspend_mode: suspend_mode.to_string(),
            recovery_table: tables.recovery_table.clone(),
            recovery_table_sha256: tables.recovery_table_sha256.clone(),
            resume_without_udev_sync: true,
            commands: DeviceMapperRollbackCommands {
                suspend: vec![
                    "/usr/sbin/dmsetup".to_string(),
                    "suspend".to_string(),
                    format!("--{suspend_mode}"),
                    target.mapper_name.clone(),
                ],
                load: vec![
                    "/usr/sbin/dmsetup".to_string(),
                    "load".to_string(),
                    target.mapper_name.clone(),
                    "--table".to_string(),
                    tables.recovery_table.clone(),
                ],
                resume: vec![
                    "/usr/sbin/dmsetup".to_string(),
                    "resume".to_string(),
                    "--noudevsync".to_string(),
                    target.mapper_name.clone(),
                ],
            },
        },
        quarantine: HostStorageQuarantineContract {
            node: target.node.clone(),
            taint_key: DM_CRASH_TAINT_KEY.to_string(),
            effect: "NoSchedule".to_string(),
            required_on_rollback_failure: true,
            suspend_mapper: vec![
                "/usr/sbin/dmsetup".to_string(),
                "suspend".to_string(),
                "--noflush".to_string(),
                "--nolockfs".to_string(),
                target.mapper_name.clone(),
            ],
        },
        post_cleanup: HostStoragePostCleanupContract {
            require_recovery_table_match: true,
            require_mount_device_match: true,
            require_filesystem_mounted: true,
            require_quarantine_absent: true,
        },
    })
}

fn ensure_sha256(label: &str, value: &str) -> Result<()> {
    ensure!(
        value.len() == 64
            && value
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)),
        "{label} SHA-256 must be 64 lowercase hexadecimal characters"
    );
    Ok(())
}

fn ensure_supported_dm_kind(fault_kind: &str) -> Result<()> {
    match fault_kind {
        DM_FLAKEY_KIND | DM_DROP_WRITES_KIND | DM_DUST_KIND | DM_DELAY_KIND
        | DM_STALE_RETURN_KIND | DM_QUORUM_EIO_KIND => Ok(()),
        other => bail!("fault kind {other:?} is not a supported device-mapper mutation"),
    }
}

fn require_exact_singleton(label: &str, allowlist: &[String], observed: &str) -> Result<()> {
    let values = allowlist
        .iter()
        .map(|value| value.trim())
        .collect::<BTreeSet<_>>();
    ensure!(
        allowlist.len() == 1 && values.len() == 1 && values.contains(observed),
        "{label} allowlist must contain exactly the observed target {observed:?}; configured={allowlist:?}"
    );
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DmVolumeMapping {
    pub node: String,
    pub node_uid: String,
    pub node_labels: BTreeMap<String, String>,
    pub pod: String,
    pub pod_uid: String,
    pub volume_name: String,
    pub pvc: String,
    pub pvc_uid: String,
    pub pvc_phase: String,
    pub pv: String,
    pub pv_uid: String,
    pub pv_phase: String,
    pub pv_claim_ref: HostStoragePersistentVolumeClaimRef,
    pub node_selector: HostStorageNodeSelector,
    pub container_mount_path: String,
    pub mount_path: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DmStatusSnapshot {
    pub stage: String,
    pub mapper_name: String,
    pub canonical_device: String,
    pub suspended: bool,
    pub observed_at_ms: u64,
    pub helper_pod: String,
    pub mapping: DmVolumeMapping,
    pub table: String,
    pub status: String,
}

impl DmStatusSnapshot {
    pub(crate) fn validate_proof(
        &self,
        proof: &HostStorageMutationProof,
        stage: &str,
        expected_table: &str,
    ) -> Result<()> {
        let target = &proof.target;
        let mapping = &self.mapping;
        ensure!(
            self.stage == stage
                && self.helper_pod == helper_pod_name(&proof.run_id)
                && self.mapper_name == target.mapper_name
                && self.canonical_device == target.canonical_device
                && !self.suspended
                && self.observed_at_ms >= proof.generated_at_ms
                && dm_tables_match(&self.table, expected_table)?,
            "device-mapper {stage} snapshot does not match the proven device, table, or active state"
        );
        ensure!(
            mapping.node == target.node
                && mapping.node_uid == target.node_uid
                && mapping.node_labels == target.node_labels
                && mapping.pod == target.pod
                && mapping.pod_uid == target.pod_uid
                && mapping.volume_name == target.volume_name
                && mapping.pvc == target.persistent_volume_claim
                && mapping.pvc_uid == target.persistent_volume_claim_uid
                && mapping.pvc_phase == target.persistent_volume_claim_phase
                && mapping.pv == target.persistent_volume
                && mapping.pv_uid == target.persistent_volume_uid
                && mapping.pv_phase == target.persistent_volume_phase
                && mapping.pv_claim_ref == target.persistent_volume_claim_ref
                && mapping.node_selector == target.node_selector
                && mapping.container_mount_path == target.container_mount_path
                && mapping.mount_path == target.persistent_volume_path,
            "device-mapper {stage} snapshot does not match the proven Pod/PVC/PV/node mapping"
        );
        Ok(())
    }
}

pub(crate) fn helper_pod_name(run_id: &str) -> String {
    let suffix = run_id
        .chars()
        .filter(|ch| ch.is_ascii_alphanumeric())
        .take(12)
        .collect::<String>()
        .to_ascii_lowercase();
    format!("rustfs-fault-dm-helper-{suffix}")
}

pub(crate) fn dm_tables_match(left: &str, right: &str) -> Result<bool> {
    Ok(canonical_dm_table(left)? == canonical_dm_table(right)?)
}

fn canonical_dm_table(table: &str) -> Result<String> {
    let fields = table.split_whitespace().collect::<Vec<_>>();
    let target = fields
        .get(2)
        .copied()
        .context("device-mapper table is missing its target type")?;
    match target {
        "linear" => Ok(parse_linear_table(table)?.canonical),
        "flakey" => canonical_flakey_table(&fields),
        "dust" => canonical_dust_table(&fields),
        "delay" => canonical_delay_table(&fields),
        other => bail!("unsupported device-mapper target type {other:?}"),
    }
}

fn canonical_dust_table(fields: &[&str]) -> Result<String> {
    ensure!(
        fields.len() == 6,
        "device-mapper dust table must have '<start> <length> dust <backing> <offset> <blksz>'"
    );
    let start_sector = parse_sector(fields[0], "start")?;
    let length_sectors = parse_sector(fields[1], "length")?;
    ensure!(
        length_sectors > 0,
        "device-mapper table length must be positive"
    );
    let backing_device = parse_backing_device(fields[3])?;
    let backing_offset_sector = parse_sector(fields[4], "backing offset")?;
    let block_size_bytes = fields[5]
        .parse::<u32>()
        .map_err(|_| anyhow::anyhow!("device-mapper dust block size is invalid"))?;
    ensure!(
        matches!(block_size_bytes, 512 | 4096),
        "device-mapper dust block size must be 512 or 4096"
    );
    let sectors_per_block = u64::from(block_size_bytes / 512);
    ensure!(
        length_sectors.is_multiple_of(sectors_per_block),
        "device-mapper dust table length must be aligned to block size"
    );
    Ok(format!(
        "{start_sector} {length_sectors} dust {backing_device} {backing_offset_sector} {block_size_bytes}"
    ))
}

fn canonical_delay_table(fields: &[&str]) -> Result<String> {
    ensure!(
        fields.len() == 6 || fields.len() == 9,
        "device-mapper delay table must have 6 or 9 fields"
    );
    let start_sector = parse_sector(fields[0], "start")?;
    let length_sectors = parse_sector(fields[1], "length")?;
    ensure!(
        length_sectors > 0,
        "device-mapper table length must be positive"
    );
    let read_backing = parse_backing_device(fields[3])?;
    let read_offset = parse_sector(fields[4], "read backing offset")?;
    let read_delay_ms = fields[5]
        .parse::<u32>()
        .map_err(|_| anyhow::anyhow!("device-mapper delay read_delay_ms is invalid"))?;
    let (write_backing, write_offset, write_delay_ms) = if fields.len() == 9 {
        (
            parse_backing_device(fields[6])?,
            parse_sector(fields[7], "write backing offset")?,
            fields[8]
                .parse::<u32>()
                .map_err(|_| anyhow::anyhow!("device-mapper delay write_delay_ms is invalid"))?,
        )
    } else {
        (read_backing.clone(), read_offset, read_delay_ms)
    };
    ensure!(
        write_backing == read_backing && write_offset == read_offset,
        "device-mapper delay table must keep read and write paths bound to the same backing device and offset"
    );
    validate_dm_delay_params(read_delay_ms, write_delay_ms)?;
    Ok(format!(
        "{start_sector} {length_sectors} delay {read_backing} {read_offset} {read_delay_ms} {write_backing} {write_offset} {write_delay_ms}"
    ))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DmDustCommandPlan {
    pub mapper_name: String,
    pub block_size_bytes: u32,
    pub bad_blocks: Vec<u64>,
    pub clear_on_write: bool,
    pub fail_read_on_bad_block: bool,
    pub fault_table: String,
    pub recovery_table: String,
    pub create_command: Vec<String>,
    pub transition_commands: Vec<Vec<String>>,
    pub message_commands: Vec<Vec<String>>,
    pub cleanup_commands: Vec<Vec<String>>,
}

impl DmDustCommandPlan {
    pub fn from_proof(proof: &HostStorageMutationProof) -> Result<Self> {
        proof.validate()?;
        ensure!(
            proof.fault_kind == DM_DUST_KIND,
            "dm-dust command plan requires a {DM_DUST_KIND} host-storage proof"
        );
        let Some(FaultInjectionParameters::DmDust {
            bad_blocks,
            block_size_bytes,
            clear_on_write,
            fail_read_on_bad_block,
        }) = proof.fault_parameters.as_ref()
        else {
            bail!("dm-dust proof is missing typed DmDust parameters");
        };
        validate_dm_dust_params(
            bad_blocks,
            *block_size_bytes,
            *clear_on_write,
            *fail_read_on_bad_block,
        )?;
        validate_safe_mapper_name(&proof.target.mapper_name)?;
        let mut sorted_blocks = bad_blocks.clone();
        sorted_blocks.sort_unstable();
        let mapper = &proof.target.mapper_name;
        let create_command = vec![
            "/usr/sbin/dmsetup".to_string(),
            "create".to_string(),
            mapper.clone(),
            "--table".to_string(),
            proof.tables.fault_table.clone(),
        ];
        let transition_commands = vec![
            vec![
                "/usr/sbin/dmsetup".to_string(),
                "suspend".to_string(),
                "--noflush".to_string(),
                mapper.clone(),
            ],
            vec![
                "/usr/sbin/dmsetup".to_string(),
                "load".to_string(),
                mapper.clone(),
                "--table".to_string(),
                proof.tables.fault_table.clone(),
            ],
            vec![
                "/usr/sbin/dmsetup".to_string(),
                "resume".to_string(),
                "--noudevsync".to_string(),
                mapper.clone(),
            ],
        ];
        let mut message_commands = sorted_blocks
            .iter()
            .map(|block| {
                vec![
                    "/usr/sbin/dmsetup".to_string(),
                    "message".to_string(),
                    mapper.clone(),
                    "0".to_string(),
                    "addbadblock".to_string(),
                    block.to_string(),
                ]
            })
            .collect::<Vec<_>>();
        if *fail_read_on_bad_block {
            message_commands.push(vec![
                "/usr/sbin/dmsetup".to_string(),
                "message".to_string(),
                mapper.clone(),
                "0".to_string(),
                "enable".to_string(),
            ]);
        }
        let cleanup_commands = vec![
            vec![
                "/usr/sbin/dmsetup".to_string(),
                "message".to_string(),
                mapper.clone(),
                "0".to_string(),
                "disable".to_string(),
            ],
            vec![
                "/usr/sbin/dmsetup".to_string(),
                "message".to_string(),
                mapper.clone(),
                "0".to_string(),
                "clearbadblocks".to_string(),
            ],
            proof.recovery.rollback.commands.suspend.clone(),
            proof.recovery.rollback.commands.load.clone(),
            proof.recovery.rollback.commands.resume.clone(),
        ];
        Ok(Self {
            mapper_name: mapper.clone(),
            block_size_bytes: *block_size_bytes,
            bad_blocks: sorted_blocks,
            clear_on_write: *clear_on_write,
            fail_read_on_bad_block: *fail_read_on_bad_block,
            fault_table: proof.tables.fault_table.clone(),
            recovery_table: proof.tables.recovery_table.clone(),
            create_command,
            transition_commands,
            message_commands,
            cleanup_commands,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DmDelayCommandPlan {
    pub mapper_name: String,
    pub read_delay_ms: u32,
    pub write_delay_ms: u32,
    pub fault_table: String,
    pub recovery_table: String,
    pub create_command: Vec<String>,
    pub transition_commands: Vec<Vec<String>>,
    pub cleanup_commands: Vec<Vec<String>>,
}

impl DmDelayCommandPlan {
    pub fn from_proof(proof: &HostStorageMutationProof) -> Result<Self> {
        proof.validate()?;
        ensure!(
            proof.fault_kind == DM_DELAY_KIND,
            "dm-delay command plan requires a {DM_DELAY_KIND} host-storage proof"
        );
        let Some(FaultInjectionParameters::DmDelay {
            read_delay_ms,
            write_delay_ms,
        }) = proof.fault_parameters.as_ref()
        else {
            bail!("dm-delay proof is missing typed DmDelay parameters");
        };
        validate_safe_mapper_name(&proof.target.mapper_name)?;
        let mapper = &proof.target.mapper_name;
        Ok(Self {
            mapper_name: mapper.clone(),
            read_delay_ms: *read_delay_ms,
            write_delay_ms: *write_delay_ms,
            fault_table: proof.tables.fault_table.clone(),
            recovery_table: proof.tables.recovery_table.clone(),
            create_command: vec![
                "/usr/sbin/dmsetup".to_string(),
                "create".to_string(),
                mapper.clone(),
                "--table".to_string(),
                proof.tables.fault_table.clone(),
            ],
            transition_commands: vec![
                vec![
                    "/usr/sbin/dmsetup".to_string(),
                    "suspend".to_string(),
                    "--noflush".to_string(),
                    mapper.clone(),
                ],
                vec![
                    "/usr/sbin/dmsetup".to_string(),
                    "load".to_string(),
                    mapper.clone(),
                    "--table".to_string(),
                    proof.tables.fault_table.clone(),
                ],
                vec![
                    "/usr/sbin/dmsetup".to_string(),
                    "resume".to_string(),
                    "--noudevsync".to_string(),
                    mapper.clone(),
                ],
            ],
            cleanup_commands: vec![
                proof.recovery.rollback.commands.suspend.clone(),
                proof.recovery.rollback.commands.load.clone(),
                proof.recovery.rollback.commands.resume.clone(),
            ],
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LazyFsTargetBinding {
    pub node: String,
    pub pod: String,
    pub pod_uid: String,
    #[serde(default = "default_rustfs_container_name")]
    pub container_name: String,
    pub volume_name: String,
    pub persistent_volume_claim: String,
    pub persistent_volume: String,
    pub container_mount_path: String,
    pub host_mount_path: String,
}

fn default_rustfs_container_name() -> String {
    "rustfs".to_string()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LazyFsContainerMountProof {
    pub pod: String,
    pub original_pod_uid: String,
    pub rebound_pod_uid: String,
    pub container_name: String,
    pub container_mount_path: String,
    pub fstype: String,
    pub mount_source: String,
    pub verified_at_ms: u64,
}

/// Parses Linux `/proc/self/mountinfo` and returns the `(fstype, mount_source)` of the
/// topmost mount entry whose mount point matches `mount_path`.
pub fn parse_mountinfo_for_path(mountinfo: &str, mount_path: &str) -> Option<(String, String)> {
    let target = mount_path.trim_end_matches('/');
    let target = if target.is_empty() { "/" } else { target };
    let mut matched = None;
    for line in mountinfo.lines() {
        let Some((left, right)) = line.split_once(" - ") else {
            continue;
        };
        let left_fields: Vec<&str> = left.split_whitespace().collect();
        let right_fields: Vec<&str> = right.split_whitespace().collect();
        if left_fields.len() < 5 || right_fields.len() < 2 {
            continue;
        }
        let mount_point = unescape_mountinfo_field(left_fields[4]);
        let normalized = mount_point.trim_end_matches('/');
        let normalized = if normalized.is_empty() {
            "/"
        } else {
            normalized
        };
        if normalized == target {
            matched = Some((
                unescape_mountinfo_field(right_fields[0]),
                unescape_mountinfo_field(right_fields[1]),
            ));
        }
    }
    matched
}

fn unescape_mountinfo_field(raw: &str) -> String {
    raw.replace("\\040", " ")
        .replace("\\011", "\t")
        .replace("\\012", "\n")
        .replace("\\134", "\\")
}

/// Returns true only when the container mount entry genuinely traverses LazyFS FUSE.
pub fn is_lazyfs_fuse_mount(fstype: &str, mount_source: &str) -> bool {
    let fs_lower = fstype.trim().to_ascii_lowercase();
    let src_lower = mount_source.trim().to_ascii_lowercase();
    fs_lower == "fuse.lazyfs"
        || fs_lower.starts_with("fuse.lazyfs")
        || (fs_lower == "fuse" && src_lower.contains("lazyfs"))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LazyFsPlanArtifact {
    pub scenario: String,
    #[serde(flatten)]
    pub plan: LazyFsCommandPlan,
    pub target_binding: LazyFsTargetBinding,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LazyFsActiveArtifact {
    pub stage: String,
    pub scenario: String,
    pub run_id: String,
    pub node: String,
    pub mount_path: String,
    pub root_dir: String,
    pub crash_fifo_path: String,
    pub config_path: String,
    pub fstype: String,
    pub cache_size_mb: u32,
    pub drop_unsynced_on_crash: bool,
    pub armed_at_ms: u64,
    pub trigger_after_ms: u64,
    pub crash_triggered: bool,
    pub triggered_at_ms: Option<u64>,
    pub trigger_delay_elapsed_ms: Option<u64>,
    pub target_binding: LazyFsTargetBinding,
    pub container_mount_proof: LazyFsContainerMountProof,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LazyFsPostCleanupArtifact {
    pub scenario: String,
    pub run_id: String,
    pub node: String,
    pub mount_path: String,
    pub crash_fifo_path: String,
    pub config_path: String,
    pub armed_at_ms: u64,
    pub trigger_after_ms: u64,
    pub crash_triggered: bool,
    pub triggered_at_ms: Option<u64>,
    pub trigger_cancelled: bool,
    pub unmounted: bool,
    pub artifacts_removed: bool,
    #[serde(default)]
    pub pod_restored_after_unmount: bool,
    pub target_binding: LazyFsTargetBinding,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub container_mount_proof: Option<LazyFsContainerMountProof>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LazyFsHostTarget {
    pub node: String,
    pub mount_path: String,
    pub root_dir: String,
    pub binary_path: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LazyFsCommandPlan {
    pub fault_kind: String,
    pub run_id: String,
    pub node: String,
    pub mount_path: String,
    pub root_dir: String,
    pub binary_path: String,
    pub config_path: String,
    pub crash_fifo_path: String,
    pub cache_size_mb: u32,
    pub drop_unsynced_on_crash: bool,
    pub trigger_after_ms: u64,
    pub config_toml: String,
    pub mount_command: Vec<String>,
    pub crash_trigger_command: Vec<String>,
    pub cleanup_commands: Vec<Vec<String>>,
}

const LAZYFS_FIFO_TRIGGER_SCRIPT: &str = r#"set -eu
fifo=$1
[ -p "$fifo" ] || { printf 'lazyfs crash FIFO missing or not a named pipe: %s\n' "$fifo" >&2; exit 73; }
printf 'lazyfs::clear-cache\n' > "$fifo""#;

impl LazyFsCommandPlan {
    pub fn build(
        target: &LazyFsHostTarget,
        parameters: &FaultInjectionParameters,
        run_id: &str,
    ) -> Result<Self> {
        let FaultInjectionParameters::LazyFs {
            cache_size_mb,
            drop_unsynced_on_crash,
            trigger_after_ms,
            crash_fifo_path,
        } = parameters
        else {
            bail!("LazyFS command plan requires typed LazyFs parameters");
        };
        validate_lazyfs_params(
            *cache_size_mb,
            *drop_unsynced_on_crash,
            *trigger_after_ms,
            crash_fifo_path,
        )?;
        validate_safe_node_name(&target.node)?;
        validate_safe_absolute_host_path("lazyfs mount_path", &target.mount_path)?;
        validate_safe_absolute_host_path("lazyfs root_dir", &target.root_dir)?;
        validate_safe_absolute_host_path("lazyfs binary_path", &target.binary_path)?;
        ensure!(
            target.mount_path != target.root_dir
                && !target
                    .mount_path
                    .starts_with(&format!("{}/", target.root_dir))
                && !target
                    .root_dir
                    .starts_with(&format!("{}/", target.mount_path)),
            "lazyfs mount_path and root_dir must be disjoint directories"
        );
        let safe_run_id = sanitize_run_id_segment(run_id)?;
        let config_path = format!("/run/s3chaos/lazyfs-{safe_run_id}.toml");
        let config_toml = format!(
            "[faults]\nfifo_path = \"{crash_fifo_path}\"\n\n[filesystem]\nroot_dir = \"{}\"\nmount_dir = \"{}\"\n\n[cache]\nsimple.blocks_per_page = 1\ncache_size_mb = {cache_size_mb}\ndrop_unsynced_on_crash = {drop_unsynced_on_crash}\n",
            target.root_dir, target.mount_path
        );
        let mount_command = vec![
            target.binary_path.clone(),
            target.mount_path.clone(),
            "--config-path".to_string(),
            config_path.clone(),
            "-o".to_string(),
            "allow_other".to_string(),
        ];
        let crash_trigger_command = vec![
            "/bin/sh".to_string(),
            "-c".to_string(),
            LAZYFS_FIFO_TRIGGER_SCRIPT.to_string(),
            "s3chaos-lazyfs-clear-cache".to_string(),
            crash_fifo_path.clone(),
        ];
        let cleanup_commands = vec![
            vec![
                "/usr/bin/fusermount3".to_string(),
                "-u".to_string(),
                target.mount_path.clone(),
            ],
            vec![
                "/usr/bin/rm".to_string(),
                "-f".to_string(),
                "--".to_string(),
                crash_fifo_path.clone(),
                config_path.clone(),
            ],
        ];
        Ok(Self {
            fault_kind: LAZYFS_POWERLOSS_KIND.to_string(),
            run_id: run_id.to_string(),
            node: target.node.clone(),
            mount_path: target.mount_path.clone(),
            root_dir: target.root_dir.clone(),
            binary_path: target.binary_path.clone(),
            config_path,
            crash_fifo_path: crash_fifo_path.clone(),
            cache_size_mb: *cache_size_mb,
            drop_unsynced_on_crash: *drop_unsynced_on_crash,
            trigger_after_ms: *trigger_after_ms,
            config_toml,
            mount_command,
            crash_trigger_command,
            cleanup_commands,
        })
    }
}

fn validate_safe_mapper_name(name: &str) -> Result<()> {
    ensure!(
        !name.is_empty()
            && name
                .chars()
                .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-' | '+')),
        "device-mapper name {name:?} contains unsupported characters"
    );
    Ok(())
}

fn validate_safe_node_name(node: &str) -> Result<()> {
    ensure!(
        !node.is_empty()
            && node
                .chars()
                .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '-')),
        "host node name {node:?} contains unsupported characters"
    );
    Ok(())
}

fn validate_safe_absolute_host_path(label: &str, path: &str) -> Result<()> {
    ensure!(
        path.starts_with('/') && path != "/" && !path.ends_with('/'),
        "{label} must be a normalized absolute non-root path without trailing slash, got {path:?}"
    );
    ensure!(
        path.bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'/' | b'.' | b'_' | b'-')),
        "{label} contains unsupported characters: {path:?}"
    );
    ensure!(
        path.split('/')
            .skip(1)
            .all(|component| !component.is_empty() && component != "." && component != ".."),
        "{label} must not contain empty, '.', or '..' path segments: {path:?}"
    );
    Ok(())
}

fn sanitize_run_id_segment(run_id: &str) -> Result<String> {
    let trimmed = run_id.trim();
    ensure!(
        !trimmed.is_empty()
            && trimmed.len() <= 128
            && trimmed
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-')),
        "run_id {run_id:?} contains unsupported characters for host config path"
    );
    Ok(trimmed.to_string())
}

fn canonical_flakey_table(fields: &[&str]) -> Result<String> {
    ensure!(
        fields.len() >= 7,
        "device-mapper flakey table is shorter than its required geometry and intervals"
    );
    let start_sector = parse_sector(fields[0], "start")?;
    let length_sectors = parse_sector(fields[1], "length")?;
    ensure!(
        length_sectors > 0,
        "device-mapper table length must be positive"
    );
    let backing_device = parse_backing_device(fields[3])?;
    let backing_offset_sector = parse_sector(fields[4], "backing offset")?;
    let up_interval = parse_sector(fields[5], "flakey up interval")?;
    let down_interval = parse_sector(fields[6], "flakey down interval")?;

    // The kernel expands a flakey table without optional features into the
    // equivalent explicit error_reads/error_writes pair when `dmsetup table`
    // reports it. Canonicalizing that representation keeps identity and
    // behavior checks strict without comparing kernel formatting.
    let mut features = if fields.len() == 7 {
        vec!["error_reads", "error_writes"]
    } else {
        let count = fields[7]
            .parse::<usize>()
            .map_err(|_| anyhow::anyhow!("device-mapper flakey feature count is invalid"))?;
        ensure!(
            fields.len() == 8 + count,
            "device-mapper flakey feature count does not match its table"
        );
        let features = fields[8..].to_vec();
        ensure!(
            features
                .iter()
                .all(|feature| matches!(*feature, "drop_writes" | "error_reads" | "error_writes")),
            "device-mapper flakey table contains unsupported feature arguments"
        );
        if features.is_empty() {
            vec!["error_reads", "error_writes"]
        } else {
            features
        }
    };
    features.sort_unstable();
    ensure!(
        features.windows(2).all(|pair| pair[0] != pair[1]),
        "device-mapper flakey table contains duplicate feature arguments"
    );
    ensure!(
        !features.contains(&"drop_writes")
            || (!features.contains(&"error_writes") && !features.contains(&"error_reads")),
        "drop_writes cannot be combined with error_reads or error_writes in this fault contract"
    );

    Ok(format!(
        "{start_sector} {length_sectors} flakey {backing_device} {backing_offset_sector} {up_interval} {down_interval} {} {}",
        features.len(),
        features.join(" ")
    ))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::{
        DM_DELAY_KIND, DM_DUST_KIND, DM_STALE_RETURN_KIND, DmDelayCommandPlan, DmDustCommandPlan,
        HostStorageAllowlist, HostStorageMutationIntent, HostStorageMutationProof,
        HostStorageNodeSelector, HostStoragePersistentVolumeClaimRef,
        HostStoragePostCleanupObservation, HostStorageTargetObservation, LazyFsCommandPlan,
        LazyFsHostTarget, dm_tables_match,
    };
    use crate::fault::plan::FaultInjectionParameters;
    use std::collections::BTreeMap;

    fn observation() -> HostStorageTargetObservation {
        HostStorageTargetObservation {
            node: "worker-a".to_string(),
            node_uid: "node-uid-a".to_string(),
            node_labels: BTreeMap::from([
                ("disk.example.com/class".to_string(), "nvme".to_string()),
                ("kubernetes.io/hostname".to_string(), "worker-a".to_string()),
            ]),
            pod: "rustfs-0".to_string(),
            pod_uid: "uid-0".to_string(),
            volume_name: "data".to_string(),
            persistent_volume_claim: "data-rustfs-0".to_string(),
            persistent_volume_claim_uid: "pvc-uid-0".to_string(),
            persistent_volume_claim_phase: "Bound".to_string(),
            persistent_volume: "pv-a".to_string(),
            persistent_volume_uid: "pv-uid-a".to_string(),
            persistent_volume_phase: "Bound".to_string(),
            persistent_volume_claim_ref: HostStoragePersistentVolumeClaimRef {
                namespace: "rustfs-fault-test".to_string(),
                name: "data-rustfs-0".to_string(),
                uid: "pvc-uid-0".to_string(),
            },
            node_selector: HostStorageNodeSelector {
                key: "kubernetes.io/hostname".to_string(),
                operator: "In".to_string(),
                values: vec!["worker-a".to_string()],
            },
            container_mount_path: "/data/rustfs0".to_string(),
            persistent_volume_path: "/data/rustfs-fault/dm-volume".to_string(),
            mapper_name: "rustfs-fault-dm".to_string(),
            logical_device: "/dev/mapper/rustfs-fault-dm".to_string(),
            canonical_device: "/dev/dm-0".to_string(),
            mount_source: "/dev/mapper/rustfs-fault-dm".to_string(),
            mount_canonical_source: "/dev/dm-0".to_string(),
            filesystem: "ext4".to_string(),
            recovery_table: "0 1024 linear /dev/loop0 0".to_string(),
            observed_at_ms: 1,
        }
    }

    fn intent() -> HostStorageMutationIntent {
        HostStorageMutationIntent {
            scenario: "dm-flakey".to_string(),
            fault_name: "dm-flakey-00-rustfs_block_device_flakey".to_string(),
            fault_kind: "rustfs_block_device_flakey".to_string(),
            run_id: "run-1".to_string(),
            context: "lab".to_string(),
            namespace: "rustfs-fault-test".to_string(),
            tenant: "fault-test-tenant".to_string(),
            observer_namespace: "rustfs-fault-observers".to_string(),
            observer_pod: "observer-worker-a".to_string(),
            backend_specific_destructive_opt_in: true,
            allowlist: HostStorageAllowlist {
                nodes: vec!["worker-a".to_string()],
                devices: vec!["/dev/mapper/rustfs-fault-dm".to_string()],
                persistent_volumes: vec!["pv-a".to_string()],
            },
            fault_table: Some("0 1024 flakey /dev/loop0 0 1 15".to_string()),
        }
    }

    pub(crate) fn quorum_eio_fixture(index: usize, run_id: &str) -> HostStorageMutationProof {
        let mut observed = observation();
        observed.node = format!("worker-{index}");
        observed.node_uid = format!("node-uid-{index}");
        observed
            .node_labels
            .insert("kubernetes.io/hostname".into(), observed.node.clone());
        observed.node_selector.values = vec![observed.node.clone()];
        observed.pod = format!("rustfs-{index}");
        observed.pod_uid = format!("uid-{index}");
        observed.persistent_volume = format!("pv-{index}");
        observed.persistent_volume_uid = format!("pv-uid-{index}");
        observed.persistent_volume_claim = format!("data-rustfs-{index}");
        observed.persistent_volume_claim_uid = format!("pvc-uid-{index}");
        observed.persistent_volume_claim_ref.name = observed.persistent_volume_claim.clone();
        observed.persistent_volume_claim_ref.uid = observed.persistent_volume_claim_uid.clone();
        observed.mapper_name = format!("mapper-{index}");
        observed.logical_device = format!("/dev/mapper/mapper-{index}");
        observed.canonical_device = format!("/dev/dm-{index}");
        observed.mount_source = observed.logical_device.clone();
        observed.mount_canonical_source = observed.canonical_device.clone();
        observed.observed_at_ms = 100;
        let mut request = intent();
        request.scenario = "quorum-p-dm-eio".into();
        request.fault_name = "quorum-dm-eio".into();
        request.fault_kind = super::DM_QUORUM_EIO_KIND.into();
        request.run_id = run_id.into();
        request.allowlist.nodes = vec![observed.node.clone()];
        request.allowlist.devices = vec![observed.logical_device.clone()];
        request.allowlist.persistent_volumes = vec![observed.persistent_volume.clone()];
        request.fault_table = None;
        HostStorageMutationProof::prove_device_mapper(request, observed).unwrap()
    }

    #[test]
    fn exact_allowlists_and_cleanup_contract_produce_a_valid_proof() {
        let proof = HostStorageMutationProof::prove_device_mapper(intent(), observation())
            .expect("host-storage proof");
        proof.validate().expect("valid proof");
        proof.require_fresh_at(60_001).expect("bounded age");

        proof
            .validate_post_cleanup(&HostStoragePostCleanupObservation {
                schema_version: 1,
                scenario: proof.scenario.clone(),
                fault_name: proof.fault_name.clone(),
                run_id: proof.run_id.clone(),
                observed_at_ms: 2,
                node: proof.target.node.clone(),
                persistent_volume: proof.target.persistent_volume.clone(),
                mapper_name: proof.target.mapper_name.clone(),
                logical_device: proof.target.logical_device.clone(),
                canonical_device: proof.target.canonical_device.clone(),
                mount_canonical_source: proof.target.mount_canonical_source.clone(),
                filesystem_mounted: true,
                node_quarantined: false,
                recovery_table_sha256: proof.target.recovery_table_sha256.clone(),
            })
            .expect("cleanup proof");
    }

    #[test]
    fn proof_fails_closed_without_backend_opt_in_or_exact_allowlists() {
        let mut disabled = intent();
        disabled.backend_specific_destructive_opt_in = false;
        assert!(HostStorageMutationProof::prove_device_mapper(disabled, observation()).is_err());

        let mut broad = intent();
        broad.allowlist.nodes.push("worker-b".to_string());
        assert!(HostStorageMutationProof::prove_device_mapper(broad, observation()).is_err());

        let mut wrong_device = intent();
        wrong_device.allowlist.devices = vec!["/dev/mapper/other".to_string()];
        assert!(
            HostStorageMutationProof::prove_device_mapper(wrong_device, observation()).is_err()
        );

        let mut redirected = intent();
        redirected.fault_table = Some("0 1024 flakey /dev/sda 0 1 15".to_string());
        assert!(
            HostStorageMutationProof::prove_device_mapper(redirected, observation()).is_err(),
            "fault table must not redirect the authorized mapper to another backing device"
        );
    }

    #[test]
    fn proof_and_cleanup_tampering_is_rejected() {
        let proof = HostStorageMutationProof::prove_device_mapper(intent(), observation())
            .expect("host-storage proof");
        let mut tampered = proof.clone();
        tampered.recovery.rollback.mapper_name = "other".to_string();
        assert!(tampered.validate().is_err());

        let mut invalid_hash = proof.clone();
        invalid_hash.target.recovery_table_sha256 = "g".repeat(64);
        assert!(
            invalid_hash
                .validate()
                .expect_err("non-hex recovery hash must fail")
                .to_string()
                .contains("64 lowercase hexadecimal")
        );

        let mut changed = observation();
        changed.persistent_volume = "pv-b".to_string();
        assert!(proof.require_apply_observation(&changed).is_err());

        let cleanup = HostStoragePostCleanupObservation {
            schema_version: 1,
            scenario: proof.scenario.clone(),
            fault_name: proof.fault_name.clone(),
            run_id: proof.run_id.clone(),
            observed_at_ms: 2,
            node: proof.target.node.clone(),
            persistent_volume: proof.target.persistent_volume.clone(),
            mapper_name: proof.target.mapper_name.clone(),
            logical_device: proof.target.logical_device.clone(),
            canonical_device: proof.target.canonical_device.clone(),
            mount_canonical_source: proof.target.mount_canonical_source.clone(),
            filesystem_mounted: true,
            node_quarantined: true,
            recovery_table_sha256: proof.target.recovery_table_sha256.clone(),
        };
        assert!(proof.validate_post_cleanup(&cleanup).is_err());
    }

    #[test]
    fn proof_persists_canonical_fault_and_executable_rollback_state() {
        let mut observed = observation();
        observed.recovery_table = " 0  1024 linear  /dev/loop0  0\n".to_string();
        let proof = HostStorageMutationProof::prove_device_mapper(intent(), observed)
            .expect("host-storage proof");

        assert_eq!(proof.tables.recovery_table, "0 1024 linear /dev/loop0 0");
        assert_eq!(proof.tables.fault_table, "0 1024 flakey /dev/loop0 0 1 15");
        assert_eq!(
            proof.recovery.rollback.commands.load,
            [
                "/usr/sbin/dmsetup",
                "load",
                "rustfs-fault-dm",
                "--table",
                "0 1024 linear /dev/loop0 0",
            ]
        );
        assert_eq!(
            proof.recovery.rollback.recovery_table,
            "0 1024 linear /dev/loop0 0"
        );
        assert_eq!(proof.recovery.rollback.recovery_table_sha256.len(), 64);
    }

    #[test]
    fn quorum_eio_table_has_no_healthy_interval_and_rejects_foreign_geometry() {
        let mut request = intent();
        request.fault_kind = super::DM_QUORUM_EIO_KIND.into();
        request.fault_table = None;
        let proof =
            HostStorageMutationProof::prove_device_mapper(request.clone(), observation()).unwrap();
        assert_eq!(
            proof.tables.fault_table,
            "0 1024 flakey /dev/loop0 0 0 86400 2 error_reads error_writes"
        );
        assert_eq!(proof.recovery.rollback.suspend_mode, "noflush");
        proof.validate().unwrap();
        let mut redirected = proof.clone();
        redirected.target.persistent_volume = "foreign-pv".into();
        assert!(redirected.validate().is_err());
        request.fault_table =
            Some("0 1024 flakey /dev/loop1 0 0 86400 2 error_reads error_writes".into());
        assert!(HostStorageMutationProof::prove_device_mapper(request, observation()).is_err());
    }

    #[test]
    fn drop_writes_table_is_derived_from_the_live_linear_geometry() {
        let mut drop_intent = intent();
        drop_intent.fault_kind = "rustfs_block_device_drop_writes_crash".to_string();
        drop_intent.fault_table = None;
        let proof = HostStorageMutationProof::prove_device_mapper(drop_intent, observation())
            .expect("drop-writes proof");

        assert_eq!(
            proof.tables.fault_table,
            "0 1024 flakey /dev/loop0 0 0 86400 1 drop_writes"
        );
        assert_eq!(proof.recovery.rollback.suspend_mode, "nolockfs");
    }

    #[test]
    fn stale_return_table_is_continuous_eio_and_not_user_selected() {
        let mut stale_intent = intent();
        stale_intent.scenario = "stale-disk-return-detect".to_string();
        stale_intent.fault_kind = DM_STALE_RETURN_KIND.to_string();
        stale_intent.fault_table = None;
        let proof = HostStorageMutationProof::prove_device_mapper(stale_intent, observation())
            .expect("stale-return proof");

        assert_eq!(
            proof.tables.fault_table,
            "0 1024 flakey /dev/loop0 0 0 86400 2 error_reads error_writes"
        );
        assert_eq!(proof.recovery.rollback.suspend_mode, "noflush");
    }

    #[test]
    fn kernel_expanded_flakey_defaults_match_the_requested_table() {
        assert!(
            dm_tables_match(
                "0 1024 flakey 7:0 0 1 15",
                "0 1024 flakey 7:0 0 1 15 2 error_reads error_writes",
            )
            .expect("compare flakey defaults")
        );
        assert!(
            dm_tables_match(
                "0 1024 flakey 7:0 0 1 15 2 error_writes error_reads",
                "0 1024 flakey 7:0 0 1 15",
            )
            .expect("compare reordered flakey defaults")
        );
        assert!(
            dm_tables_match("0 1024 flakey 7:0 0 1 15 0", "0 1024 flakey 7:0 0 1 15",)
                .expect("compare explicit empty flakey defaults")
        );
    }

    #[test]
    fn flakey_table_comparison_rejects_behavior_or_geometry_drift() {
        for actual in [
            "0 1024 flakey 7:0 0 1 15 1 drop_writes",
            "0 2048 flakey 7:0 0 1 15",
            "0 1024 flakey 7:1 0 1 15",
        ] {
            assert!(
                !dm_tables_match("0 1024 flakey 7:0 0 1 15", actual).expect("compare flakey table")
            );
        }
        assert!(
            dm_tables_match(
                "0 1024 flakey 7:0 0 1 15",
                "0 1024 flakey 7:0 0 1 15 2 error_reads error_reads",
            )
            .is_err()
        );
    }

    #[test]
    fn apply_refresh_rejects_a_replaced_pod_identity() {
        let proof = HostStorageMutationProof::prove_device_mapper(intent(), observation())
            .expect("host-storage proof");
        let mut replaced = observation();
        replaced.pod_uid = "uid-replacement".to_string();
        replaced.observed_at_ms = 2;

        assert!(proof.refresh_for_apply(replaced).is_err());
    }

    #[test]
    fn apply_refresh_rejects_same_name_pvc_or_pv_recreation() {
        let proof = HostStorageMutationProof::prove_device_mapper(intent(), observation())
            .expect("host-storage proof");
        let mut replaced_pvc = observation();
        replaced_pvc.persistent_volume_claim_uid = "pvc-uid-new".to_string();
        replaced_pvc.persistent_volume_claim_ref.uid = "pvc-uid-new".to_string();
        replaced_pvc.observed_at_ms = 2;
        assert!(proof.refresh_for_apply(replaced_pvc).is_err());

        let mut replaced_pv = observation();
        replaced_pv.persistent_volume_uid = "pv-uid-new".to_string();
        replaced_pv.observed_at_ms = 2;
        assert!(proof.refresh_for_apply(replaced_pv).is_err());
    }

    #[test]
    fn apply_refresh_rejects_node_identity_label_or_volume_phase_drift() {
        let proof = HostStorageMutationProof::prove_device_mapper(intent(), observation())
            .expect("host-storage proof");

        let mut replaced_node = observation();
        replaced_node.node_uid = "node-uid-new".to_string();
        replaced_node.observed_at_ms = 2;
        assert!(proof.refresh_for_apply(replaced_node).is_err());

        let mut relabeled_node = observation();
        relabeled_node.node_labels.insert(
            "kubernetes.io/hostname".to_string(),
            "storage-host-new".to_string(),
        );
        relabeled_node.observed_at_ms = 2;
        assert!(proof.refresh_for_apply(relabeled_node).is_err());

        let mut lost_pvc = observation();
        lost_pvc.persistent_volume_claim_phase = "Lost".to_string();
        lost_pvc.observed_at_ms = 2;
        assert!(proof.refresh_for_apply(lost_pvc).is_err());

        let mut released_pv = observation();
        released_pv.persistent_volume_phase = "Released".to_string();
        released_pv.observed_at_ms = 2;
        assert!(proof.refresh_for_apply(released_pv).is_err());
    }

    #[test]
    fn dm_dust_proof_derives_canonical_table_and_safe_command_plan() {
        let mut dust_intent = intent();
        dust_intent.scenario = "dm-dust".to_string();
        dust_intent.fault_name = "dm-dust-00-rustfs_block_device_dust".to_string();
        dust_intent.fault_kind = DM_DUST_KIND.to_string();
        dust_intent.fault_table = None;

        // 1024 sectors = 128 4096-byte blocks (offsets 1..=127 valid).
        let params = FaultInjectionParameters::DmDust {
            bad_blocks: vec![64, 16, 32],
            block_size_bytes: 4096,
            clear_on_write: true,
            fail_read_on_bad_block: true,
        };
        let proof = HostStorageMutationProof::prove_device_mapper_with_parameters(
            dust_intent.clone(),
            observation(),
            params.clone(),
        )
        .expect("dm-dust proof");
        assert_eq!(proof.tables.fault_table, "0 1024 dust /dev/loop0 0 4096");
        assert_eq!(proof.recovery.rollback.suspend_mode, "noflush");
        proof.validate().expect("valid dm-dust proof");
        assert!(
            dm_tables_match(
                "0 1024 dust /dev/loop0 0 4096",
                "0 1024 dust /dev/loop0 0 4096"
            )
            .expect("dust tables match")
        );

        let plan = DmDustCommandPlan::from_proof(&proof).expect("dm-dust command plan");
        assert_eq!(plan.bad_blocks, vec![16, 32, 64]);
        assert_eq!(
            plan.create_command,
            vec![
                "/usr/sbin/dmsetup",
                "create",
                "rustfs-fault-dm",
                "--table",
                "0 1024 dust /dev/loop0 0 4096",
            ]
        );
        assert_eq!(
            plan.message_commands,
            vec![
                vec![
                    "/usr/sbin/dmsetup",
                    "message",
                    "rustfs-fault-dm",
                    "0",
                    "addbadblock",
                    "16"
                ],
                vec![
                    "/usr/sbin/dmsetup",
                    "message",
                    "rustfs-fault-dm",
                    "0",
                    "addbadblock",
                    "32"
                ],
                vec![
                    "/usr/sbin/dmsetup",
                    "message",
                    "rustfs-fault-dm",
                    "0",
                    "addbadblock",
                    "64"
                ],
                vec![
                    "/usr/sbin/dmsetup",
                    "message",
                    "rustfs-fault-dm",
                    "0",
                    "enable"
                ],
            ]
        );
        assert_eq!(
            plan.cleanup_commands[0],
            vec![
                "/usr/sbin/dmsetup",
                "message",
                "rustfs-fault-dm",
                "0",
                "disable"
            ]
        );
        assert_eq!(
            plan.cleanup_commands[1],
            vec![
                "/usr/sbin/dmsetup",
                "message",
                "rustfs-fault-dm",
                "0",
                "clearbadblocks"
            ]
        );
        assert_eq!(
            plan.cleanup_commands[3],
            vec![
                "/usr/sbin/dmsetup",
                "load",
                "rustfs-fault-dm",
                "--table",
                "0 1024 linear /dev/loop0 0",
            ]
        );

        // Unsupported clearOnWrite=false must fail closed (Linux dm-dust always clears on write).
        let persistent_unsupported = FaultInjectionParameters::DmDust {
            bad_blocks: vec![4],
            block_size_bytes: 4096,
            clear_on_write: false,
            fail_read_on_bad_block: true,
        };
        assert!(
            HostStorageMutationProof::prove_device_mapper_with_parameters(
                dust_intent.clone(),
                observation(),
                persistent_unsupported,
            )
            .is_err()
        );

        // Out-of-bounds bad block for 1024 sectors (128 4K blocks) must fail closed.
        let oob = FaultInjectionParameters::DmDust {
            bad_blocks: vec![128],
            block_size_bytes: 4096,
            clear_on_write: true,
            fail_read_on_bad_block: true,
        };
        assert!(
            HostStorageMutationProof::prove_device_mapper_with_parameters(
                dust_intent.clone(),
                observation(),
                oob,
            )
            .is_err()
        );

        // Unaligned backing device for 4K block size must fail closed.
        let mut unaligned = observation();
        unaligned.recovery_table = "0 1025 linear /dev/loop0 0".to_string();
        assert!(
            HostStorageMutationProof::prove_device_mapper_with_parameters(
                dust_intent.clone(),
                unaligned,
                params.clone(),
            )
            .is_err()
        );

        // Raw fault-table override redirecting backing device must fail closed.
        let mut redirected = dust_intent;
        redirected.fault_table = Some("0 1024 dust /dev/sda 0 4096".to_string());
        assert!(
            HostStorageMutationProof::prove_device_mapper_with_parameters(
                redirected,
                observation(),
                params,
            )
            .is_err()
        );
    }

    #[test]
    fn dm_delay_proof_derives_canonical_table_and_rejects_invalid_delays() {
        let mut delay_intent = intent();
        delay_intent.scenario = "dm-delay".to_string();
        delay_intent.fault_name = "dm-delay-00-rustfs_block_device_delay".to_string();
        delay_intent.fault_kind = DM_DELAY_KIND.to_string();
        delay_intent.fault_table = None;

        let params = FaultInjectionParameters::DmDelay {
            read_delay_ms: 120,
            write_delay_ms: 450,
        };
        let proof = HostStorageMutationProof::prove_device_mapper_with_parameters(
            delay_intent.clone(),
            observation(),
            params.clone(),
        )
        .expect("dm-delay proof");
        assert_eq!(
            proof.tables.fault_table,
            "0 1024 delay /dev/loop0 0 120 /dev/loop0 0 450"
        );
        proof.validate().expect("valid dm-delay proof");

        // Equal read/write shorthand matches canonical 9-field delay table.
        assert!(
            dm_tables_match(
                "0 1024 delay /dev/loop0 0 200",
                "0 1024 delay /dev/loop0 0 200 /dev/loop0 0 200"
            )
            .expect("shorthand delay match")
        );
        // Split backing devices in delay table are rejected.
        assert!(
            dm_tables_match(
                "0 1024 delay /dev/loop0 0 200 /dev/sda 0 200",
                "0 1024 delay /dev/loop0 0 200 /dev/loop0 0 200"
            )
            .is_err()
        );

        let plan = DmDelayCommandPlan::from_proof(&proof).expect("dm-delay command plan");
        assert_eq!(plan.read_delay_ms, 120);
        assert_eq!(plan.write_delay_ms, 450);
        assert_eq!(
            plan.create_command,
            vec![
                "/usr/sbin/dmsetup",
                "create",
                "rustfs-fault-dm",
                "--table",
                "0 1024 delay /dev/loop0 0 120 /dev/loop0 0 450",
            ]
        );
        assert_eq!(plan.cleanup_commands.len(), 3);
        assert_eq!(
            plan.cleanup_commands[1],
            vec![
                "/usr/sbin/dmsetup",
                "load",
                "rustfs-fault-dm",
                "--table",
                "0 1024 linear /dev/loop0 0",
            ]
        );

        // Zero delays or out-of-bounds delays fail closed.
        assert!(
            HostStorageMutationProof::prove_device_mapper_with_parameters(
                delay_intent.clone(),
                observation(),
                FaultInjectionParameters::DmDelay {
                    read_delay_ms: 0,
                    write_delay_ms: 0,
                },
            )
            .is_err()
        );
        assert!(
            HostStorageMutationProof::prove_device_mapper_with_parameters(
                delay_intent,
                observation(),
                FaultInjectionParameters::DmDelay {
                    read_delay_ms: 10_001,
                    write_delay_ms: 100,
                },
            )
            .is_err()
        );
    }

    #[test]
    fn lazyfs_command_plan_validates_paths_and_builds_safe_amnesia_and_cleanup_commands() {
        let target = LazyFsHostTarget {
            node: "worker-a".to_string(),
            mount_path: "/data/rustfs-lazyfs/mnt".to_string(),
            root_dir: "/data/rustfs-lazyfs/backing".to_string(),
            binary_path: "/usr/local/bin/lazyfs".to_string(),
        };
        let params = FaultInjectionParameters::LazyFs {
            cache_size_mb: 256,
            drop_unsynced_on_crash: true,
            trigger_after_ms: 3_000,
            crash_fifo_path: "/run/s3chaos/lazyfs-crash.fifo".to_string(),
        };
        let plan = LazyFsCommandPlan::build(&target, &params, "run-123").expect("lazyfs plan");
        assert_eq!(plan.config_path, "/run/s3chaos/lazyfs-run-123.toml");
        assert!(
            plan.config_toml
                .contains("fifo_path = \"/run/s3chaos/lazyfs-crash.fifo\"")
        );
        assert!(plan.config_toml.contains("drop_unsynced_on_crash = true"));
        assert_eq!(
            plan.mount_command,
            vec![
                "/usr/local/bin/lazyfs",
                "/data/rustfs-lazyfs/mnt",
                "--config-path",
                "/run/s3chaos/lazyfs-run-123.toml",
                "-o",
                "allow_other",
            ]
        );
        assert_eq!(
            plan.crash_trigger_command.last().map(String::as_str),
            Some("/run/s3chaos/lazyfs-crash.fifo")
        );
        assert!(plan.crash_trigger_command[2].contains("[ -p \"$fifo\" ]"));
        assert!(plan.crash_trigger_command[2].contains("lazyfs::clear-cache"));
        assert_eq!(
            plan.cleanup_commands[0],
            vec!["/usr/bin/fusermount3", "-u", "/data/rustfs-lazyfs/mnt"]
        );
        assert_eq!(
            plan.cleanup_commands[1],
            vec![
                "/usr/bin/rm",
                "-f",
                "--",
                "/run/s3chaos/lazyfs-crash.fifo",
                "/run/s3chaos/lazyfs-run-123.toml",
            ]
        );

        // Overlapping mount_path and root_dir must fail closed.
        let nested = LazyFsHostTarget {
            root_dir: "/data/rustfs-lazyfs/mnt/sub".to_string(),
            ..target.clone()
        };
        assert!(LazyFsCommandPlan::build(&nested, &params, "run-123").is_err());

        // Path traversal / unsafe node / unsafe run_id must fail closed.
        let traversal = LazyFsHostTarget {
            mount_path: "/data/../etc".to_string(),
            ..target.clone()
        };
        assert!(LazyFsCommandPlan::build(&traversal, &params, "run-123").is_err());
        assert!(LazyFsCommandPlan::build(&target, &params, "../escape").is_err());
    }

    #[test]
    fn mountinfo_parser_selects_topmost_mount_and_verifies_lazyfs_fuse() {
        let mountinfo = "\
101 88 259:1 / / rw,relatime shared:1 - ext4 /dev/nvme0n1p1 rw
202 101 259:2 /mnt /data/rustfs0 rw,relatime - xfs /dev/nvme1n1 rw
303 202 0:58 / /data/rustfs0 rw,relatime - fuse.lazyfs lazyfs rw,user_id=0,group_id=0,allow_other
";
        let parsed = super::parse_mountinfo_for_path(mountinfo, "/data/rustfs0")
            .expect("topmost /data/rustfs0 mount");
        assert_eq!(parsed, ("fuse.lazyfs".to_string(), "lazyfs".to_string()));
        assert!(super::is_lazyfs_fuse_mount(&parsed.0, &parsed.1));
        assert!(super::is_lazyfs_fuse_mount("fuse", "lazyfs"));
        assert!(!super::is_lazyfs_fuse_mount("ext4", "/dev/nvme1n1"));
        assert!(!super::is_lazyfs_fuse_mount("xfs", "/dev/nvme1n1"));
        assert!(!super::is_lazyfs_fuse_mount("fuse.sshfs", "user@host:/tmp"));
        assert!(super::parse_mountinfo_for_path(mountinfo, "/data/missing").is_none());
    }
}
