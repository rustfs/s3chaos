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

use super::now_ms;
use crate::{
    fault::{
        backends::chaos_mesh,
        config::FaultTestConfig,
        plan::{FaultInjection, FaultKind, FaultPlan, FaultSelection},
        pods::{fixed_volume_container_ids, rustfs_pod_identities, rustfs_target_inventory},
        preflight::{TargetProof, TargetResolvedPodProof, target_pod_has_fixed_volume},
        quorum::{
            ErasureSetHealth, ErasureSetMember, ErasureSetMembership, ErasureSetShape,
            QuorumDriveHealth, QuorumHealthObservation, QuorumVolumeBinding, QuorumVolumeBoundary,
            QuorumVolumeTargetProof, SamePodVolumeTargetProof,
        },
        reporting::{FaultStatusSnapshot, PodIdentity},
    },
    framework::kubectl::Kubectl,
    rustfs::read_erasure_layout,
};
use anyhow::{Context, Result, bail, ensure};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};

pub(super) fn plan_requires_volume_bindings(plan: &FaultPlan) -> bool {
    plan.faults().iter().any(|fault| {
        matches!(
            fault.target(),
            crate::fault::plan::FaultTarget::RustfsVolume { .. }
                | crate::fault::plan::FaultTarget::DedicatedBlockDevice
                | crate::fault::plan::FaultTarget::DedicatedLazyFsMount
        )
    })
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ObservedErasureSet {
    pub(crate) source: &'static str,
    pub(crate) deployment_id: String,
    pub(crate) shape: ErasureSetShape,
    pub(crate) health: ErasureSetHealth,
    pub(crate) membership: ErasureSetMembership,
    pub(crate) observed_at_ms: u64,
    pub(crate) drive_paths: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ObservedVolumeQuorum {
    pub(crate) topology: ObservedErasureSet,
    pub(crate) volume_quorum: QuorumVolumeTargetProof,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct TenantPoolGeometry {
    server_count: usize,
    volumes_per_server: u64,
}

pub(super) async fn require_write_quorum_loss_topology(
    config: &FaultTestConfig,
    endpoint: &str,
    access_key: &str,
    secret_key: &str,
    target_servers: u32,
    pods: &[PodIdentity],
) -> Result<ObservedErasureSet> {
    let observation = observe_single_erasure_set_topology(
        config,
        endpoint,
        access_key,
        secret_key,
        pods,
        "write-quorum-loss topology proof",
    )
    .await?;
    observation
        .shape
        .require_server_partition_boundary(target_servers)?;
    Ok(observation)
}

pub(super) async fn require_volume_availability_topology(
    config: &FaultTestConfig,
    endpoint: &str,
    access_key: &str,
    secret_key: &str,
    unavailable_volumes: u32,
    pods: &[PodIdentity],
) -> Result<ObservedErasureSet> {
    let observation = observe_single_erasure_set_topology(
        config,
        endpoint,
        access_key,
        secret_key,
        pods,
        "volume-availability topology proof",
    )
    .await?;
    observation
        .shape
        .require_volume_availability_boundary(unavailable_volumes)?;
    Ok(observation)
}

async fn observe_single_erasure_set_topology(
    config: &FaultTestConfig,
    endpoint: &str,
    access_key: &str,
    secret_key: &str,
    pods: &[PodIdentity],
    purpose: &str,
) -> Result<ObservedErasureSet> {
    // Age the combined proof from its oldest input: Tenant geometry is read
    // before the admin layout, so a slow second read must not refresh the
    // apparent age of the first observation.
    let observed_at_ms = now_ms();
    let cluster = &config.cluster;
    let output = Kubectl::new(cluster)
        .namespaced(&cluster.test_namespace)
        .command(["get", "tenant", cluster.tenant_name.as_str(), "-o", "json"])
        .run_checked()
        .with_context(|| format!("reading tenant pool geometry for the {purpose}"))?;
    let tenant: serde_json::Value =
        serde_json::from_str(&output.stdout).context("decoding tenant topology JSON")?;
    let tenant = tenant_single_pool_geometry(&tenant, config.expected_rustfs_pod_count)?;
    let (admin_endpoint, _admin_forward) =
        crate::fault::runner::access::management_access(cluster, endpoint).await?;
    let runtime = read_erasure_layout(&admin_endpoint, "us-east-1", access_key, secret_key)
        .await
        .context("reading RustFS admin erasure layout")?;
    let shape = ErasureSetShape::from_runtime_single_set(
        tenant.server_count,
        tenant.volumes_per_server,
        &runtime.total_sets,
        &runtime.drives_per_set,
        runtime.standard_parity,
    )
    .context("RustFS runtime does not report a single erasure set matching the Tenant")?;
    let health = ErasureSetHealth::from_runtime(
        shape.total_shards,
        runtime.online_drives,
        runtime.offline_drives,
        runtime.unknown_drives,
    )
    .context("RustFS runtime erasure set is not fully online before fault injection")?;
    let membership = runtime_single_set_membership(&runtime, &shape, pods)?;
    let drive_paths = runtime
        .servers
        .iter()
        .flat_map(|server| &server.drives)
        .map(|drive| (drive.uuid.clone(), drive.path.clone()))
        .collect();
    Ok(ObservedErasureSet {
        source: "rustfs-admin-server-info",
        deployment_id: runtime.deployment_id,
        shape,
        health,
        membership,
        observed_at_ms,
        drive_paths,
    })
}

pub(crate) async fn require_volume_quorum_topology(
    config: &FaultTestConfig,
    endpoint: &str,
    access_key: &str,
    secret_key: &str,
    boundary: QuorumVolumeBoundary,
    resolved_pods: &[TargetResolvedPodProof],
    volume_path: &str,
) -> Result<ObservedVolumeQuorum> {
    let observed_at_ms = now_ms();
    let cluster = &config.cluster;
    let output = Kubectl::new(cluster)
        .namespaced(&cluster.test_namespace)
        .command(["get", "tenant", cluster.tenant_name.as_str(), "-o", "json"])
        .run_checked()
        .context("reading tenant pool geometry for the volume quorum proof")?;
    let tenant: serde_json::Value =
        serde_json::from_str(&output.stdout).context("decoding tenant topology JSON")?;
    let tenant = tenant_single_pool_geometry(&tenant, config.expected_rustfs_pod_count)?;
    ensure!(
        tenant.volumes_per_server == 1,
        "volume quorum proof requires a FreshTenant with exactly one volume per server; observed {}",
        tenant.volumes_per_server
    );
    let (admin_endpoint, _admin_forward) =
        crate::fault::runner::access::management_access(cluster, endpoint).await?;
    let runtime = read_erasure_layout(&admin_endpoint, "us-east-1", access_key, secret_key)
        .await
        .context("reading RustFS admin erasure layout for the volume quorum proof")?;
    let shape = ErasureSetShape::from_runtime_single_set(
        tenant.server_count,
        tenant.volumes_per_server,
        &runtime.total_sets,
        &runtime.drives_per_set,
        runtime.standard_parity,
    )
    .context("RustFS runtime does not report one set matching the one-volume-per-server Tenant")?;
    let health = ErasureSetHealth::from_runtime(
        shape.total_shards,
        runtime.online_drives,
        runtime.offline_drives,
        runtime.unknown_drives,
    )
    .context("RustFS runtime erasure set is not fully online before volume fault injection")?;
    let identities = resolved_pods
        .iter()
        .map(|pod| PodIdentity {
            name: pod.name.clone(),
            uid: pod.uid.clone(),
        })
        .collect::<Vec<_>>();
    let membership = runtime_single_set_membership(&runtime, &shape, &identities)?;
    let candidates =
        bind_runtime_drives_to_volumes(&shape, &membership, resolved_pods, volume_path)?;
    let volume_quorum =
        QuorumVolumeTargetProof::from_runtime(&shape, &membership, boundary, candidates)?;
    let drive_paths = runtime
        .servers
        .iter()
        .flat_map(|server| &server.drives)
        .map(|drive| (drive.uuid.clone(), drive.path.clone()))
        .collect();
    Ok(ObservedVolumeQuorum {
        topology: ObservedErasureSet {
            source: "rustfs-admin-server-info",
            deployment_id: runtime.deployment_id,
            shape,
            health,
            membership,
            observed_at_ms,
            drive_paths,
        },
        volume_quorum,
    })
}

pub(super) async fn require_same_pod_volume_topology(
    config: &FaultTestConfig,
    endpoint: &str,
    access_key: &str,
    secret_key: &str,
    injection: &FaultInjection,
    resolved_pods: &[TargetResolvedPodProof],
) -> Result<(ObservedErasureSet, SamePodVolumeTargetProof)> {
    let identities = resolved_pods
        .iter()
        .map(|pod| PodIdentity {
            name: pod.name.clone(),
            uid: pod.uid.clone(),
        })
        .collect::<Vec<_>>();
    let topology = observe_single_erasure_set_topology(
        config,
        endpoint,
        access_key,
        secret_key,
        &identities,
        "same-Pod two-volume topology proof",
    )
    .await?;
    let pod = resolved_pods
        .iter()
        .max_by(|left, right| left.name.cmp(&right.name))
        .context("same-Pod volume proof has no Ready Pod")?;
    let member = topology
        .membership
        .members
        .iter()
        .find(|member| member.pod_name == pod.name)
        .context("selected Pod is absent from runtime membership")?;
    let paths = injection.same_pod_volume_paths()?;
    let mut bindings = Vec::new();
    for path in paths {
        let matching = member
            .shard_ids
            .iter()
            .filter(|uuid| {
                topology
                    .drive_paths
                    .get(*uuid)
                    .is_some_and(|runtime_path| runtime_path == path)
            })
            .collect::<Vec<_>>();
        let [uuid] = matching.as_slice() else {
            bail!("same-Pod mount {path:?} must match exactly one healthy runtime drive path")
        };
        bindings.push(bind_runtime_drive_to_mount(
            &topology.shape,
            pod,
            path,
            uuid,
        )?);
    }
    let proof = SamePodVolumeTargetProof {
        runtime_drive_paths: bindings
            .iter()
            .map(|binding| (binding.drive_uuid.clone(), binding.mount_path.clone()))
            .collect(),
        bindings: bindings
            .try_into()
            .map_err(|_| anyhow::anyhow!("same-Pod proof needs exactly two volumes"))?,
    };
    proof.validate(&topology.shape, &topology.membership)?;
    Ok((topology, proof))
}

pub(super) async fn observe_volume_quorum_health(
    cluster: &crate::framework::config::ClusterTestConfig,
    endpoint: &str,
    access_key: &str,
    secret_key: &str,
    target_proof: &TargetProof,
    selected_pods: &BTreeSet<String>,
) -> Result<QuorumHealthObservation> {
    let erasure_set = target_proof
        .faults
        .iter()
        .find_map(|fault| fault.erasure_set.as_ref())
        .context("volume quorum health guard has no proven erasure set")?;
    let expected_shape = erasure_set
        .shape
        .as_ref()
        .context("volume quorum health guard has no proven erasure geometry")?;
    let expected_membership = erasure_set
        .membership
        .as_ref()
        .context("volume quorum health guard has no proven membership")?;
    let target = erasure_set
        .volume_quorum
        .as_ref()
        .context("volume quorum health guard has no proven volume candidates")?;
    let deployment_id = erasure_set
        .deployment_id
        .as_deref()
        .context("volume quorum health guard has no deployment identity")?;
    let candidate_pods = target
        .candidates
        .iter()
        .map(|candidate| candidate.pod_name.as_str())
        .collect::<BTreeSet<_>>();
    let started_at_ms = now_ms();
    let (admin_endpoint, _admin_forward) =
        crate::fault::runner::access::management_access(cluster, endpoint).await?;
    let runtime = read_erasure_layout(&admin_endpoint, "us-east-1", access_key, secret_key)
        .await
        .context("reading bounded RustFS quorum health observation")?;
    let completed_at_ms = now_ms();
    let shape = ErasureSetShape::from_runtime_single_set(
        usize::try_from(expected_shape.server_count)?,
        u64::from(expected_shape.volumes_per_server),
        &runtime.total_sets,
        &runtime.drives_per_set,
        runtime.standard_parity,
    )
    .context("quorum health observation erasure geometry changed")?;
    let mut drives = Vec::new();
    for server in runtime.servers {
        let pod_name = runtime_server_pod_name(&server.endpoint, &candidate_pods)?;
        for drive in server.drives {
            drives.push(QuorumDriveHealth {
                pod_name: pod_name.clone(),
                server_endpoint: server.endpoint.clone(),
                drive_uuid: drive.uuid,
                state: drive.state,
                pool_index: drive.pool_index,
                set_index: drive.set_index,
            });
        }
    }
    let observation = QuorumHealthObservation {
        started_at_ms,
        completed_at_ms,
        deployment_id: runtime.deployment_id,
        shape,
        drives,
    };
    observation.validate(
        deployment_id,
        expected_shape,
        expected_membership,
        target,
        selected_pods,
    )?;
    Ok(observation)
}

fn bind_runtime_drives_to_volumes(
    shape: &ErasureSetShape,
    membership: &ErasureSetMembership,
    pods: &[TargetResolvedPodProof],
    volume_path: &str,
) -> Result<Vec<QuorumVolumeBinding>> {
    ensure!(
        shape.volumes_per_server == 1,
        "drive-to-volume binding is only sound with one volume per server"
    );
    let pods = pods
        .iter()
        .map(|pod| (pod.name.as_str(), pod))
        .collect::<BTreeMap<_, _>>();
    membership
        .members
        .iter()
        .map(|member| {
            let pod = pods.get(member.pod_name.as_str()).with_context(|| {
                format!("runtime drive member Pod {:?} has no resolved Kubernetes proof", member.pod_name)
            })?;
            let [drive_uuid] = member.shard_ids.as_slice() else {
                bail!(
                    "Pod {:?} must own exactly one runtime drive UUID for one-volume-per-server proof",
                    pod.name
                )
            };
            bind_runtime_drive_to_mount(shape, pod, volume_path, drive_uuid)
        })
        .collect()
}

fn bind_runtime_drive_to_mount(
    shape: &ErasureSetShape,
    pod: &TargetResolvedPodProof,
    volume_path: &str,
    drive_uuid: &str,
) -> Result<QuorumVolumeBinding> {
    ensure!(
        pod.ready && target_pod_has_fixed_volume(pod, volume_path),
        "Pod {:?} lacks its Ready container/PVC/PV/mount proof at {volume_path:?}",
        pod.name
    );
    let matching_mounts = pod
        .volume_mounts
        .iter()
        .filter(|mount| mount.container_name == "rustfs" && mount.mount_path == volume_path)
        .collect::<Vec<_>>();
    let [mount] = matching_mounts.as_slice() else {
        bail!(
            "Pod {:?} must expose exactly one RustFS mount at {volume_path:?}",
            pod.name
        )
    };
    let claim_name = mount
        .persistent_volume_claim
        .as_deref()
        .context("RustFS target mount is not PVC-backed")?;
    let matching_claims = pod
        .persistent_volume_claims
        .iter()
        .filter(|claim| claim.name == claim_name)
        .collect::<Vec<_>>();
    let [claim] = matching_claims.as_slice() else {
        bail!(
            "Pod {:?} target mount must resolve to exactly one PVC",
            pod.name
        )
    };
    let pv = claim
        .persistent_volume
        .as_ref()
        .context("RustFS target PVC has no bound PV proof")?;
    ensure!(
        claim.volume_name.as_deref() == Some(pv.name.as_str()),
        "Pod {:?} target PVC/PV names differ",
        pod.name
    );
    Ok(QuorumVolumeBinding {
        pod_name: pod.name.clone(),
        pod_uid: pod.uid.clone(),
        container_id: pod
            .rustfs_container_id
            .clone()
            .context("RustFS target Pod has no container ID")?,
        mount_path: mount.mount_path.clone(),
        persistent_volume_claim: claim.name.clone(),
        persistent_volume: pv.name.clone(),
        drive_uuid: drive_uuid.to_string(),
        pool_index: shape.pool_index,
        set_index: shape.set_index,
    })
}

fn runtime_single_set_membership(
    runtime: &crate::rustfs::RustfsErasureLayout,
    shape: &ErasureSetShape,
    pods: &[PodIdentity],
) -> Result<ErasureSetMembership> {
    let candidate_pods = pods
        .iter()
        .map(|pod| pod.name.as_str())
        .collect::<BTreeSet<_>>();
    ensure!(
        candidate_pods.len() == pods.len()
            && candidate_pods.iter().all(|name| !name.trim().is_empty()),
        "runtime topology proof requires unique non-empty candidate Pod names"
    );

    let members = runtime
        .servers
        .iter()
        .map(|server| {
            let pod_name = runtime_server_pod_name(&server.endpoint, &candidate_pods)?;
            let shard_ids = server
                .drives
                .iter()
                .map(|drive| {
                    ensure!(
                        drive.state == "ok",
                        "RustFS runtime drive {:?} for Pod {pod_name:?} is not healthy: {:?}",
                        drive.uuid, drive.state
                    );
                    ensure!(
                        drive.pool_index == i32::try_from(shape.pool_index)?
                            && drive.set_index == i32::try_from(shape.set_index)?,
                        "RustFS runtime drive {:?} for Pod {pod_name:?} is outside the proven pool/set",
                        drive.uuid
                    );
                    ensure!(
                        !drive.uuid.trim().is_empty(),
                        "RustFS runtime drive for Pod {pod_name:?} has an empty UUID"
                    );
                    Ok(drive.uuid.clone())
                })
                .collect::<Result<Vec<_>>>()?;
            Ok(ErasureSetMember {
                pod_name,
                server_endpoint: server.endpoint.clone(),
                shard_ids,
            })
        })
        .collect::<Result<Vec<_>>>()?;
    ErasureSetMembership::from_runtime(shape, members)
        .context("RustFS server/drive membership does not match the proven erasure-set shape")
}

pub(crate) fn runtime_server_pod_name(
    endpoint: &str,
    candidate_pods: &BTreeSet<&str>,
) -> Result<String> {
    let endpoint_with_scheme = if endpoint.contains("://") {
        endpoint.to_string()
    } else {
        format!("http://{endpoint}")
    };
    let url = reqwest::Url::parse(&endpoint_with_scheme)
        .with_context(|| format!("parse RustFS server endpoint {endpoint:?}"))?;
    let host = url
        .host_str()
        .with_context(|| format!("RustFS server endpoint {endpoint:?} has no host"))?;
    let matching_pods = candidate_pods
        .iter()
        .filter(|pod| host == **pod || host.starts_with(&format!("{}.", pod)))
        .copied()
        .collect::<Vec<_>>();
    ensure!(
        matching_pods.len() == 1,
        "RustFS server endpoint {endpoint:?} does not identify exactly one resolved Pod"
    );
    Ok(matching_pods[0].to_string())
}

fn tenant_single_pool_geometry(
    tenant: &serde_json::Value,
    expected_server_count: usize,
) -> Result<TenantPoolGeometry> {
    let pools = tenant
        .pointer("/spec/pools")
        .and_then(serde_json::Value::as_array)
        .context("tenant spec.pools must be an array")?;
    ensure!(
        pools.len() == 1,
        "quorum topology proof requires exactly one tenant pool, found {}",
        pools.len()
    );
    let pool = &pools[0];
    let server_count = pool
        .get("servers")
        .and_then(serde_json::Value::as_u64)
        .context("tenant spec.pools[0].servers must be a positive integer")?;
    let server_count = usize::try_from(server_count)?;
    ensure!(
        server_count == expected_server_count,
        "tenant pool server count {server_count} does not match configured expected RustFS pod count {expected_server_count}"
    );
    let volumes_per_server = pool
        .pointer("/persistence/volumesPerServer")
        .and_then(serde_json::Value::as_u64)
        .context("tenant spec.pools[0].persistence.volumesPerServer must be a positive integer")?;
    Ok(TenantPoolGeometry {
        server_count,
        volumes_per_server,
    })
}

pub(super) fn fixed_volume_target_count(plan: &FaultPlan) -> Option<u32> {
    let [fault] = plan.faults() else {
        return None;
    };
    if !matches!(
        fault.kind(),
        FaultKind::RustfsVolumeIoError
            | FaultKind::RustfsVolumeLatency
            | FaultKind::RustfsVolumeReadMistake
            | FaultKind::RustfsVolumeEnospc
            | FaultKind::RustfsVolumeErofs
    ) {
        return None;
    }
    match fault.selection() {
        FaultSelection::FixedTargets(count) => Some(count),
        FaultSelection::Percent(_) | FaultSelection::RuntimeQuorum(_) => None,
    }
}

pub(super) fn volume_fault_target_count(plan: &FaultPlan, candidate_volumes: usize) -> Result<u32> {
    let [fault] = plan.faults() else {
        bail!("volume availability proof requires exactly one planned fault")
    };
    ensure!(
        candidate_volumes > 0,
        "volume availability proof has no candidate targets"
    );
    fault.rustfs_volume_path()?;
    match fault.selection() {
        FaultSelection::FixedTargets(count) => Ok(count),
        // Legacy `Percent` selects one volume and controls the percentage of
        // I/O calls faulted on that volume; it is not a percentage of Pods.
        FaultSelection::Percent(_) => Ok(1),
        FaultSelection::RuntimeQuorum(_) => {
            bail!("volume availability proof cannot resolve a runtime quorum selector")
        }
    }
}

pub(super) fn volume_quorum_boundary(plan: &FaultPlan) -> Option<QuorumVolumeBoundary> {
    let [fault] = plan.faults() else {
        return None;
    };
    match fault.selection() {
        FaultSelection::RuntimeQuorum(boundary) => Some(boundary),
        FaultSelection::Percent(_) | FaultSelection::FixedTargets(_) => None,
    }
}

pub(super) fn requires_fixed_volume_runtime_proof(plan: &FaultPlan) -> bool {
    fixed_volume_target_count(plan).is_some() || volume_quorum_boundary(plan).is_some()
}

#[derive(Default)]
pub(super) struct FixedVolumeTargets {
    pub(super) pods: Vec<PodIdentity>,
    pub(super) records: BTreeSet<String>,
    pub(super) containers: BTreeMap<String, String>,
}

pub(super) fn require_active_fixed_volume_targets(
    config: &FaultTestConfig,
    run_id: &str,
    injection: &crate::fault::plan::FaultInjection,
    scenario: &str,
    pods_before: &[PodIdentity],
    target_proof: &TargetProof,
    snapshots: &[FaultStatusSnapshot],
) -> Result<FixedVolumeTargets> {
    if scenario == crate::fault::scenarios::IO_EIO_SAME_POD_TWO_VOLUMES_SCENARIO {
        let erasure = target_proof
            .faults
            .iter()
            .find_map(|fault| fault.erasure_set.as_ref())
            .context("same-Pod target proof lacks erasure evidence")?;
        let volumes = erasure
            .same_pod_volumes
            .as_ref()
            .context("same-Pod target proof lacks two volume bindings")?;
        volumes.validate(
            erasure
                .shape
                .as_ref()
                .context("same-Pod geometry missing")?,
            erasure
                .membership
                .as_ref()
                .context("same-Pod runtime membership missing")?,
        )?;
        target_proof.validate_volume_bindings(&volumes.bindings, true)?;
        let inventory = rustfs_target_inventory(&config.cluster, true, true)?;
        ensure!(
            unique_runtime_pod_identities("same-Pod active RustFS Pods", &inventory.identities)?
                == unique_runtime_pod_identities("same-Pod pre-fault RustFS Pods", pods_before)?,
            "RustFS Pod generation changed while both volume faults were active"
        );
        let mut current = target_proof.clone();
        current.resolved_pods = inventory.pod_proofs;
        validate_same_pod_runtime_generations(target_proof, &current, volumes)?;
        let resources = snapshots
            .iter()
            .map(|snapshot| {
                ensure!(
                    snapshot.resource_kind.as_deref() == Some("iochaos"),
                    "same-Pod snapshot is not IOChaos"
                );
                let resource = snapshot
                    .chaos_status
                    .as_ref()
                    .context("same-Pod snapshot lacks its resource")?;
                ensure!(
                    snapshot.resource_name.as_deref()
                        == resource
                            .pointer("/metadata/name")
                            .and_then(serde_json::Value::as_str),
                    "same-Pod snapshot resource name differs"
                );
                Ok(resource)
            })
            .collect::<Result<Vec<_>>>()?;
        let runtime = chaos_mesh::volume_fault_runtime_contract(injection, scenario)?;
        let records = chaos_mesh::validate_same_pod_volume_resources(
            &resources,
            volumes,
            &chaos_mesh::VolumeTargetEvidenceContract {
                chaos_namespace: &config.chaos_namespace,
                target_namespace: &config.cluster.test_namespace,
                tenant: &config.cluster.tenant_name,
                run_id,
                scenario,
                volume_path: injection.rustfs_volume_path()?,
                path: None,
                exact_pod_names: None,
                expected_targets: 1,
                candidate_pod_ids: &BTreeSet::new(),
                runtime: &runtime,
            },
        )?;
        return Ok(FixedVolumeTargets {
            pods: vec![PodIdentity {
                name: volumes.bindings[0].pod_name.clone(),
                uid: volumes.bindings[0].pod_uid.clone(),
            }],
            records: records.into_values().collect(),
            containers: BTreeMap::from([(
                volumes.bindings[0].pod_name.clone(),
                volumes.bindings[0].container_id.clone(),
            )]),
        });
    }
    let expected_targets = match injection.selection() {
        FaultSelection::FixedTargets(count) => count,
        FaultSelection::Percent(_) | FaultSelection::RuntimeQuorum(_) => {
            bail!("fixed volume runtime proof requires a resolved fixed-target volume fault")
        }
    };
    let volume_path = injection.rustfs_volume_path()?;
    ensure!(
        snapshots.len() == 1,
        "fixed volume plan requires exactly one runtime fault snapshot"
    );
    let inventory = rustfs_target_inventory(&config.cluster, false, false)
        .context("resolve RustFS container identities while fixed-target IOChaos is active")?;
    let pods_active = inventory.identities;
    let proof_identities = unique_pod_identity_pairs(
        "target-proof RustFS Pods",
        target_proof
            .resolved_pods
            .iter()
            .map(|pod| (pod.name.clone(), pod.uid.clone()))
            .collect(),
    )?;
    let active_identities = unique_runtime_pod_identities("active RustFS Pods", &pods_active)?;
    let before_identities = unique_runtime_pod_identities("pre-fault RustFS Pods", pods_before)?;
    ensure!(
        active_identities == before_identities && active_identities == proof_identities,
        "RustFS Pod identities changed between target proof and IOChaos activation"
    );
    let candidate_pod_ids = target_proof
        .resolved_pods
        .iter()
        .filter(|pod| pod.ready && target_pod_has_fixed_volume(pod, volume_path))
        .map(|pod| format!("{}/{}", config.cluster.test_namespace, pod.name))
        .collect::<BTreeSet<_>>();
    ensure!(
        candidate_pod_ids.len() == proof_identities.len(),
        "fixed volume target proof must cover every selector Pod"
    );
    let runtime_contract = chaos_mesh::volume_fault_runtime_contract(injection, scenario)?;
    let snapshot = &snapshots[0];
    ensure!(
        snapshot.resource_kind.as_deref() == Some("iochaos"),
        "fixed volume runtime snapshot is not an IOChaos resource"
    );
    let resource = snapshot
        .chaos_status
        .as_ref()
        .context("fixed volume runtime snapshot has no IOChaos object")?;
    ensure!(
        snapshot.resource_name.as_deref()
            == resource
                .pointer("/metadata/name")
                .and_then(serde_json::Value::as_str),
        "fixed volume runtime snapshot resource name is inconsistent"
    );
    let record_ids = chaos_mesh::validate_fixed_volume_snapshot(
        resource,
        &chaos_mesh::VolumeTargetEvidenceContract {
            chaos_namespace: &config.chaos_namespace,
            target_namespace: &config.cluster.test_namespace,
            tenant: &config.cluster.tenant_name,
            run_id,
            scenario,
            volume_path,
            path: None,
            exact_pod_names: None,
            expected_targets,
            candidate_pod_ids: &candidate_pod_ids,
            runtime: &runtime_contract,
        },
    )?;
    let selected_pods = selected_fixed_volume_pod_identities(
        &config.cluster.test_namespace,
        pods_active,
        &record_ids,
        expected_targets,
    )?;
    let selected_names = selected_pods.iter().map(|pod| pod.name.clone()).collect();
    let containers = fixed_volume_container_ids(&inventory.pod_proofs, &selected_names)?;
    let expected_containers =
        fixed_volume_container_ids(&target_proof.resolved_pods, &selected_names)?;
    // IOChaos is attached to a container's mount namespace; a restart preserves
    // the Pod UID while replacing that namespace and invalidating its proof.
    ensure!(
        containers == expected_containers,
        "fixed volume RustFS container identities changed after target proof"
    );
    if let Some(volume_quorum) = target_proof
        .faults
        .iter()
        .find_map(|fault| fault.erasure_set.as_ref())
        .and_then(|proof| proof.volume_quorum.as_ref())
    {
        ensure!(
            volume_quorum.target_count == expected_targets,
            "resolved IOChaos target count does not match the proven runtime quorum boundary"
        );
        let selected_names = selected_pods
            .iter()
            .map(|pod| pod.name.as_str())
            .collect::<BTreeSet<_>>();
        let selected_drives = volume_quorum
            .candidates
            .iter()
            .filter(|binding| selected_names.contains(binding.pod_name.as_str()))
            .map(|binding| binding.drive_uuid.as_str())
            .collect::<BTreeSet<_>>();
        let non_target_drives = volume_quorum
            .candidates
            .iter()
            .filter(|binding| !selected_names.contains(binding.pod_name.as_str()))
            .map(|binding| binding.drive_uuid.as_str())
            .collect::<BTreeSet<_>>();
        ensure!(
            selected_drives.len() == usize::try_from(expected_targets)?
                && selected_drives.is_disjoint(&non_target_drives)
                && selected_drives.len() + non_target_drives.len()
                    == volume_quorum.candidates.len(),
            "actual IOChaos selection does not partition every proven same-set drive into exact target and non-target sets"
        );
    }
    Ok(FixedVolumeTargets {
        pods: selected_pods,
        records: record_ids,
        containers,
    })
}

fn validate_same_pod_runtime_generations(
    original: &TargetProof,
    current: &TargetProof,
    volumes: &SamePodVolumeTargetProof,
) -> Result<()> {
    original.validate_volume_bindings(&volumes.bindings, true)?;
    current.validate_volume_bindings(&volumes.bindings, false)?;
    for binding in &volumes.bindings {
        let baseline = original
            .resolved_pods
            .iter()
            .find(|pod| pod.name == binding.pod_name)
            .context("same-Pod target generation missing")?;
        let observed = current
            .resolved_pods
            .iter()
            .find(|pod| pod.name == binding.pod_name)
            .context("same-Pod current generation missing")?;
        let original_claim = baseline
            .persistent_volume_claims
            .iter()
            .find(|claim| claim.name == binding.persistent_volume_claim)
            .context("same-Pod original PVC missing")?;
        let current_claim = observed
            .persistent_volume_claims
            .iter()
            .find(|claim| claim.name == binding.persistent_volume_claim)
            .context("same-Pod current PVC missing")?;
        ensure!(
            baseline.node == observed.node
                && original_claim.uid == current_claim.uid
                && original_claim.persistent_volume.as_ref().map(|pv| &pv.uid)
                    == current_claim.persistent_volume.as_ref().map(|pv| &pv.uid),
            "same-Pod PVC/PV or node generation changed during the workload"
        );
    }
    Ok(())
}

fn unique_runtime_pod_identities(
    label: &str,
    pods: &[PodIdentity],
) -> Result<BTreeSet<(String, String)>> {
    unique_pod_identity_pairs(
        label,
        pods.iter()
            .map(|pod| (pod.name.clone(), pod.uid.clone()))
            .collect(),
    )
}

fn unique_pod_identity_pairs(
    label: &str,
    identity_pairs: Vec<(String, String)>,
) -> Result<BTreeSet<(String, String)>> {
    ensure!(!identity_pairs.is_empty(), "{label} must not be empty");
    let identities = identity_pairs.iter().cloned().collect::<BTreeSet<_>>();
    let names = identity_pairs
        .iter()
        .map(|(name, _)| name.as_str())
        .collect::<BTreeSet<_>>();
    let uids = identity_pairs
        .iter()
        .map(|(_, uid)| uid.as_str())
        .collect::<BTreeSet<_>>();
    ensure!(
        identity_pairs
            .iter()
            .all(|(name, uid)| !name.trim().is_empty() && !uid.trim().is_empty())
            && identities.len() == identity_pairs.len()
            && names.len() == identity_pairs.len()
            && uids.len() == identity_pairs.len(),
        "{label} must contain unique non-empty Pod names and UIDs"
    );
    Ok(identities)
}

fn selected_fixed_volume_pod_identities(
    namespace: &str,
    pods: Vec<PodIdentity>,
    record_ids: &BTreeSet<String>,
    expected_targets: u32,
) -> Result<Vec<PodIdentity>> {
    let selected_pod_ids = record_ids
        .iter()
        .map(|record_id| chaos_mesh::iochaos_record_pod_id(record_id))
        .collect::<Result<BTreeSet<_>>>()?;
    let selected_pods = pods
        .into_iter()
        .filter(|pod| selected_pod_ids.contains(&format!("{namespace}/{}", pod.name)))
        .collect::<Vec<_>>();
    ensure!(
        selected_pods.len() == usize::try_from(expected_targets)?,
        "IOChaos controller targets do not resolve to exactly {expected_targets} live Pod identities"
    );
    unique_runtime_pod_identities("selected fixed volume Pods", &selected_pods)?;
    Ok(selected_pods)
}

pub(super) fn write_quorum_partition_target_count(plan: &FaultPlan) -> Result<u32> {
    let [fault] = plan.faults() else {
        bail!("write-quorum-loss topology proof requires exactly one planned fault")
    };
    match fault.selection() {
        FaultSelection::FixedTargets(count) => Ok(count),
        FaultSelection::Percent(_) => {
            bail!("write-quorum-loss topology proof requires a fixed target count")
        }
        FaultSelection::RuntimeQuorum(_) => {
            bail!("write-quorum-loss topology proof does not accept volume quorum selection")
        }
    }
}

pub(super) fn require_active_write_quorum_partition(
    config: &FaultTestConfig,
    run_id: &str,
    plan: &FaultPlan,
    pods_before: &[PodIdentity],
    target_proof: &TargetProof,
    snapshots: &[FaultStatusSnapshot],
) -> Result<(Vec<PodIdentity>, BTreeSet<String>)> {
    ensure!(
        snapshots.len() == 1,
        "write-quorum-loss plan requires exactly one runtime fault snapshot"
    );
    let pods_active = rustfs_pod_identities(&config.cluster)
        .context("resolve RustFS Pod identities while NetworkChaos is active")?;
    let identity_set = |pods: &[PodIdentity]| {
        pods.iter()
            .map(|pod| (pod.name.clone(), pod.uid.clone()))
            .collect::<BTreeSet<_>>()
    };
    ensure!(
        identity_set(&pods_active) == identity_set(pods_before),
        "RustFS Pod identities changed between target proof and NetworkChaos activation"
    );
    let candidate_pod_ids = pods_active
        .iter()
        .map(|pod| format!("{}/{}", config.cluster.test_namespace, pod.name))
        .collect::<BTreeSet<_>>();
    let snapshot = &snapshots[0];
    ensure!(
        snapshot.resource_kind.as_deref() == Some("networkchaos"),
        "write-quorum-loss runtime snapshot is not a NetworkChaos resource"
    );
    let resource = snapshot
        .chaos_status
        .as_ref()
        .context("write-quorum-loss runtime snapshot has no NetworkChaos object")?;
    ensure!(
        snapshot.resource_name.as_deref()
            == resource
                .pointer("/metadata/name")
                .and_then(serde_json::Value::as_str),
        "write-quorum-loss runtime snapshot resource name is inconsistent"
    );
    let targets = chaos_mesh::validate_network_partition_snapshot(
        resource,
        &chaos_mesh::NetworkPartitionEvidenceContract {
            chaos_namespace: &config.chaos_namespace,
            target_namespace: &config.cluster.test_namespace,
            tenant: &config.cluster.tenant_name,
            run_id,
            scenario: &plan.scenario,
            expected_source_targets: write_quorum_partition_target_count(plan)?,
            candidate_pod_ids: &candidate_pod_ids,
        },
    )?;
    let erasure_set = target_proof
        .faults
        .iter()
        .find_map(|fault| fault.erasure_set.as_ref())
        .context("target proof has no runtime erasure-set evidence")?;
    let shape = erasure_set
        .shape
        .as_ref()
        .context("target proof runtime erasure-set evidence has no shape")?;
    let membership = erasure_set
        .membership
        .as_ref()
        .context("target proof runtime erasure-set evidence has no server/drive membership")?;
    let namespace_prefix = format!("{}/", config.cluster.test_namespace);
    let selected_pods = targets
        .iter()
        .map(|target| {
            target.strip_prefix(&namespace_prefix).with_context(|| {
                format!("NetworkChaos selected target {target:?} is outside the test namespace")
            })
        })
        .collect::<Result<Vec<_>>>()?;
    membership
        .require_selected_boundary(shape, selected_pods)
        .context("actual NetworkChaos source targets do not cross the write-quorum boundary")?;
    Ok((pods_active, targets))
}

/// Prove the live PodChaos failed exactly the planned number of RustFS Pods
/// and that removing their drives leaves read quorum but breaks write quorum.
/// Returns the Pod identities observed while the fault is active together with
/// the namespaced ids of the selected targets.
pub(super) fn require_active_pod_failure_quorum_edge(
    config: &FaultTestConfig,
    run_id: &str,
    plan: &FaultPlan,
    pods_before: &[PodIdentity],
    target_proof: &TargetProof,
    snapshots: &[FaultStatusSnapshot],
) -> Result<(Vec<PodIdentity>, BTreeSet<String>)> {
    ensure!(
        snapshots.len() == 1,
        "pod-failure quorum-edge plan requires exactly one runtime fault snapshot"
    );
    let fault = plan.fault();
    let expected_targets = match fault.selection() {
        FaultSelection::FixedTargets(count) => count,
        FaultSelection::Percent(_) | FaultSelection::RuntimeQuorum(_) => {
            bail!("pod-failure quorum-edge proof requires a fixed target count")
        }
    };
    let pods_active = rustfs_pod_identities(&config.cluster)
        .context("resolve RustFS Pod identities while PodChaos is active")?;
    let identity_set = |pods: &[PodIdentity]| {
        pods.iter()
            .map(|pod| (pod.name.clone(), pod.uid.clone()))
            .collect::<BTreeSet<_>>()
    };
    ensure!(
        identity_set(&pods_active) == identity_set(pods_before),
        "RustFS Pod identities changed between target proof and PodChaos activation"
    );
    let candidate_pod_ids = pods_active
        .iter()
        .map(|pod| format!("{}/{}", config.cluster.test_namespace, pod.name))
        .collect::<BTreeSet<_>>();
    let snapshot = &snapshots[0];
    ensure!(
        snapshot.resource_kind.as_deref() == Some("podchaos"),
        "pod-failure quorum-edge runtime snapshot is not a PodChaos resource"
    );
    let resource = snapshot
        .chaos_status
        .as_ref()
        .context("pod-failure quorum-edge runtime snapshot has no PodChaos object")?;
    ensure!(
        snapshot.resource_name.as_deref()
            == resource
                .pointer("/metadata/name")
                .and_then(serde_json::Value::as_str),
        "pod-failure quorum-edge runtime snapshot resource name is inconsistent"
    );
    let targets = chaos_mesh::validate_pod_failure_snapshot(
        resource,
        &chaos_mesh::PodFailureEvidenceContract {
            chaos_namespace: &config.chaos_namespace,
            target_namespace: &config.cluster.test_namespace,
            tenant: &config.cluster.tenant_name,
            run_id,
            scenario: &plan.scenario,
            expected_targets,
            duration_seconds: fault.duration().as_secs(),
            candidate_pod_ids: &candidate_pod_ids,
        },
    )?;
    let erasure_set = target_proof
        .faults
        .iter()
        .find_map(|fault| fault.erasure_set.as_ref())
        .context("target proof has no runtime erasure-set evidence")?;
    let shape = erasure_set
        .shape
        .as_ref()
        .context("target proof runtime erasure-set evidence has no shape")?;
    let membership = erasure_set
        .membership
        .as_ref()
        .context("target proof runtime erasure-set evidence has no server/drive membership")?;
    let namespace_prefix = format!("{}/", config.cluster.test_namespace);
    let selected_pods = targets
        .iter()
        .map(|target| {
            target.strip_prefix(&namespace_prefix).with_context(|| {
                format!("PodChaos selected target {target:?} is outside the test namespace")
            })
        })
        .collect::<Result<Vec<_>>>()?;
    membership
        .require_selected_boundary(shape, selected_pods)
        .context("actual PodChaos targets do not cross the write-quorum boundary")?;
    Ok((pods_active, targets))
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::{
        fault::{
            preflight::{
                TargetPersistentVolumeClaimProof, TargetPersistentVolumeProof,
                TargetResolvedPodProof, TargetVolumeMountProof,
            },
            quorum::{ErasureSetMember, ErasureSetMembership, ErasureSetShape},
            reporting::PodIdentity,
            scenarios::{FaultScenario, IO_EIO_SCENARIO, scenario_spec},
        },
        rustfs::{RustfsDriveLayout, RustfsErasureLayout, RustfsServerLayout},
    };

    fn volume_pod(index: usize) -> TargetResolvedPodProof {
        TargetResolvedPodProof::new(format!("rustfs-{index}"), format!("uid-{index}"))
            .with_ready(true)
            .with_node(format!("node-{index}"))
            .with_node_labels(BTreeMap::from([(
                "kubernetes.io/hostname".to_string(),
                format!("node-{index}"),
            )]))
            .with_rustfs_container_id(format!("containerd://container-{index}"))
            .with_persistent_volume_claims(vec![TargetPersistentVolumeClaimProof {
                name: format!("data-rustfs-{index}"),
                uid: format!("pvc-uid-{index}"),
                volume_name: Some(format!("pv-{index}")),
                storage_class: Some("fast-csi".to_string()),
                persistent_volume: Some(TargetPersistentVolumeProof {
                    name: format!("pv-{index}"),
                    uid: format!("pv-uid-{index}"),
                    source: Some("csi".to_string()),
                    required_node_affinity: None,
                    node: None,
                    device_or_path: Some(format!("csi://volume-{index}")),
                }),
            }])
            .with_volume_mounts(vec![TargetVolumeMountProof {
                container_name: "rustfs".to_string(),
                mount_path: "/data/rustfs0".to_string(),
                volume_name: "data".to_string(),
                persistent_volume_claim: Some(format!("data-rustfs-{index}")),
            }])
    }

    #[test]
    fn same_pod_active_identity_allows_readiness_change_and_rejects_replacement() {
        let mut config = FaultTestConfig::for_test("real-cluster", "fast-csi");
        config.scenario = crate::fault::scenarios::IO_EIO_SAME_POD_TWO_VOLUMES_SCENARIO.to_string();
        let scenario = FaultScenario::from_config(&config).expect("same-Pod scenario");
        let catalog = scenario_spec(&scenario.name).expect("catalog");
        let plan = FaultPlan::from_scenario(&scenario, catalog).expect("same-Pod plan");
        let (_, _, volumes) = crate::fault::quorum::same_pod_volume_proof_fixture();
        let mut selected = volume_pod(3);
        selected.uid = "pod-uid-3".to_string();
        selected.volume_mounts = volumes
            .bindings
            .iter()
            .map(|binding| TargetVolumeMountProof {
                container_name: "rustfs".to_string(),
                mount_path: binding.mount_path.clone(),
                volume_name: binding.persistent_volume_claim.clone(),
                persistent_volume_claim: Some(binding.persistent_volume_claim.clone()),
            })
            .collect();
        selected.persistent_volume_claims = volumes
            .bindings
            .iter()
            .enumerate()
            .map(|(index, binding)| TargetPersistentVolumeClaimProof {
                name: binding.persistent_volume_claim.clone(),
                uid: format!("pvc-uid-3-{index}"),
                volume_name: Some(binding.persistent_volume.clone()),
                storage_class: Some("fast-csi".to_string()),
                persistent_volume: Some(TargetPersistentVolumeProof {
                    name: binding.persistent_volume.clone(),
                    uid: format!("pv-uid-3-{index}"),
                    source: Some("csi".to_string()),
                    required_node_affinity: None,
                    node: None,
                    device_or_path: Some(format!("csi://3-{index}")),
                }),
            })
            .collect();
        let original = crate::fault::preflight::TargetProof::from_plan(
            &config, &scenario, catalog, &plan, "run-1",
        )
        .with_resolved_pod_proofs([selected]);
        let mut current = original.clone();
        current.resolved_pods[0].ready = false;
        super::validate_same_pod_runtime_generations(&original, &current, &volumes)
            .expect("unchanged running container during EIO");
        assert!(
            current
                .validate_volume_bindings(&volumes.bindings, true)
                .is_err(),
            "baseline still requires Ready"
        );
        for field in [
            "pod",
            "container",
            "not_running",
            "pvc",
            "pv",
            "mount",
            "node",
        ] {
            let mut changed = current.clone();
            let pod = &mut changed.resolved_pods[0];
            match field {
                "pod" => pod.uid = "replacement-pod".to_string(),
                "container" => {
                    pod.rustfs_container_id = Some("containerd://replacement".to_string())
                }
                "not_running" => pod.rustfs_container_id = None,
                "pvc" => pod.persistent_volume_claims[1].uid = "replacement-pvc".to_string(),
                "pv" => {
                    pod.persistent_volume_claims[1]
                        .persistent_volume
                        .as_mut()
                        .expect("PV")
                        .uid = "replacement-pv".to_string()
                }
                "mount" => pod.volume_mounts[1].mount_path = "/data/unproved".to_string(),
                "node" => pod.node = Some("replacement-node".to_string()),
                _ => unreachable!(),
            }
            assert!(
                super::validate_same_pod_runtime_generations(&original, &changed, &volumes)
                    .is_err(),
                "changed {field}"
            );
        }
    }

    #[test]
    fn legacy_io_percent_is_one_volume_with_partial_io_sampling() {
        let mut config = FaultTestConfig::for_test("real-cluster", "fast-csi");
        config.scenario = IO_EIO_SCENARIO.to_string();
        config.percent = 100;
        let scenario = FaultScenario::from_config(&config).expect("scenario");
        let spec = scenario_spec(IO_EIO_SCENARIO).expect("scenario spec");
        let plan = FaultPlan::from_scenario(&scenario, spec).expect("plan");

        assert_eq!(
            volume_fault_target_count(&plan, 4).expect("target count"),
            1
        );
    }

    #[test]
    fn runtime_drive_binding_requires_exactly_one_proven_volume_per_server() {
        let shape = ErasureSetShape::from_runtime_single_set(4, 1, &[1], &[4], 2).expect("shape");
        let membership = ErasureSetMembership::from_runtime(
            &shape,
            (0..4)
                .map(|index| ErasureSetMember {
                    pod_name: format!("rustfs-{index}"),
                    server_endpoint: format!("http://rustfs-{index}:9000"),
                    shard_ids: vec![format!("drive-{index}")],
                })
                .collect(),
        )
        .expect("membership");
        let pods = (0..4).map(volume_pod).collect::<Vec<_>>();

        let bindings = bind_runtime_drives_to_volumes(&shape, &membership, &pods, "/data/rustfs0")
            .expect("drive bindings");
        assert_eq!(bindings.len(), 4);
        assert_eq!(bindings[2].drive_uuid, "drive-2");
        assert_eq!(bindings[2].persistent_volume, "pv-2");

        let mut ambiguous = pods;
        let duplicate_mount = ambiguous[0].volume_mounts[0].clone();
        ambiguous[0].volume_mounts.push(duplicate_mount);
        assert!(
            bind_runtime_drives_to_volumes(&shape, &membership, &ambiguous, "/data/rustfs0")
                .is_err()
        );
    }

    #[test]
    fn fixed_volume_controller_targets_resolve_to_exact_pod_identities() {
        let pods = (0..3)
            .map(|index| PodIdentity {
                name: format!("rustfs-{index}"),
                uid: format!("uid-{index}"),
            })
            .collect::<Vec<_>>();
        let records = [
            "faults/rustfs-0/rustfs".to_string(),
            "faults/rustfs-2/rustfs".to_string(),
        ]
        .into_iter()
        .collect();

        assert_eq!(
            selected_fixed_volume_pod_identities("faults", pods.clone(), &records, 2)
                .expect("selected identities"),
            [pods[0].clone(), pods[2].clone()]
        );
        let missing = ["faults/rustfs-9/rustfs".to_string()].into_iter().collect();
        assert!(selected_fixed_volume_pod_identities("faults", pods, &missing, 1).is_err());

        assert!(
            unique_pod_identity_pairs(
                "target-proof RustFS Pods",
                vec![
                    ("rustfs-0".to_string(), "uid-0".to_string()),
                    ("rustfs-0".to_string(), "uid-replacement".to_string()),
                ],
            )
            .is_err()
        );
        assert!(
            unique_pod_identity_pairs(
                "target-proof RustFS Pods",
                vec![("rustfs-0".to_string(), String::new())],
            )
            .is_err()
        );
    }
    #[test]
    fn tenant_geometry_requires_one_pool_and_matches_configured_server_count() {
        let tenant = |servers, volumes_per_server| {
            serde_json::json!({
                "spec": {
                    "pools": [{
                        "servers": servers,
                        "persistence": { "volumesPerServer": volumes_per_server }
                    }]
                }
            })
        };

        assert_eq!(
            tenant_single_pool_geometry(&tenant(4, 1), 4).expect("tenant geometry"),
            super::TenantPoolGeometry {
                server_count: 4,
                volumes_per_server: 1,
            }
        );
        assert_eq!(
            tenant_single_pool_geometry(&tenant(4, 2), 4).expect("tenant geometry"),
            super::TenantPoolGeometry {
                server_count: 4,
                volumes_per_server: 2,
            }
        );

        // Config/live disagreement cannot be treated as proof.
        assert!(tenant_single_pool_geometry(&tenant(4, 1), 5).is_err());
        // Multi-pool and incomplete Tenant resources fail closed.
        let multi_pool = serde_json::json!({
            "spec": {
                "pools": [
                    {"servers": 4, "persistence": {"volumesPerServer": 1}},
                    {"servers": 4, "persistence": {"volumesPerServer": 1}}
                ]
            }
        });
        assert!(tenant_single_pool_geometry(&multi_pool, 4).is_err());
        assert!(tenant_single_pool_geometry(&serde_json::json!({"spec": {}}), 4).is_err());
    }
    #[test]
    fn runtime_membership_resolves_server_endpoints_to_pods_and_drives() {
        let shape = ErasureSetShape::from_runtime_single_set(4, 2, &[1], &[8], 4).expect("shape");
        let pods = (0..4)
            .map(|index| PodIdentity {
                name: format!("rustfs-{index}"),
                uid: format!("uid-{index}"),
            })
            .collect::<Vec<_>>();
        let servers = (0..4)
            .map(|index| RustfsServerLayout {
                endpoint: format!("http://rustfs-{index}.rustfs.test.svc:9000"),
                drives: (0..2)
                    .map(|drive| RustfsDriveLayout {
                        slot_digest: None,
                        path: format!("/data/rustfs{drive}"),
                        uuid: format!("drive-{index}-{drive}"),
                        state: "ok".to_string(),
                        pool_index: 0,
                        set_index: 0,
                    })
                    .collect(),
            })
            .collect::<Vec<_>>();
        let runtime = RustfsErasureLayout {
            deployment_id: "deployment-1".to_string(),
            standard_parity: 4,
            total_sets: vec![1],
            drives_per_set: vec![8],
            online_drives: 8,
            offline_drives: 0,
            unknown_drives: 0,
            servers,
        };

        let membership =
            runtime_single_set_membership(&runtime, &shape, &pods).expect("membership");
        assert_eq!(membership.members.len(), 4);
        assert!(
            membership
                .require_selected_boundary(&shape, ["rustfs-0", "rustfs-1"])
                .is_ok()
        );
        for state in ["offline", "unformatted", "unknown", ""] {
            let mut unhealthy = runtime.clone();
            unhealthy.servers[0].drives[0].state = state.to_string();
            assert!(
                runtime_single_set_membership(&unhealthy, &shape, &pods).is_err(),
                "aggregate online count must not override individual drive state {state:?}"
            );
        }

        let candidates = pods.iter().map(|pod| pod.name.as_str()).collect();
        assert_eq!(
            runtime_server_pod_name("rustfs-0.rustfs.test.svc:9000", &candidates)
                .expect("pod name"),
            "rustfs-0"
        );
    }
    #[test]
    fn runtime_server_pod_name_requires_one_match_for_authority_and_url() {
        let candidates = ["rustfs-0", "rustfs-1"].into_iter().collect();
        for endpoint in [
            "rustfs-0.rustfs.test.svc:9000",
            "http://rustfs-0.rustfs.test.svc:9000",
            "https://rustfs-0.rustfs.test.svc:9000",
        ] {
            assert_eq!(
                runtime_server_pod_name(endpoint, &candidates).unwrap(),
                "rustfs-0"
            );
        }
        assert!(runtime_server_pod_name("unknown.test.svc:9000", &candidates).is_err());
        let ambiguous = ["rustfs-0", "rustfs-0.rustfs"].into_iter().collect();
        assert!(runtime_server_pod_name("rustfs-0.rustfs.test.svc:9000", &ambiguous).is_err());
    }
}
