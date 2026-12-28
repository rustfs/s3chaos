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

//! Direct Aliyun Spot SSH fault backend (`ssh_spot`) for S3 Express chaos tests.
//!
//! Operates alongside Kubernetes / Chaos Mesh without conflating results.
//! Before mutating any node, the backend verifies:
//! 1. Node ownership tags (`Project=rustfs-rsi`, `Owner=rustfs-rsi-harness`, run tags)
//! 2. Ephemeral data-device whitelist (unconditionally blocking root/OS disks)
//! 3. Exact RustFS binary SHA-256 digest
//! 4. Bounded remote fault lease with detached auto-rollback watchdog so
//!    controller disconnect cannot leave a node partitioned or degraded
//! 5. Unconditional cleanup receipt with zero-residual verification.

use anyhow::{Context, Result, bail, ensure};
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
    process::Stdio,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use crate::fault::{
    express_inspector::validate_relative_shard_path, fault_lifecycle::FaultLifecyclePort,
    reporting::FaultStatusSnapshot,
};

pub const SSH_SPOT_BACKEND_NAME: &str = "ssh_spot";
pub const SSH_SPOT_REQUIRED_PROJECT_TAG: &str = "rustfs-rsi";
pub const SSH_SPOT_REQUIRED_OWNER_TAG: &str = "rustfs-rsi-harness";
pub const SSH_SPOT_CLEANUP_RECEIPT_SCHEMA: u8 = 1;
pub const MIN_SPOT_LEASE_SECONDS: u64 = 15;
pub const MAX_SPOT_LEASE_SECONDS: u64 = 5_400;
pub const DEFAULT_SPOT_LEASE_SECONDS: u64 = 180;
pub const DEFAULT_SPOT_SSH_PORT: u16 = 22;

const ROOT_OS_DEVICE_PREFIXES: &[&str] = &[
    "/dev/vda",
    "/dev/sda",
    "/dev/xvda",
    "/dev/hda",
    "/dev/nvme0n1",
    "/dev/root",
];

const FORBIDDEN_SYSTEM_MOUNTS: &[&str] = &[
    "/", "/boot", "/etc", "/usr", "/var", "/lib", "/lib64", "/proc", "/sys", "/dev", "/run",
    "/home", "/root", "/bin", "/sbin", "/opt",
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SshSpotEphemeralDevice {
    pub device_path: String,
    pub mount_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub drive_uuid: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SshSpotNodeSpec {
    pub node_id: String,
    pub host: String,
    #[serde(default = "default_ssh_port")]
    pub ssh_port: u16,
    pub ssh_user: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssh_identity_file: Option<String>,
    pub availability_zone: String,
    pub pool_id: String,
    pub rustfs_service: String,
    pub rustfs_binary_path: String,
    pub expected_binary_sha256: String,
    pub tags: BTreeMap<String, String>,
    pub root_block_device: String,
    pub allowed_ephemeral_devices: Vec<SshSpotEphemeralDevice>,
}

fn default_ssh_port() -> u16 {
    DEFAULT_SPOT_SSH_PORT
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SshSpotClusterConfig {
    pub run_id: String,
    #[serde(default = "default_lease_seconds")]
    pub lease_seconds: u64,
    #[serde(default = "default_required_tags")]
    pub required_tags: BTreeMap<String, String>,
    pub nodes: Vec<SshSpotNodeSpec>,
}

fn default_lease_seconds() -> u64 {
    DEFAULT_SPOT_LEASE_SECONDS
}

fn default_required_tags() -> BTreeMap<String, String> {
    BTreeMap::from([
        (
            "Project".to_string(),
            SSH_SPOT_REQUIRED_PROJECT_TAG.to_string(),
        ),
        ("Owner".to_string(), SSH_SPOT_REQUIRED_OWNER_TAG.to_string()),
    ])
}

impl SshSpotClusterConfig {
    pub fn from_json_path(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        let raw = std::fs::read_to_string(path)
            .with_context(|| format!("read ssh_spot cluster config {}", path.display()))?;
        let config: Self = serde_json::from_str(&raw)
            .with_context(|| format!("parse ssh_spot cluster config {}", path.display()))?;
        config.validate()?;
        Ok(config)
    }

    pub fn validate(&self) -> Result<()> {
        validate_identifier(&self.run_id, "runId")?;
        ensure!(
            (MIN_SPOT_LEASE_SECONDS..=MAX_SPOT_LEASE_SECONDS).contains(&self.lease_seconds),
            "ssh_spot leaseSeconds must be in {MIN_SPOT_LEASE_SECONDS}..={MAX_SPOT_LEASE_SECONDS}, got {}",
            self.lease_seconds
        );
        ensure!(
            self.required_tags.get("Project").map(String::as_str)
                == Some(SSH_SPOT_REQUIRED_PROJECT_TAG)
                && self.required_tags.get("Owner").map(String::as_str)
                    == Some(SSH_SPOT_REQUIRED_OWNER_TAG),
            "ssh_spot requiredTags must enforce Project={SSH_SPOT_REQUIRED_PROJECT_TAG} and Owner={SSH_SPOT_REQUIRED_OWNER_TAG}"
        );
        ensure!(
            !self.nodes.is_empty(),
            "ssh_spot cluster config must declare at least one Spot node"
        );
        let mut seen_ids = BTreeSet::new();
        for node in &self.nodes {
            ensure!(
                seen_ids.insert(node.node_id.as_str()),
                "duplicate ssh_spot nodeId {:?}",
                node.node_id
            );
            node.validate(&self.required_tags)?;
        }
        Ok(())
    }

    pub fn node(&self, node_id: &str) -> Result<&SshSpotNodeSpec> {
        self.nodes
            .iter()
            .find(|node| node.node_id == node_id)
            .with_context(|| format!("unknown ssh_spot target node {node_id:?}"))
    }
}

impl SshSpotNodeSpec {
    pub fn validate(&self, required_tags: &BTreeMap<String, String>) -> Result<()> {
        validate_identifier(&self.node_id, "nodeId")?;
        validate_host_token(&self.host)?;
        ensure!(self.ssh_port > 0, "ssh_port must be positive");
        validate_identifier(&self.ssh_user, "sshUser")?;
        if let Some(identity) = &self.ssh_identity_file {
            validate_safe_abs_path(identity, "sshIdentityFile")?;
        }
        validate_identifier(&self.availability_zone, "availabilityZone")?;
        validate_identifier(&self.pool_id, "poolId")?;
        validate_service_name(&self.rustfs_service)?;
        validate_safe_abs_path(&self.rustfs_binary_path, "rustfsBinaryPath")?;
        validate_sha256_hex(&self.expected_binary_sha256, "expectedBinarySha256")?;
        validate_safe_abs_path(&self.root_block_device, "rootBlockDevice")?;
        verify_ownership_tags(&self.node_id, &self.tags, required_tags)?;
        for dev in &self.allowed_ephemeral_devices {
            validate_spot_ephemeral_device(
                &dev.device_path,
                &dev.mount_path,
                &self.root_block_device,
                std::slice::from_ref(dev),
            )?;
        }
        Ok(())
    }
}

/// Verifies node ownership tags fail-closed before any SSH command executes.
pub fn verify_ownership_tags(
    node_id: &str,
    observed_tags: &BTreeMap<String, String>,
    required_tags: &BTreeMap<String, String>,
) -> Result<()> {
    for (key, expected) in required_tags {
        let actual = observed_tags.get(key).with_context(|| {
            format!(
                "ssh_spot ownership guard refused node {node_id:?}: missing required tag {key:?}"
            )
        })?;
        ensure!(
            actual == expected,
            "ssh_spot ownership guard refused node {node_id:?}: tag {key:?} expected {expected:?}, got {actual:?}"
        );
    }
    Ok(())
}

/// Strips partition suffixes to obtain the underlying parent block device path
/// (e.g., `/dev/vdb1` -> `/dev/vdb`, `/dev/nvme1n1p2` -> `/dev/nvme1n1`).
pub fn parent_block_device(device_path: &str) -> &str {
    if let Some((prefix, suffix)) = device_path.rsplit_once('p')
        && !suffix.is_empty()
        && suffix.bytes().all(|b| b.is_ascii_digit())
        && prefix.as_bytes().last().is_some_and(u8::is_ascii_digit)
    {
        return prefix;
    }
    let trimmed = device_path.trim_end_matches(|c: char| c.is_ascii_digit());
    if trimmed.len() > "/dev/".len() && trimmed.len() < device_path.len() {
        trimmed
    } else {
        device_path
    }
}

/// Strictly validates that a target block device and mount path are whitelisted
/// ephemeral test disks and NEVER a root OS disk or system mount point.
pub fn validate_spot_ephemeral_device(
    device_path: &str,
    mount_path: &str,
    root_block_device: &str,
    whitelist: &[SshSpotEphemeralDevice],
) -> Result<()> {
    validate_safe_abs_path(device_path, "devicePath")?;
    validate_safe_abs_path(mount_path, "mountPath")?;
    ensure!(
        device_path.starts_with("/dev/"),
        "ssh_spot device guard refused non-device path {device_path:?}"
    );
    let dev_parent = parent_block_device(device_path);
    let root_parent = parent_block_device(root_block_device);
    ensure!(
        device_path != root_block_device
            && dev_parent != root_parent
            && !device_path.starts_with(&format!("{root_block_device}p"))
            && !root_block_device.starts_with(device_path),
        "ssh_spot device guard refused root OS backing device {device_path:?} (parent={dev_parent:?}, root={root_block_device:?}, root_parent={root_parent:?})"
    );
    for forbidden in ROOT_OS_DEVICE_PREFIXES {
        ensure!(
            device_path != *forbidden && !device_path.starts_with(forbidden),
            "ssh_spot device guard refused protected OS device {device_path:?}"
        );
    }
    for forbidden_mount in FORBIDDEN_SYSTEM_MOUNTS {
        ensure!(
            mount_path != *forbidden_mount
                && (mount_path == "/" || !forbidden_mount.starts_with(mount_path)),
            "ssh_spot device guard refused protected system mount {mount_path:?}"
        );
    }
    ensure!(
        whitelist
            .iter()
            .any(|entry| entry.device_path == device_path && entry.mount_path == mount_path),
        "ssh_spot device guard refused unwhitelisted device/mount ({device_path:?}, {mount_path:?})"
    );
    Ok(())
}

fn validate_spot_dm_device(
    node: &SshSpotNodeSpec,
    device_path: &str,
    mount_path: &str,
    dm_name: &str,
) -> Result<()> {
    validate_spot_ephemeral_device(
        device_path,
        mount_path,
        &node.root_block_device,
        &node.allowed_ephemeral_devices,
    )?;
    validate_identifier(dm_name, "dmName")?;
    ensure!(
        device_path.strip_prefix("/dev/mapper/") == Some(dm_name),
        "ssh_spot EIO target /dev/mapper/{dm_name} does not match allowlisted device {device_path}"
    );
    Ok(())
}

/// Verifies that an observed `sha256sum` digest matches the pinned candidate.
pub fn verify_binary_digest(node_id: &str, expected: &str, observed_stdout: &str) -> Result<()> {
    validate_sha256_hex(expected, "expectedBinarySha256")?;
    let observed = observed_stdout
        .split_whitespace()
        .next()
        .unwrap_or_default()
        .to_ascii_lowercase();
    ensure!(
        observed == expected,
        "ssh_spot binary digest mismatch on node {node_id:?}: expected {expected}, observed {observed:?}"
    );
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SpotPartitionDirection {
    Both,
    To,
    From,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SpotBitrotMode {
    SingleShard,
    ExceedParity { parity_shards: u32 },
}

/// Concrete Spot fault primitives covering all 7 S3 Express fault scenarios.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "kebab-case")]
pub enum SshSpotFaultAction {
    TcpResetProxy {
        target_node: String,
        listen_port: u16,
        upstream_port: u16,
        reset_after_bytes: usize,
    },
    ResponseDropProxy {
        target_node: String,
        listen_port: u16,
        upstream_port: u16,
    },
    CoordinatorSigkill {
        target_node: String,
        expect_restart: bool,
    },
    IptablesPartition {
        target_node: String,
        blocked_peer_ips: Vec<String>,
        ports: Vec<u16>,
        direction: SpotPartitionDirection,
    },
    PolicySyncIsolate {
        target_node: String,
        peer_ips: Vec<String>,
        policy_sync_port: u16,
    },
    ShardBitrot {
        target_node: String,
        device_path: String,
        mount_path: String,
        relative_shard_paths: Vec<String>,
        mode: SpotBitrotMode,
        xor_mask: u8,
    },
    DiskFullFill {
        target_node: String,
        device_path: String,
        mount_path: String,
        reserve_bytes: u64,
    },
    DiskEioInject {
        target_node: String,
        device_path: String,
        mount_path: String,
        dm_name: String,
    },
    MixedVersionRollout {
        node_binary_digests: BTreeMap<String, String>,
        rejected_old_nodes: Vec<String>,
    },
}

impl SshSpotFaultAction {
    pub fn primary_node_id(&self) -> Option<&str> {
        match self {
            Self::TcpResetProxy { target_node, .. }
            | Self::ResponseDropProxy { target_node, .. }
            | Self::CoordinatorSigkill { target_node, .. }
            | Self::IptablesPartition { target_node, .. }
            | Self::PolicySyncIsolate { target_node, .. }
            | Self::ShardBitrot { target_node, .. }
            | Self::DiskFullFill { target_node, .. }
            | Self::DiskEioInject { target_node, .. } => Some(target_node.as_str()),
            Self::MixedVersionRollout {
                node_binary_digests,
                ..
            } => node_binary_digests.keys().next().map(String::as_str),
        }
    }

    pub fn validate(&self, cluster: &SshSpotClusterConfig) -> Result<()> {
        match self {
            Self::TcpResetProxy {
                target_node,
                listen_port,
                upstream_port,
                reset_after_bytes,
            } => {
                cluster.node(target_node)?;
                ensure!(
                    *listen_port > 0 && *upstream_port > 0 && listen_port != upstream_port,
                    "tcp-reset proxy requires distinct non-zero listen/upstream ports"
                );
                ensure!(
                    *reset_after_bytes > 0,
                    "tcp-reset proxy requires reset_after_bytes > 0"
                );
            }
            Self::ResponseDropProxy {
                target_node,
                listen_port,
                upstream_port,
            } => {
                cluster.node(target_node)?;
                ensure!(
                    *listen_port > 0 && *upstream_port > 0 && listen_port != upstream_port,
                    "response-drop proxy requires distinct non-zero listen/upstream ports"
                );
            }
            Self::CoordinatorSigkill { target_node, .. } => {
                cluster.node(target_node)?;
            }
            Self::IptablesPartition {
                target_node,
                blocked_peer_ips,
                ports,
                ..
            } => {
                cluster.node(target_node)?;
                ensure!(
                    !blocked_peer_ips.is_empty(),
                    "iptables partition requires at least one peer IP"
                );
                for ip in blocked_peer_ips {
                    validate_host_token(ip)?;
                }
                for port in ports {
                    ensure!(*port > 0, "iptables partition port must be positive");
                }
            }
            Self::PolicySyncIsolate {
                target_node,
                peer_ips,
                policy_sync_port,
            } => {
                cluster.node(target_node)?;
                ensure!(
                    !peer_ips.is_empty() && *policy_sync_port > 0,
                    "policy-sync isolate requires peers and a positive port"
                );
                for ip in peer_ips {
                    validate_host_token(ip)?;
                }
            }
            Self::ShardBitrot {
                target_node,
                device_path,
                mount_path,
                relative_shard_paths,
                mode,
                xor_mask,
            } => {
                let node = cluster.node(target_node)?;
                validate_spot_ephemeral_device(
                    device_path,
                    mount_path,
                    &node.root_block_device,
                    &node.allowed_ephemeral_devices,
                )?;
                ensure!(*xor_mask != 0, "shard bitrot xor_mask must be non-zero");
                let mut unique = BTreeSet::new();
                for path in relative_shard_paths {
                    validate_relative_shard_path(path)?;
                    ensure!(
                        unique.insert(path.as_str()),
                        "duplicate shard path {path:?} in bitrot action"
                    );
                }
                match mode {
                    SpotBitrotMode::SingleShard => ensure!(
                        relative_shard_paths.len() == 1,
                        "SingleShard bitrot requires exactly 1 shard path, got {}",
                        relative_shard_paths.len()
                    ),
                    SpotBitrotMode::ExceedParity { parity_shards } => ensure!(
                        *parity_shards > 0
                            && relative_shard_paths.len() >= (*parity_shards as usize + 1),
                        "ExceedParity bitrot requires at least parity+1 ({}) distinct shards, got {}",
                        *parity_shards as usize + 1,
                        relative_shard_paths.len()
                    ),
                }
            }
            Self::DiskFullFill {
                target_node,
                device_path,
                mount_path,
                reserve_bytes,
            } => {
                let node = cluster.node(target_node)?;
                validate_spot_ephemeral_device(
                    device_path,
                    mount_path,
                    &node.root_block_device,
                    &node.allowed_ephemeral_devices,
                )?;
                ensure!(
                    *reserve_bytes <= 1024 * 1024 * 1024,
                    "disk-full reserve_bytes must be bounded (<= 1 GiB)"
                );
            }
            Self::DiskEioInject {
                target_node,
                device_path,
                mount_path,
                dm_name,
            } => {
                let node = cluster.node(target_node)?;
                validate_spot_dm_device(node, device_path, mount_path, dm_name)?;
            }
            Self::MixedVersionRollout {
                node_binary_digests,
                rejected_old_nodes,
            } => {
                ensure!(
                    !node_binary_digests.is_empty(),
                    "mixed-version rollout requires per-node binary digests"
                );
                for (node_id, digest) in node_binary_digests {
                    cluster.node(node_id)?;
                    validate_sha256_hex(digest, "nodeBinaryDigest")?;
                }
                for old_node in rejected_old_nodes {
                    cluster.node(old_node)?;
                }
            }
        }
        Ok(())
    }
}

/// Bounded lease installed on the remote Spot host so disconnect triggers
/// automatic fault rollback after `lease_seconds`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SpotFaultLease {
    pub lease_id: String,
    pub run_id: String,
    pub node_id: String,
    pub lease_seconds: u64,
    pub lease_file: String,
    pub iptables_chain: String,
    pub acquired_at_ms: u64,
    pub expires_at_ms: u64,
}

impl SpotFaultLease {
    pub fn new(run_id: &str, node_id: &str, lease_seconds: u64, now_ms: u64) -> Result<Self> {
        validate_identifier(run_id, "runId")?;
        validate_identifier(node_id, "nodeId")?;
        ensure!(
            (MIN_SPOT_LEASE_SECONDS..=MAX_SPOT_LEASE_SECONDS).contains(&lease_seconds),
            "lease_seconds {lease_seconds} outside {MIN_SPOT_LEASE_SECONDS}..={MAX_SPOT_LEASE_SECONDS}"
        );
        let hash = hex::encode(Sha256::digest(
            format!("{run_id}:{node_id}:{now_ms}").as_bytes(),
        ));
        let short = &hash[..12];
        let lease_id = format!("spot-lease-{short}");
        let lease_file = format!("/run/s3chaos-spot/{lease_id}.lease");
        let iptables_chain = format!("S3CHAOS_{}", short.to_ascii_uppercase());
        Ok(Self {
            lease_id,
            run_id: run_id.to_string(),
            node_id: node_id.to_string(),
            lease_seconds,
            lease_file,
            iptables_chain,
            acquired_at_ms: now_ms,
            expires_at_ms: now_ms.saturating_add(lease_seconds.saturating_mul(1_000)),
        })
    }

    pub fn is_expired(&self, now_ms: u64) -> bool {
        now_ms >= self.expires_at_ms
    }

    pub fn watchdog_pid_file(&self) -> String {
        format!("/run/s3chaos-spot/{}.watchdog.pid", self.lease_id)
    }

    /// Expiry and explicit cleanup lock the same lease inode. A failed rollback
    /// leaves both the lease and the detached watchdog available for retry.
    pub fn render_watchdog_arm_command(&self, rollback_cmd: &str) -> String {
        let escaped_rollback = shell_single_quote(rollback_cmd);
        let escaped_lease = shell_single_quote(&self.lease_file);
        let escaped_pid = shell_single_quote(&self.watchdog_pid_file());
        // Keep the complete rollback program in one argument across both shells.
        format!(
            "command -v flock >/dev/null && mkdir -p /run/s3chaos-spot && printf '%s\\n' {} > {escaped_lease} && \
             (nohup sh -c 'sleep {}; while [ -f \"$1\" ]; do \
             (flock 9 || exit 1; test -f \"$1\" || exit 0; \
             sh -c \"$3\" && rm -f \"$2\" && rm -f \"$1\") 9<\"$1\" && exit 0; sleep 5; done' \
             s3chaos-watchdog {escaped_lease} {escaped_pid} {escaped_rollback} \
             >/dev/null 2>&1 </dev/null & wpid=$!; printf '%s\\n' \"$wpid\" > {escaped_pid} && echo \"$wpid\")",
            shell_single_quote(&self.lease_id),
            self.lease_seconds,
        )
    }

    pub fn render_watchdog_disarm_command(&self, rollback_cmd: &str) -> String {
        let escaped_lease = shell_single_quote(&self.lease_file);
        let escaped_pid = shell_single_quote(&self.watchdog_pid_file());
        format!(
            "if [ -f {escaped_lease} ]; then (flock 9 || exit 1; \
             test -f {escaped_lease} || exit 0; ({rollback_cmd}) || exit 1; \
             if [ -f {escaped_pid} ]; then wpid=$(cat {escaped_pid} 2>/dev/null || true); \
             if [ -n \"$wpid\" ] && [ \"$wpid\" -gt 1 ] 2>/dev/null; then \
             kill -TERM \"$wpid\" 2>/dev/null || true; \
             fi; fi; rm -f {escaped_pid} && rm -f {escaped_lease}) 9<{escaped_lease} || \
             test ! -f {escaped_lease}; fi && \
             test ! -f {escaped_lease} && test ! -f {escaped_pid}"
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SshSpotNodeCleanupStatus {
    pub node_id: String,
    pub iptables_clean: bool,
    pub watchdog_disarmed: bool,
    pub bitrot_restored_or_healed: bool,
    pub enospc_sentinel_removed: bool,
    pub dm_table_restored: bool,
    pub proxy_stopped: bool,
    pub service_healthy: bool,
    pub residual_artifacts: Vec<String>,
}

impl SshSpotNodeCleanupStatus {
    pub fn is_clean(&self) -> bool {
        self.iptables_clean
            && self.watchdog_disarmed
            && self.bitrot_restored_or_healed
            && self.enospc_sentinel_removed
            && self.dm_table_restored
            && self.proxy_stopped
            && self.service_healthy
            && self.residual_artifacts.is_empty()
    }
}

/// Unconditional cleanup receipt persisted after every `ssh_spot` run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SshSpotCleanupReceipt {
    pub schema_version: u8,
    pub backend: String,
    pub run_id: String,
    pub lease_id: String,
    pub started_at_ms: u64,
    pub completed_at_ms: u64,
    pub nodes: Vec<SshSpotNodeCleanupStatus>,
    pub all_clean: bool,
    pub receipt_sha256: String,
}

impl SshSpotCleanupReceipt {
    pub fn build(
        run_id: &str,
        lease_id: &str,
        started_at_ms: u64,
        completed_at_ms: u64,
        nodes: Vec<SshSpotNodeCleanupStatus>,
    ) -> Result<Self> {
        let all_clean = !nodes.is_empty() && nodes.iter().all(SshSpotNodeCleanupStatus::is_clean);
        let mut receipt = Self {
            schema_version: SSH_SPOT_CLEANUP_RECEIPT_SCHEMA,
            backend: SSH_SPOT_BACKEND_NAME.to_string(),
            run_id: run_id.to_string(),
            lease_id: lease_id.to_string(),
            started_at_ms,
            completed_at_ms,
            nodes,
            all_clean,
            receipt_sha256: String::new(),
        };
        receipt.receipt_sha256 = receipt.compute_digest()?;
        Ok(receipt)
    }

    pub fn compute_digest(&self) -> Result<String> {
        let canonical = serde_json::json!({
            "schemaVersion": self.schema_version,
            "backend": self.backend,
            "runId": self.run_id,
            "leaseId": self.lease_id,
            "startedAtMs": self.started_at_ms,
            "completedAtMs": self.completed_at_ms,
            "nodes": self.nodes,
            "allClean": self.all_clean,
        });
        Ok(hex::encode(Sha256::digest(serde_json::to_vec(&canonical)?)))
    }

    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.schema_version == SSH_SPOT_CLEANUP_RECEIPT_SCHEMA
                && self.backend == SSH_SPOT_BACKEND_NAME
                && !self.run_id.trim().is_empty()
                && !self.lease_id.trim().is_empty()
                && self.started_at_ms > 0
                && self.completed_at_ms >= self.started_at_ms,
            "ssh_spot cleanup receipt header is invalid"
        );
        ensure!(
            !self.nodes.is_empty()
                && self.all_clean
                && self.nodes.iter().all(SshSpotNodeCleanupStatus::is_clean),
            "ssh_spot cleanup receipt reports residual or unrestored Spot state"
        );
        let expected = self.compute_digest()?;
        ensure!(
            self.receipt_sha256 == expected,
            "ssh_spot cleanup receipt digest mismatch"
        );
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshExecOutput {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
}

/// Pluggable async SSH command transport so `SshSpotController` can execute over
/// real OpenSSH against Aliyun Spot clusters without blocking Tokio workers or
/// run deterministic mock tests.
#[async_trait]
pub trait SshTransport: Send + Sync {
    async fn exec(
        &self,
        node: &SshSpotNodeSpec,
        remote_cmd: &str,
        timeout: Duration,
    ) -> Result<SshExecOutput>;
}

#[derive(Debug, Default, Clone, Copy)]
pub struct SystemSshTransport;

#[async_trait]
impl SshTransport for SystemSshTransport {
    async fn exec(
        &self,
        node: &SshSpotNodeSpec,
        remote_cmd: &str,
        timeout: Duration,
    ) -> Result<SshExecOutput> {
        let connect_secs = timeout.as_secs().clamp(3, 30);
        let mut command = tokio::process::Command::new("ssh");
        command
            .kill_on_drop(true)
            .stdin(Stdio::null())
            .arg("-o")
            .arg("BatchMode=yes")
            .arg("-o")
            .arg(format!("ConnectTimeout={connect_secs}"))
            .arg("-o")
            .arg("StrictHostKeyChecking=accept-new")
            .arg("-o")
            .arg("ServerAliveInterval=10")
            .arg("-o")
            .arg("ServerAliveCountMax=3")
            .arg("-p")
            .arg(node.ssh_port.to_string());
        if let Some(identity) = &node.ssh_identity_file {
            command.arg("-i").arg(identity);
        }
        command
            .arg("--")
            .arg(format!("{}@{}", node.ssh_user, node.host))
            .arg(remote_cmd);
        let output = tokio::time::timeout(timeout, command.output())
            .await
            .with_context(|| {
                format!(
                    "ssh command timed out after {}s on Spot node {}",
                    timeout.as_secs(),
                    node.node_id
                )
            })?
            .with_context(|| format!("execute ssh on Spot node {}", node.node_id))?;
        Ok(SshExecOutput {
            exit_code: output.status.code().unwrap_or(-1),
            stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SshSpotPreflightProof {
    pub run_id: String,
    pub backend: String,
    pub verified_nodes: Vec<String>,
    pub verified_binary_digests: BTreeMap<String, String>,
    pub verified_at_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SshSpotActiveReceipt {
    pub run_id: String,
    pub backend: String,
    pub lease: SpotFaultLease,
    pub action: SshSpotFaultAction,
    pub activate_stdout: String,
    pub rollback_command: String,
    pub activated_at_ms: u64,
}

pub struct SshSpotController<T: SshTransport> {
    cluster: SshSpotClusterConfig,
    transport: T,
    timeout: Duration,
}

impl<T: SshTransport> SshSpotController<T> {
    pub fn new(cluster: SshSpotClusterConfig, transport: T, timeout: Duration) -> Result<Self> {
        cluster.validate()?;
        ensure!(
            timeout > Duration::ZERO,
            "ssh_spot timeout must be positive"
        );
        Ok(Self {
            cluster,
            transport,
            timeout,
        })
    }

    pub fn cluster(&self) -> &SshSpotClusterConfig {
        &self.cluster
    }

    pub async fn exec_node(&self, node_id: &str, remote_cmd: &str) -> Result<SshExecOutput> {
        let node = self.cluster.node(node_id)?;
        self.transport.exec(node, remote_cmd, self.timeout).await
    }

    /// Preflights every Spot node over SSH: verifies remote host ownership tags,
    /// candidate RustFS binary SHA-256 digest, root block device & parent disk
    /// (`findmnt` + `lsblk`), and confirms every whitelisted ephemeral mount is
    /// actively backed by its declared non-root physical device.
    pub async fn preflight(&self) -> Result<SshSpotPreflightProof> {
        let mut verified_nodes = Vec::new();
        let mut verified_binary_digests = BTreeMap::new();
        for node in &self.cluster.nodes {
            verify_ownership_tags(&node.node_id, &node.tags, &self.cluster.required_tags)?;
            let mut mount_probes = Vec::new();
            for dev in &node.allowed_ephemeral_devices {
                let mq = shell_single_quote(&dev.mount_path);
                mount_probes.push(format!(
                    "msrc=$(findmnt -n -o SOURCE --target {mq} 2>/dev/null || true); \
                     mpk=$(lsblk -no PKNAME \"$msrc\" 2>/dev/null | head -n1 || true); \
                     printf 'MOUNT_SRC:%s=%s\\nMOUNT_PARENT:%s=%s\\n' {mq} \"$msrc\" {mq} \"$mpk\""
                ));
            }
            let mount_probe_script = if mount_probes.is_empty() {
                String::new()
            } else {
                format!(" && {}", mount_probes.join(" && "))
            };
            let cmd = format!(
                "sha256sum {bin} && \
                 rsrc=$(findmnt -n -o SOURCE --target / 2>/dev/null || true) && \
                 rpk=$(lsblk -no PKNAME \"$rsrc\" 2>/dev/null | head -n1 || true) && \
                 printf 'ROOT_SRC=%s\\nROOT_PARENT=%s\\n' \"$rsrc\" \"$rpk\" && \
                 if [ -f /etc/rustfs-rsi/node-tags ]; then \
                   while IFS= read -r line; do [ -n \"$line\" ] && printf 'TAG:%s\\n' \"$line\"; done < /etc/rustfs-rsi/node-tags; \
                 else \
                   for tk in Project Owner; do \
                     tv=$(curl -fsS --max-time 2 \"http://100.100.100.200/latest/meta-data/tags/instance/$tk\" 2>/dev/null || true); \
                     [ -n \"$tv\" ] && printf 'TAG:%s=%s\\n' \"$tk\" \"$tv\"; \
                   done; \
                 fi{mount_probe_script}",
                bin = shell_single_quote(&node.rustfs_binary_path),
            );
            let output = self.transport.exec(node, &cmd, self.timeout).await?;
            ensure!(
                output.exit_code == 0,
                "ssh_spot preflight failed on node {}: {}",
                node.node_id,
                output.stderr
            );
            let mut lines = output.stdout.lines();
            let digest_line = lines.next().unwrap_or_default();
            verify_binary_digest(&node.node_id, &node.expected_binary_sha256, digest_line)?;

            let mut root_src: Option<String> = None;
            let mut root_parent: Option<String> = None;
            let mut remote_tags = BTreeMap::new();
            let mut mount_sources = BTreeMap::new();
            let mut mount_parents = BTreeMap::new();
            for line in lines {
                let line = line.trim();
                if let Some(val) = line.strip_prefix("ROOT_SRC=") {
                    if !val.is_empty() {
                        root_src = Some(val.to_string());
                    }
                } else if let Some(val) = line.strip_prefix("ROOT_PARENT=") {
                    if !val.is_empty() {
                        root_parent = Some(normalize_lsblk_pkname(val));
                    }
                } else if let Some(rest) = line.strip_prefix("TAG:") {
                    if let Some((k, v)) = rest.split_once('=') {
                        remote_tags.insert(k.trim().to_string(), v.trim().to_string());
                    }
                } else if let Some(rest) = line.strip_prefix("MOUNT_SRC:") {
                    if let Some((m, s)) = rest.split_once('=') {
                        mount_sources.insert(m.to_string(), s.trim().to_string());
                    }
                } else if let Some(rest) = line.strip_prefix("MOUNT_PARENT:")
                    && let Some((m, p)) = rest.split_once('=')
                    && !p.trim().is_empty()
                {
                    mount_parents.insert(m.to_string(), normalize_lsblk_pkname(p.trim()));
                }
            }

            verify_ownership_tags(&node.node_id, &remote_tags, &self.cluster.required_tags)
                .with_context(|| {
                    format!(
                        "remote host ownership verification failed on Spot node {} (expected /etc/rustfs-rsi/node-tags or instance metadata tags)",
                        node.node_id
                    )
                })?;

            let observed_root = root_src.with_context(|| {
                format!(
                    "ssh_spot preflight on {} could not determine root '/' backing device via findmnt",
                    node.node_id
                )
            })?;
            let effective_root_parent =
                root_parent.unwrap_or_else(|| parent_block_device(&observed_root).to_string());

            for dev in &node.allowed_ephemeral_devices {
                validate_spot_ephemeral_device(
                    &dev.device_path,
                    &dev.mount_path,
                    &observed_root,
                    &node.allowed_ephemeral_devices,
                )?;
                let observed_mount_src = mount_sources
                    .get(&dev.mount_path)
                    .map(String::as_str)
                    .filter(|s| !s.is_empty())
                    .with_context(|| {
                        format!(
                            "ssh_spot preflight on {}: mount {} is not actively mounted",
                            node.node_id, dev.mount_path
                        )
                    })?;
                ensure!(
                    observed_mount_src == dev.device_path,
                    "ssh_spot preflight on {}: mount {} is backed by {:?}, not whitelisted device {:?}",
                    node.node_id,
                    dev.mount_path,
                    observed_mount_src,
                    dev.device_path
                );
                let effective_dev_parent = mount_parents
                    .get(&dev.mount_path)
                    .cloned()
                    .unwrap_or_else(|| parent_block_device(observed_mount_src).to_string());
                ensure!(
                    effective_dev_parent != effective_root_parent
                        && observed_mount_src != observed_root,
                    "ssh_spot preflight on {}: mount {} ({observed_mount_src}, parent={effective_dev_parent}) shares physical root disk ({observed_root}, parent={effective_root_parent})",
                    node.node_id,
                    dev.mount_path
                );
            }
            verified_nodes.push(node.node_id.clone());
            verified_binary_digests
                .insert(node.node_id.clone(), node.expected_binary_sha256.clone());
        }
        Ok(SshSpotPreflightProof {
            run_id: self.cluster.run_id.clone(),
            backend: SSH_SPOT_BACKEND_NAME.to_string(),
            verified_nodes,
            verified_binary_digests,
            verified_at_ms: now_ms(),
        })
    }

    /// Arms the remote auto-rollback lease watchdog and activates `action`.
    pub async fn activate(&self, action: &SshSpotFaultAction) -> Result<SshSpotActiveReceipt> {
        action.validate(&self.cluster)?;
        let node_id = action
            .primary_node_id()
            .context("ssh_spot action has no target node")?;
        let node = self.cluster.node(node_id)?;
        let now = now_ms();
        let lease = SpotFaultLease::new(
            &self.cluster.run_id,
            &node.node_id,
            self.cluster.lease_seconds,
            now,
        )?;
        let (apply_cmd, rollback_cmd) = render_action_commands(node, action, &lease)?;
        let arm_cmd = lease.render_watchdog_arm_command(&rollback_cmd);
        let arm_out = self.transport.exec(node, &arm_cmd, self.timeout).await?;
        ensure!(
            arm_out.exit_code == 0,
            "failed to arm ssh_spot auto-rollback watchdog on {}: {}",
            node.node_id,
            arm_out.stderr
        );
        // A delayed SSH invocation must not inject after automatic rollback.
        let lease_path = shell_single_quote(&lease.lease_file);
        let apply_cmd =
            format!("(flock 9 && test -f {lease_path} && ({apply_cmd})) 9<{lease_path}");
        let apply_out = self.transport.exec(node, &apply_cmd, self.timeout).await?;
        if apply_out.exit_code != 0 || lease.is_expired(now_ms()) {
            let disarm = lease.render_watchdog_disarm_command(&rollback_cmd);
            let _ = self.transport.exec(node, &disarm, self.timeout).await;
            bail!(
                "ssh_spot fault activation failed on {}: {}",
                node.node_id,
                apply_out.stderr
            );
        }
        Ok(SshSpotActiveReceipt {
            run_id: self.cluster.run_id.clone(),
            backend: SSH_SPOT_BACKEND_NAME.to_string(),
            lease,
            action: action.clone(),
            activate_stdout: apply_out.stdout,
            rollback_command: rollback_cmd,
            activated_at_ms: now_ms(),
        })
    }

    /// Unconditionally rolls back the active fault, kills & disarms the watchdog
    /// lease, verifies zero residuals (lease files, watchdogs, iptables chains,
    /// bitrot backups, ENOSPC fill files, dmsetup error targets, and exact
    /// `active` systemd service status), and returns a signed receipt.
    pub async fn cleanup(&self, active: &SshSpotActiveReceipt) -> Result<SshSpotCleanupReceipt> {
        let started_at_ms = now_ms();
        let node = self.cluster.node(&active.lease.node_id)?;
        let disarm_cmd = active
            .lease
            .render_watchdog_disarm_command(&active.rollback_command);
        let disarm_out = self.transport.exec(node, &disarm_cmd, self.timeout).await?;

        let enospc_checks = if node.allowed_ephemeral_devices.is_empty() {
            "echo ENOSPC_CLEAN".to_string()
        } else {
            let checks = node
                .allowed_ephemeral_devices
                .iter()
                .map(|d| {
                    let sentinel = format!(
                        "{}/.s3chaos-spot-enospc-{}.fill",
                        d.mount_path.trim_end_matches('/'),
                        active.lease.lease_id
                    );
                    format!("test ! -e {}", shell_single_quote(&sentinel))
                })
                .collect::<Vec<_>>()
                .join(" && ");
            format!("({checks} && echo ENOSPC_CLEAN || echo ENOSPC_LEFT)")
        };
        let bitrot_dir = format!("/run/s3chaos-spot/{}.bitrot", active.lease.lease_id);
        let dm_backup = format!("/run/s3chaos-spot/{}.dmtable", active.lease.lease_id);
        let verify_cmd = format!(
            "(test ! -f {lease} && test ! -f {wpid} && echo LEASE_CLEAN || echo LEASE_LEFT); \
             (ps -eo args= 2>/dev/null | grep -F {lease_id_q} | grep -v grep >/dev/null 2>&1 && echo WATCHDOG_LEFT || echo WATCHDOG_CLEAN); \
             (iptables -L {chain} >/dev/null 2>&1 && echo CHAIN_LEFT || echo CHAIN_CLEAN); \
             (test ! -e {bitrot_dir} && echo BITROT_CLEAN || echo BITROT_LEFT); \
             {enospc_checks}; \
             (test ! -f {dm_backup} && ! (dmsetup table 2>/dev/null | grep -qE '[[:space:]]error$') && echo DM_CLEAN || echo DM_LEFT); \
             systemctl is-active {svc}",
            lease = shell_single_quote(&active.lease.lease_file),
            wpid = shell_single_quote(&active.lease.watchdog_pid_file()),
            lease_id_q = shell_single_quote(&active.lease.lease_id),
            chain = active.lease.iptables_chain,
            bitrot_dir = shell_single_quote(&bitrot_dir),
            dm_backup = shell_single_quote(&dm_backup),
            svc = shell_single_quote(&node.rustfs_service),
        );
        let verify_out = self.transport.exec(node, &verify_cmd, self.timeout).await?;

        let has_line = |token: &str| verify_out.stdout.lines().any(|l| l.trim() == token);
        let lease_clean = has_line("LEASE_CLEAN");
        let watchdog_clean = has_line("WATCHDOG_CLEAN");
        let chain_clean = has_line("CHAIN_CLEAN");
        let bitrot_clean = has_line("BITROT_CLEAN");
        let enospc_clean = has_line("ENOSPC_CLEAN");
        let dm_clean = has_line("DM_CLEAN");
        // Strictly match exact line "active" AND exit code 0 ("inactive" must never match!).
        let service_healthy = verify_out.exit_code == 0 && has_line("active");

        let mut residual_artifacts = Vec::new();
        if disarm_out.exit_code != 0 {
            residual_artifacts.push(format!(
                "disarm_exit={} stderr={}",
                disarm_out.exit_code,
                disarm_out.stderr.trim()
            ));
        }
        if !lease_clean {
            residual_artifacts.push(format!("residual lease file {}", active.lease.lease_file));
        }
        if !watchdog_clean {
            residual_artifacts.push(format!(
                "watchdog process still running for {}",
                active.lease.lease_id
            ));
        }
        if !chain_clean {
            residual_artifacts.push(format!(
                "residual iptables chain {}",
                active.lease.iptables_chain
            ));
        }
        if !bitrot_clean {
            residual_artifacts.push(format!("residual bitrot backup dir {bitrot_dir}"));
        }
        if !enospc_clean {
            residual_artifacts.push(format!(
                "residual ENOSPC fill file for {}",
                active.lease.lease_id
            ));
        }
        if !dm_clean {
            residual_artifacts.push(format!(
                "residual dmsetup error target or backup file {dm_backup}"
            ));
        }
        if !service_healthy {
            residual_artifacts.push(format!(
                "service {} not active (exit={})",
                node.rustfs_service, verify_out.exit_code
            ));
        }

        let status = SshSpotNodeCleanupStatus {
            node_id: node.node_id.clone(),
            iptables_clean: chain_clean,
            watchdog_disarmed: disarm_out.exit_code == 0 && lease_clean && watchdog_clean,
            bitrot_restored_or_healed: disarm_out.exit_code == 0 && bitrot_clean,
            enospc_sentinel_removed: disarm_out.exit_code == 0 && enospc_clean,
            dm_table_restored: disarm_out.exit_code == 0 && dm_clean,
            proxy_stopped: disarm_out.exit_code == 0 && chain_clean,
            service_healthy,
            residual_artifacts,
        };
        let receipt = SshSpotCleanupReceipt::build(
            &self.cluster.run_id,
            &active.lease.lease_id,
            started_at_ms,
            now_ms(),
            vec![status],
        )?;
        receipt.validate()?;
        Ok(receipt)
    }
}

fn normalize_lsblk_pkname(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.starts_with("/dev/") {
        trimmed.to_string()
    } else {
        format!("/dev/{trimmed}")
    }
}

/// Renders `(apply_command, rollback_command)` for a validated `SshSpotFaultAction`.
pub fn render_action_commands(
    node: &SshSpotNodeSpec,
    action: &SshSpotFaultAction,
    lease: &SpotFaultLease,
) -> Result<(String, String)> {
    match action {
        SshSpotFaultAction::TcpResetProxy {
            listen_port,
            upstream_port,
            reset_after_bytes,
            ..
        } => {
            let chain = &lease.iptables_chain;
            let apply = format!(
                "iptables -N {chain} && \
                 iptables -A {chain} -p tcp --dport {listen_port} -m connbytes --connbytes {reset_after_bytes}: --connbytes-dir original --connbytes-mode bytes -j REJECT --reject-with tcp-reset && \
                 iptables -I INPUT 1 -j {chain} && echo proxy_upstream={upstream_port}"
            );
            let rollback = format!(
                "iptables -D INPUT -j {chain} 2>/dev/null || true; iptables -F {chain} 2>/dev/null || true; iptables -X {chain} 2>/dev/null || true"
            );
            Ok((apply, rollback))
        }
        SshSpotFaultAction::ResponseDropProxy {
            listen_port,
            upstream_port,
            ..
        } => {
            let chain = &lease.iptables_chain;
            // Match ONLY established HTTP response packets carrying "HTTP/1.1 "
            // so the TCP handshake and PUT body commit complete before dropping
            // the post-commit response back to the client.
            let apply = format!(
                "iptables -N {chain} && \
                 iptables -A {chain} -p tcp --sport {upstream_port} -m conntrack --ctstate ESTABLISHED \
                 -m string --algo bm --string 'HTTP/1.1 ' -j DROP && \
                 iptables -I OUTPUT 1 -j {chain} && echo drop_proxy_listen={listen_port}"
            );
            let rollback = format!(
                "iptables -D OUTPUT -j {chain} 2>/dev/null || true; iptables -F {chain} 2>/dev/null || true; iptables -X {chain} 2>/dev/null || true"
            );
            Ok((apply, rollback))
        }
        SshSpotFaultAction::CoordinatorSigkill { expect_restart, .. } => {
            let svc = shell_single_quote(&node.rustfs_service);
            let apply = format!(
                "pid=$(systemctl show -p MainPID --value {svc}); \
                 test \"$pid\" -gt 1 && kill -9 \"$pid\" && echo killed_pid=$pid"
            );
            let rollback = if *expect_restart {
                format!("systemctl start {svc} && systemctl is-active {svc}")
            } else {
                format!("systemctl is-active {svc} || systemctl start {svc}")
            };
            Ok((apply, rollback))
        }
        SshSpotFaultAction::IptablesPartition {
            blocked_peer_ips,
            ports,
            direction,
            ..
        } => {
            let chain = &lease.iptables_chain;
            let mut rules = vec![format!("iptables -N {chain}")];
            for peer in blocked_peer_ips {
                if ports.is_empty() {
                    if matches!(
                        direction,
                        SpotPartitionDirection::Both | SpotPartitionDirection::To
                    ) {
                        rules.push(format!("iptables -A {chain} -d {peer} -j DROP"));
                    }
                    if matches!(
                        direction,
                        SpotPartitionDirection::Both | SpotPartitionDirection::From
                    ) {
                        rules.push(format!("iptables -A {chain} -s {peer} -j DROP"));
                    }
                } else {
                    for port in ports {
                        // For a bidirectional partition either peer can initiate.
                        if *direction == SpotPartitionDirection::Both {
                            rules.push(format!(
                                "iptables -A {chain} -p tcp -s {peer} --dport {port} -j DROP"
                            ));
                            rules.push(format!(
                                "iptables -A {chain} -p tcp -d {peer} --sport {port} -j DROP"
                            ));
                        }
                        if matches!(
                            direction,
                            SpotPartitionDirection::Both | SpotPartitionDirection::To
                        ) {
                            rules.push(format!(
                                "iptables -A {chain} -p tcp -d {peer} --dport {port} -j DROP"
                            ));
                        }
                        if matches!(
                            direction,
                            SpotPartitionDirection::Both | SpotPartitionDirection::From
                        ) {
                            rules.push(format!(
                                "iptables -A {chain} -p tcp -s {peer} --sport {port} -j DROP"
                            ));
                        }
                    }
                }
            }
            rules.push(format!("iptables -I INPUT 1 -j {chain}"));
            rules.push(format!("iptables -I OUTPUT 1 -j {chain}"));
            let rollback = format!(
                "iptables -D INPUT -j {chain} 2>/dev/null || true; \
                 iptables -D OUTPUT -j {chain} 2>/dev/null || true; \
                 iptables -F {chain} 2>/dev/null || true; \
                 iptables -X {chain} 2>/dev/null || true"
            );
            Ok((rules.join(" && "), rollback))
        }
        SshSpotFaultAction::PolicySyncIsolate {
            peer_ips,
            policy_sync_port,
            ..
        } => {
            let chain = &lease.iptables_chain;
            let mut rules = vec![format!("iptables -N {chain}")];
            for peer in peer_ips {
                rules.push(format!(
                    "iptables -A {chain} -p tcp -d {peer} --dport {policy_sync_port} -j DROP"
                ));
                rules.push(format!(
                    "iptables -A {chain} -p tcp -s {peer} --sport {policy_sync_port} -j DROP"
                ));
            }
            rules.push(format!("iptables -I INPUT 1 -j {chain}"));
            rules.push(format!("iptables -I OUTPUT 1 -j {chain}"));
            let rollback = format!(
                "iptables -D INPUT -j {chain} 2>/dev/null || true; \
                 iptables -D OUTPUT -j {chain} 2>/dev/null || true; \
                 iptables -F {chain} 2>/dev/null || true; \
                 iptables -X {chain} 2>/dev/null || true"
            );
            Ok((rules.join(" && "), rollback))
        }
        SshSpotFaultAction::ShardBitrot {
            mount_path,
            relative_shard_paths,
            xor_mask,
            ..
        } => {
            let backup_dir = format!("/run/s3chaos-spot/{}.bitrot", lease.lease_id);
            let mut apply_steps = vec![format!("mkdir -p {}", shell_single_quote(&backup_dir))];
            let mut rollback_steps = vec!["restore_failed=0".to_string()];
            for (idx, rel) in relative_shard_paths.iter().enumerate() {
                let full = format!("{}/{}", mount_path.trim_end_matches('/'), rel);
                let bak = format!("{backup_dir}/shard-{idx}.bak");
                let full_q = shell_single_quote(&full);
                let bak_q = shell_single_quote(&bak);
                // A failed backup copy must never be mistaken for a complete shard.
                apply_steps.push(format!(
                    "test -f {full_q} && cp -p {full_q} {bak_q}.tmp && mv {bak_q}.tmp {bak_q} && \
                     python3 -c 'import sys; p=sys.argv[1]; m=int(sys.argv[2]); \
                     f=open(p,\"r+b\"); b=bytearray(f.read(64)); \
                     b=[x^m for x in b]; f.seek(0); f.write(bytes(b)); f.flush()' {full_q} {xor_mask}"
                ));
                rollback_steps.push(format!(
                    "rm -f {bak_q}.tmp || restore_failed=1; \
                     if [ -f {bak_q} ]; then test ! -d {full_q} && cp -p {bak_q} {full_q} && \
                     rm -f {bak_q} || restore_failed=1; fi"
                ));
            }
            let backup_q = shell_single_quote(&backup_dir);
            rollback_steps.push(format!(
                "test \"$restore_failed\" -eq 0 && (test ! -e {backup_q} || rmdir {backup_q})"
            ));
            Ok((apply_steps.join(" && "), rollback_steps.join("; ")))
        }
        SshSpotFaultAction::DiskFullFill {
            mount_path,
            reserve_bytes,
            ..
        } => {
            let sentinel = format!(
                "{}/.s3chaos-spot-enospc-{}.fill",
                mount_path.trim_end_matches('/'),
                lease.lease_id
            );
            let sentinel_q = shell_single_quote(&sentinel);
            let apply = format!(
                "avail=$(df -PB1 {mount} | awk 'NR==2{{print $4}}'); \
                 fill=$(( avail > {reserve_bytes} ? avail - {reserve_bytes} : 0 )); \
                 fallocate -l \"$fill\" {sentinel_q} && echo enospc_bytes=$fill",
                mount = shell_single_quote(mount_path)
            );
            let rollback = format!("rm -f {sentinel_q}");
            Ok((apply, rollback))
        }
        SshSpotFaultAction::DiskEioInject {
            device_path,
            mount_path,
            dm_name,
            ..
        } => {
            validate_spot_dm_device(node, device_path, mount_path, dm_name)?;
            let dm_q = shell_single_quote(dm_name);
            let backup = format!("/run/s3chaos-spot/{}.dmtable", lease.lease_id);
            let backup_q = shell_single_quote(&backup);
            // Persist the exact live dmsetup table before reloading with an error
            // target so rollback restores non-zero offsets and multi-segment maps.
            let apply = format!(
                "mkdir -p /run/s3chaos-spot && \
                 dmsetup table {dm_q} > {backup_q} && test -s {backup_q} && \
                 sectors=$(awk '{{sum += $2}} END {{print sum}}' {backup_q}) && \
                 test \"$sectors\" -gt 0 && \
                 printf '0 %s error\\n' \"$sectors\" | dmsetup reload {dm_q} && \
                 dmsetup resume {dm_q}"
            );
            let rollback = format!(
                "if [ -f {backup_q} ]; then dmsetup reload {dm_q} < {backup_q} && dmsetup resume {dm_q} && rm -f {backup_q}; fi"
            );
            Ok((apply, rollback))
        }
        SshSpotFaultAction::MixedVersionRollout {
            node_binary_digests,
            ..
        } => {
            let expected = node_binary_digests
                .get(&node.node_id)
                .map(String::as_str)
                .unwrap_or(&node.expected_binary_sha256);
            let apply = format!(
                "sha256sum {} | grep -q {}",
                shell_single_quote(&node.rustfs_binary_path),
                shell_single_quote(expected)
            );
            let rollback = format!(
                "systemctl is-active {}",
                shell_single_quote(&node.rustfs_service)
            );
            Ok((apply, rollback))
        }
    }
}

/// `FaultLifecyclePort` wrapper around `SshSpotController` so `ssh_spot`
/// faults can also run through the common `backends/runtime.rs` lifecycle.
pub struct SshSpotFaultHandle<T: SshTransport = SystemSshTransport> {
    controller: SshSpotController<T>,
    active: SshSpotActiveReceipt,
    cleaned: bool,
}

impl<T: SshTransport> SshSpotFaultHandle<T> {
    pub async fn arm(
        cluster: SshSpotClusterConfig,
        transport: T,
        action: &SshSpotFaultAction,
        timeout: Duration,
    ) -> Result<Self> {
        let controller = SshSpotController::new(cluster, transport, timeout)?;
        let _preflight = controller.preflight().await?;
        let active = controller.activate(action).await?;
        Ok(Self {
            controller,
            active,
            cleaned: false,
        })
    }

    pub fn active_receipt(&self) -> &SshSpotActiveReceipt {
        &self.active
    }
}

fn block_on_ssh_future<F: std::future::Future<Output = Result<()>>>(fut: F) -> Result<()> {
    if let Ok(handle) = tokio::runtime::Handle::try_current() {
        tokio::task::block_in_place(|| handle.block_on(fut))
    } else {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .context("build runtime for ssh_spot cleanup")?
            .block_on(fut)
    }
}

impl<T: SshTransport + 'static> FaultLifecyclePort for SshSpotFaultHandle<T> {
    fn wait_active(&self, _timeout: Duration) -> Result<()> {
        ensure!(
            !self.active.lease.is_expired(now_ms()),
            "ssh_spot fault lease {} expired before wait_active",
            self.active.lease.lease_id
        );
        Ok(())
    }

    fn ensure_active(&self, stage: &str) -> Result<()> {
        ensure!(
            !self.active.lease.is_expired(now_ms()),
            "ssh_spot fault lease {} expired at stage {stage}",
            self.active.lease.lease_id
        );
        Ok(())
    }

    fn delete(&mut self, _timeout: Duration) -> Result<()> {
        if self.cleaned {
            return Ok(());
        }
        block_on_ssh_future(async {
            let receipt = self.controller.cleanup(&self.active).await?;
            receipt.validate()?;
            Ok(())
        })?;
        self.cleaned = true;
        Ok(())
    }

    fn snapshot(&self, stage: &str) -> Result<FaultStatusSnapshot> {
        Ok(FaultStatusSnapshot {
            stage: stage.to_string(),
            resource_kind: Some(SSH_SPOT_BACKEND_NAME.to_string()),
            resource_name: Some(self.active.lease.lease_id.clone()),
            chaos_status: Some(serde_json::to_value(&self.active)?),
            dm_status: None,
            lifecycle_status: None,
            pod_kill_status: None,
            quorum_dm_status: None,
        })
    }
}

fn shell_single_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}

fn validate_identifier(value: &str, field: &str) -> Result<()> {
    ensure!(
        !value.is_empty()
            && value.len() <= 128
            && !value.starts_with('-')
            && value
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.')),
        "ssh_spot {field} {value:?} contains invalid characters or starts with '-'"
    );
    Ok(())
}

fn validate_service_name(value: &str) -> Result<()> {
    ensure!(
        !value.is_empty()
            && value.len() <= 128
            && !value.starts_with('-')
            && value
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'@')),
        "ssh_spot service name {value:?} is invalid"
    );
    Ok(())
}

fn validate_host_token(value: &str) -> Result<()> {
    ensure!(
        !value.is_empty()
            && value.len() <= 255
            && !value.starts_with('-')
            && value
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b':')),
        "ssh_spot host/IP token {value:?} is invalid"
    );
    Ok(())
}

fn validate_safe_abs_path(path: &str, field: &str) -> Result<()> {
    ensure!(
        path.starts_with('/') && path != "/",
        "ssh_spot {field} {path:?} must be an absolute non-root path"
    );
    ensure!(
        path.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'.' | b'_' | b'-')),
        "ssh_spot {field} {path:?} contains unsafe shell characters"
    );
    ensure!(
        path.split('/')
            .skip(1)
            .all(|c| !c.is_empty() && c != "." && c != ".."),
        "ssh_spot {field} {path:?} must be normalized without '.' or '..'"
    );
    Ok(())
}

fn validate_sha256_hex(value: &str, field: &str) -> Result<()> {
    ensure!(
        value.len() == 64
            && value
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')),
        "ssh_spot {field} must be 64 lowercase hex characters"
    );
    Ok(())
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis() as u64)
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    struct MockSshTransport {
        commands: Arc<Mutex<Vec<(String, String)>>>,
        binary_sha: String,
        remote_tags: Vec<String>,
        root_src: String,
        root_parent: String,
        mount_src: String,
        mount_parent: String,
        cleanup_verify_exit: i32,
        cleanup_verify_stdout: String,
    }

    impl MockSshTransport {
        fn new(binary_sha: &str) -> Self {
            Self {
                commands: Arc::new(Mutex::new(Vec::new())),
                binary_sha: binary_sha.to_string(),
                remote_tags: vec![
                    "TAG:Project=rustfs-rsi".to_string(),
                    "TAG:Owner=rustfs-rsi-harness".to_string(),
                ],
                root_src: "/dev/vda1".to_string(),
                root_parent: "vda".to_string(),
                mount_src: "/dev/vdb".to_string(),
                mount_parent: "vdb".to_string(),
                cleanup_verify_exit: 0,
                cleanup_verify_stdout:
                    "LEASE_CLEAN\nWATCHDOG_CLEAN\nCHAIN_CLEAN\nBITROT_CLEAN\nENOSPC_CLEAN\nDM_CLEAN\nactive\n"
                        .to_string(),
            }
        }
    }

    #[async_trait]
    impl SshTransport for MockSshTransport {
        async fn exec(
            &self,
            node: &SshSpotNodeSpec,
            remote_cmd: &str,
            _timeout: Duration,
        ) -> Result<SshExecOutput> {
            self.commands
                .lock()
                .unwrap()
                .push((node.node_id.clone(), remote_cmd.to_string()));
            if remote_cmd.starts_with("sha256sum ") {
                let mut out = format!(
                    "{}  {}\nROOT_SRC={}\nROOT_PARENT={}\n",
                    self.binary_sha, node.rustfs_binary_path, self.root_src, self.root_parent
                );
                for tag in &self.remote_tags {
                    out.push_str(tag);
                    out.push('\n');
                }
                for dev in &node.allowed_ephemeral_devices {
                    out.push_str(&format!(
                        "MOUNT_SRC:{}={}\nMOUNT_PARENT:{}={}\n",
                        dev.mount_path, self.mount_src, dev.mount_path, self.mount_parent
                    ));
                }
                Ok(SshExecOutput {
                    exit_code: 0,
                    stdout: out,
                    stderr: String::new(),
                })
            } else if remote_cmd.contains("CHAIN_CLEAN") {
                Ok(SshExecOutput {
                    exit_code: self.cleanup_verify_exit,
                    stdout: self.cleanup_verify_stdout.clone(),
                    stderr: String::new(),
                })
            } else {
                Ok(SshExecOutput {
                    exit_code: 0,
                    stdout: "ok\n".to_string(),
                    stderr: String::new(),
                })
            }
        }
    }

    fn sample_cluster(binary_sha: &str) -> SshSpotClusterConfig {
        SshSpotClusterConfig {
            run_id: "run-express-01".to_string(),
            lease_seconds: 120,
            required_tags: default_required_tags(),
            nodes: vec![SshSpotNodeSpec {
                node_id: "spot-a1-0".to_string(),
                host: "10.0.1.11".to_string(),
                ssh_port: 22,
                ssh_user: "root".to_string(),
                ssh_identity_file: None,
                availability_zone: "az-a".to_string(),
                pool_id: "A1".to_string(),
                rustfs_service: "rustfs.service".to_string(),
                rustfs_binary_path: "/usr/local/bin/rustfs".to_string(),
                expected_binary_sha256: binary_sha.to_string(),
                tags: default_required_tags(),
                root_block_device: "/dev/vda1".to_string(),
                allowed_ephemeral_devices: vec![SshSpotEphemeralDevice {
                    device_path: "/dev/vdb".to_string(),
                    mount_path: "/data/rustfs0".to_string(),
                    drive_uuid: Some("bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb".to_string()),
                }],
            }],
        }
    }

    #[test]
    fn device_whitelist_blocks_root_disks_shared_parents_system_mounts_and_option_flags() {
        let whitelist = vec![
            SshSpotEphemeralDevice {
                device_path: "/dev/vdb".to_string(),
                mount_path: "/data/rustfs0".to_string(),
                drive_uuid: None,
            },
            SshSpotEphemeralDevice {
                device_path: "/dev/vdb2".to_string(),
                mount_path: "/data/rustfs1".to_string(),
                drive_uuid: None,
            },
        ];
        assert!(
            validate_spot_ephemeral_device("/dev/vdb", "/data/rustfs0", "/dev/vda1", &whitelist)
                .is_ok()
        );
        // Shared parent physical disk (/dev/vdb1 root vs /dev/vdb2 target) MUST fail closed!
        assert!(
            validate_spot_ephemeral_device("/dev/vdb2", "/data/rustfs1", "/dev/vdb1", &whitelist)
                .is_err()
        );
        for (dev, mount) in [
            ("/dev/vda", "/data/rustfs0"),
            ("/dev/vda1", "/data/rustfs0"),
            ("/dev/sda", "/data/rustfs0"),
            ("/dev/nvme0n1", "/data/rustfs0"),
            ("/dev/nvme0n1p1", "/data/rustfs0"),
            ("/dev/vdc", "/data/rustfs0"),
            ("/dev/vdb", "/"),
            ("/dev/vdb", "/var"),
            ("/dev/vdb;rm -rf /", "/data/rustfs0"),
            ("/dev/vdb", "/data/../etc"),
        ] {
            assert!(
                validate_spot_ephemeral_device(dev, mount, "/dev/vda1", &whitelist).is_err(),
                "expected refusal for ({dev}, {mount})"
            );
        }
        // Leading '-' in host/user/node_id or unsafe sshIdentityFile must be rejected.
        let mut bad_host = sample_cluster(&"a".repeat(64));
        bad_host.nodes[0].host = "-oProxyCommand=id".to_string();
        assert!(bad_host.validate().is_err());

        let mut bad_key = sample_cluster(&"a".repeat(64));
        bad_key.nodes[0].ssh_identity_file = Some("../id_rsa".to_string());
        assert!(bad_key.validate().is_err());
    }

    #[tokio::test]
    async fn ownership_tags_remote_mount_and_binary_digest_fail_closed() {
        let sha = "a".repeat(64);
        let mut cluster = sample_cluster(&sha);
        cluster.nodes[0]
            .tags
            .insert("Owner".to_string(), "foreign-owner".to_string());
        assert!(cluster.validate().is_err());

        // Binary digest mismatch fails preflight.
        let wrong_digest_transport = MockSshTransport::new(&"f".repeat(64));
        let ctrl = SshSpotController::new(
            sample_cluster(&sha),
            wrong_digest_transport,
            Duration::from_secs(5),
        )
        .unwrap();
        let err = ctrl
            .preflight()
            .await
            .expect_err("binary digest mismatch must fail preflight");
        assert!(err.to_string().contains("binary digest mismatch"));

        // Missing remote host ownership tag fails preflight.
        let mut missing_tag_transport = MockSshTransport::new(&sha);
        missing_tag_transport.remote_tags.clear();
        let ctrl = SshSpotController::new(
            sample_cluster(&sha),
            missing_tag_transport,
            Duration::from_secs(5),
        )
        .unwrap();
        assert!(ctrl.preflight().await.is_err());

        // Unmounted directory falling back to root '/' fails preflight.
        let mut root_mount_transport = MockSshTransport::new(&sha);
        root_mount_transport.mount_src = "/dev/vda1".to_string();
        root_mount_transport.mount_parent = "vda".to_string();
        let ctrl = SshSpotController::new(
            sample_cluster(&sha),
            root_mount_transport,
            Duration::from_secs(5),
        )
        .unwrap();
        assert!(ctrl.preflight().await.is_err());
    }

    #[cfg(unix)]
    fn run_lease_script(root: &Path, script: &str) -> std::process::Output {
        // macOS lacks the util-linux CLI. Lock the inherited descriptor with
        // the same system call so the expiry race is also exercised locally.
        #[cfg(not(target_os = "linux"))]
        let script = script
            .replace("command -v flock", "command -v python3")
            .replace(
                "flock 9",
                r#"python3 -c "import fcntl; fcntl.flock(9, fcntl.LOCK_EX)""#,
            );
        std::process::Command::new("/bin/sh")
            .current_dir(root)
            .arg("-c")
            .arg(script.replace("/run/s3chaos-spot", "./state"))
            .output()
            .expect("run local lease script")
    }

    #[cfg(unix)]
    #[test]
    fn failed_disarm_keeps_watchdog_and_expiry_serializes_quoted_rollback() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let mut lease = SpotFaultLease::new("run-1", "node-1", 60, 1_000).unwrap();
        lease.lease_seconds = 1;
        let marker = root.join("rollback marker");
        let lease_file = root.join(format!("state/{}.lease", lease.lease_id));
        let pid_file = root.join(format!("state/{}.watchdog.pid", lease.lease_id));
        let rollback = "test -f ready && printf '%s' 'rolled back' >> 'rollback marker' && \
                        sleep 1 && printf '!' >> 'rollback marker'";
        let arm = lease.render_watchdog_arm_command(rollback);
        let disarm = lease.render_watchdog_disarm_command(rollback);
        let output = run_lease_script(root, &arm);
        assert!(output.status.success(), "{output:?}");
        let failed = run_lease_script(root, &disarm);
        assert!(!failed.status.success(), "{failed:?}");
        assert!(lease_file.exists() && pid_file.exists());
        assert!(!marker.exists());
        std::fs::write(root.join("ready"), "").unwrap();
        let deadline = std::time::Instant::now() + Duration::from_secs(8);
        while !marker.exists() && std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(
            marker.exists(),
            "watchdog did not retry the failed rollback"
        );
        let concurrent = run_lease_script(root, &disarm);
        assert!(concurrent.status.success(), "{concurrent:?}");
        assert!(!lease_file.exists() && !pid_file.exists());
        assert_eq!(std::fs::read_to_string(marker).unwrap(), "rolled back!");
    }

    #[cfg(unix)]
    #[test]
    fn failed_bitrot_restore_preserves_backup_and_allows_retry() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let cluster = sample_cluster(&"b".repeat(64));
        let node = &cluster.nodes[0];
        let lease = SpotFaultLease::new("run-1", &node.node_id, 60, 1_000).unwrap();
        let action = SshSpotFaultAction::ShardBitrot {
            target_node: node.node_id.clone(),
            device_path: "/dev/vdb".to_string(),
            mount_path: "./data".to_string(),
            relative_shard_paths: vec!["missing/first".to_string(), "second".to_string()],
            mode: SpotBitrotMode::ExceedParity { parity_shards: 1 },
            xor_mask: 0x5a,
        };
        let (_, rollback) = render_action_commands(node, &action, &lease).unwrap();
        let disarm = lease.render_watchdog_disarm_command(&rollback);
        let backup = root.join(format!("state/{}.bitrot", lease.lease_id));
        std::fs::create_dir_all(&backup).unwrap();
        let lease_file = root.join(format!("state/{}.lease", lease.lease_id));
        std::fs::write(&lease_file, &lease.lease_id).unwrap();
        std::fs::create_dir(root.join("data")).unwrap();
        std::fs::write(backup.join("shard-0.bak"), "first").unwrap();
        std::fs::write(backup.join("shard-1.bak"), "second").unwrap();

        let failed = run_lease_script(root, &disarm);
        assert!(!failed.status.success(), "{failed:?}");
        assert!(lease_file.exists());
        assert_eq!(std::fs::read(backup.join("shard-0.bak")).unwrap(), b"first");
        assert_eq!(std::fs::read(root.join("data/second")).unwrap(), b"second");
        assert!(!backup.join("shard-1.bak").exists());

        std::fs::create_dir(root.join("data/missing")).unwrap();
        let retry = run_lease_script(root, &disarm);
        assert!(retry.status.success(), "{retry:?}");
        assert_eq!(
            std::fs::read(root.join("data/missing/first")).unwrap(),
            b"first"
        );
        assert!(!backup.exists());
        assert!(!lease_file.exists());
        assert!(run_lease_script(root, &disarm).status.success());
    }

    #[tokio::test]
    async fn lease_watchdog_arms_auto_rollback_and_rejects_inactive_service_or_residuals() {
        let sha = "b".repeat(64);
        let cluster = sample_cluster(&sha);
        let transport = MockSshTransport::new(&sha);
        let log = Arc::clone(&transport.commands);
        let ctrl = SshSpotController::new(cluster, transport, Duration::from_secs(5)).unwrap();
        let preflight = ctrl.preflight().await.expect("preflight");
        assert_eq!(preflight.verified_nodes, vec!["spot-a1-0"]);

        let action = SshSpotFaultAction::ShardBitrot {
            target_node: "spot-a1-0".to_string(),
            device_path: "/dev/vdb".to_string(),
            mount_path: "/data/rustfs0".to_string(),
            relative_shard_paths: vec!["obj/part.1".to_string()],
            mode: SpotBitrotMode::SingleShard,
            xor_mask: 0x5a,
        };
        let active = ctrl.activate(&action).await.expect("activate bitrot");
        assert_eq!(active.lease.lease_seconds, 120);
        assert!(!active.lease.is_expired(active.lease.acquired_at_ms));
        assert!(active.lease.is_expired(active.lease.expires_at_ms));

        let receipt = ctrl.cleanup(&active).await.expect("cleanup");
        assert!(receipt.all_clean);
        receipt.validate().expect("valid cleanup receipt");

        {
            let commands = log.lock().unwrap();
            assert!(
                commands
                    .iter()
                    .any(|(_, cmd)| cmd.contains("nohup sh -c 'sleep 120;")),
                "auto-rollback watchdog must be armed before fault injection"
            );
            assert!(
                commands
                    .iter()
                    .any(|(_, cmd)| cmd.contains(".watchdog.pid")),
                "watchdog PID must be tracked and killed on disarm"
            );
        }

        // Regression test for P0-4: "inactive" contains substring "active" and MUST fail cleanup!
        let mut dead_service_transport = MockSshTransport::new(&sha);
        dead_service_transport.cleanup_verify_exit = 3;
        dead_service_transport.cleanup_verify_stdout =
            "LEASE_CLEAN\nWATCHDOG_CLEAN\nCHAIN_CLEAN\nBITROT_CLEAN\nENOSPC_CLEAN\nDM_CLEAN\ninactive\n"
                .to_string();
        let ctrl_dead = SshSpotController::new(
            sample_cluster(&sha),
            dead_service_transport,
            Duration::from_secs(5),
        )
        .unwrap();
        assert!(
            ctrl_dead.cleanup(&active).await.is_err(),
            "dead service reporting 'inactive' must NEVER pass cleanup"
        );

        // Residual dmsetup error target or ENOSPC fill file MUST fail cleanup!
        let mut residual_dm_transport = MockSshTransport::new(&sha);
        residual_dm_transport.cleanup_verify_stdout =
            "LEASE_CLEAN\nWATCHDOG_CLEAN\nCHAIN_CLEAN\nBITROT_CLEAN\nENOSPC_CLEAN\nDM_LEFT\nactive\n"
                .to_string();
        let ctrl_dm = SshSpotController::new(
            sample_cluster(&sha),
            residual_dm_transport,
            Duration::from_secs(5),
        )
        .unwrap();
        assert!(ctrl_dm.cleanup(&active).await.is_err());
    }

    #[tokio::test]
    async fn eio_rejects_a_different_mapper_before_any_remote_command() {
        let sha = "c".repeat(64);
        let mut cluster = sample_cluster(&sha);
        cluster.nodes[0].allowed_ephemeral_devices[0].device_path = "/dev/mapper/data".into();
        let transport = MockSshTransport::new(&sha);
        let commands = Arc::clone(&transport.commands);
        let ctrl = SshSpotController::new(cluster, transport, Duration::from_secs(5)).unwrap();
        let action = SshSpotFaultAction::DiskEioInject {
            target_node: "spot-a1-0".into(),
            device_path: "/dev/mapper/data".into(),
            mount_path: "/data/rustfs0".into(),
            dm_name: "other".into(),
        };
        let err = ctrl.activate(&action).await.unwrap_err();
        assert!(
            err.to_string()
                .contains("does not match allowlisted device")
        );
        assert!(commands.lock().unwrap().is_empty());
    }

    #[test]
    fn both_directions_cover_connections_initiated_by_either_peer() {
        let cluster = sample_cluster(&"b".repeat(64));
        let node = &cluster.nodes[0];
        let lease = SpotFaultLease::new("run-1", &node.node_id, 60, 1000).unwrap();
        let action = SshSpotFaultAction::IptablesPartition {
            target_node: node.node_id.clone(),
            blocked_peer_ips: vec!["192.0.2.8".into()],
            ports: vec![9000],
            direction: SpotPartitionDirection::Both,
        };
        let (apply, _) = render_action_commands(node, &action, &lease).unwrap();
        for peer in ["-s", "-d"] {
            for port in ["--sport", "--dport"] {
                assert!(apply.contains(&format!("{peer} 192.0.2.8 {port} 9000 -j DROP")));
            }
        }
    }

    #[test]
    fn response_drop_proxy_and_dm_eio_preserve_handshake_and_real_dm_table() {
        let sha = "c".repeat(64);
        let mut cluster = sample_cluster(&sha);
        cluster.nodes[0].allowed_ephemeral_devices[0].device_path =
            "/dev/mapper/rustfs-data0".into();
        let node = &cluster.nodes[0];
        let lease = SpotFaultLease::new("run-1", &node.node_id, 60, 1_000).unwrap();

        let (drop_apply, _) = render_action_commands(
            node,
            &SshSpotFaultAction::ResponseDropProxy {
                target_node: node.node_id.clone(),
                listen_port: 19000,
                upstream_port: 9000,
            },
            &lease,
        )
        .unwrap();
        assert!(drop_apply.contains("ESTABLISHED"));
        assert!(drop_apply.contains("HTTP/1.1 "));

        let (dm_apply, dm_rollback) = render_action_commands(
            node,
            &SshSpotFaultAction::DiskEioInject {
                target_node: node.node_id.clone(),
                device_path: "/dev/mapper/rustfs-data0".to_string(),
                mount_path: "/data/rustfs0".to_string(),
                dm_name: "rustfs-data0".to_string(),
            },
            &lease,
        )
        .unwrap();
        assert!(dm_apply.contains("dmsetup table 'rustfs-data0' >"));
        assert!(!dm_apply.contains("0 %s linear"));
        assert!(dm_rollback.contains("dmsetup reload 'rustfs-data0' <"));
    }

    #[test]
    fn exceed_parity_bitrot_rejects_under_counted_shards() {
        let sha = "c".repeat(64);
        let cluster = sample_cluster(&sha);
        let invalid = SshSpotFaultAction::ShardBitrot {
            target_node: "spot-a1-0".to_string(),
            device_path: "/dev/vdb".to_string(),
            mount_path: "/data/rustfs0".to_string(),
            relative_shard_paths: vec!["s1/part.1".to_string(), "s2/part.1".to_string()],
            mode: SpotBitrotMode::ExceedParity { parity_shards: 2 },
            xor_mask: 0xaa,
        };
        assert!(invalid.validate(&cluster).is_err());

        let valid = SshSpotFaultAction::ShardBitrot {
            target_node: "spot-a1-0".to_string(),
            device_path: "/dev/vdb".to_string(),
            mount_path: "/data/rustfs0".to_string(),
            relative_shard_paths: vec![
                "s1/part.1".to_string(),
                "s2/part.1".to_string(),
                "s3/part.1".to_string(),
            ],
            mode: SpotBitrotMode::ExceedParity { parity_shards: 2 },
            xor_mask: 0xaa,
        };
        assert!(valid.validate(&cluster).is_ok());
    }
}
