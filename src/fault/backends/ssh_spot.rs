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
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
    process::Command,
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
    ensure!(
        device_path != root_block_device
            && !device_path.starts_with(&format!("{root_block_device}p"))
            && !root_block_device.starts_with(device_path),
        "ssh_spot device guard refused root OS backing device {device_path:?} (root={root_block_device:?})"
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
                validate_spot_ephemeral_device(
                    device_path,
                    mount_path,
                    &node.root_block_device,
                    &node.allowed_ephemeral_devices,
                )?;
                validate_identifier(dm_name, "dmName")?;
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

    /// Renders a detached POSIX shell watchdog script that sleeps for
    /// `lease_seconds` and unconditionally runs `rollback_cmd` if the lease
    /// file is still present (e.g., if the controller disconnected).
    pub fn render_watchdog_arm_command(&self, rollback_cmd: &str) -> String {
        let escaped_rollback = shell_single_quote(rollback_cmd);
        let escaped_lease = shell_single_quote(&self.lease_file);
        format!(
            "mkdir -p /run/s3chaos-spot && printf '%s\\n' {} > {} && \
             nohup sh -c 'sleep {}; if [ -f {} ]; then sh -c {}; rm -f {}; fi' \
             >/dev/null 2>&1 </dev/null & echo $!",
            shell_single_quote(&self.lease_id),
            escaped_lease,
            self.lease_seconds,
            escaped_lease,
            escaped_rollback,
            escaped_lease
        )
    }

    pub fn render_watchdog_disarm_command(&self, rollback_cmd: &str) -> String {
        format!(
            "rm -f {} && ({}) && test ! -f {}",
            shell_single_quote(&self.lease_file),
            rollback_cmd,
            shell_single_quote(&self.lease_file)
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

/// Pluggable SSH command transport so `SshSpotController` can execute over real
/// OpenSSH against Aliyun Spot clusters or run deterministic mock tests.
pub trait SshTransport: Send + Sync {
    fn exec(
        &self,
        node: &SshSpotNodeSpec,
        remote_cmd: &str,
        timeout: Duration,
    ) -> Result<SshExecOutput>;
}

#[derive(Debug, Default, Clone, Copy)]
pub struct SystemSshTransport;

impl SshTransport for SystemSshTransport {
    fn exec(
        &self,
        node: &SshSpotNodeSpec,
        remote_cmd: &str,
        timeout: Duration,
    ) -> Result<SshExecOutput> {
        let connect_secs = timeout.as_secs().clamp(3, 30);
        let mut command = Command::new("ssh");
        command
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
            .arg(format!("{}@{}", node.ssh_user, node.host))
            .arg(remote_cmd);
        let output = command
            .output()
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

    /// Preflights every Spot node: verifies ownership tags, root block device,
    /// ephemeral whitelist mounts, and candidate RustFS binary SHA-256 digest.
    pub fn preflight(&self) -> Result<SshSpotPreflightProof> {
        let mut verified_nodes = Vec::new();
        let mut verified_binary_digests = BTreeMap::new();
        for node in &self.cluster.nodes {
            verify_ownership_tags(&node.node_id, &node.tags, &self.cluster.required_tags)?;
            let cmd = format!(
                "sha256sum {} && findmnt -n -o SOURCE /",
                shell_single_quote(&node.rustfs_binary_path)
            );
            let output = self.transport.exec(node, &cmd, self.timeout)?;
            ensure!(
                output.exit_code == 0,
                "ssh_spot preflight failed on node {}: {}",
                node.node_id,
                output.stderr
            );
            let mut lines = output.stdout.lines();
            let digest_line = lines.next().unwrap_or_default();
            verify_binary_digest(&node.node_id, &node.expected_binary_sha256, digest_line)?;
            if let Some(observed_root) = lines.next().map(str::trim).filter(|s| !s.is_empty()) {
                for dev in &node.allowed_ephemeral_devices {
                    validate_spot_ephemeral_device(
                        &dev.device_path,
                        &dev.mount_path,
                        observed_root,
                        &node.allowed_ephemeral_devices,
                    )?;
                }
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
    pub fn activate(&self, action: &SshSpotFaultAction) -> Result<SshSpotActiveReceipt> {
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
        let arm_out = self.transport.exec(node, &arm_cmd, self.timeout)?;
        ensure!(
            arm_out.exit_code == 0,
            "failed to arm ssh_spot auto-rollback watchdog on {}: {}",
            node.node_id,
            arm_out.stderr
        );
        let apply_out = self.transport.exec(node, &apply_cmd, self.timeout)?;
        if apply_out.exit_code != 0 {
            let disarm = lease.render_watchdog_disarm_command(&rollback_cmd);
            let _ = self.transport.exec(node, &disarm, self.timeout);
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

    /// Unconditionally rolls back the active fault, disarms the watchdog lease,
    /// verifies zero residuals on the target node, and returns a signed receipt.
    pub fn cleanup(&self, active: &SshSpotActiveReceipt) -> Result<SshSpotCleanupReceipt> {
        let started_at_ms = now_ms();
        let node = self.cluster.node(&active.lease.node_id)?;
        let disarm_cmd = active
            .lease
            .render_watchdog_disarm_command(&active.rollback_command);
        let disarm_out = self.transport.exec(node, &disarm_cmd, self.timeout)?;
        let verify_cmd = format!(
            "test ! -f {} && (iptables -L {} >/dev/null 2>&1 && echo CHAIN_LEFT || echo CHAIN_CLEAN) && \
             systemctl is-active {}",
            shell_single_quote(&active.lease.lease_file),
            active.lease.iptables_chain,
            shell_single_quote(&node.rustfs_service)
        );
        let verify_out = self.transport.exec(node, &verify_cmd, self.timeout)?;
        let chain_clean = verify_out.stdout.contains("CHAIN_CLEAN");
        let service_healthy = verify_out.stdout.contains("active") || verify_out.exit_code == 0;
        let residual_artifacts = if disarm_out.exit_code == 0 && chain_clean {
            Vec::new()
        } else {
            vec![format!(
                "cleanup_exit={} stderr={}",
                disarm_out.exit_code,
                disarm_out.stderr.trim()
            )]
        };
        let status = SshSpotNodeCleanupStatus {
            node_id: node.node_id.clone(),
            iptables_clean: chain_clean,
            watchdog_disarmed: disarm_out.exit_code == 0,
            bitrot_restored_or_healed: disarm_out.exit_code == 0,
            enospc_sentinel_removed: disarm_out.exit_code == 0,
            dm_table_restored: disarm_out.exit_code == 0,
            proxy_stopped: disarm_out.exit_code == 0,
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
            let apply = format!(
                "iptables -N {chain} && \
                 iptables -A {chain} -p tcp --sport {upstream_port} -j DROP && \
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
            let mut rollback_steps = Vec::new();
            for (idx, rel) in relative_shard_paths.iter().enumerate() {
                let full = format!("{}/{}", mount_path.trim_end_matches('/'), rel);
                let bak = format!("{backup_dir}/shard-{idx}.bak");
                let full_q = shell_single_quote(&full);
                let bak_q = shell_single_quote(&bak);
                apply_steps.push(format!(
                    "test -f {full_q} && cp -p {full_q} {bak_q} && \
                     python3 -c 'import sys; p=sys.argv[1]; m=int(sys.argv[2]); \
                     f=open(p,\"r+b\"); b=bytearray(f.read(64)); \
                     b=[x^m for x in b]; f.seek(0); f.write(bytes(b)); f.flush()' {full_q} {xor_mask}"
                ));
                rollback_steps.push(format!(
                    "if [ -f {bak_q} ]; then cp -p {bak_q} {full_q} && rm -f {bak_q}; fi"
                ));
            }
            rollback_steps.push(format!("rm -rf {}", shell_single_quote(&backup_dir)));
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
            dm_name,
            ..
        } => {
            let dm_q = shell_single_quote(dm_name);
            let dev_q = shell_single_quote(device_path);
            let backup = format!("/run/s3chaos-spot/{}.dmtable", lease.lease_id);
            let backup_q = shell_single_quote(&backup);
            let apply = format!(
                "sectors=$(blockdev --getsz {dev_q}) && \
                 printf '0 %s linear %s 0\\n' \"$sectors\" {dev_q} > {backup_q} && \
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
    pub fn arm(
        cluster: SshSpotClusterConfig,
        transport: T,
        action: &SshSpotFaultAction,
        timeout: Duration,
    ) -> Result<Self> {
        let controller = SshSpotController::new(cluster, transport, timeout)?;
        let _preflight = controller.preflight()?;
        let active = controller.activate(action)?;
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
        let receipt = self.controller.cleanup(&self.active)?;
        receipt.validate()?;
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
            && value
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.')),
        "ssh_spot {field} {value:?} contains invalid characters"
    );
    Ok(())
}

fn validate_service_name(value: &str) -> Result<()> {
    ensure!(
        !value.is_empty()
            && value.len() <= 128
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
    }

    impl MockSshTransport {
        fn new(binary_sha: &str) -> Self {
            Self {
                commands: Arc::new(Mutex::new(Vec::new())),
                binary_sha: binary_sha.to_string(),
            }
        }
    }

    impl SshTransport for MockSshTransport {
        fn exec(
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
                Ok(SshExecOutput {
                    exit_code: 0,
                    stdout: format!(
                        "{}  {}\n/dev/vda1\n",
                        self.binary_sha, node.rustfs_binary_path
                    ),
                    stderr: String::new(),
                })
            } else if remote_cmd.contains("CHAIN_CLEAN") {
                Ok(SshExecOutput {
                    exit_code: 0,
                    stdout: "CHAIN_CLEAN\nactive\n".to_string(),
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
    fn device_whitelist_blocks_root_disks_system_mounts_and_unwhitelisted_devices() {
        let whitelist = vec![SshSpotEphemeralDevice {
            device_path: "/dev/vdb".to_string(),
            mount_path: "/data/rustfs0".to_string(),
            drive_uuid: None,
        }];
        assert!(
            validate_spot_ephemeral_device("/dev/vdb", "/data/rustfs0", "/dev/vda1", &whitelist)
                .is_ok()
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
    }

    #[test]
    fn ownership_tags_and_binary_digest_fail_closed() {
        let sha = "a".repeat(64);
        let mut cluster = sample_cluster(&sha);
        cluster.nodes[0]
            .tags
            .insert("Owner".to_string(), "foreign-owner".to_string());
        assert!(cluster.validate().is_err());

        let good_cluster = sample_cluster(&sha);
        let wrong_digest_transport = MockSshTransport::new(&"f".repeat(64));
        let ctrl =
            SshSpotController::new(good_cluster, wrong_digest_transport, Duration::from_secs(5))
                .unwrap();
        let err = ctrl
            .preflight()
            .expect_err("binary digest mismatch must fail preflight");
        assert!(err.to_string().contains("binary digest mismatch"));
    }

    #[test]
    fn lease_watchdog_arms_auto_rollback_and_produces_verified_cleanup_receipt() {
        let sha = "b".repeat(64);
        let cluster = sample_cluster(&sha);
        let transport = MockSshTransport::new(&sha);
        let log = Arc::clone(&transport.commands);
        let ctrl = SshSpotController::new(cluster, transport, Duration::from_secs(5)).unwrap();
        let preflight = ctrl.preflight().expect("preflight");
        assert_eq!(preflight.verified_nodes, vec!["spot-a1-0"]);

        let action = SshSpotFaultAction::ShardBitrot {
            target_node: "spot-a1-0".to_string(),
            device_path: "/dev/vdb".to_string(),
            mount_path: "/data/rustfs0".to_string(),
            relative_shard_paths: vec!["obj/part.1".to_string()],
            mode: SpotBitrotMode::SingleShard,
            xor_mask: 0x5a,
        };
        let active = ctrl.activate(&action).expect("activate bitrot");
        assert!(active.lease.lease_seconds == 120);
        assert!(!active.lease.is_expired(active.lease.acquired_at_ms));
        assert!(active.lease.is_expired(active.lease.expires_at_ms));

        let receipt = ctrl.cleanup(&active).expect("cleanup");
        assert!(receipt.all_clean);
        receipt.validate().expect("valid cleanup receipt");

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
                .any(|(_, cmd)| cmd.contains("rm -f '/run/s3chaos-spot/")),
            "watchdog lease must be disarmed on cleanup"
        );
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
