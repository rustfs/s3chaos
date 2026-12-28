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
use serde_json::Value;
use std::path::PathBuf;
use std::time::Duration;

use crate::fault::{
    plan::FaultInjectionParameters,
    storage_recovery::StorageRecoveryCase,
    workload::{WorkloadHotspot, WorkloadOperationMix, WorkloadPayloadDistribution},
};
use crate::framework::{command::CommandSpec, config::ClusterTestConfig, kubectl::Kubectl};

pub const DEFAULT_FAULT_NAMESPACE: &str = "rustfs-fault-test";
pub const DEFAULT_FAULT_TENANT: &str = "fault-test-tenant";
pub const DEFAULT_CHAOS_NAMESPACE: &str = "chaos-mesh";
pub const DEFAULT_OPERATOR_NAMESPACE: &str = "rustfs-system";
pub const DEFAULT_OPERATOR_IMAGE_MATCH: &str = "rustfs/operator";
pub const DEFAULT_WORKLOAD_OBJECTS: usize = 40_000;
pub const DEFAULT_WORKLOAD_CONCURRENCY: usize = 80;
pub const DEFAULT_PREFILL_CONCURRENCY: usize = 16;
pub const DEFAULT_RUSTFS_POD_COUNT: usize = 4;
pub const DEFAULT_RUSTFS_VOLUME_PATH: &str = "/data/rustfs0";
pub const DEFAULT_RUSTFS_POD_STABLE_WINDOW_SECONDS: u64 = 60;
pub const DEFAULT_FAULT_DURATION_SECONDS: u64 = 7_200;
pub const DEFAULT_REQUEST_TIMEOUT_SECONDS: u64 = 30;
pub const DEFAULT_MIN_AVAILABILITY_PERCENT: u8 =
    crate::fault::scenarios::AVAILABILITY_FLOOR_PERCENT;
pub const DEFAULT_ACK_OPERATION_TIMEOUT_MS: u64 = 30_000;
pub const MAX_ACK_TO_FAULT_MS: u64 = 1_000;
pub const DEFAULT_MAX_ACK_TO_FAULT_MS: u64 = MAX_ACK_TO_FAULT_MS;
pub const DEFAULT_RECOVERY_STABILITY_REREAD_SECONDS: u64 = 60;
pub const MAX_RECOVERY_STABILITY_REREAD_SECONDS: u64 = 120;
pub const DEFAULT_CLUSTER_TIMEOUT_SECONDS: u64 = 300;
pub const DEFAULT_WARP_DURATION_SECONDS: u64 = 60;
pub const DEFAULT_DM_HELPER_IMAGE: &str = "rancher/mirrored-library-busybox:1.37.0";
pub const DEFAULT_LAZYFS_BINARY: &str = "/usr/local/bin/lazyfs";
pub const MIN_WORKLOAD_OBJECTS: usize = 12;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FaultWorkloadProfile {
    pub object_count: usize,
    pub concurrency: usize,
}

impl FaultWorkloadProfile {
    pub fn new(object_count: usize, concurrency: usize) -> Result<Self> {
        let profile = Self {
            object_count,
            concurrency,
        };
        profile.validate()?;
        Ok(profile)
    }

    pub fn validate(self) -> Result<()> {
        ensure!(
            self.object_count >= MIN_WORKLOAD_OBJECTS,
            "RUSTFS_FAULT_TEST_WORKLOAD_OBJECTS must be at least {MIN_WORKLOAD_OBJECTS}"
        );
        ensure!(
            (1..=self.object_count).contains(&self.concurrency),
            "RUSTFS_FAULT_TEST_WORKLOAD_CONCURRENCY must be between 1 and RUSTFS_FAULT_TEST_WORKLOAD_OBJECTS ({})",
            self.object_count
        );
        Ok(())
    }
}

#[derive(Debug, Clone)]
pub struct FaultTestConfig {
    pub cluster: ClusterTestConfig,
    pub expected_context: Option<String>,
    pub destructive_enabled: bool,
    /// Explicit single-run opt-in used to calibrate a planned admin scenario
    /// before its catalog status is promoted. FaultSuite resolution never
    /// consumes this flag and continues to reject every planned scenario.
    pub qualify_planned_admin: bool,
    /// Explicit single-run opt-in for one exact planned storage-recovery case.
    /// Ordinary suite resolution never consumes this flag.
    pub qualify_planned_storage: bool,
    pub storage_recovery_case: Option<StorageRecoveryCase>,
    /// Closed JSON description of run-owned Local PVs. The final entry is the
    /// held-back replacement; all preceding entries seed the dedicated Tenant.
    pub storage_local_pvs_json: Option<String>,
    /// Image containing `/usr/local/bin/s3chaos-storage-helper`; mandatory
    /// only for explicit storage qualification.
    pub storage_recovery_helper_image: Option<String>,
    /// Strict, operator-reviewed target description for planned storage cases.
    /// The runner re-reads every named Kubernetes generation before use.
    pub storage_recovery_target_config: Option<PathBuf>,
    pub scenario: String,
    pub scenario_parameters: FaultInjectionParameters,
    pub duration: Duration,
    pub percent: u8,
    pub percent_overridden: bool,
    pub workload: FaultWorkloadProfile,
    pub workload_operation_mix: WorkloadOperationMix,
    pub workload_payload_distribution: Option<WorkloadPayloadDistribution>,
    pub workload_hotspot: Option<WorkloadHotspot>,
    pub prefill_concurrency: usize,
    pub workload_seed: Option<u64>,
    pub request_timeout: Duration,
    pub ack_calibration: Option<crate::fault::acknowledged_mutation::AckCalibrationMode>,
    pub ack_operation_timeout: Duration,
    pub max_ack_to_fault: Duration,
    pub recovery_stability_reread: Duration,
    pub expected_rustfs_pod_count: usize,
    pub rustfs_volume_path: String,
    pub rustfs_pod_stable_window: Duration,
    pub use_cluster_ip: bool,
    pub require_client_disruption: bool,
    pub workload_versioning: bool,
    /// Percentage (0-100) of prefill objects created as zero-byte
    /// directory-marker keys (trailing `/`). 0 keeps the historical
    /// object-only prefill.
    pub workload_directory_marker_percent: u8,
    /// Percentage (0-100) of mixed-workload GETs issued as ranged reads.
    /// 0 keeps the historical whole-object-only behavior.
    pub workload_ranged_get_percent: u8,
    /// Minimum per-operation-family success percentage (0-100) the mixed
    /// workload must reach while the fault is active for scenarios whose
    /// impact policy requires availability. The default leaves a small margin
    /// for port-forward reconnects; live calibration may tighten it to 100.
    pub min_availability_percent: u8,
    /// RustFS operator Deployment (in `cluster.operator_namespace`) that
    /// `cluster-cold-restart` scales to zero while it holds the outage, so
    /// the operator cannot reconcile the StatefulSet replica count back.
    pub operator_deployment: Option<String>,
    /// Substring a container image of that Deployment must contain before
    /// it is paused, so a mistyped name can never scale a foreign workload.
    pub operator_image_match: String,
    pub quorum_dm_targets: Option<PathBuf>,
    pub dm_name: Option<String>,
    pub dm_node: Option<String>,
    pub dm_mount_path: Option<String>,
    pub dm_fault_table: Option<String>,
    pub dm_recovery_table: Option<String>,
    pub dm_helper_image: String,
    pub dm_observer_pod: Option<String>,
    pub dm_observer_namespace: Option<String>,
    pub device_mapper_destructive_enabled: bool,
    pub lazyfs_node: Option<String>,
    pub lazyfs_mount_path: Option<String>,
    pub lazyfs_root_dir: Option<String>,
    pub lazyfs_binary: String,
    pub lazyfs_destructive_enabled: bool,
    pub host_mutation_allowed_nodes: Vec<String>,
    pub host_mutation_allowed_devices: Vec<String>,
    pub host_mutation_allowed_persistent_volumes: Vec<String>,
    pub host_mutation_state_file: Option<PathBuf>,
    pub host_mutation_state_token: Option<String>,
    pub warp_duration: Duration,
    pub chaos_namespace: String,
}

impl FaultTestConfig {
    pub(crate) fn from_suite_env(suite: &crate::fault::suite::ResolvedFaultSuite) -> Result<Self> {
        use crate::fault::express_scenarios::ExpressFaultBackend;

        // The catalog backend is shared by both Express targets. Omitted
        // parameters default to Kubernetes and must keep its context guards.
        let ssh_only = !suite.scenarios.is_empty()
            && suite.scenarios.iter().all(|scenario| {
                scenario.execution_type == "express"
                    && matches!(&scenario.params, FaultInjectionParameters::Express(params)
                        if params.backend == ExpressFaultBackend::SshSpot)
            });
        if !ssh_only {
            return Self::from_env();
        }
        Self::from_runtime_env(
            |name| std::env::var(name).ok(),
            ExpressFaultBackend::SshSpot.as_str().into(),
            None,
            String::new(),
            String::new(),
        )
    }

    pub fn from_env() -> Result<Self> {
        let context = match std::env::var("S3CHAOS_TARGET_CONTEXT") {
            Ok(value) => {
                ensure!(
                    !value.trim().is_empty(),
                    "S3CHAOS_TARGET_CONTEXT must not be empty"
                );
                value
            }
            Err(_) => current_context()?,
        };
        Self::from_env_with(|name| std::env::var(name).ok(), context)
    }

    fn from_env_with<F>(get_env: F, context: String) -> Result<Self>
    where
        F: Fn(&str) -> Option<String>,
    {
        let expected_context = env_optional(&get_env, "RUSTFS_FAULT_TEST_EXPECTED_CONTEXT");
        if let Some(expected) = expected_context.as_deref() {
            ensure!(
                context == expected,
                "current context {context:?} does not match RUSTFS_FAULT_TEST_EXPECTED_CONTEXT {expected:?}"
            );
        }
        ensure!(
            !context.starts_with("kind-"),
            "fault tests require a real Kubernetes or K3s cluster; current context {context:?} is a Kind context"
        );

        let storage_class = required_env(&get_env, "RUSTFS_FAULT_TEST_STORAGE_CLASS")?;
        let rustfs_image = required_env(&get_env, "RUSTFS_FAULT_TEST_SERVER_IMAGE")?;
        Self::from_runtime_env(
            get_env,
            context,
            expected_context,
            storage_class,
            rustfs_image,
        )
    }

    fn from_runtime_env<F>(
        get_env: F,
        context: String,
        expected_context: Option<String>,
        storage_class: String,
        rustfs_image: String,
    ) -> Result<Self>
    where
        F: Fn(&str) -> Option<String>,
    {
        let namespace = env_or(
            &get_env,
            "RUSTFS_FAULT_TEST_NAMESPACE",
            DEFAULT_FAULT_NAMESPACE,
        );
        let scenario = env_or(&get_env, "RUSTFS_FAULT_TEST_SCENARIO", "io-eio");
        let default_percent = default_percent_for_scenario(&scenario);
        let workload = FaultWorkloadProfile::new(
            env_usize(
                &get_env,
                "RUSTFS_FAULT_TEST_WORKLOAD_OBJECTS",
                DEFAULT_WORKLOAD_OBJECTS,
            )?,
            env_usize(
                &get_env,
                "RUSTFS_FAULT_TEST_WORKLOAD_CONCURRENCY",
                DEFAULT_WORKLOAD_CONCURRENCY,
            )?,
        )?;
        let prefill_concurrency = env_usize(
            &get_env,
            "RUSTFS_FAULT_TEST_PREFILL_CONCURRENCY",
            workload.concurrency.min(DEFAULT_PREFILL_CONCURRENCY),
        )?;
        ensure!(
            (1..=workload.object_count).contains(&prefill_concurrency),
            "RUSTFS_FAULT_TEST_PREFILL_CONCURRENCY must be between 1 and RUSTFS_FAULT_TEST_WORKLOAD_OBJECTS ({})",
            workload.object_count
        );
        let expected_rustfs_pod_count = env_usize(
            &get_env,
            "RUSTFS_FAULT_TEST_RUSTFS_POD_COUNT",
            DEFAULT_RUSTFS_POD_COUNT,
        )?;
        ensure!(
            expected_rustfs_pod_count > 0,
            "RUSTFS_FAULT_TEST_RUSTFS_POD_COUNT must be greater than zero"
        );
        let rustfs_volume_path = env_or(
            &get_env,
            "RUSTFS_FAULT_TEST_RUSTFS_VOLUME_PATH",
            DEFAULT_RUSTFS_VOLUME_PATH,
        );
        validate_rustfs_volume_path(&rustfs_volume_path)?;
        let cluster_timeout_seconds = env_u64(
            &get_env,
            "RUSTFS_FAULT_TEST_TIMEOUT_SECONDS",
            DEFAULT_CLUSTER_TIMEOUT_SECONDS,
        )?;
        let recovery_stability_reread_seconds = env_u64(
            &get_env,
            "RUSTFS_FAULT_TEST_RECOVERY_STABILITY_REREAD_SECONDS",
            DEFAULT_RECOVERY_STABILITY_REREAD_SECONDS,
        )?;
        ensure!(
            (1..=MAX_RECOVERY_STABILITY_REREAD_SECONDS)
                .contains(&recovery_stability_reread_seconds),
            "RUSTFS_FAULT_TEST_RECOVERY_STABILITY_REREAD_SECONDS must be between 1 and {MAX_RECOVERY_STABILITY_REREAD_SECONDS}"
        );
        let rustfs_pod_stable_window_seconds = env_u64(
            &get_env,
            "RUSTFS_FAULT_TEST_RUSTFS_POD_STABLE_WINDOW_SECONDS",
            DEFAULT_RUSTFS_POD_STABLE_WINDOW_SECONDS,
        )?;
        ensure!(
            rustfs_pod_stable_window_seconds > 0,
            "RUSTFS_FAULT_TEST_RUSTFS_POD_STABLE_WINDOW_SECONDS must be greater than zero"
        );
        ensure!(
            rustfs_pod_stable_window_seconds < cluster_timeout_seconds,
            "RUSTFS_FAULT_TEST_RUSTFS_POD_STABLE_WINDOW_SECONDS must be less than RUSTFS_FAULT_TEST_TIMEOUT_SECONDS"
        );
        let ack_operation_timeout_ms = env_u64(
            &get_env,
            "RUSTFS_FAULT_TEST_ACK_OPERATION_TIMEOUT_MS",
            DEFAULT_ACK_OPERATION_TIMEOUT_MS,
        )?;
        ensure!(
            ack_operation_timeout_ms > 0,
            "RUSTFS_FAULT_TEST_ACK_OPERATION_TIMEOUT_MS must be greater than zero"
        );
        let max_ack_to_fault_ms = env_u64(
            &get_env,
            "RUSTFS_FAULT_TEST_MAX_ACK_TO_FAULT_MS",
            DEFAULT_MAX_ACK_TO_FAULT_MS,
        )?;
        ensure!(
            (1..=MAX_ACK_TO_FAULT_MS).contains(&max_ack_to_fault_ms),
            "RUSTFS_FAULT_TEST_MAX_ACK_TO_FAULT_MS must be between 1 and {MAX_ACK_TO_FAULT_MS}"
        );
        let cluster = ClusterTestConfig {
            context,
            operator_namespace: env_or(
                &get_env,
                "RUSTFS_FAULT_TEST_OPERATOR_NAMESPACE",
                DEFAULT_OPERATOR_NAMESPACE,
            ),
            test_namespace_prefix: namespace.clone(),
            test_namespace: namespace,
            tenant_name: env_or(&get_env, "RUSTFS_FAULT_TEST_TENANT", DEFAULT_FAULT_TENANT),
            storage_class,
            rustfs_image,
            rustfs_env: env_vars(&get_env, "RUSTFS_FAULT_TEST_SERVER_ENV")?,
            artifacts_dir: PathBuf::from(env_or(
                &get_env,
                "RUSTFS_FAULT_TEST_ARTIFACTS",
                "target/fault-tests/artifacts",
            )),
            pod_management_policy: None,
            timeout: Duration::from_secs(cluster_timeout_seconds),
            tenant_storage_request: env_or(
                &get_env,
                "RUSTFS_FAULT_TEST_TENANT_STORAGE_REQUEST",
                "100Gi",
            ),
            tenant_spread_across_hosts: env_bool_or(
                &get_env,
                "RUSTFS_FAULT_TEST_TENANT_SPREAD_ACROSS_HOSTS",
                true,
            )?,
            tenant_unsafe_bypass_disk_check: env_bool_or(
                &get_env,
                "RUSTFS_FAULT_TEST_TENANT_UNSAFE_BYPASS_DISK_CHECK",
                false,
            )?,
        };

        Ok(Self {
            cluster,
            expected_context,
            destructive_enabled: env_bool(&get_env, "RUSTFS_FAULT_TEST_DESTRUCTIVE")?,
            qualify_planned_admin: env_bool(&get_env, "RUSTFS_FAULT_TEST_QUALIFY_PLANNED_ADMIN")?,
            qualify_planned_storage: env_bool(
                &get_env,
                "RUSTFS_FAULT_TEST_QUALIFY_PLANNED_STORAGE",
            )?,
            storage_recovery_case: env_optional(
                &get_env,
                "RUSTFS_FAULT_TEST_STORAGE_RECOVERY_CASE",
            )
            .map(|value| StorageRecoveryCase::parse(&value))
            .transpose()?
            .or_else(|| StorageRecoveryCase::default_for_scenario(&scenario)),
            storage_local_pvs_json: env_optional(
                &get_env,
                "RUSTFS_FAULT_TEST_STATIC_LOCAL_PVS_JSON",
            ),
            storage_recovery_helper_image: env_optional(
                &get_env,
                "RUSTFS_FAULT_TEST_STORAGE_HELPER_IMAGE",
            ),
            storage_recovery_target_config: env_optional(
                &get_env,
                "RUSTFS_FAULT_TEST_STORAGE_RECOVERY_TARGET_CONFIG",
            )
            .map(PathBuf::from),
            scenario,
            scenario_parameters: FaultInjectionParameters::Default,
            duration: Duration::from_secs(env_u64(
                &get_env,
                "RUSTFS_FAULT_TEST_DURATION_SECONDS",
                DEFAULT_FAULT_DURATION_SECONDS,
            )?),
            percent: env_u8(&get_env, "RUSTFS_FAULT_TEST_PERCENT", default_percent)?,
            percent_overridden: env_optional(&get_env, "RUSTFS_FAULT_TEST_PERCENT").is_some(),
            workload,
            workload_operation_mix: WorkloadOperationMix::default(),
            workload_payload_distribution: None,
            workload_hotspot: None,
            prefill_concurrency,
            workload_seed: env_optional_u64(&get_env, "RUSTFS_FAULT_TEST_SEED")?,
            request_timeout: Duration::from_secs(env_u64(
                &get_env,
                "RUSTFS_FAULT_TEST_REQUEST_TIMEOUT_SECONDS",
                DEFAULT_REQUEST_TIMEOUT_SECONDS,
            )?),
            ack_calibration: None,
            ack_operation_timeout: Duration::from_millis(ack_operation_timeout_ms),
            max_ack_to_fault: Duration::from_millis(max_ack_to_fault_ms),
            recovery_stability_reread: Duration::from_secs(recovery_stability_reread_seconds),
            expected_rustfs_pod_count,
            rustfs_volume_path,
            rustfs_pod_stable_window: Duration::from_secs(rustfs_pod_stable_window_seconds),
            use_cluster_ip: env_bool(&get_env, "RUSTFS_FAULT_TEST_USE_CLUSTER_IP")?,
            require_client_disruption: env_bool(
                &get_env,
                "RUSTFS_FAULT_TEST_REQUIRE_CLIENT_DISRUPTION",
            )?,
            workload_versioning: env_bool(&get_env, "RUSTFS_FAULT_TEST_WORKLOAD_VERSIONING")?,
            workload_directory_marker_percent: {
                let percent = env_u8(
                    &get_env,
                    "RUSTFS_FAULT_TEST_WORKLOAD_DIRECTORY_MARKER_PERCENT",
                    0,
                )?;
                ensure!(
                    percent <= 100,
                    "RUSTFS_FAULT_TEST_WORKLOAD_DIRECTORY_MARKER_PERCENT must be between 0 and 100"
                );
                percent
            },
            min_availability_percent: {
                let percent = env_u8(
                    &get_env,
                    "RUSTFS_FAULT_TEST_MIN_AVAILABILITY_PERCENT",
                    DEFAULT_MIN_AVAILABILITY_PERCENT,
                )?;
                // The env override may tighten the catalog floor for a run but
                // never relax it: a lower floor would let the availability
                // report validate against a threshold the catalog never agreed to.
                ensure!(
                    (DEFAULT_MIN_AVAILABILITY_PERCENT..=100).contains(&percent),
                    "RUSTFS_FAULT_TEST_MIN_AVAILABILITY_PERCENT must be between {DEFAULT_MIN_AVAILABILITY_PERCENT} (the catalog availability floor) and 100"
                );
                percent
            },
            operator_deployment: env_optional(&get_env, "RUSTFS_FAULT_TEST_OPERATOR_DEPLOYMENT"),
            operator_image_match: env_or(
                &get_env,
                "RUSTFS_FAULT_TEST_OPERATOR_IMAGE_MATCH",
                DEFAULT_OPERATOR_IMAGE_MATCH,
            ),
            workload_ranged_get_percent: {
                let percent = env_u8(&get_env, "RUSTFS_FAULT_TEST_WORKLOAD_RANGED_GET_PERCENT", 0)?;
                ensure!(
                    percent <= 100,
                    "RUSTFS_FAULT_TEST_WORKLOAD_RANGED_GET_PERCENT must be between 0 and 100"
                );
                percent
            },
            quorum_dm_targets: env_optional(&get_env, "RUSTFS_FAULT_TEST_QUORUM_DM_TARGETS")
                .map(PathBuf::from),
            dm_name: env_optional(&get_env, "RUSTFS_FAULT_TEST_DM_NAME"),
            dm_node: env_optional(&get_env, "RUSTFS_FAULT_TEST_DM_NODE"),
            dm_mount_path: env_optional(&get_env, "RUSTFS_FAULT_TEST_DM_MOUNT_PATH"),
            dm_fault_table: env_optional(&get_env, "RUSTFS_FAULT_TEST_DM_FAULT_TABLE"),
            dm_recovery_table: env_optional(&get_env, "RUSTFS_FAULT_TEST_DM_RECOVERY_TABLE"),
            dm_helper_image: env_or(
                &get_env,
                "RUSTFS_FAULT_TEST_DM_HELPER_IMAGE",
                DEFAULT_DM_HELPER_IMAGE,
            ),
            dm_observer_pod: env_optional(&get_env, "RUSTFS_FAULT_TEST_DM_OBSERVER_POD"),
            dm_observer_namespace: env_optional(
                &get_env,
                "RUSTFS_FAULT_TEST_DM_OBSERVER_NAMESPACE",
            ),
            device_mapper_destructive_enabled: env_bool(
                &get_env,
                "RUSTFS_FAULT_TEST_DEVICE_MAPPER_DESTRUCTIVE",
            )?,
            lazyfs_node: env_optional(&get_env, "RUSTFS_FAULT_TEST_LAZYFS_NODE"),
            lazyfs_mount_path: env_optional(&get_env, "RUSTFS_FAULT_TEST_LAZYFS_MOUNT_PATH"),
            lazyfs_root_dir: env_optional(&get_env, "RUSTFS_FAULT_TEST_LAZYFS_ROOT_DIR"),
            lazyfs_binary: env_or(
                &get_env,
                "RUSTFS_FAULT_TEST_LAZYFS_BINARY",
                DEFAULT_LAZYFS_BINARY,
            ),
            lazyfs_destructive_enabled: env_bool(&get_env, "RUSTFS_FAULT_TEST_LAZYFS_DESTRUCTIVE")?,
            host_mutation_allowed_nodes: env_list(
                &get_env,
                "RUSTFS_FAULT_TEST_HOST_NODE_ALLOWLIST",
            ),
            host_mutation_allowed_devices: env_list(
                &get_env,
                "RUSTFS_FAULT_TEST_HOST_DEVICE_ALLOWLIST",
            ),
            host_mutation_allowed_persistent_volumes: env_list(
                &get_env,
                "RUSTFS_FAULT_TEST_HOST_PV_ALLOWLIST",
            ),
            host_mutation_state_file: env_optional(
                &get_env,
                "RUSTFS_FAULT_TEST_HOST_MUTATION_STATE_FILE",
            )
            .map(PathBuf::from),
            host_mutation_state_token: env_optional(
                &get_env,
                "RUSTFS_FAULT_TEST_HOST_MUTATION_STATE_TOKEN",
            ),
            warp_duration: Duration::from_secs(env_u64(
                &get_env,
                "RUSTFS_FAULT_TEST_WARP_DURATION_SECONDS",
                DEFAULT_WARP_DURATION_SECONDS,
            )?),
            chaos_namespace: env_or(
                &get_env,
                "RUSTFS_FAULT_TEST_CHAOS_NAMESPACE",
                DEFAULT_CHAOS_NAMESPACE,
            ),
        })
    }

    pub fn require_destructive_enabled(&self) -> Result<()> {
        ensure!(
            self.destructive_enabled,
            "destructive fault tests are disabled; run through a s3chaos fault Make target or set RUSTFS_FAULT_TEST_DESTRUCTIVE=1 explicitly"
        );
        Ok(())
    }

    pub fn validate_cluster(&self, allow_static_storage: bool) -> Result<()> {
        Kubectl::new(&self.cluster)
            .command(["get", "crd", "tenants.rustfs.com"])
            .run_checked()
            .context("RustFS Tenant CRD tenants.rustfs.com is required")?;

        let output = Kubectl::new(&self.cluster)
            .command([
                "get",
                "storageclass",
                &self.cluster.storage_class,
                "-o",
                "json",
            ])
            .run_checked()
            .with_context(|| {
                format!(
                    "fault-test StorageClass {:?} is required",
                    self.cluster.storage_class
                )
            })?;
        validate_storage_class(&output.stdout, allow_static_storage)
    }

    #[cfg(test)]
    pub(crate) fn for_test(context: &str, storage_class: &str) -> Self {
        Self::from_env_with(
            |name| match name {
                "RUSTFS_FAULT_TEST_STORAGE_CLASS" => Some(storage_class.to_string()),
                "RUSTFS_FAULT_TEST_SERVER_IMAGE" => Some("rustfs/rustfs:test".to_string()),
                _ => None,
            },
            context.to_string(),
        )
        .expect("fault test config")
    }
}

pub fn default_percent_for_scenario(scenario: &str) -> u8 {
    if scenario == "disk-full" || scenario == "io-read-only" {
        100
    } else {
        20
    }
}

pub(crate) fn validate_rustfs_volume_path(value: &str) -> Result<()> {
    ensure!(
        value.starts_with('/') && value != "/",
        "RUSTFS_FAULT_TEST_RUSTFS_VOLUME_PATH must be an absolute non-root path"
    );
    ensure!(
        !value.contains(['\n', '\r']),
        "RUSTFS_FAULT_TEST_RUSTFS_VOLUME_PATH must not contain newlines"
    );
    ensure!(
        value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'/' | b'.' | b'_' | b'-')),
        "RUSTFS_FAULT_TEST_RUSTFS_VOLUME_PATH must contain only ASCII letters, digits, '/', '.', '_', or '-'"
    );
    Ok(())
}

fn validate_storage_class(raw: &str, allow_static: bool) -> Result<()> {
    let value = serde_json::from_str::<Value>(raw).context("parse StorageClass json")?;
    let provisioner = value
        .get("provisioner")
        .and_then(Value::as_str)
        .unwrap_or_default();
    ensure!(
        !provisioner.is_empty(),
        "StorageClass provisioner is missing"
    );
    ensure!(
        allow_static || provisioner != "kubernetes.io/no-provisioner",
        "fault tests require a dynamically provisioned StorageClass unless the selected scenario explicitly requires dedicated static local PVs, got {provisioner}"
    );
    Ok(())
}

fn current_context() -> Result<String> {
    let output = CommandSpec::new("kubectl")
        .args(["config", "current-context"])
        .run_checked()?;
    Ok(output.stdout.trim().to_string())
}

fn required_env<F>(get_env: &F, name: &str) -> Result<String>
where
    F: Fn(&str) -> Option<String>,
{
    let value = get_env(name).unwrap_or_default();
    ensure!(!value.trim().is_empty(), "{name} is required");
    Ok(value)
}

fn env_or<F>(get_env: &F, name: &str, default: &str) -> String
where
    F: Fn(&str) -> Option<String>,
{
    get_env(name).unwrap_or_else(|| default.to_string())
}

fn env_optional<F>(get_env: &F, name: &str) -> Option<String>
where
    F: Fn(&str) -> Option<String>,
{
    get_env(name)
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
}

fn env_bool<F>(get_env: &F, name: &str) -> Result<bool>
where
    F: Fn(&str) -> Option<String>,
{
    env_bool_or(get_env, name, false)
}

fn env_bool_or<F>(get_env: &F, name: &str, default: bool) -> Result<bool>
where
    F: Fn(&str) -> Option<String>,
{
    let Some(value) = env_optional(get_env, name) else {
        return Ok(default);
    };
    match value.to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" => Ok(true),
        "0" | "false" | "no" => Ok(false),
        _ => bail!("{name} must be a boolean: 1/0, true/false, or yes/no"),
    }
}

fn env_u64<F>(get_env: &F, name: &str, default: u64) -> Result<u64>
where
    F: Fn(&str) -> Option<String>,
{
    env_optional(get_env, name)
        .map(|value| {
            value
                .parse::<u64>()
                .with_context(|| format!("{name} must be an unsigned 64-bit integer"))
        })
        .transpose()
        .map(|value| value.unwrap_or(default))
}

fn env_optional_u64<F>(get_env: &F, name: &str) -> Result<Option<u64>>
where
    F: Fn(&str) -> Option<String>,
{
    env_optional(get_env, name)
        .map(|value| {
            value
                .parse::<u64>()
                .with_context(|| format!("{name} must be an unsigned 64-bit integer"))
        })
        .transpose()
}

fn env_usize<F>(get_env: &F, name: &str, default: usize) -> Result<usize>
where
    F: Fn(&str) -> Option<String>,
{
    env_optional(get_env, name)
        .map(|value| {
            value
                .parse::<usize>()
                .with_context(|| format!("{name} must be an unsigned integer"))
        })
        .transpose()
        .map(|value| value.unwrap_or(default))
}

fn env_u8<F>(get_env: &F, name: &str, default: u8) -> Result<u8>
where
    F: Fn(&str) -> Option<String>,
{
    env_optional(get_env, name)
        .map(|value| {
            value
                .parse::<u8>()
                .with_context(|| format!("{name} must be an unsigned 8-bit integer"))
        })
        .transpose()
        .map(|value| value.unwrap_or(default))
}

fn env_vars<F>(get_env: &F, name: &str) -> Result<Vec<(String, String)>>
where
    F: Fn(&str) -> Option<String>,
{
    let Some(raw) = env_optional(get_env, name) else {
        return Ok(Vec::new());
    };
    raw.split(',')
        .map(str::trim)
        .filter(|entry| !entry.is_empty())
        .map(|entry| {
            let (env_name, value) = entry
                .split_once('=')
                .with_context(|| format!("{name} entries must be KEY=value"))?;
            let env_name = env_name.trim();
            ensure_valid_env_name(name, env_name)?;
            ensure_non_sensitive_env_name(name, env_name)?;
            Ok((env_name.to_string(), value.trim().to_string()))
        })
        .collect()
}

fn env_list<F>(get_env: &F, name: &str) -> Vec<String>
where
    F: Fn(&str) -> Option<String>,
{
    env_optional(get_env, name)
        .map(|raw| {
            raw.split(',')
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

fn ensure_valid_env_name(source: &str, name: &str) -> Result<()> {
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        bail!("{source} env var names must not be empty");
    };
    ensure!(
        first == '_' || first.is_ascii_alphabetic(),
        "{source} env var names must start with an ASCII letter or '_'"
    );
    ensure!(
        chars.all(|ch| ch == '_' || ch.is_ascii_alphanumeric()),
        "{source} env var names must contain only ASCII letters, digits, or '_'"
    );
    Ok(())
}

fn ensure_non_sensitive_env_name(source: &str, name: &str) -> Result<()> {
    const SENSITIVE_TOKENS: &[&str] = &[
        "ACCESSKEY",
        "CREDENTIAL",
        "CREDENTIALS",
        "PASSWD",
        "PASSWORD",
        "PRIVATEKEY",
        "SECRET",
        "SECRETKEY",
        "TOKEN",
    ];

    let upper = name.to_ascii_uppercase();
    let has_sensitive_token = upper
        .split('_')
        .any(|token| token == "KEY" || SENSITIVE_TOKENS.contains(&token));
    ensure!(
        !has_sensitive_token,
        "{source} env var {name:?} looks secret-like and would be captured in fault-test artifacts; use only non-secret feature gates or diagnostics"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{
        DEFAULT_ACK_OPERATION_TIMEOUT_MS, DEFAULT_MAX_ACK_TO_FAULT_MS, FaultTestConfig,
        FaultWorkloadProfile, MAX_ACK_TO_FAULT_MS, validate_storage_class,
    };

    #[test]
    fn real_cluster_fault_defaults_are_isolated() {
        let config = FaultTestConfig::from_env_with(
            |name| match name {
                "RUSTFS_FAULT_TEST_STORAGE_CLASS" => Some("fast-csi".to_string()),
                "RUSTFS_FAULT_TEST_SERVER_IMAGE" => Some("rustfs/rustfs:test".to_string()),
                _ => None,
            },
            "production-test-cluster".to_string(),
        )
        .expect("fault config");

        assert_eq!(config.cluster.context, "production-test-cluster");
        assert_eq!(config.expected_context, None);
        assert_eq!(config.cluster.test_namespace, "rustfs-fault-test");
        assert_eq!(config.cluster.tenant_name, "fault-test-tenant");
        assert_eq!(config.cluster.storage_class, "fast-csi");
        assert_eq!(config.cluster.rustfs_image, "rustfs/rustfs:test");
        assert!(config.cluster.rustfs_env.is_empty());
        assert_eq!(config.cluster.tenant_storage_request, "100Gi");
        assert!(config.cluster.tenant_spread_across_hosts);
        assert!(!config.cluster.tenant_unsafe_bypass_disk_check);
        assert_eq!(
            config.cluster.artifacts_dir,
            std::path::PathBuf::from("target/fault-tests/artifacts")
        );
        assert_eq!(config.scenario, "io-eio");
        assert_eq!(config.duration, std::time::Duration::from_secs(7200));
        assert_eq!(config.percent, 20);
        assert!(!config.percent_overridden);
        assert_eq!(config.workload.object_count, 40000);
        assert_eq!(config.workload.concurrency, 80);
        assert_eq!(config.prefill_concurrency, 16);
        assert_eq!(config.workload_seed, None);
        assert_eq!(config.request_timeout, std::time::Duration::from_secs(30));
        assert_eq!(
            config.ack_operation_timeout,
            std::time::Duration::from_millis(DEFAULT_ACK_OPERATION_TIMEOUT_MS)
        );
        assert_eq!(
            config.max_ack_to_fault,
            std::time::Duration::from_millis(DEFAULT_MAX_ACK_TO_FAULT_MS)
        );
        assert_eq!(
            config.recovery_stability_reread,
            std::time::Duration::from_secs(60)
        );
        assert_eq!(config.expected_rustfs_pod_count, 4);
        assert_eq!(config.rustfs_volume_path, "/data/rustfs0");
        assert_eq!(
            config.rustfs_pod_stable_window,
            std::time::Duration::from_secs(60)
        );
        assert!(!config.use_cluster_ip);
        assert!(config.dm_name.is_none());
        assert!(config.dm_node.is_none());
        assert!(config.dm_mount_path.is_none());
        assert!(config.dm_fault_table.is_none());
        assert!(config.dm_recovery_table.is_none());
        assert!(config.dm_observer_pod.is_none());
        assert!(config.dm_observer_namespace.is_none());
        assert!(!config.device_mapper_destructive_enabled);
        assert!(config.host_mutation_allowed_nodes.is_empty());
        assert!(config.host_mutation_allowed_devices.is_empty());
        assert!(config.host_mutation_allowed_persistent_volumes.is_empty());
        assert!(config.host_mutation_state_file.is_none());
        assert!(config.host_mutation_state_token.is_none());
        assert_eq!(
            config.dm_helper_image,
            "rancher/mirrored-library-busybox:1.37.0"
        );
        assert_eq!(config.warp_duration, std::time::Duration::from_secs(60));
        assert!(!config.destructive_enabled);
        assert!(!config.qualify_planned_admin);
        assert!(!config.qualify_planned_storage);
        assert!(config.storage_recovery_case.is_none());
        assert!(config.storage_recovery_target_config.is_none());
        assert!(config.require_destructive_enabled().is_err());
    }

    #[test]
    fn planned_admin_qualification_flag_is_explicit() {
        let config = FaultTestConfig::from_env_with(
            |name| match name {
                "RUSTFS_FAULT_TEST_STORAGE_CLASS" => Some("fast-csi".to_string()),
                "RUSTFS_FAULT_TEST_SERVER_IMAGE" => Some("rustfs/rustfs:test".to_string()),
                "RUSTFS_FAULT_TEST_QUALIFY_PLANNED_ADMIN" => Some("true".to_string()),
                _ => None,
            },
            "production-test-cluster".to_string(),
        )
        .expect("fault config");

        assert!(config.qualify_planned_admin);
    }

    #[test]
    fn planned_storage_qualification_requires_a_typed_case() {
        let config = FaultTestConfig::from_env_with(
            |name| match name {
                "RUSTFS_FAULT_TEST_STORAGE_CLASS" => Some("fast-csi".to_string()),
                "RUSTFS_FAULT_TEST_SERVER_IMAGE" => Some("rustfs/rustfs:test".to_string()),
                "RUSTFS_FAULT_TEST_QUALIFY_PLANNED_STORAGE" => Some("true".to_string()),
                "RUSTFS_FAULT_TEST_STORAGE_RECOVERY_CASE" => {
                    Some("on-disk-bitrot-admin-deep".to_string())
                }
                "RUSTFS_FAULT_TEST_STORAGE_RECOVERY_TARGET_CONFIG" => {
                    Some("/secure/bitrot-target.json".to_string())
                }
                _ => None,
            },
            "production-test-cluster".to_string(),
        )
        .expect("fault config");

        assert!(config.qualify_planned_storage);
        assert_eq!(
            config.storage_recovery_case,
            Some(crate::fault::storage_recovery::StorageRecoveryCase::OnDiskBitrotAdminDeep)
        );
        assert_eq!(
            config.storage_recovery_target_config.as_deref(),
            Some(std::path::Path::new("/secure/bitrot-target.json"))
        );
    }

    #[test]
    fn heal_partition_selects_its_unique_case_without_authorizing_destruction() {
        let config = FaultTestConfig::from_env_with(
            |name| match name {
                "RUSTFS_FAULT_TEST_STORAGE_CLASS" => Some("local-static".to_string()),
                "RUSTFS_FAULT_TEST_SERVER_IMAGE" => Some("rustfs/rustfs:test".to_string()),
                "RUSTFS_FAULT_TEST_SCENARIO" => Some("network-partition-during-heal".to_string()),
                _ => None,
            },
            "real-cluster".to_string(),
        )
        .expect("fault config");
        assert_eq!(
            config.storage_recovery_case,
            Some(crate::fault::storage_recovery::StorageRecoveryCase::FreshVolumeReplacementPartitionDuringHeal)
        );
        assert!(!config.destructive_enabled);
        assert!(!config.qualify_planned_storage);
        assert!(
            crate::fault::scenarios::FaultScenario::from_config_for_execution(&config).is_err()
        );
    }

    #[test]
    fn single_node_tenant_topology_env_overrides_are_parsed() {
        let config = FaultTestConfig::from_env_with(
            |name| match name {
                "RUSTFS_FAULT_TEST_STORAGE_CLASS" => Some("standard".to_string()),
                "RUSTFS_FAULT_TEST_SERVER_IMAGE" => Some("rustfs/rustfs:test".to_string()),
                "RUSTFS_FAULT_TEST_TENANT_STORAGE_REQUEST" => Some("2Gi".to_string()),
                "RUSTFS_FAULT_TEST_TENANT_SPREAD_ACROSS_HOSTS" => Some("false".to_string()),
                "RUSTFS_FAULT_TEST_TENANT_UNSAFE_BYPASS_DISK_CHECK" => Some("true".to_string()),
                _ => None,
            },
            "minikube".to_string(),
        )
        .expect("fault config");

        assert_eq!(config.cluster.tenant_storage_request, "2Gi");
        assert!(!config.cluster.tenant_spread_across_hosts);
        assert!(config.cluster.tenant_unsafe_bypass_disk_check);
    }

    #[test]
    fn tenant_topology_env_rejects_non_boolean() {
        let result = FaultTestConfig::from_env_with(
            |name| match name {
                "RUSTFS_FAULT_TEST_STORAGE_CLASS" => Some("standard".to_string()),
                "RUSTFS_FAULT_TEST_SERVER_IMAGE" => Some("rustfs/rustfs:test".to_string()),
                "RUSTFS_FAULT_TEST_TENANT_SPREAD_ACROSS_HOSTS" => Some("maybe".to_string()),
                _ => None,
            },
            "minikube".to_string(),
        );

        assert!(result.is_err());
    }

    #[test]
    fn fault_scenario_env_overrides_are_parsed() {
        let config = FaultTestConfig::from_env_with(
            |name| match name {
                "RUSTFS_FAULT_TEST_STORAGE_CLASS" => Some("fast-csi".to_string()),
                "RUSTFS_FAULT_TEST_SERVER_IMAGE" => Some("rustfs/rustfs:test".to_string()),
                "RUSTFS_FAULT_TEST_SERVER_ENV" => {
                    Some("RUSTFS_GET_METADATA_EARLY_STOP_ENABLE=true,RUSTFS_FOO=bar".to_string())
                }
                "RUSTFS_FAULT_TEST_EXPECTED_CONTEXT" => Some("production-test-cluster".to_string()),
                "RUSTFS_FAULT_TEST_SCENARIO" => Some("dm-flakey".to_string()),
                "RUSTFS_FAULT_TEST_DURATION_SECONDS" => Some("45".to_string()),
                "RUSTFS_FAULT_TEST_PERCENT" => Some("35".to_string()),
                "RUSTFS_FAULT_TEST_WORKLOAD_OBJECTS" => Some("64".to_string()),
                "RUSTFS_FAULT_TEST_WORKLOAD_CONCURRENCY" => Some("8".to_string()),
                "RUSTFS_FAULT_TEST_PREFILL_CONCURRENCY" => Some("4".to_string()),
                "RUSTFS_FAULT_TEST_SEED" => Some("4242".to_string()),
                "RUSTFS_FAULT_TEST_REQUEST_TIMEOUT_SECONDS" => Some("7".to_string()),
                "RUSTFS_FAULT_TEST_ACK_OPERATION_TIMEOUT_MS" => Some("2300".to_string()),
                "RUSTFS_FAULT_TEST_MAX_ACK_TO_FAULT_MS" => Some("175".to_string()),
                "RUSTFS_FAULT_TEST_RECOVERY_STABILITY_REREAD_SECONDS" => Some("90".to_string()),
                "RUSTFS_FAULT_TEST_RUSTFS_POD_COUNT" => Some("6".to_string()),
                "RUSTFS_FAULT_TEST_RUSTFS_VOLUME_PATH" => Some("/data/rustfs1".to_string()),
                "RUSTFS_FAULT_TEST_RUSTFS_POD_STABLE_WINDOW_SECONDS" => Some("15".to_string()),
                "RUSTFS_FAULT_TEST_USE_CLUSTER_IP" => Some("true".to_string()),
                "RUSTFS_FAULT_TEST_REQUIRE_CLIENT_DISRUPTION" => Some("true".to_string()),
                "RUSTFS_FAULT_TEST_DM_NAME" => Some("rustfs-test".to_string()),
                "RUSTFS_FAULT_TEST_DM_NODE" => Some("worker-a".to_string()),
                "RUSTFS_FAULT_TEST_DM_MOUNT_PATH" => {
                    Some("/data/rustfs-fault/dm-volume".to_string())
                }
                "RUSTFS_FAULT_TEST_DM_FAULT_TABLE" => Some("0 1024 error".to_string()),
                "RUSTFS_FAULT_TEST_DM_RECOVERY_TABLE" => {
                    Some("0 1024 linear /dev/loop0 0".to_string())
                }
                "RUSTFS_FAULT_TEST_WARP_DURATION_SECONDS" => Some("30".to_string()),
                "RUSTFS_FAULT_TEST_DM_HELPER_IMAGE" => Some("busybox:test".to_string()),
                "RUSTFS_FAULT_TEST_DM_OBSERVER_POD" => {
                    Some("rustfs-fault-host-observer".to_string())
                }
                "RUSTFS_FAULT_TEST_DM_OBSERVER_NAMESPACE" => {
                    Some("rustfs-fault-observers".to_string())
                }
                "RUSTFS_FAULT_TEST_DEVICE_MAPPER_DESTRUCTIVE" => Some("true".to_string()),
                "RUSTFS_FAULT_TEST_HOST_NODE_ALLOWLIST" => Some("worker-a".to_string()),
                "RUSTFS_FAULT_TEST_HOST_DEVICE_ALLOWLIST" => {
                    Some("/dev/mapper/rustfs-test".to_string())
                }
                "RUSTFS_FAULT_TEST_HOST_PV_ALLOWLIST" => Some("pv-worker-a".to_string()),
                "RUSTFS_FAULT_TEST_HOST_MUTATION_STATE_FILE" => {
                    Some("/tmp/s3chaos-host-mutation.json".to_string())
                }
                "RUSTFS_FAULT_TEST_HOST_MUTATION_STATE_TOKEN" => Some("run-token-1".to_string()),
                _ => None,
            },
            "production-test-cluster".to_string(),
        )
        .expect("fault config");

        assert_eq!(
            config.expected_context.as_deref(),
            Some("production-test-cluster")
        );
        assert_eq!(config.scenario, "dm-flakey");
        assert_eq!(config.duration, std::time::Duration::from_secs(45));
        assert_eq!(config.percent, 35);
        assert!(config.percent_overridden);
        assert_eq!(config.workload.object_count, 64);
        assert_eq!(config.workload.concurrency, 8);
        assert_eq!(config.prefill_concurrency, 4);
        assert_eq!(
            config.cluster.rustfs_env,
            vec![
                (
                    "RUSTFS_GET_METADATA_EARLY_STOP_ENABLE".to_string(),
                    "true".to_string()
                ),
                ("RUSTFS_FOO".to_string(), "bar".to_string())
            ]
        );
        assert_eq!(config.workload_seed, Some(4242));
        assert_eq!(config.request_timeout, std::time::Duration::from_secs(7));
        assert_eq!(
            config.ack_operation_timeout,
            std::time::Duration::from_millis(2300)
        );
        assert_eq!(
            config.max_ack_to_fault,
            std::time::Duration::from_millis(175)
        );
        assert_eq!(
            config.recovery_stability_reread,
            std::time::Duration::from_secs(90)
        );
        assert_eq!(config.expected_rustfs_pod_count, 6);
        assert_eq!(config.rustfs_volume_path, "/data/rustfs1");
        assert_eq!(
            config.rustfs_pod_stable_window,
            std::time::Duration::from_secs(15)
        );
        assert!(config.use_cluster_ip);
        assert!(config.require_client_disruption);
        assert_eq!(config.dm_name.as_deref(), Some("rustfs-test"));
        assert_eq!(config.dm_node.as_deref(), Some("worker-a"));
        assert_eq!(
            config.dm_mount_path.as_deref(),
            Some("/data/rustfs-fault/dm-volume")
        );
        assert_eq!(config.dm_fault_table.as_deref(), Some("0 1024 error"));
        assert_eq!(
            config.dm_recovery_table.as_deref(),
            Some("0 1024 linear /dev/loop0 0")
        );
        assert_eq!(config.warp_duration, std::time::Duration::from_secs(30));
        assert_eq!(config.dm_helper_image, "busybox:test");
        assert_eq!(
            config.dm_observer_pod.as_deref(),
            Some("rustfs-fault-host-observer")
        );
        assert_eq!(
            config.dm_observer_namespace.as_deref(),
            Some("rustfs-fault-observers")
        );
        assert!(config.device_mapper_destructive_enabled);
        assert_eq!(config.host_mutation_allowed_nodes, ["worker-a"]);
        assert_eq!(
            config.host_mutation_allowed_devices,
            ["/dev/mapper/rustfs-test"]
        );
        assert_eq!(
            config.host_mutation_allowed_persistent_volumes,
            ["pv-worker-a"]
        );
        assert_eq!(
            config.host_mutation_state_file.as_deref(),
            Some(std::path::Path::new("/tmp/s3chaos-host-mutation.json"))
        );
        assert_eq!(
            config.host_mutation_state_token.as_deref(),
            Some("run-token-1")
        );
    }

    #[test]
    fn workload_object_count_must_cover_all_mixed_operations() {
        assert!(FaultWorkloadProfile::new(11, 1).is_err());
        assert!(FaultWorkloadProfile::new(12, 12).is_ok());
    }

    #[test]
    fn zero_ack_timing_limits_are_rejected() {
        for variable in [
            "RUSTFS_FAULT_TEST_ACK_OPERATION_TIMEOUT_MS",
            "RUSTFS_FAULT_TEST_MAX_ACK_TO_FAULT_MS",
        ] {
            let result = FaultTestConfig::from_env_with(
                |name| match name {
                    "RUSTFS_FAULT_TEST_STORAGE_CLASS" => Some("local-storage".to_string()),
                    "RUSTFS_FAULT_TEST_SERVER_IMAGE" => Some("rustfs/rustfs:test".to_string()),
                    name if name == variable => Some("0".to_string()),
                    _ => None,
                },
                "real-cluster".to_string(),
            );
            let message = result.unwrap_err().to_string();
            assert!(
                message.contains("must be greater than zero")
                    || message.contains("must be between 1 and"),
                "{variable} must reject zero: {message}"
            );
        }
    }

    #[test]
    fn availability_floor_override_may_only_raise_the_catalog_floor() {
        let with_floor = |value: &str| {
            let value = value.to_string();
            FaultTestConfig::from_env_with(
                move |name| match name {
                    "RUSTFS_FAULT_TEST_STORAGE_CLASS" => Some("local-storage".to_string()),
                    "RUSTFS_FAULT_TEST_SERVER_IMAGE" => Some("rustfs/rustfs:test".to_string()),
                    "RUSTFS_FAULT_TEST_MIN_AVAILABILITY_PERCENT" => Some(value.clone()),
                    _ => None,
                },
                "real-cluster".to_string(),
            )
        };
        assert_eq!(
            with_floor("100")
                .expect("tightened floor")
                .min_availability_percent,
            100
        );
        assert_eq!(
            with_floor("99")
                .expect("catalog floor")
                .min_availability_percent,
            super::DEFAULT_MIN_AVAILABILITY_PERCENT
        );
        for lowered in ["98", "50", "1", "0"] {
            let message = with_floor(lowered).unwrap_err().to_string();
            assert!(
                message.contains("must be between 99 (the catalog availability floor) and 100"),
                "{lowered}: {message}"
            );
        }
        assert!(with_floor("101").is_err());
    }

    #[test]
    fn ack_to_fault_limit_rejects_a_window_too_wide_for_durability_evidence() {
        let result = FaultTestConfig::from_env_with(
            |name| match name {
                "RUSTFS_FAULT_TEST_STORAGE_CLASS" => Some("local-storage".to_string()),
                "RUSTFS_FAULT_TEST_SERVER_IMAGE" => Some("rustfs/rustfs:test".to_string()),
                "RUSTFS_FAULT_TEST_MAX_ACK_TO_FAULT_MS" => {
                    Some((MAX_ACK_TO_FAULT_MS + 1).to_string())
                }
                _ => None,
            },
            "real-cluster".to_string(),
        );

        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("must be between 1 and 1000")
        );
    }

    #[test]
    fn kind_context_is_rejected_for_fault_tests() {
        let result = FaultTestConfig::from_env_with(
            |name| match name {
                "RUSTFS_FAULT_TEST_STORAGE_CLASS" => Some("local-storage".to_string()),
                "RUSTFS_FAULT_TEST_SERVER_IMAGE" => Some("rustfs/rustfs:test".to_string()),
                _ => None,
            },
            "kind-s3chaos".to_string(),
        );

        assert!(result.is_err());
    }

    #[test]
    fn invalid_workload_seed_is_rejected() {
        let result = FaultTestConfig::from_env_with(
            |name| match name {
                "RUSTFS_FAULT_TEST_STORAGE_CLASS" => Some("fast-csi".to_string()),
                "RUSTFS_FAULT_TEST_SERVER_IMAGE" => Some("rustfs/rustfs:test".to_string()),
                "RUSTFS_FAULT_TEST_SEED" => Some("not-a-number".to_string()),
                _ => None,
            },
            "production-test-cluster".to_string(),
        );

        assert!(result.is_err());
    }

    #[test]
    fn recovery_stability_reread_window_is_bounded() {
        let result = FaultTestConfig::from_env_with(
            |name| match name {
                "RUSTFS_FAULT_TEST_STORAGE_CLASS" => Some("fast-csi".to_string()),
                "RUSTFS_FAULT_TEST_SERVER_IMAGE" => Some("rustfs/rustfs:test".to_string()),
                "RUSTFS_FAULT_TEST_RECOVERY_STABILITY_REREAD_SECONDS" => Some("121".to_string()),
                _ => None,
            },
            "production-test-cluster".to_string(),
        );

        assert!(result.is_err());
    }

    #[test]
    fn expected_context_is_optional_but_checked_when_set() {
        let result = FaultTestConfig::from_env_with(
            |name| match name {
                "RUSTFS_FAULT_TEST_STORAGE_CLASS" => Some("fast-csi".to_string()),
                "RUSTFS_FAULT_TEST_SERVER_IMAGE" => Some("rustfs/rustfs:test".to_string()),
                "RUSTFS_FAULT_TEST_EXPECTED_CONTEXT" => Some("other-cluster".to_string()),
                _ => None,
            },
            "production-test-cluster".to_string(),
        );

        assert!(result.is_err());
    }

    #[test]
    fn explicit_server_image_is_required() {
        let result = FaultTestConfig::from_env_with(
            |name| match name {
                "RUSTFS_FAULT_TEST_STORAGE_CLASS" => Some("fast-csi".to_string()),
                _ => None,
            },
            "production-test-cluster".to_string(),
        );

        assert!(result.is_err());
    }

    #[test]
    fn invalid_server_env_name_is_rejected() {
        let result = FaultTestConfig::from_env_with(
            |name| match name {
                "RUSTFS_FAULT_TEST_STORAGE_CLASS" => Some("fast-csi".to_string()),
                "RUSTFS_FAULT_TEST_SERVER_IMAGE" => Some("rustfs/rustfs:test".to_string()),
                "RUSTFS_FAULT_TEST_SERVER_ENV" => Some("1INVALID=true".to_string()),
                _ => None,
            },
            "production-test-cluster".to_string(),
        );

        assert!(result.is_err());
    }

    #[test]
    fn sensitive_server_env_name_is_rejected() {
        let result = FaultTestConfig::from_env_with(
            |name| match name {
                "RUSTFS_FAULT_TEST_STORAGE_CLASS" => Some("fast-csi".to_string()),
                "RUSTFS_FAULT_TEST_SERVER_IMAGE" => Some("rustfs/rustfs:test".to_string()),
                "RUSTFS_FAULT_TEST_SERVER_ENV" => {
                    Some("RUSTFS_SECRET_KEY=please-do-not-capture".to_string())
                }
                _ => None,
            },
            "production-test-cluster".to_string(),
        );

        assert!(result.is_err());
    }

    #[test]
    fn invalid_workload_numbers_are_rejected() {
        let result = FaultTestConfig::from_env_with(
            |name| match name {
                "RUSTFS_FAULT_TEST_STORAGE_CLASS" => Some("fast-csi".to_string()),
                "RUSTFS_FAULT_TEST_SERVER_IMAGE" => Some("rustfs/rustfs:test".to_string()),
                "RUSTFS_FAULT_TEST_WORKLOAD_OBJECTS" => Some("not-a-number".to_string()),
                _ => None,
            },
            "production-test-cluster".to_string(),
        );

        assert!(result.is_err());
    }

    #[test]
    fn invalid_prefill_concurrency_is_rejected() {
        let result = FaultTestConfig::from_env_with(
            |name| match name {
                "RUSTFS_FAULT_TEST_STORAGE_CLASS" => Some("fast-csi".to_string()),
                "RUSTFS_FAULT_TEST_SERVER_IMAGE" => Some("rustfs/rustfs:test".to_string()),
                "RUSTFS_FAULT_TEST_WORKLOAD_OBJECTS" => Some("64".to_string()),
                "RUSTFS_FAULT_TEST_PREFILL_CONCURRENCY" => Some("0".to_string()),
                _ => None,
            },
            "production-test-cluster".to_string(),
        );

        assert!(result.is_err());
    }

    #[test]
    fn invalid_rustfs_volume_path_is_rejected() {
        let result = FaultTestConfig::from_env_with(
            |name| match name {
                "RUSTFS_FAULT_TEST_STORAGE_CLASS" => Some("fast-csi".to_string()),
                "RUSTFS_FAULT_TEST_SERVER_IMAGE" => Some("rustfs/rustfs:test".to_string()),
                "RUSTFS_FAULT_TEST_RUSTFS_VOLUME_PATH" => Some("relative".to_string()),
                _ => None,
            },
            "production-test-cluster".to_string(),
        );

        assert!(result.is_err());
    }

    #[test]
    fn unsafe_rustfs_volume_path_characters_are_rejected() {
        let result = FaultTestConfig::from_env_with(
            |name| match name {
                "RUSTFS_FAULT_TEST_STORAGE_CLASS" => Some("fast-csi".to_string()),
                "RUSTFS_FAULT_TEST_SERVER_IMAGE" => Some("rustfs/rustfs:test".to_string()),
                "RUSTFS_FAULT_TEST_RUSTFS_VOLUME_PATH" => {
                    Some("/data/rustfs0 # comment".to_string())
                }
                _ => None,
            },
            "production-test-cluster".to_string(),
        );

        assert!(result.is_err());
    }

    #[test]
    fn zero_rustfs_pod_stable_window_is_rejected() {
        let result = FaultTestConfig::from_env_with(
            |name| match name {
                "RUSTFS_FAULT_TEST_STORAGE_CLASS" => Some("fast-csi".to_string()),
                "RUSTFS_FAULT_TEST_SERVER_IMAGE" => Some("rustfs/rustfs:test".to_string()),
                "RUSTFS_FAULT_TEST_RUSTFS_POD_STABLE_WINDOW_SECONDS" => Some("0".to_string()),
                _ => None,
            },
            "production-test-cluster".to_string(),
        );

        assert!(result.is_err());
    }

    #[test]
    fn rustfs_pod_stable_window_must_fit_inside_timeout() {
        let result = FaultTestConfig::from_env_with(
            |name| match name {
                "RUSTFS_FAULT_TEST_STORAGE_CLASS" => Some("fast-csi".to_string()),
                "RUSTFS_FAULT_TEST_SERVER_IMAGE" => Some("rustfs/rustfs:test".to_string()),
                "RUSTFS_FAULT_TEST_TIMEOUT_SECONDS" => Some("10".to_string()),
                "RUSTFS_FAULT_TEST_RUSTFS_POD_STABLE_WINDOW_SECONDS" => Some("10".to_string()),
                _ => None,
            },
            "production-test-cluster".to_string(),
        );

        assert!(result.is_err());
    }

    #[test]
    fn dynamic_storage_class_is_required() {
        assert!(validate_storage_class(r#"{"provisioner":"ebs.csi.aws.com"}"#, false).is_ok());
        assert!(
            validate_storage_class(r#"{"provisioner":"kubernetes.io/no-provisioner"}"#, false)
                .is_err()
        );
        assert!(
            validate_storage_class(r#"{"provisioner":"kubernetes.io/no-provisioner"}"#, true)
                .is_ok()
        );
    }

    #[test]
    fn disk_full_defaults_to_full_enospc_injection() {
        let config = FaultTestConfig::from_env_with(
            |name| match name {
                "RUSTFS_FAULT_TEST_STORAGE_CLASS" => Some("fast-csi".to_string()),
                "RUSTFS_FAULT_TEST_SERVER_IMAGE" => Some("rustfs/rustfs:test".to_string()),
                "RUSTFS_FAULT_TEST_SCENARIO" => Some("disk-full".to_string()),
                _ => None,
            },
            "production-test-cluster".to_string(),
        )
        .expect("fault config");

        assert_eq!(config.percent, 100);
    }

    #[test]
    fn lazyfs_host_config_defaults_safe_and_parses_explicit_env() {
        let default_config = FaultTestConfig::for_test("production-test-cluster", "fast-csi");
        assert!(!default_config.lazyfs_destructive_enabled);
        assert_eq!(default_config.lazyfs_binary, super::DEFAULT_LAZYFS_BINARY);
        assert_eq!(default_config.lazyfs_node, None);
        assert_eq!(default_config.lazyfs_mount_path, None);
        assert_eq!(default_config.lazyfs_root_dir, None);

        let configured = FaultTestConfig::from_env_with(
            |name| match name {
                "RUSTFS_FAULT_TEST_STORAGE_CLASS" => Some("local-static".to_string()),
                "RUSTFS_FAULT_TEST_SERVER_IMAGE" => Some("rustfs/rustfs:test".to_string()),
                "RUSTFS_FAULT_TEST_LAZYFS_NODE" => Some("worker-a".to_string()),
                "RUSTFS_FAULT_TEST_LAZYFS_MOUNT_PATH" => {
                    Some("/data/rustfs-lazyfs/mnt".to_string())
                }
                "RUSTFS_FAULT_TEST_LAZYFS_ROOT_DIR" => {
                    Some("/data/rustfs-lazyfs/backing".to_string())
                }
                "RUSTFS_FAULT_TEST_LAZYFS_BINARY" => Some("/opt/lazyfs/bin/lazyfs".to_string()),
                "RUSTFS_FAULT_TEST_LAZYFS_DESTRUCTIVE" => Some("1".to_string()),
                _ => None,
            },
            "production-test-cluster".to_string(),
        )
        .expect("lazyfs fault config");
        assert!(configured.lazyfs_destructive_enabled);
        assert_eq!(configured.lazyfs_node.as_deref(), Some("worker-a"));
        assert_eq!(
            configured.lazyfs_mount_path.as_deref(),
            Some("/data/rustfs-lazyfs/mnt")
        );
        assert_eq!(
            configured.lazyfs_root_dir.as_deref(),
            Some("/data/rustfs-lazyfs/backing")
        );
        assert_eq!(configured.lazyfs_binary, "/opt/lazyfs/bin/lazyfs");
    }
}
