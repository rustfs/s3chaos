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

use anyhow::{Context, Result, bail};
use std::fs;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::Child;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use uuid::Uuid;

use crate::framework::{command::CommandSpec, kubectl::Kubectl};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortForwardSpec {
    pub namespace: String,
    pub service: String,
    pub local_port: u16,
    pub remote_port: u16,
}

#[derive(Debug)]
pub struct PortForwardGuard {
    child: Child,
    kubectl: Kubectl,
    spec: PortForwardSpec,
    started_at_ms: u64,
    log_path: PathBuf,
    log_start_offset: usize,
    command_display: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PortForwardTargetSnapshot {
    kubernetes_context: String,
    spec: PortForwardSpec,
    command_display: String,
    port_forward_started_at_ms: u64,
    cluster_started_at_ms: u64,
    cluster_observed_at_ms: u64,
    cluster_response_body: String,
    service_started_at_ms: u64,
    service_observed_at_ms: u64,
    service_response_body: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct KubernetesRawGetSnapshot {
    started_at_ms: u64,
    observed_at_ms: u64,
    response_body: String,
}

impl PortForwardSpec {
    pub fn console(namespace: impl Into<String>) -> Self {
        Self {
            namespace: namespace.into(),
            service: "svc/rustfs-operator-console".to_string(),
            local_port: 19090,
            remote_port: 9090,
        }
    }

    pub fn operator_sts(namespace: impl Into<String>) -> Self {
        Self {
            namespace: namespace.into(),
            service: "svc/rustfs-operator-sts".to_string(),
            local_port: 14223,
            remote_port: 4223,
        }
    }

    pub fn tenant_io(namespace: impl Into<String>, tenant_name: impl Into<String>) -> Self {
        Self::tenant_io_with_local_port(namespace, tenant_name, 19000)
    }

    pub fn tenant_io_with_local_port(
        namespace: impl Into<String>,
        tenant_name: impl Into<String>,
        local_port: u16,
    ) -> Self {
        Self {
            namespace: namespace.into(),
            service: format!("svc/{}-io", tenant_name.into()),
            local_port,
            remote_port: 9000,
        }
    }

    pub fn tenant_io_on_available_port(
        namespace: impl Into<String>,
        tenant_name: impl Into<String>,
    ) -> Result<Self> {
        Ok(Self::tenant_io_with_local_port(
            namespace,
            tenant_name,
            available_local_port()?,
        ))
    }

    pub fn tenant_management_on_available_port(
        namespace: impl Into<String>,
        tenant_name: impl Into<String>,
    ) -> Result<Self> {
        Ok(Self {
            namespace: namespace.into(),
            service: format!("svc/{}-console", tenant_name.into()),
            local_port: available_local_port()?,
            remote_port: 9001,
        })
    }

    pub fn pod_on_available_port(
        namespace: impl Into<String>,
        pod_name: impl Into<String>,
        remote_port: u16,
    ) -> Result<Self> {
        Ok(Self {
            namespace: namespace.into(),
            service: format!("pod/{}", pod_name.into()),
            local_port: available_local_port()?,
            remote_port,
        })
    }

    pub fn command(&self, kubectl: &Kubectl) -> CommandSpec {
        kubectl.clone().namespaced(&self.namespace).command([
            "port-forward".to_string(),
            self.service.clone(),
            format!("{}:{}", self.local_port, self.remote_port),
        ])
    }

    pub fn start(
        &self,
        kubectl: &Kubectl,
        log_path: impl Into<PathBuf>,
    ) -> Result<PortForwardGuard> {
        let log_path = log_path.into();
        let command = self.command(kubectl);
        let log_start_offset = fs::metadata(&log_path)
            .map(|metadata| metadata.len())
            .unwrap_or(0);
        let log_start_offset =
            usize::try_from(log_start_offset).context("port-forward log is too large")?;
        let started_at_ms = now_ms();
        let child = command.spawn_background_with_log(&log_path)?;
        Ok(PortForwardGuard {
            child,
            kubectl: kubectl.clone().cluster_scoped(),
            spec: self.clone(),
            started_at_ms,
            log_path,
            log_start_offset,
            command_display: command.display(),
        })
    }

    pub fn start_with_temp_log(&self, kubectl: &Kubectl) -> Result<PortForwardGuard> {
        let log_path =
            std::env::temp_dir().join(format!("e2e-port-forward-{}.log", Uuid::new_v4()));
        self.start(kubectl, log_path)
    }

    pub fn local_base_url(&self) -> String {
        format!("http://127.0.0.1:{}", self.local_port)
    }
}

/// Replace a running port-forward with a freshly started one on the same
/// local port. The running guard is dropped (its child killed and reaped)
/// before `start` spawns the replacement: a plain `*slot = start()?` evaluates
/// the replacement first, so both processes would race for the local port and
/// the new one could exit with "address already in use". On a failed start
/// the slot is left empty rather than holding an already-killed forward.
pub(crate) fn replace_port_forward<G>(
    slot: &mut Option<G>,
    start: impl FnOnce() -> Result<G>,
) -> Result<&mut G> {
    drop(slot.take());
    let guard = start()?;
    Ok(slot.insert(guard))
}

fn available_local_port() -> Result<u16> {
    let listener = TcpListener::bind(("127.0.0.1", 0))
        .context("bind an ephemeral local port for kubectl port-forward")?;
    let port = listener
        .local_addr()
        .context("read ephemeral local port for kubectl port-forward")?
        .port();
    drop(listener);
    Ok(port)
}

impl PortForwardGuard {
    /// A guard over an arbitrary child process, for tests of code that polls
    /// a forward's liveness without spawning `kubectl`.
    #[cfg(test)]
    pub(crate) fn for_test(child: Child, log_path: PathBuf) -> Self {
        Self {
            child,
            kubectl: Kubectl::new(&crate::framework::config::E2eConfig::defaults()),
            spec: PortForwardSpec::tenant_io_with_local_port("test", "tenant", 0),
            started_at_ms: now_ms(),
            log_start_offset: fs::metadata(&log_path)
                .map(|metadata| metadata.len() as usize)
                .unwrap_or(0),
            log_path,
            command_display: "test port-forward".to_string(),
        }
    }

    pub(crate) fn capture_target(&mut self) -> Result<PortForwardTargetSnapshot> {
        self.ensure_running()?;
        let cluster_started_at_ms = now_ms();
        let cluster = self
            .kubectl
            .command(["get", "namespace", "kube-system", "-o", "json"])
            .run_checked()
            .context("capture Kubernetes cluster identity namespace")?;
        let cluster_observed_at_ms = now_ms();

        let service_name = self
            .spec
            .service
            .strip_prefix("svc/")
            .filter(|name| !name.is_empty())
            .context("port-forward target is not a named Service")?;
        let service_started_at_ms = now_ms();
        let service = self
            .kubectl
            .clone()
            .namespaced(&self.spec.namespace)
            .command(["get", "service", service_name, "-o", "json"])
            .run_checked()
            .with_context(|| {
                format!(
                    "capture port-forward Service {}/{}",
                    self.spec.namespace, service_name
                )
            })?;
        let service_observed_at_ms = now_ms();
        self.ensure_running()?;

        Ok(PortForwardTargetSnapshot {
            kubernetes_context: self.kubectl.context().to_string(),
            spec: self.spec.clone(),
            command_display: self.command_display.clone(),
            port_forward_started_at_ms: self.started_at_ms,
            cluster_started_at_ms,
            cluster_observed_at_ms,
            cluster_response_body: cluster.stdout,
            service_started_at_ms,
            service_observed_at_ms,
            service_response_body: service.stdout,
        })
    }

    pub(crate) fn capture_namespaced_resource(
        &mut self,
        resource: &str,
        name: &str,
    ) -> Result<KubernetesRawGetSnapshot> {
        if resource.trim().is_empty() || name.trim().is_empty() {
            bail!("port-forward resource capture requires a non-empty resource and name");
        }
        self.ensure_running()?;
        let started_at_ms = now_ms();
        let output = self
            .kubectl
            .clone()
            .namespaced(&self.spec.namespace)
            .command(["get", resource, name, "-o", "json"])
            .run_checked()
            .with_context(|| {
                format!(
                    "capture port-forward owner {resource} {}/{}",
                    self.spec.namespace, name
                )
            })?;
        let observed_at_ms = now_ms();
        self.ensure_running()?;
        Ok(KubernetesRawGetSnapshot {
            started_at_ms,
            observed_at_ms,
            response_body: output.stdout,
        })
    }

    pub fn log_path(&self) -> &Path {
        &self.log_path
    }

    pub fn command_display(&self) -> &str {
        &self.command_display
    }

    pub fn ensure_running(&mut self) -> Result<()> {
        if let Some(status) = self
            .child
            .try_wait()
            .with_context(|| format!("check port-forward process: {}", self.command_display))?
        {
            bail!(
                "port-forward exited early with {status}; command: {}; log {}:\n{}",
                self.command_display,
                self.log_path.display(),
                self.log_contents()
            );
        }
        Ok(())
    }

    /// Wait for this child to bind before another forward selects a free port.
    /// Logs are appended across restarts, so only this child's output qualifies.
    pub(crate) async fn wait_ready(&mut self, timeout: Duration) -> Result<()> {
        let ready_line = format!(
            "Forwarding from 127.0.0.1:{} -> {}",
            self.spec.local_port, self.spec.remote_port
        );
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            self.ensure_running()?;
            if self
                .log_contents()
                .get(self.log_start_offset..)
                .unwrap_or_default()
                .lines()
                .any(|line| line.trim() == ready_line)
            {
                return Ok(());
            }
            if tokio::time::Instant::now() >= deadline {
                bail!(
                    "port-forward did not bind its local listener within {timeout:?}; log {}:\n{}",
                    self.log_path.display(),
                    self.log_contents()
                );
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    }

    pub fn log_contents(&self) -> String {
        fs::read_to_string(&self.log_path).unwrap_or_else(|_| "<unavailable>".to_string())
    }
}

impl PortForwardTargetSnapshot {
    pub(crate) fn kubernetes_context(&self) -> &str {
        &self.kubernetes_context
    }

    pub(crate) fn spec(&self) -> &PortForwardSpec {
        &self.spec
    }

    pub(crate) fn command_display(&self) -> &str {
        &self.command_display
    }

    pub(crate) fn port_forward_started_at_ms(&self) -> u64 {
        self.port_forward_started_at_ms
    }

    pub(crate) fn cluster_interval_ms(&self) -> (u64, u64) {
        (self.cluster_started_at_ms, self.cluster_observed_at_ms)
    }

    pub(crate) fn cluster_response_body(&self) -> &str {
        &self.cluster_response_body
    }

    pub(crate) fn service_interval_ms(&self) -> (u64, u64) {
        (self.service_started_at_ms, self.service_observed_at_ms)
    }

    pub(crate) fn service_response_body(&self) -> &str {
        &self.service_response_body
    }
}

impl KubernetesRawGetSnapshot {
    pub(crate) fn interval_ms(&self) -> (u64, u64) {
        (self.started_at_ms, self.observed_at_ms)
    }

    pub(crate) fn response_body(&self) -> &str {
        &self.response_body
    }
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis() as u64)
        .unwrap_or_default()
}

impl Drop for PortForwardGuard {
    fn drop(&mut self) {
        if self.child.try_wait().ok().flatten().is_none() {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{PortForwardSpec, replace_port_forward};
    use crate::framework::{config::E2eConfig, kubectl::Kubectl};
    use std::{cell::RefCell, rc::Rc};

    #[test]
    fn replace_port_forward_drops_the_running_forward_before_starting_its_replacement() {
        #[derive(Debug)]
        struct Tracked(&'static str, Rc<RefCell<Vec<String>>>);
        impl Drop for Tracked {
            fn drop(&mut self) {
                self.1.borrow_mut().push(format!("drop {}", self.0));
            }
        }
        let log = Rc::new(RefCell::new(Vec::new()));
        let mut slot = Some(Tracked("service", Rc::clone(&log)));

        let replaced = replace_port_forward(&mut slot, || {
            log.borrow_mut().push("start pod".to_string());
            Ok(Tracked("pod", Rc::clone(&log)))
        })
        .expect("replacement forward");

        assert_eq!(replaced.0, "pod");
        assert_eq!(
            *log.borrow(),
            ["drop service".to_string(), "start pod".to_string()],
            "the old forward must release the local port before the replacement binds it"
        );

        let error = replace_port_forward(&mut slot, || {
            Err::<Tracked, _>(anyhow::anyhow!("spawn failed"))
        })
        .expect_err("failed start");
        assert!(error.to_string().contains("spawn failed"));
        assert!(
            slot.is_none(),
            "a failed start must not leave a killed forward behind as if it were running"
        );
    }

    #[tokio::test]
    async fn port_forward_waits_for_its_own_listener_notification() {
        use std::io::Write;
        let directory = tempfile::tempdir().expect("log directory");
        let log = directory.path().join("forward.log");
        std::fs::write(&log, "Forwarding from 127.0.0.1:0 -> 9000\n").expect("stale listener log");
        let child = std::process::Command::new("sleep")
            .arg("5")
            .spawn()
            .expect("fake forward");
        let mut guard = super::PortForwardGuard::for_test(child, log.clone());
        assert!(
            guard.wait_ready(std::time::Duration::ZERO).await.is_err(),
            "old process readiness must not qualify the replacement"
        );
        let writer = tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            let mut file = std::fs::OpenOptions::new()
                .append(true)
                .open(log)
                .expect("log");
            writeln!(file, "Forwarding from 127.0.0.1:0 -> 9000").expect("current listener log");
        });
        guard
            .wait_ready(std::time::Duration::from_secs(1))
            .await
            .expect("listener is ready");
        writer.await.expect("log writer");
        guard.child.kill().expect("stop fake forward");
        guard.child.wait().expect("reap fake forward");
        assert!(
            guard.wait_ready(std::time::Duration::ZERO).await.is_err(),
            "a ready log cannot hide an exited forward"
        );
    }

    #[test]
    fn console_port_forward_targets_operator_console_service() {
        let kubectl = Kubectl::new(&E2eConfig::defaults());
        let command = PortForwardSpec::console("rustfs-system").command(&kubectl);

        assert_eq!(
            command.display(),
            "kubectl --context kind-s3chaos -n rustfs-system port-forward svc/rustfs-operator-console 19090:9090"
        );
    }

    #[test]
    fn sts_port_forward_targets_operator_sts_service() {
        let kubectl = Kubectl::new(&E2eConfig::defaults());
        let command = PortForwardSpec::operator_sts("rustfs-system").command(&kubectl);

        assert_eq!(
            command.display(),
            "kubectl --context kind-s3chaos -n rustfs-system port-forward svc/rustfs-operator-sts 14223:4223"
        );
    }

    #[test]
    fn tenant_io_port_forward_targets_tenant_service() {
        let kubectl = Kubectl::new(&E2eConfig::defaults());
        let command =
            PortForwardSpec::tenant_io_with_local_port("s3chaos-smoke", "e2e-tenant", 19000)
                .command(&kubectl);

        assert_eq!(
            command.display(),
            "kubectl --context kind-s3chaos -n s3chaos-smoke port-forward svc/e2e-tenant-io 19000:9000"
        );
    }

    #[test]
    fn tenant_io_available_port_uses_tenant_service() {
        let kubectl = Kubectl::new(&E2eConfig::defaults());
        let spec = PortForwardSpec::tenant_io_on_available_port("s3chaos-smoke", "e2e-tenant")
            .expect("available local port");
        let command = spec.command(&kubectl);

        assert!(spec.local_port > 0);
        assert_eq!(spec.remote_port, 9000);
        assert!(command.display().contains(
            "kubectl --context kind-s3chaos -n s3chaos-smoke port-forward svc/e2e-tenant-io "
        ));
        assert!(command.display().ends_with(":9000"));
    }
}
