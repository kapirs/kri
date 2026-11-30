//! The crun-only CRI engine.
//!
//! There is no service manager: each CreateContainer writes an OCI bundle,
//! StartContainer spawns crun with --root STATE run --bundle BUNDLE ID as a
//! tokio child, and the engine keeps the child handle so StopContainer can
//! signal it and ContainerStatus can report a real PID and exit code.
//! Pod networking is applied imperatively with ip/nsenter argv commands.

use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::os::unix::process::ExitStatusExt;
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use qreta_oci::{Cache, Credentials};
use tokio::process::{Child, Command};
use tokio::sync::Mutex as AsyncMutex;
use tracing::warn;

use crate::interface::{CriAuth, CriEngine, CriError, Step, Verb, Workload};
use crate::network::{self, Ipam, NetworkConfig};
use crate::state::{ContainerMachine, ContainerPhase};
use crate::{ContainerStateSnapshot, identity};

/// Default crun binary. Tests inject a fake script.
pub const DEFAULT_CRUN_BIN: &str = "crun";

fn now_nanos() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_nanos()).unwrap_or(0))
}

/// One container's live state, guarded by the engine's async mutex.
#[derive(Debug)]
struct ContainerState {
    /// Absolute path of the container stdout/stderr log file.
    log: PathBuf,
    /// The spawned crun child, kept alive until reaped.
    child: Option<Child>,
    /// Pure CRI lifecycle state; the child handle above is process state.
    machine: ContainerMachine,
}

/// One sandbox's state.
#[derive(Debug, Clone, PartialEq, Eq)]
struct SandboxState {
    key: String,
    id: String,
    /// Allocated pod IP (None for host-network sandboxes).
    ip: Option<String>,
    dir: PathBuf,
}

/// A crun-only CRI engine. Cloneable: all state is shared behind locks.
#[derive(Clone)]
pub struct CrunCriEngine {
    endpoint: String,
    /// Root for bundles, logs, sandbox markers and the image cache.
    root: PathBuf,
    cache: Arc<Cache>,
    /// Pull auth by namespace + registry.
    auth: Arc<Mutex<BTreeMap<String, CriAuth>>>,
    sandboxes: Arc<Mutex<BTreeMap<String, SandboxState>>>,
    /// Live containers by CRI container ID.
    containers: Arc<AsyncMutex<BTreeMap<String, ContainerState>>>,
    network: NetworkConfig,
    ipam: Arc<Mutex<Ipam>>,
    crun_bin: String,
    ip_bin: String,
    nsenter_bin: String,
    /// When false, IPAM still allocates but no ip commands run. Tests
    /// and dry-run callers leave this off; the server binary enables it.
    network_enabled: bool,
}

impl std::fmt::Debug for CrunCriEngine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CrunCriEngine")
            .field("endpoint", &self.endpoint)
            .field("root", &self.root)
            .finish_non_exhaustive()
    }
}

impl CrunCriEngine {
    /// Build an engine with the given root. The endpoint is a logical
    /// binding that plans must address (there is no socket here).
    #[must_use]
    pub fn new(endpoint: impl Into<String>, root: impl Into<PathBuf>) -> Self {
        let root = root.into();
        Self {
            endpoint: endpoint.into(),
            root: root.clone(),
            cache: Arc::new(Cache::new(root.join("images"))),
            auth: Arc::new(Mutex::new(BTreeMap::new())),
            sandboxes: Arc::new(Mutex::new(BTreeMap::new())),
            containers: Arc::new(AsyncMutex::new(BTreeMap::new())),
            network: NetworkConfig::default(),
            ipam: Arc::new(Mutex::new(Ipam::default())),
            crun_bin: DEFAULT_CRUN_BIN.to_owned(),
            ip_bin: network::DEFAULT_IP_BIN.to_owned(),
            nsenter_bin: network::DEFAULT_NSENTER_BIN.to_owned(),
            network_enabled: false,
        }
    }

    /// Override pod networking settings; rebuilds the allocator.
    #[must_use]
    pub fn with_network(mut self, config: NetworkConfig) -> Self {
        match Ipam::new(&config.settings()) {
            Ok(ipam) => self.ipam = Arc::new(Mutex::new(ipam)),
            Err(e) => warn!("invalid pod network config: {e}; keeping defaults"),
        }
        self.network = config;
        self
    }

    /// Enable imperative ip/nsenter calls. Off by default so tests
    /// never touch the host network.
    #[must_use]
    pub const fn with_network_enabled(mut self, enabled: bool) -> Self {
        self.network_enabled = enabled;
        self
    }

    #[must_use]
    pub fn with_ip_bin(mut self, path: impl Into<String>) -> Self {
        self.ip_bin = path.into();
        self
    }

    #[must_use]
    pub fn with_nsenter_bin(mut self, path: impl Into<String>) -> Self {
        self.nsenter_bin = path.into();
        self
    }

    #[must_use]
    pub fn with_crun_bin(mut self, path: impl Into<String>) -> Self {
        self.crun_bin = path.into();
        self
    }

    #[must_use]
    pub fn with_cache(mut self, cache: Cache) -> Self {
        self.cache = Arc::new(cache);
        self
    }

    /// The image cache used by the ImageService verbs.
    #[must_use]
    pub fn cache(&self) -> &Cache {
        &self.cache
    }

    #[must_use]
    pub fn crun_bin(&self) -> &str {
        &self.crun_bin
    }

    #[must_use]
    pub fn bundles_dir(&self) -> PathBuf {
        self.root.join("bundles")
    }

    #[must_use]
    pub fn logs_dir(&self) -> PathBuf {
        self.root.join("logs")
    }

    #[must_use]
    pub fn state_dir(&self) -> PathBuf {
        self.root.join("crun-state")
    }

    /// The stdout/stderr log file for a container ID. The CRI request's
    /// LogDirectory wins when present; otherwise logs live under root.
    #[must_use]
    pub fn container_log_for(&self, workload: &Workload, id: &str) -> PathBuf {
        if workload.log_directory.is_empty() {
            self.container_log(id)
        } else {
            PathBuf::from(&workload.log_directory).join(format!("{id}.log"))
        }
    }

    /// The stdout/stderr log file for a container ID (default location).
    #[must_use]
    pub fn container_log(&self, id: &str) -> PathBuf {
        self.logs_dir().join(format!("{id}.log"))
    }

    /// The actual log path recorded at CreateContainer time.
    pub async fn recorded_log(&self, id: &str) -> Option<PathBuf> {
        self.containers.lock().await.get(id).map(|r| r.log.clone())
    }

    /// The pod IP allocated to a sandbox ID.
    #[must_use]
    pub fn sandbox_ip(&self, id: &str) -> Option<String> {
        self.sandboxes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .values()
            .find(|s| s.id == id)
            .and_then(|s| s.ip.clone())
    }

    /// The bundle directory for a container ID.
    #[must_use]
    pub fn bundle_dir(&self, id: &str) -> PathBuf {
        self.bundles_dir().join(id)
    }

    fn key(workload: &Workload) -> String {
        format!("{}\0{}", workload.namespace, workload.name)
    }

    fn make_err(verb: Verb, e: impl std::fmt::Display) -> CriError {
        CriError {
            verb,
            message: e.to_string(),
        }
    }

    /// Recover IPs recorded in sandbox markers before allocating again,
    /// so a restarted runtime cannot double-allocate a live pod IP.
    fn recover_allocated_ips(&self) {
        let base = self.root.join("sandboxes");
        let Ok(entries) = std::fs::read_dir(base) else {
            return;
        };
        let mut ipam = self
            .ipam
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for entry in entries.flatten() {
            let Ok(text) = std::fs::read_to_string(entry.path().join(".sandbox")) else {
                continue;
            };
            if let Some(ip) = text.lines().nth(2)
                && let Ok(addr) = ip.parse()
            {
                ipam.reserve(addr);
            }
        }
    }

    /// Run one ip/nsenter argv vector without a shell. Idempotent
    /// steps are best-effort; critical steps fail the enclosing verb.
    async fn run_ip(&self, argv: &[String], critical: bool) -> anyhow::Result<()> {
        let Some((program, words)) = argv.split_first() else {
            anyhow::bail!("empty ip command");
        };
        let output = Command::new(program).args(words).output().await?;
        if output.status.success() {
            return Ok(());
        }
        let detail = String::from_utf8_lossy(&output.stderr);
        let command = argv.join(" ");
        if critical {
            anyhow::bail!("ip command failed: {command}: {}", detail.trim());
        }
        warn!("pod network: ignoring {command}: {}", detail.trim());
        Ok(())
    }

    /// Apply the bridge, veth pair, pod address and default route.
    /// The pid is the crun process whose netns the peer joins.
    async fn apply_network(&self, sandbox_id: &str, ip: Ipv4Addr, pid: u32) -> anyhow::Result<()> {
        if !self.network_enabled {
            return Ok(());
        }
        let settings = self.network.settings();
        let prefix = self
            .ipam
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .subnet()
            .prefix_len();
        let exists = Command::new(&self.ip_bin)
            .args(
                network::bridge_exists(&self.ip_bin, &settings.bridge)
                    .iter()
                    .skip(1),
            )
            .status()
            .await
            .is_ok_and(|s| s.success());
        if !exists {
            self.run_ip(&network::bridge_add(&self.ip_bin, &settings.bridge), false)
                .await?;
        }
        self.run_ip(
            &network::bridge_addr_add(&self.ip_bin, &settings.gateway, prefix, &settings.bridge),
            false,
        )
        .await?;
        self.run_ip(&network::bridge_up(&self.ip_bin, &settings.bridge), false)
            .await?;
        let (host, peer) = network::veth_names(sandbox_id);
        self.run_ip(&network::veth_add(&self.ip_bin, &host, &peer), false)
            .await?;
        self.run_ip(
            &network::veth_attach_bridge(&self.ip_bin, &host, &settings.bridge),
            false,
        )
        .await?;
        self.run_ip(&network::veth_up_host(&self.ip_bin, &host), false)
            .await?;
        self.run_ip(&network::veth_move_netns(&self.ip_bin, &peer, pid), true)
            .await?;
        self.run_ip(
            &network::netns_addr_add(&self.nsenter_bin, &self.ip_bin, pid, &peer, ip, prefix),
            true,
        )
        .await?;
        self.run_ip(
            &network::netns_link_up(&self.nsenter_bin, &self.ip_bin, pid, &peer),
            true,
        )
        .await?;
        self.run_ip(
            &network::netns_lo_up(&self.nsenter_bin, &self.ip_bin, pid),
            false,
        )
        .await?;
        self.run_ip(
            &network::netns_default_route(&self.nsenter_bin, &self.ip_bin, pid, &settings.gateway),
            true,
        )
        .await?;
        Ok(())
    }

    /// Remove the host end of a sandbox's veth pair.
    async fn teardown_network(&self, id: &str) {
        if !self.network_enabled {
            return;
        }
        let (host, _) = network::veth_names(id);
        if let Err(e) = self
            .run_ip(&network::veth_del(&self.ip_bin, &host), false)
            .await
        {
            warn!("pod network teardown: {e}");
        }
    }

    /// Resolve a container's state, PID and exit code from live memory.
    pub async fn container_state(&self, id: &str) -> (ContainerStateSnapshot, u32, Option<i32>) {
        let containers = self.containers.lock().await;
        let Some(record) = containers.get(id) else {
            return (ContainerStateSnapshot::Exited, 0, None);
        };
        let status = record.machine.status();
        match status.state {
            ContainerStateSnapshot::Created => (ContainerStateSnapshot::Created, 0, None),
            ContainerStateSnapshot::Running => {
                // A running container without a real PID is reported exited
                // with code 1: exec callers treat a zero PID as not running.
                match status.pid {
                    Some(pid) if pid > 0 => (ContainerStateSnapshot::Running, pid, None),
                    _ => (ContainerStateSnapshot::Exited, 0, Some(1)),
                }
            }
            ContainerStateSnapshot::Exited => (
                ContainerStateSnapshot::Exited,
                status.pid.unwrap_or(0),
                status.exit_code,
            ),
        }
    }

    /// Build the crun argv for starting a container. Global options
    /// (--root, --bundle) MUST precede the run subcommand.
    #[must_use]
    pub fn run_argv(&self, id: &str) -> Vec<String> {
        vec![
            self.crun_bin.clone(),
            "--root".to_owned(),
            self.state_dir().join(id).to_string_lossy().into_owned(),
            "run".to_owned(),
            "--bundle".to_owned(),
            self.bundle_dir(id).to_string_lossy().into_owned(),
            id.to_owned(),
        ]
    }

    /// Build the crun argv for exec. Global options precede exec.
    #[must_use]
    pub fn exec_argv(&self, id: &str, cmd: &[String]) -> Vec<String> {
        let mut argv = vec![
            self.crun_bin.clone(),
            "--root".to_owned(),
            self.state_dir().join(id).to_string_lossy().into_owned(),
            "--bundle".to_owned(),
            self.bundle_dir(id).to_string_lossy().into_owned(),
            "exec".to_owned(),
            id.to_owned(),
        ];
        argv.extend_from_slice(cmd);
        argv
    }

    /// Stop a container: SIGTERM the crun PID, wait up to timeout_secs,
    /// then SIGKILL if needed, and record the exit code. Idempotent for
    /// unknown, created and already-stopped containers.
    pub async fn stop_container(&self, id: &str, timeout_secs: i64) {
        let mut containers = self.containers.lock().await;
        let Some(record) = containers.get_mut(id) else {
            return;
        };
        if !matches!(record.machine.phase(), ContainerPhase::Running { .. }) {
            return;
        }
        let pid = record.machine.pid();
        if let Some(mut child) = record.child.take() {
            if let Some(pid) = pid
                && pid > 0
            {
                let _ = Command::new("kill")
                    .args(["-TERM", &format!("-{pid}")])
                    .status()
                    .await;
            }
            let wait = async { child.wait().await.ok() };
            let status = if timeout_secs > 0 {
                let secs = u64::try_from(timeout_secs).unwrap_or(u64::MAX);
                if let Ok(status) =
                    tokio::time::timeout(std::time::Duration::from_secs(secs), wait).await
                {
                    status
                } else {
                    let _ = child.kill().await;
                    child.wait().await.ok()
                }
            } else {
                wait.await
            };
            let code = status
                .and_then(|s| s.code().or_else(|| s.signal().map(|sig| 128 + sig)))
                .unwrap_or(0);
            let _ = record.machine.stop(code, now_nanos());
        } else if let Some(pid) = pid {
            let _ = Command::new("kill")
                .args(["-TERM", &pid.to_string()])
                .status()
                .await;
            let _ = record.machine.stop(0, now_nanos());
        }
    }

    /// Stop and remove one container's on-disk artifacts and memory state.
    pub async fn remove_container(&self, id: &str) {
        self.stop_container(id, 0).await;
        let mut containers = self.containers.lock().await;
        containers.remove(id);
        drop(containers);
        let _ = tokio::fs::remove_dir_all(self.bundle_dir(id)).await;
        let _ = tokio::fs::remove_dir_all(self.state_dir().join(id)).await;
        let log = self
            .recorded_log(id)
            .await
            .unwrap_or_else(|| self.container_log(id));
        let _ = tokio::fs::remove_file(log).await;
    }

    /// Remove a sandbox: stop its containers, tear down networking,
    /// release the IP and delete its state directory.
    async fn retire(&self, state: &SandboxState) -> anyhow::Result<()> {
        let prefix = format!("{}-", state.id);
        let ids: Vec<String> = self
            .containers
            .lock()
            .await
            .keys()
            .filter(|id| id.starts_with(&prefix))
            .cloned()
            .collect();
        for id in ids {
            self.remove_container(&id).await;
        }
        self.teardown_network(&state.id).await;
        if let Some(addr) = state.ip.as_deref().and_then(|ip| ip.parse().ok()) {
            self.ipam
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .release(addr);
        }
        let _ = tokio::fs::remove_dir_all(&state.dir).await;
        self.sandboxes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&state.key);
        Ok(())
    }

    async fn pull(&self, verb: Verb, namespace: &str, reference: &str) -> Result<(), CriError> {
        let auth = self
            .auth
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&format!("{namespace}\0{}", registry_of(reference)))
            .cloned();
        let mut creds = Credentials::default();
        if let Some(a) = auth {
            creds.username = a.username;
            creds.password = a.password;
        }
        self.cache
            .pull(reference, &creds)
            .await
            .map_err(|e| Self::make_err(verb, format!("pull {reference}: {e:#}")))?;
        Ok(())
    }
}

#[allow(clippy::too_many_lines)]
#[async_trait]
impl CriEngine for CrunCriEngine {
    fn endpoint(&self) -> &str {
        &self.endpoint
    }

    fn provide_auth(&self, namespace: &str, auth: CriAuth) {
        let key = format!("{namespace}\0{}", auth.registry);
        self.auth
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(key, auth);
    }

    async fn call(&self, step: &Step) -> Result<(), CriError> {
        let w = &step.workload;
        match step.verb {
            Verb::RunPodSandbox => {
                let id = identity::sandbox_id(w)
                    .ok_or_else(|| Self::make_err(step.verb, "invalid pod identity"))?;
                if !w.host_network {
                    self.recover_allocated_ips();
                }
                let ip = if w.host_network {
                    None
                } else {
                    Some(
                        self.ipam
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .allocate()
                            .ok_or_else(|| Self::make_err(step.verb, "pod IP range exhausted"))?
                            .to_string(),
                    )
                };
                let dir = self.root.join("sandboxes").join(&id);
                tokio::fs::create_dir_all(&dir)
                    .await
                    .map_err(|e| Self::make_err(step.verb, e))?;
                let marker = match &ip {
                    Some(ip) => format!("{}\n{}\n{ip}", w.namespace, w.name),
                    None => format!("{}\n{}", w.namespace, w.name),
                };
                tokio::fs::write(dir.join(".sandbox"), marker)
                    .await
                    .map_err(|e| Self::make_err(step.verb, e))?;
                let state = SandboxState {
                    key: Self::key(w),
                    id,
                    ip,
                    dir,
                };
                self.sandboxes
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .insert(state.key.clone(), state);
            }
            Verb::PullImage => {
                let c = step
                    .container
                    .and_then(|i| w.containers.get(i))
                    .ok_or_else(|| Self::make_err(step.verb, "no container for PullImage"))?;
                self.pull(step.verb, &w.namespace, &c.image).await?;
            }
            Verb::CreateContainer => {
                let c = step
                    .container
                    .and_then(|i| w.containers.get(i))
                    .ok_or_else(|| Self::make_err(step.verb, "no container for CreateContainer"))?;
                let id = identity::container_id(w, c)
                    .ok_or_else(|| Self::make_err(step.verb, "invalid container identity"))?;
                let rootfs = absolute(
                    self.cache
                        .path(&c.image)
                        .map_err(|e| Self::make_err(step.verb, e))?,
                )
                .map_err(|e| Self::make_err(step.verb, e))?;
                let bundle = self.bundle_dir(&id);
                tokio::fs::create_dir_all(self.logs_dir())
                    .await
                    .map_err(|e| Self::make_err(step.verb, e))?;
                crate::oci::write_bundle(&bundle, c, w, &rootfs, &id)
                    .map_err(|e| Self::make_err(step.verb, e))?;
                let log = self.container_log_for(w, &id);
                if let Some(parent) = log.parent() {
                    tokio::fs::create_dir_all(parent)
                        .await
                        .map_err(|e| Self::make_err(step.verb, e))?;
                }
                if !log.exists() {
                    tokio::fs::write(&log, b"")
                        .await
                        .map_err(|e| Self::make_err(step.verb, e))?;
                }
                let mut machine = ContainerMachine::new();
                let _ = machine.create();
                self.containers.lock().await.insert(
                    id.clone(),
                    ContainerState {
                        log: log.clone(),
                        child: None,
                        machine,
                    },
                );
            }
            Verb::StartContainer => {
                let c = step
                    .container
                    .and_then(|i| w.containers.get(i))
                    .ok_or_else(|| Self::make_err(step.verb, "no container for StartContainer"))?;
                let id = identity::container_id(w, c)
                    .ok_or_else(|| Self::make_err(step.verb, "invalid container identity"))?;
                let log = self
                    .recorded_log(&id)
                    .await
                    .unwrap_or_else(|| self.container_log(&id));
                let stdout = tokio::fs::OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(&log)
                    .await
                    .map_err(|e| Self::make_err(step.verb, e))?
                    .into_std()
                    .await;
                let stderr = tokio::fs::OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(&log)
                    .await
                    .map_err(|e| Self::make_err(step.verb, e))?
                    .into_std()
                    .await;
                let argv = self.run_argv(&id);
                let program = argv
                    .first()
                    .ok_or_else(|| Self::make_err(step.verb, "empty crun argv"))?
                    .clone();
                let child = Command::new(program)
                    .args(argv.iter().skip(1))
                    .stdin(Stdio::null())
                    .stdout(Stdio::from(stdout))
                    .stderr(Stdio::from(stderr))
                    .kill_on_drop(true)
                    .spawn()
                    .map_err(|e| Self::make_err(step.verb, format!("spawn crun: {e}")))?;
                let pid = child.id();
                {
                    let mut containers = self.containers.lock().await;
                    let record = containers
                        .get_mut(&id)
                        .ok_or_else(|| Self::make_err(step.verb, "container not created"))?;
                    record.child = Some(child);
                    let _ = record.machine.start(pid.unwrap_or(0), now_nanos());
                }
                let sid = identity::sandbox_id(w).unwrap_or_default();
                if !w.host_network
                    && let Some(ip) = self.sandbox_ip(&sid)
                    && let Ok(addr) = ip.parse()
                {
                    self.apply_network(&sid, addr, pid.unwrap_or(0))
                        .await
                        .map_err(|e| Self::make_err(step.verb, e))?;
                }
            }
            Verb::StopPodSandbox => {
                let state = self
                    .sandboxes
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .get(&Self::key(w))
                    .cloned();
                if let Some(state) = state {
                    let prefix = format!("{}-", state.id);
                    let ids: Vec<String> = self
                        .containers
                        .lock()
                        .await
                        .keys()
                        .filter(|id| id.starts_with(&prefix))
                        .cloned()
                        .collect();
                    for id in ids {
                        self.stop_container(&id, 10).await;
                    }
                    self.teardown_network(&state.id).await;
                }
            }
            Verb::RemovePodSandbox => {
                let state = self
                    .sandboxes
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .get(&Self::key(w))
                    .cloned();
                if let Some(state) = state {
                    self.retire(&state)
                        .await
                        .map_err(|e| Self::make_err(step.verb, e))?;
                }
            }
        }
        Ok(())
    }

    async fn address(&self, workload: &Workload) -> Option<String> {
        if workload.host_network {
            return Some("127.0.0.1".to_owned());
        }
        self.sandboxes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&Self::key(workload))
            .and_then(|s| s.ip.clone())
    }

    async fn list_sandboxes(&self) -> Vec<(String, String, String)> {
        let live: Vec<_> = {
            let map = self
                .sandboxes
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            map.values()
                .map(|s| {
                    let mut parts = s.key.splitn(2, '\0');
                    (
                        parts.next().unwrap_or_default().to_owned(),
                        parts.next().unwrap_or_default().to_owned(),
                        s.id.clone(),
                    )
                })
                .collect()
        };
        if !live.is_empty() {
            return live;
        }
        let base = self.root.join("sandboxes");
        let Ok(mut entries) = tokio::fs::read_dir(&base).await else {
            return Vec::new();
        };
        let mut out = Vec::new();
        while let Ok(Some(e)) = entries.next_entry().await {
            let Ok(text) = tokio::fs::read_to_string(e.path().join(".sandbox")).await else {
                continue;
            };
            let mut lines = text.lines();
            let ns = lines.next().unwrap_or_default().to_owned();
            let name = lines.next().unwrap_or_default().to_owned();
            if ns.is_empty() || name.is_empty() {
                continue;
            }
            out.push((ns, name, e.file_name().to_string_lossy().into_owned()));
        }
        out
    }

    async fn remove_sandbox(&self, id: &str) -> bool {
        if identity::safe_token(id).is_none() {
            return false;
        }
        let state = {
            let mut map = self
                .sandboxes
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            map.remove(id)
        };
        let Some(state) = state else {
            return false;
        };
        self.retire(&state).await.is_ok()
    }
}

/// Make a cache path absolute without requiring it to exist yet.
fn absolute(path: PathBuf) -> std::io::Result<PathBuf> {
    if path.is_absolute() {
        Ok(path)
    } else {
        Ok(std::env::current_dir()?.join(path))
    }
}

/// The registry portion of an image reference, for scoped credentials.
fn registry_of(image: &str) -> String {
    let Some((first, _)) = image.split_once('/') else {
        return "docker.io".to_owned();
    };
    if first.contains('.') || first.contains(':') || first == "localhost" {
        first.to_owned()
    } else {
        "docker.io".to_owned()
    }
}

/// Reap finished children periodically so exit codes are recorded even
/// when no CRI call observes the exit.
pub async fn reap_loop(engine: CrunCriEngine) {
    loop {
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
        let ids: Vec<String> = engine
            .containers
            .lock()
            .await
            .iter()
            .filter(|(_, r)| {
                matches!(r.machine.phase(), ContainerPhase::Running { .. }) && r.child.is_some()
            })
            .map(|(id, _)| id.clone())
            .collect();
        for id in ids {
            let mut containers = engine.containers.lock().await;
            if let Some(record) = containers.get_mut(&id)
                && let Some(child) = record.child.as_mut()
                && let Ok(Some(status)) = child.try_wait()
            {
                let code = status
                    .code()
                    .or_else(|| status.signal().map(|sig| 128 + sig))
                    .unwrap_or(0);
                let _ = record.machine.stop(code, now_nanos());
            }
        }
    }
}

/// Resolve the effective UID/GID of a container from its stored spec.
pub fn container_user(container: &crate::interface::Container) -> Result<(u32, u32), String> {
    identity::uid_gid(container)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn run_argv_has_global_options_before_subcommand() {
        let engine = CrunCriEngine::new("test://local", "/tmp/kapi-test");
        let argv = engine.run_argv("abc");
        let run = argv
            .iter()
            .position(|a| a == "run")
            .expect("run subcommand");
        assert!(run >= 2);
        assert_eq!(argv.get(run - 2).map(String::as_str), Some("--root"));
        assert!(
            argv.get(run - 1)
                .is_some_and(|p| p.ends_with("crun-state/abc"))
        );
        assert_eq!(argv.get(run + 1).map(String::as_str), Some("--bundle"));
    }

    #[test]
    fn exec_argv_has_global_options_before_subcommand() {
        let engine = CrunCriEngine::new("test://local", "/tmp/kapi-test");
        let argv = engine.exec_argv(
            "abc",
            &["sh".to_owned(), "-c".to_owned(), "true".to_owned()],
        );
        let exec = argv
            .iter()
            .position(|a| a == "exec")
            .expect("exec subcommand");
        assert_eq!(argv.get(exec - 4).map(String::as_str), Some("--root"));
        assert_eq!(argv.get(exec - 2).map(String::as_str), Some("--bundle"));
        assert_eq!(argv.get(exec + 1).map(String::as_str), Some("abc"));
    }

    #[test]
    fn registry_of_handles_registry_prefixes() {
        assert_eq!(registry_of("docker.io/library/alpine:3"), "docker.io");
        assert_eq!(registry_of("alpine:3"), "docker.io");
        assert_eq!(registry_of("localhost:5000/x"), "localhost:5000");
    }
}
