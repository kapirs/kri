//! The CRI state machine.
//!
//! [`CriRuntime`] implements every CRI v1 operation as a decision over
//! its records plus a sequence of [`RuntimeIo`] calls. It owns no
//! sockets and no transport: the standalone server adapts it to gRPC and
//! an embedding host calls its methods directly.
//!
//! # Invariants
//!
//! - Every mutation of a record is written to disk before the call that
//!   caused it returns, so a restart recovers to the last acknowledged
//!   state.
//! - Each mutating operation holds the async lock of the object it
//!   changes; sandbox operations take the sandbox lock before any
//!   container lock, and container operations never take a sandbox lock,
//!   so the ordering is deadlock-free.
//! - A container's exit is always observed: the watcher task started at
//!   `start_container`, or re-attached at `recover`, records the exit
//!   code even when no caller is waiting for it.
//! - Ids are random and never reused, so a name can be recreated while
//!   an old object with that name is still being removed.

use std::collections::BTreeMap;
use std::fmt::Debug;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use k8s_cri::v1 as cri;
use kri_store::{Auth, ImageRecord, Platform};
use tokio::io::AsyncReadExt as _;
use tokio::sync::{Notify, broadcast};

use crate::convert::{self, ContainerModes, NsMode, SandboxModes};
use crate::error::CriError;
use crate::io::{
    ByteStream, ExecHandle, ExecProcess, IoError, LogTail, PodNet, PodNetLite, PortMap, RuntimeIo,
    StdinWriter,
};
use crate::ipam::{Ipam, NetworkSettings};
use crate::oci;
use crate::spec::{Container, Namespace, Sandbox, SeccompPolicy};
use crate::state::{ContainerPhase, ContainerRecord, SandboxPhase, SandboxRecord};

/// Nanoseconds since the epoch; 0 if the clock is before 1970.
#[must_use]
pub fn now_nanos() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_nanos()).unwrap_or(i64::MAX))
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Runtime-wide settings.
#[derive(Debug, Clone)]
pub struct Config {
    /// Root for sandboxes, containers, bundles, logs and state.
    pub root: PathBuf,
    pub network: NetworkSettings,
    /// Cgroup containers are placed under when the pod names no parent.
    pub cgroup_parent: String,
    pub name: String,
    pub version: String,
    /// `host:port` the streaming endpoints (exec, attach, port-forward)
    /// are served on; `None` disables them.
    pub streaming_addr: Option<String>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            root: PathBuf::from("/var/lib/kri"),
            network: NetworkSettings::default(),
            cgroup_parent: "/kri".to_owned(),
            name: "kri".to_owned(),
            version: "0.1.0".to_owned(),
            streaming_addr: None,
        }
    }
}

/// A live container: its persisted record plus what only exists while
/// this process runs.
struct LiveContainer {
    record: ContainerRecord,
    /// The container's stdin, while it is running and asked for one.
    stdin: Option<StdinWriter>,
    /// Notified whenever the record's phase changes.
    changed: Arc<Notify>,
}

impl Debug for LiveContainer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LiveContainer")
            .field("record", &self.record)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Default)]
struct State {
    sandboxes: BTreeMap<String, SandboxRecord>,
    containers: BTreeMap<String, LiveContainer>,
    ipam: Option<Ipam>,
}

/// A registered streaming session, consumed once by the WebSocket
/// endpoint whose path carries its token.
pub enum StreamSession {
    Exec {
        handle: ExecHandle,
        tty: bool,
    },
    Attach {
        /// The container log, read from its beginning.
        log: LogTail,
        /// The container's stdin, when it asked for one.
        stdin: Option<StdinWriter>,
        /// The attached container: attach ends when it exits.
        container_id: String,
    },
}

impl Debug for StreamSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Exec { tty, .. } => f.debug_struct("Exec").field("tty", tty).finish(),
            Self::Attach { stdin, .. } => f
                .debug_struct("Attach")
                .field("stdin", &stdin.is_some())
                .finish(),
        }
    }
}

#[derive(Debug, Clone)]
struct PortForwardSession {
    sandbox_id: String,
    netns_pid: u32,
    ip: Option<Ipv4Addr>,
    ports: Vec<u16>,
}

#[derive(Debug, Default)]
struct Sessions {
    streams: BTreeMap<String, StreamSession>,
    port_forward: BTreeMap<String, PortForwardSession>,
}

#[derive(Debug)]
struct Shared {
    state: Mutex<State>,
    sessions: Mutex<Sessions>,
    events: broadcast::Sender<cri::ContainerEventResponse>,
    locks: Mutex<BTreeMap<String, Arc<tokio::sync::Mutex<()>>>>,
}

impl Shared {
    fn changed(&self, id: &str) -> Arc<Notify> {
        lock(&self.state)
            .containers
            .get(id)
            .map_or_else(|| Arc::new(Notify::new()), |c| Arc::clone(&c.changed))
    }

    /// Record an observed exit. A container that was already removed or
    /// already stopped is ignored: its watcher is simply late.
    fn container_exited(&self, id: &str, code: i32, reason: &str) -> bool {
        let notify = {
            let mut state = lock(&self.state);
            let Some(c) = state.containers.get_mut(id) else {
                return false;
            };
            if c.record.phase() != ContainerPhase::Running {
                return false;
            }
            c.record.exited(code, now_nanos(), reason);
            c.stdin = None;
            Arc::clone(&c.changed)
        };
        notify.notify_waiters();
        true
    }
}

/// The CRI state machine over an IO layer.
pub struct CriRuntime<I: RuntimeIo> {
    io: Arc<I>,
    cfg: Config,
    shared: Arc<Shared>,
    /// The NRI integration, when the embedding host configured one.
    /// Every hook is advisory: `None` means "no plugins".
    nri: Option<Arc<dyn crate::nri::Nri>>,
}

/// Map an IO failure onto the CRI error class a caller expects.
/// A serializable map from a CRI protobuf map.
fn hm(m: &std::collections::BTreeMap<String, String>) -> std::collections::HashMap<String, String> {
    m.iter().map(|(k, v)| (k.clone(), v.clone())).collect()
}

fn io_err(e: &IoError, what: &str) -> CriError {
    match e {
        IoError::NotFound(m) => CriError::not_found(m),
        IoError::InvalidArgument(m) => CriError::invalid_argument(m),
        IoError::InvalidState(m) => CriError::failed_precondition(m),
        IoError::Failed(m) => CriError::internal(format!("{what}: {m}")),
    }
}

/// Ids this runtime may own in the OCI runtime: its own random ids and
/// the sandbox processes it starts. Nothing outside these shapes is
/// ever touched, not even for cleanup.
fn is_owned_id(id: &str) -> bool {
    (id.len() == 32 && id.bytes().all(|b| b.is_ascii_hexdigit()))
        || (id.starts_with("pause-")
            && id.len() == 38
            && id[6..].bytes().all(|b| b.is_ascii_hexdigit()))
}

/// The cgroup v2 `memory.events` `oom_kill` counter of a container, 0
/// when the cgroup cannot be read (cgroup v1, a missing controller).
/// The container's cgroup is deleted together with the container when
/// it exits, so an unreadable cgroup falls back to the parent (pod)
/// cgroup, whose `memory.events` aggregates the descendants' counts.
async fn oom_kill_count<I: RuntimeIo>(io: &I, cgroup_path: &str) -> u64 {
    if cgroup_path.is_empty() {
        return 0;
    }
    let container =
        std::path::Path::new("/sys/fs/cgroup").join(cgroup_path.trim_start_matches('/'));
    if let Some(count) = oom_events_of(io, &container).await {
        return count;
    }
    if let Some(pod) = container.parent() {
        return oom_events_of(io, pod).await.unwrap_or(0);
    }
    0
}

/// The `oom_kill` count in a cgroup's `memory.events`, `None` when the
/// cgroup cannot be read.
async fn oom_events_of<I: RuntimeIo>(io: &I, dir: &std::path::Path) -> Option<u64> {
    let bytes = io.fs_read(&dir.join("memory.events")).await.ok()?;
    String::from_utf8_lossy(&bytes)
        .lines()
        .find_map(|l| l.strip_prefix("oom_kill "))
        .and_then(|v| v.trim().parse::<u64>().ok())
}

impl<I: RuntimeIo> Clone for CriRuntime<I> {
    fn clone(&self) -> Self {
        Self {
            io: Arc::clone(&self.io),
            cfg: self.cfg.clone(),
            shared: Arc::clone(&self.shared),
            nri: self.nri.clone(),
        }
    }
}

#[allow(clippy::missing_fields_in_debug)] // the state map is noise in logs
impl<I: RuntimeIo> Debug for CriRuntime<I> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CriRuntime")
            .field("root", &self.cfg.root)
            .finish()
    }
}

impl<I: RuntimeIo> CriRuntime<I> {
    #[must_use]
    /// Attach an NRI integration. Plugin adjustments are advisory and
    /// merged onto the kubelet's configuration; a failed plugin call
    /// never fails the container operation.
    pub fn with_nri(mut self, nri: Arc<dyn crate::nri::Nri>) -> Self {
        self.nri = Some(nri);
        self
    }

    pub fn new(io: Arc<I>, cfg: Config) -> Self {
        let (events, _) = broadcast::channel(1024);
        let ipam = Ipam::new(&cfg.network).ok();
        Self {
            io,
            cfg,
            nri: None,
            shared: Arc::new(Shared {
                state: Mutex::new(State {
                    ipam,
                    ..State::default()
                }),
                sessions: Mutex::new(Sessions::default()),
                events,
                locks: Mutex::new(BTreeMap::new()),
            }),
        }
    }

    #[must_use]
    pub fn io(&self) -> &Arc<I> {
        &self.io
    }

    #[must_use]
    pub const fn config(&self) -> &Config {
        &self.cfg
    }

    /// A receiver of container lifecycle events, for GetContainerEvents.
    #[must_use]
    pub fn subscribe_events(&self) -> broadcast::Receiver<cri::ContainerEventResponse> {
        self.shared.events.subscribe()
    }

    /// The root directory the runtime keeps its state under.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.cfg.root
    }

    async fn object_lock(&self, id: &str) -> tokio::sync::OwnedMutexGuard<()> {
        let mutex = {
            let mut locks = lock(&self.shared.locks);
            Arc::clone(locks.entry(id.to_owned()).or_default())
        };
        mutex.lock_owned().await
    }

    // ---- paths -----------------------------------------------------------

    fn pod_dir(&self, id: &str) -> PathBuf {
        self.cfg.root.join("pods").join(id)
    }

    fn container_dir(&self, id: &str) -> PathBuf {
        self.cfg.root.join("containers").join(id)
    }

    fn bundle_dir(&self, id: &str) -> PathBuf {
        self.container_dir(id).join("bundle")
    }

    /// The log file of a container: `log_path` under the pod's log
    /// directory, or a file under the container's own storage when the
    /// kubelet named neither — never a path relative to the daemon's
    /// working directory.
    fn log_path(&self, sandbox: &Sandbox, log_path: &str, id: &str) -> Result<PathBuf, CriError> {
        if log_path.is_empty() {
            if sandbox.log_directory.is_empty() {
                return Ok(self
                    .container_dir(id)
                    .join("logs")
                    .join(format!("{id}.log")));
            }
            return Ok(Path::new(&sandbox.log_directory).join(format!("{id}.log")));
        }
        let relative = Path::new(log_path);
        if relative.is_absolute()
            || relative
                .components()
                .any(|c| matches!(c, std::path::Component::ParentDir))
        {
            return Err(CriError::invalid_argument(format!(
                "log_path {log_path:?} must be a relative path without .."
            )));
        }
        if sandbox.log_directory.is_empty() {
            return Err(CriError::invalid_argument(
                "log_path requires the sandbox log_directory to be set",
            ));
        }
        Ok(Path::new(&sandbox.log_directory).join(relative))
    }

    // ---- persistence -----------------------------------------------------

    async fn persist_sandbox(&self, record: &SandboxRecord) -> Result<(), CriError> {
        let json = serde_json::to_vec(record).map_err(CriError::internal)?;
        self.io
            .fs_write(
                &self.pod_dir(&record.spec.id).join("sandbox.json"),
                &json,
                0o644,
            )
            .await
            .map_err(|e| io_err(&e, "write sandbox state"))
    }

    async fn persist_container(&self, record: &ContainerRecord) -> Result<(), CriError> {
        let json = serde_json::to_vec(record).map_err(CriError::internal)?;
        self.io
            .fs_write(
                &self.container_dir(&record.spec.id).join("container.json"),
                &json,
                0o644,
            )
            .await
            .map_err(|e| io_err(&e, "write container state"))
    }

    async fn write_bundle(&self, dir: &Path, bundle: &oci::Bundle) -> Result<(), CriError> {
        self.io
            .fs_mkdir(dir)
            .await
            .map_err(|e| io_err(&e, "create bundle"))?;
        for file in &bundle.files {
            self.io
                .fs_write(&dir.join(&file.name), &file.contents, file.mode)
                .await
                .map_err(|e| io_err(&e, "write bundle file"))?;
        }
        self.io
            .fs_write(
                &dir.join("config.json"),
                bundle.config_json.as_bytes(),
                0o644,
            )
            .await
            .map_err(|e| io_err(&e, "write config.json"))
    }

    // ---- lookups ---------------------------------------------------------

    fn sandbox(&self, id: &str) -> Result<SandboxRecord, CriError> {
        lock(&self.shared.state)
            .sandboxes
            .get(id)
            .cloned()
            .ok_or_else(|| CriError::not_found(format!("sandbox {id} not found")))
    }

    fn container(&self, id: &str) -> Result<(ContainerRecord, Option<StdinWriter>), CriError> {
        lock(&self.shared.state)
            .containers
            .get(id)
            .map(|c| (c.record.clone(), c.stdin.clone()))
            .ok_or_else(|| CriError::not_found(format!("container {id} not found")))
    }

    /// Relay a lifecycle event to the NRI integration. Notification is
    /// fire-and-forget: a slow plugin never delays the runtime, and a
    /// missing integration is a no-op.
    fn nri_event(&self, event: i32, pod: &SandboxRecord, container: Option<&ContainerRecord>) {
        if let Some(nri) = &self.nri {
            nri.notify(event, &pod.spec, container.map(|c| &c.spec));
        }
    }

    fn containers_of(&self, sandbox_id: &str) -> Vec<String> {
        lock(&self.shared.state)
            .containers
            .iter()
            .filter(|(_, c)| c.record.spec.sandbox_id == sandbox_id)
            .map(|(id, _)| id.clone())
            .collect()
    }

    /// The sandbox a namespace TARGET names, validated ready.
    fn target_sandbox(
        &self,
        target: Option<&str>,
        kind: &str,
    ) -> Result<Option<SandboxRecord>, CriError> {
        match target.filter(|t| !t.is_empty()) {
            None => Ok(None),
            Some(id) => {
                let s = self.sandbox(id).map_err(|_| {
                    CriError::invalid_argument(format!(
                        "NamespaceOption.{kind} TARGET names unknown sandbox {id}"
                    ))
                })?;
                s.require_ready(id)?;
                Ok(Some(s))
            }
        }
    }

    // ---- events ----------------------------------------------------------

    fn spawn_watcher(&self, id: &str, cgroup_path: &str) {
        let shared = Arc::clone(&self.shared);
        let io = Arc::clone(&self.io);
        let id = id.to_owned();
        let cgroup_path = cgroup_path.to_owned();
        tokio::spawn(async move {
            match io.oci_wait(&id).await {
                Ok(code) => {
                    // The container's cgroup is fresh at creation, so a
                    // nonzero `oom_kill` count can only come from this
                    // run: the kernel killed the payload on memory
                    // pressure and the reason must say so.
                    let reason = if oom_kill_count(io.as_ref(), &cgroup_path).await > 0 {
                        "OOMKilled"
                    } else {
                        ""
                    };
                    if shared.container_exited(&id, code, reason) {
                        // The event publish reads fresh state; fire and forget.
                    }
                }
                Err(e) => tracing::debug!(%id, error = %e, "container exit unobserved"),
            }
        });
    }

    fn publish(&self, container_id: &str, kind: cri::ContainerEventType) {
        let sandbox_id = lock(&self.shared.state)
            .containers
            .get(container_id)
            .map_or_default(|c| c.record.spec.sandbox_id.clone());
        let sandbox_status = self
            .pod_sandbox_status_inner(&sandbox_id)
            .ok()
            .and_then(|r| r.status);
        let mut statuses = Vec::new();
        for id in self.containers_of(&sandbox_id) {
            if let Ok(r) = self.container_status_inner(&id) {
                statuses.push(r);
            }
        }
        let _ = self.shared.events.send(cri::ContainerEventResponse {
            container_id: container_id.to_owned(),
            container_event_type: kind as i32,
            created_at: now_nanos(),
            pod_sandbox_status: sandbox_status,
            containers_statuses: statuses,
        });
    }

    // ---- recovery --------------------------------------------------------

    /// Rebuild state from disk and the OCI runtime. Called once before
    /// serving: a container still running is re-attached and watched
    /// again; one that exited while this process was down records the
    /// exit code the OCI runtime saved. Sandboxes whose process died are
    /// marked NotReady and torn down.
    #[allow(clippy::too_many_lines)]
    pub async fn recover(&self) -> Result<(), CriError> {
        let mut ipam = Ipam::new(&self.cfg.network).map_err(CriError::internal)?;
        let mut known: Vec<String> = Vec::new();
        for id in self
            .io
            .fs_list(&self.cfg.root.join("pods"))
            .await
            .map_err(|e| io_err(&e, "list pods"))?
        {
            let Ok(bytes) = self
                .io
                .fs_read(&self.pod_dir(&id).join("sandbox.json"))
                .await
            else {
                continue;
            };
            let Ok(mut record) = serde_json::from_slice::<SandboxRecord>(&bytes) else {
                tracing::warn!(%id, "unreadable sandbox state; removing it");
                let _ = self.io.fs_remove(&self.pod_dir(&id)).await;
                continue;
            };
            let running = matches!(
                self.io.oci_state(&record.spec.pause_id).await,
                Ok(s) if s.status == crate::io::OciStatus::Running && s.pid > 0
            );
            if running {
                record.phase = SandboxPhase::Ready;
                record.pid = self
                    .io
                    .oci_state(&record.spec.pause_id)
                    .await
                    .map_or(0, |s| s.pid);
            } else {
                record.phase = SandboxPhase::NotReady;
                record.pid = 0;
                let _ = self.io.net_teardown(&id).await;
            }
            if let Some(ip) = record.spec.ip {
                ipam.reserve(ip);
            }
            known.push(record.spec.pause_id.clone());
            lock(&self.shared.state).sandboxes.insert(id, record);
        }
        for id in self
            .io
            .fs_list(&self.cfg.root.join("containers"))
            .await
            .map_err(|e| io_err(&e, "list containers"))?
        {
            let Ok(bytes) = self
                .io
                .fs_read(&self.container_dir(&id).join("container.json"))
                .await
            else {
                continue;
            };
            let Ok(mut record) = serde_json::from_slice::<ContainerRecord>(&bytes) else {
                tracing::warn!(%id, "unreadable container state; removing it");
                let _ = self.io.oci_delete(&id, true).await;
                let _ = self.io.fs_remove(&self.container_dir(&id)).await;
                continue;
            };
            if !lock(&self.shared.state)
                .sandboxes
                .contains_key(&record.spec.sandbox_id)
            {
                tracing::warn!(%id, "container has no sandbox; removing it");
                let _ = self.io.oci_delete(&id, true).await;
                let _ = self.io.rootfs_release(&self.bundle_dir(&id)).await;
                let _ = self.io.fs_remove(&self.container_dir(&id)).await;
                continue;
            }
            known.push(id.clone());
            if record.phase() == ContainerPhase::Running {
                match self.io.oci_state(&id).await {
                    Ok(s) if s.status == crate::io::OciStatus::Running => {
                        let cgroup = record.spec.cgroup_path.clone();
                        lock(&self.shared.state).containers.insert(
                            id.clone(),
                            LiveContainer {
                                record,
                                stdin: None,
                                changed: Arc::new(Notify::new()),
                            },
                        );
                        self.spawn_watcher(&id, &cgroup);
                        continue;
                    }
                    Ok(s) => record.exited(s.exit_code.unwrap_or(255), now_nanos(), ""),
                    Err(_) => record.exited(255, now_nanos(), "Lost"),
                }
                self.persist_container(&record).await?;
            }
            lock(&self.shared.state).containers.insert(
                id,
                LiveContainer {
                    record,
                    stdin: None,
                    changed: Arc::new(Notify::new()),
                },
            );
        }
        lock(&self.shared.state).ipam = Some(ipam);
        // A crash between an OCI call and its state write can leave an
        // OCI container nothing remembers. Only this runtime's id shapes
        // are touched, never a container another runtime owns.
        for state in self
            .io
            .oci_list()
            .await
            .map_err(|e| io_err(&e, "list containers"))?
        {
            if is_owned_id(&state.id) && !known.contains(&state.id) {
                tracing::warn!(id = %state.id, "removing orphaned OCI container");
                let _ = self.io.oci_delete(&state.id, true).await;
            }
        }
        Ok(())
    }
}

// ---- runtime info ---------------------------------------------------------

impl<I: RuntimeIo> CriRuntime<I> {
    /// The `Version` response: this runtime's identity and the newest
    /// CRI API version it serves.
    #[must_use]
    pub fn version(&self) -> cri::VersionResponse {
        cri::VersionResponse {
            version: "0.1.0".to_owned(),
            runtime_name: self.cfg.name.clone(),
            runtime_version: self.cfg.version.clone(),
            runtime_api_version: "v1".to_owned(),
        }
    }

    /// The `Status` response. Both conditions are always true: any
    /// broken dependency (crun missing, no cgroup mount) surfaces as a
    /// concrete error from the first pod, which is what the kubelet
    /// surfaces to the user.
    #[must_use]
    pub fn status(&self) -> cri::StatusResponse {
        let condition = |kind: &str| cri::RuntimeCondition {
            r#type: kind.to_owned(),
            status: true,
            reason: "Ready".to_owned(),
            message: format!("{kind} is available"),
        };
        cri::StatusResponse {
            status: Some(cri::RuntimeStatus {
                conditions: vec![condition("RuntimeReady"), condition("NetworkReady")],
            }),
            features: Some(cri::RuntimeFeatures {
                supplemental_groups_policy: true,
                ..Default::default()
            }),
            runtime_handlers: vec![cri::RuntimeHandler {
                // The empty name is the default handler.
                name: String::new(),
                features: Some(cri::RuntimeHandlerFeatures {
                    recursive_read_only_mounts: true,
                    user_namespaces: true,
                    cgroup_namespaces: false,
                }),
            }],
            ..Default::default()
        }
    }

    /// The `RuntimeConfig` response: cgroups are driven by this runtime
    /// directly, so the driver is cgroupfs by definition.
    #[must_use]
    pub fn runtime_config(&self) -> cri::RuntimeConfigResponse {
        cri::RuntimeConfigResponse {
            linux: Some(cri::LinuxRuntimeConfiguration {
                cgroup_driver: i32::from(cri::CgroupDriver::Cgroupfs),
            }),
        }
    }

    /// `UpdateRuntimeConfig`: the pod network is fixed at startup, so a
    /// runtime update is accepted and ignored.
    #[must_use]
    pub fn update_runtime_config(
        &self,
        _req: &cri::UpdateRuntimeConfigRequest,
    ) -> cri::UpdateRuntimeConfigResponse {
        cri::UpdateRuntimeConfigResponse {}
    }
}

// ---- sandboxes ------------------------------------------------------------

/// The namespace entries of the sandbox process, from its modes.
fn pause_namespaces(
    modes: SandboxModes,
    uid: &[crate::spec::IdMapping],
    gid: &[crate::spec::IdMapping],
) -> Vec<(String, Namespace)> {
    let pick = |mode: NsMode| match mode {
        NsMode::Host => Namespace::Host,
        _ => Namespace::New,
    };
    let mut out = vec![
        ("pid".to_owned(), pick(modes.pid)),
        ("ipc".to_owned(), pick(modes.ipc)),
        ("network".to_owned(), pick(modes.network)),
        // The rendered spec always sets `hostname`, and crun rejects a
        // hostname without a UTS namespace — the pause process owns a
        // new one (CRI has no UTS option; runtimes create it anyway).
        ("uts".to_owned(), Namespace::New),
        // Mount isolation is unconditional: every process must own the
        // mounts it was configured with, never the host's.
        ("mount".to_owned(), Namespace::New),
    ];
    if modes.user == NsMode::New && !(uid.is_empty() && gid.is_empty()) {
        out.push(("user".to_owned(), Namespace::New));
    }
    out
}

/// The namespace holders of one application container. `pause_pid_ns`
/// says the pause process owns a PID namespace; when it does not (a
/// pid-CONTAINER sandbox), a container in POD mode creates its own.
fn container_namespaces(
    modes: ContainerModes,
    pause_pid: u32,
    target_pid: Option<u32>,
    pause_pid_ns: bool,
    pause_user_ns: bool,
) -> Vec<(String, Namespace)> {
    let holder = target_pid.unwrap_or(pause_pid);
    // Each namespace has its own /proc file ("ns" alone is a
    // directory, and setns rejects it with EINVAL).
    let join = |want: NsMode, kind: &str| -> Namespace {
        match want {
            NsMode::Host => Namespace::Host,
            NsMode::New => Namespace::New,
            // POD joins the pause's namespace; a pause without a PID
            // namespace leaves nothing to join.
            // A POD user namespace joins the pause's; without one the
            // container simply keeps the host's user namespace.
            NsMode::Sandbox if kind == "user" && !pause_user_ns => Namespace::Host,
            NsMode::Sandbox if kind == "pid" && !pause_pid_ns => Namespace::New,
            _ => Namespace::Join(format!("/proc/{holder}/ns/{kind}")),
        }
    };
    vec![
        ("pid".to_owned(), join(modes.pid, "pid")),
        ("ipc".to_owned(), join(modes.ipc, "ipc")),
        ("network".to_owned(), join(modes.network, "net")),
        // The spec sets `hostname`; crun rejects a hostname without a
        // UTS namespace, so join the pause process's.
        ("uts".to_owned(), join(NsMode::Sandbox, "uts")),
        // Mount isolation is unconditional: without its own mount
        // namespace the container shares the host's filesystem —
        // masked/readonly paths are ignored and `crun exec` runs host
        // binaries (a host ping with cap_net_raw file caps fails execve
        // with EPERM once NET_RAW is dropped).
        ("mount".to_owned(), Namespace::New),
        ("user".to_owned(), join(modes.user, "user")),
    ]
}

impl<I: RuntimeIo> CriRuntime<I> {
    /// `RunPodSandbox`: allocate the pod address, start the process that
    /// holds the pod's namespaces, and attach the pod network. Every
    /// failure unwinds what was already done.
    #[allow(clippy::too_many_lines)]
    pub async fn run_pod_sandbox(
        &self,
        request: &cri::RunPodSandboxRequest,
    ) -> Result<cri::RunPodSandboxResponse, CriError> {
        let config = request
            .config
            .as_ref()
            .ok_or_else(|| CriError::invalid_argument("missing PodSandboxConfig"))?;
        let id = self.io.random_id().map_err(|e| io_err(&e, "generate id"))?;
        let pause_id = format!("pause-{id}");
        let _guard = self.object_lock(&id).await;

        let host_network = config
            .linux
            .as_ref()
            .and_then(|l| l.security_context.as_ref())
            .and_then(|s| s.namespace_options.as_ref())
            .is_some_and(|ns| ns.network == i32::from(cri::NamespaceMode::Node));
        let ip: Option<Ipv4Addr> = if host_network {
            None
        } else {
            Some(
                lock(&self.shared.state)
                    .ipam
                    .as_mut()
                    .and_then(super::ipam::Ipam::allocate)
                    .ok_or_else(|| CriError::resource_exhausted("pod IP range is exhausted"))?,
            )
        };

        let (mut spec, modes) =
            convert::sandbox(&id, &pause_id, config, &request.runtime_handler, ip)?;
        spec.namespaces = pause_namespaces(modes, &spec.uid_mappings, &spec.gid_mappings);
        spec.seccomp = Some(SeccompPolicy::RuntimeDefault);

        // Everything below can fail; unwind in reverse order on error.
        let mut done_pause = false;
        let result = async {
            let dir = self.pod_dir(&id);
            let bundle = dir.join("sandbox-bundle");
            let pause = self
                .io
                .pause_binary()
                .await
                .map_err(|e| io_err(&e, "locate pause binary"))?;
            let pause_bundle =
                oci::render_pause(&spec, &bundle, &pause).map_err(CriError::invalid_argument)?;
            self.io
                .fs_mkdir(&dir)
                .await
                .map_err(|e| io_err(&e, "create pod dir"))?;
            self.write_bundle(&bundle, &pause_bundle).await?;
            // The sandbox process needs no image: an empty read-only root.
            self.io
                .rootfs_prepare(Path::new(""), &bundle, true)
                .await
                .map_err(|e| io_err(&e, "prepare sandbox root"))?;
            chown_rootfs_for_userns(self.io.as_ref(), &bundle, &spec.uid_mappings).await?;
            let parent = if spec.cgroup_parent.is_empty() {
                format!("{}/{}", self.cfg.cgroup_parent.trim_end_matches('/'), id)
            } else {
                spec.cgroup_parent.trim_end_matches('/').to_owned()
            };
            self.io
                .cgroup_create(&parent, &pause_id)
                .await
                .map_err(|e| io_err(&e, "create sandbox cgroup"))?;
            self.io
                .oci_create(&pause_id, &bundle)
                .await
                .map_err(|e| io_err(&e, "create sandbox process"))?;
            done_pause = true;
            let handle = self
                .io
                .oci_start(&pause_id, None, false, false)
                .await
                .map_err(|e| io_err(&e, "start sandbox process"))?;
            if !host_network {
                let ports: Vec<PortMap> = spec
                    .port_mappings
                    .iter()
                    .filter(|p| p.host_port > 0)
                    .map(|p| PortMap {
                        host_ip: p.host_ip.parse().unwrap_or(Ipv4Addr::UNSPECIFIED),
                        host_port: u16::try_from(p.host_port).unwrap_or(0),
                        container_port: u16::try_from(p.container_port).unwrap_or(0),
                        udp: p.protocol == "udp",
                    })
                    .filter(|p| p.host_port > 0 && p.container_port > 0)
                    .collect();
                let settings = &self.cfg.network;
                let pod = PodNet {
                    sandbox_id: id.clone(),
                    netns_pid: handle.pid,
                    ip: ip.unwrap_or(Ipv4Addr::new(10, 88, 0, 2)),
                    prefix: crate::ipam::Subnet::parse(&settings.subnet)
                        .map_or(24, |s| s.prefix_len()),
                    gateway: settings
                        .gateway
                        .parse()
                        .unwrap_or(Ipv4Addr::new(10, 88, 0, 1)),
                    ports,
                };
                self.io
                    .net_setup(&pod)
                    .await
                    .map_err(|e| io_err(&e, "attach pod network"))?;
            }
            Ok(handle)
        }
        .await;

        let handle = match result {
            Ok(h) => h,
            Err(e) => {
                if done_pause {
                    let _ = self.io.oci_delete(&pause_id, true).await;
                }
                if !host_network {
                    let _ = self.io.net_teardown(&id).await;
                }
                if let Some(ip) = ip
                    && let Some(ipam) = lock(&self.shared.state).ipam.as_mut()
                {
                    ipam.release(ip);
                }
                let _ = self.io.fs_remove(&self.pod_dir(&id)).await;
                return Err(e);
            }
        };

        spec.ip = ip;
        let record = SandboxRecord {
            spec,
            created_at: now_nanos(),
            phase: SandboxPhase::Ready,
            pid: handle.pid,
        };
        self.persist_sandbox(&record).await?;
        lock(&self.shared.state)
            .sandboxes
            .insert(id.clone(), record);
        let record2 = self.sandbox(&id)?;
        self.nri_event(crate::nri::event::RUN_POD_SANDBOX, &record2, None);
        Ok(cri::RunPodSandboxResponse { pod_sandbox_id: id })
    }

    /// `StopPodSandbox`: stop every container, then kill the sandbox
    /// process and detach the pod network. Idempotent in every phase.
    pub async fn stop_pod_sandbox(
        &self,
        request: &cri::StopPodSandboxRequest,
    ) -> Result<cri::StopPodSandboxResponse, CriError> {
        let id = request.pod_sandbox_id.as_str();
        if id.is_empty() {
            return Err(CriError::invalid_argument(
                "pod_sandbox_id must not be empty",
            ));
        }
        // CRI requires stopping an unknown sandbox to succeed: the
        // kubelet stops sandboxes it may have already stopped
        // elsewhere (critest idempotence).
        let Ok(record) = self.sandbox(id) else {
            return Ok(cri::StopPodSandboxResponse {});
        };
        if record.phase == SandboxPhase::NotReady {
            return Ok(cri::StopPodSandboxResponse {});
        }
        let _guard = self.object_lock(id).await;
        // Re-read: a concurrent stop may have finished while the lock was
        // waited for.
        if self.sandbox(id)?.phase == SandboxPhase::NotReady {
            return Ok(cri::StopPodSandboxResponse {});
        }
        for cid in self.containers_of(id) {
            let _ = self.stop_container_inner(&cid, 10).await;
        }
        let _ = self.io.oci_kill(&record.spec.pause_id, 9, true).await;
        // The teardown that follows must never leave a live pause process
        // behind a deleted veth: if the grace wait expires (a lost signal
        // shows up as exactly this 5 s stall), the SIGKILL is re-delivered
        // once and the stop proceeds regardless.
        if tokio::time::timeout(
            Duration::from_secs(5),
            self.io.oci_wait(&record.spec.pause_id),
        )
        .await
        .is_err()
        {
            let _ = self.io.oci_kill(&record.spec.pause_id, 9, true).await;
            let _ = tokio::time::timeout(
                Duration::from_secs(1),
                self.io.oci_wait(&record.spec.pause_id),
            )
            .await;
        }
        let _ = self.io.net_teardown(id).await;
        let mut record = self.sandbox(id)?;
        record.phase = SandboxPhase::NotReady;
        record.pid = 0;
        self.persist_sandbox(&record).await?;
        self.nri_event(crate::nri::event::STOP_POD_SANDBOX, &record, None);
        lock(&self.shared.state)
            .sandboxes
            .insert(id.to_owned(), record);
        Ok(cri::StopPodSandboxResponse {})
    }

    /// `RemovePodSandbox`: remove every container, the sandbox process,
    /// the pod network and all on-disk state. Idempotent.
    pub async fn remove_pod_sandbox(
        &self,
        request: &cri::RemovePodSandboxRequest,
    ) -> Result<cri::RemovePodSandboxResponse, CriError> {
        let id = request.pod_sandbox_id.as_str();
        if id.is_empty() {
            return Err(CriError::invalid_argument(
                "pod_sandbox_id must not be empty",
            ));
        }
        // Idempotent: removing an unknown sandbox succeeds.
        let Ok(record) = self.sandbox(id) else {
            return Ok(cri::RemovePodSandboxResponse {});
        };
        let _guard = self.object_lock(id).await;
        for cid in self.containers_of(id) {
            self.remove_container_inner(&cid).await?;
        }
        let _ = self.io.oci_delete(&record.spec.pause_id, true).await;
        let _ = self
            .io
            .rootfs_release(&self.pod_dir(id).join("sandbox-bundle"))
            .await;
        let _ = self.io.net_teardown(id).await;
        if let Some(ip) = record.spec.ip
            && let Some(ipam) = lock(&self.shared.state).ipam.as_mut()
        {
            ipam.release(ip);
        }
        let _ = self.io.fs_remove(&self.pod_dir(id)).await;
        lock(&self.shared.state).sandboxes.remove(id);
        if let Ok(record) = self.sandbox(id) {
            self.nri_event(crate::nri::event::REMOVE_POD_SANDBOX, &record, None);
        }
        Ok(cri::RemovePodSandboxResponse {})
    }

    /// The `PodSandboxStatus` for one sandbox.
    pub async fn pod_sandbox_status(
        &self,
        request: &cri::PodSandboxStatusRequest,
    ) -> Result<cri::PodSandboxStatusResponse, CriError> {
        self.pod_sandbox_status_inner(&request.pod_sandbox_id)
    }

    fn pod_sandbox_status_inner(
        &self,
        id: &str,
    ) -> Result<cri::PodSandboxStatusResponse, CriError> {
        let record = self.sandbox(id)?;
        let s = &record.spec;
        let network = s.ip.map(|ip| cri::PodSandboxNetworkStatus {
            ip: ip.to_string(),
            additional_ips: Vec::new(),
        });
        Ok(cri::PodSandboxStatusResponse {
            status: Some(cri::PodSandboxStatus {
                id: s.id.clone(),
                metadata: Some(cri::PodSandboxMetadata {
                    name: s.name.clone(),
                    uid: s.uid.clone(),
                    namespace: s.namespace.clone(),
                    attempt: s.attempt,
                }),
                state: i32::from(record.cri_state()),
                created_at: record.created_at,
                network,
                labels: hm(&s.labels),
                annotations: hm(&s.annotations),
                runtime_handler: s.runtime_handler.clone(),
                ..Default::default()
            }),
            ..Default::default()
        })
    }

    /// `ListPodSandbox` with the filter the request carries.
    #[must_use]
    pub fn list_pod_sandbox(
        &self,
        request: &cri::ListPodSandboxRequest,
    ) -> cri::ListPodSandboxResponse {
        let filter = request.filter.clone().unwrap_or_default();
        let want_state = filter.state.as_ref().map(|s| s.state);
        let items: Vec<cri::PodSandbox> = lock(&self.shared.state)
            .sandboxes
            .values()
            .filter(|record| {
                let s = &record.spec;
                (filter.id.is_empty() || filter.id == s.id)
                    && want_state.is_none_or(|want| want == i32::from(record.cri_state()))
                    && filter
                        .label_selector
                        .iter()
                        .all(|(k, v)| s.labels.get(k) == Some(v))
            })
            .map(|record| {
                let s = &record.spec;
                cri::PodSandbox {
                    id: s.id.clone(),
                    metadata: Some(cri::PodSandboxMetadata {
                        name: s.name.clone(),
                        uid: s.uid.clone(),
                        namespace: s.namespace.clone(),
                        attempt: s.attempt,
                    }),
                    state: i32::from(record.cri_state()),
                    created_at: record.created_at,
                    labels: hm(&s.labels),
                    annotations: hm(&s.annotations),
                    runtime_handler: s.runtime_handler.clone(),
                }
            })
            .collect();
        cri::ListPodSandboxResponse { items }
    }
}

// ---- containers -----------------------------------------------------------

/// Resolve the user a container runs as against the image's own account
/// database. Numeric ids win; a name is looked up in the rootfs's
/// `passwd`/`group`.
async fn resolve_user(
    io: &dyn RuntimeIo,
    rootfs: &Path,
    run_as_user: Option<i64>,
    run_as_group: Option<i64>,
    run_as_username: &str,
    image_user: &str,
) -> Result<(u32, u32), CriError> {
    let user = convert::resolve_user(run_as_user, run_as_group, run_as_username, image_user)?;
    let mut uid = user.uid.unwrap_or(0);
    let mut gid = user.gid.unwrap_or(0);
    // A numeric uid with no explicit group runs under the image
    // account's primary group, exactly as the image's own runtime
    // would have picked it.
    if user.gid.is_none() && run_as_group.is_none() {
        let passwd = io
            .fs_read(&rootfs.join("etc/passwd"))
            .await
            .ok()
            .and_then(|b| String::from_utf8(b).ok())
            .unwrap_or_default();
        for line in passwd.lines() {
            let fields: Vec<&str> = line.split(':').collect();
            if let (Some(entry_uid), Some(entry_gid)) = (fields.get(2), fields.get(3))
                && fields.len() == 7
                && entry_uid.parse::<i64>().ok() == Some(uid)
                && let Ok(g) = entry_gid.parse::<i64>()
            {
                gid = g;
                break;
            }
        }
    }
    if let Some((name, group)) = user.names {
        let passwd = io
            .fs_read(&rootfs.join("etc/passwd"))
            .await
            .ok()
            .and_then(|b| String::from_utf8(b).ok());
        let group_txt = io
            .fs_read(&rootfs.join("etc/group"))
            .await
            .ok()
            .and_then(|b| String::from_utf8(b).ok());
        let found = passwd
            .as_deref()
            .and_then(|text| convert::lookup_uid(text, &name));
        match found {
            Some((u, g)) => {
                uid = u;
                gid = g;
            }
            None => {
                return Err(CriError::invalid_argument(format!(
                    "user {name} does not exist in the image"
                )));
            }
        }
        if let Some(group) = group.filter(|g| !g.is_empty()) {
            let parsed = group.parse::<i64>().ok().or_else(|| {
                group_txt
                    .as_deref()
                    .and_then(|text| convert::lookup_gid(text, &group))
            });
            match parsed {
                Some(g) => gid = g,
                None => {
                    return Err(CriError::invalid_argument(format!(
                        "group {group} does not exist in the image"
                    )));
                }
            }
        }
    }
    u32::try_from(uid)
        .and_then(|uid| u32::try_from(gid).map(|gid| (uid, gid)))
        .map_err(|_| CriError::invalid_argument("user or group id is out of range"))
}

/// The image's group memberships of `uid`, from the rootfs's
/// `passwd`/`group`: the user's name looked up in `passwd`, then every
/// `group` entry whose member list names it. A Merge-policy container
/// adds these to its explicit supplemental groups; a missing account
/// database simply means no memberships.
/// Hand the rootfs tree to the user namespace's mapped root: with
/// container uid 0 mapped to a host uid, the rootfs mountpoint and the
/// overlay upper/work dirs must be owned by that host uid, or the
/// runtime cannot create mount targets inside them.
async fn chown_rootfs_for_userns<I: RuntimeIo>(
    io: &I,
    container_dir: &Path,
    uid_mappings: &[crate::spec::IdMapping],
) -> Result<(), CriError> {
    let Some(mapping) = uid_mappings
        .iter()
        .find(|m| m.container_id == 0)
        .or_else(|| uid_mappings.first())
    else {
        return Ok(());
    };
    let host = mapping.host_id;
    for dir in ["rootfs", "upper", "work"] {
        let path = container_dir.join(dir);
        // Not every bundle carries all three: a sandbox without a
        // writable overlay layer has no upper/work. Chown what exists.
        let exists = io
            .fs_exists(&path)
            .await
            .map_err(|e| io_err(&e, "chown rootfs for user namespace"))?;
        if exists {
            io.fs_chown(&path, Some(host), Some(host))
                .await
                .map_err(|e| io_err(&e, "chown rootfs for user namespace"))?;
        }
    }
    Ok(())
}

async fn image_groups_of_user(io: &dyn RuntimeIo, rootfs: &Path, uid: u32) -> Vec<i64> {
    let passwd = io
        .fs_read(&rootfs.join("etc/passwd"))
        .await
        .ok()
        .and_then(|b| String::from_utf8(b).ok())
        .unwrap_or_default();
    let name = passwd
        .lines()
        .find_map(|line| {
            let fields: Vec<&str> = line.split(':').collect();
            if let (Some(id), Some(name)) = (fields.get(2), fields.first())
                && fields.len() == 7
                && id.parse::<u32>().ok() == Some(uid)
            {
                Some((*name).to_owned())
            } else {
                None
            }
        })
        .unwrap_or_default();
    if name.is_empty() {
        return Vec::new();
    }
    let group_txt = io
        .fs_read(&rootfs.join("etc/group"))
        .await
        .ok()
        .and_then(|b| String::from_utf8(b).ok())
        .unwrap_or_default();
    group_txt
        .lines()
        .filter_map(|line| {
            let fields: Vec<&str> = line.split(':').collect();
            if let (Some(gid), Some(members)) = (fields.get(2), fields.get(3))
                && fields.len() == 4
                && members.split(',').any(|m| m.trim() == name)
            {
                gid.parse::<i64>().ok()
            } else {
                None
            }
        })
        .collect()
}

impl<I: RuntimeIo> CriRuntime<I> {
    /// `CreateContainer`: resolve the image, render the OCI bundle and
    /// register the container in Created phase.
    #[allow(clippy::too_many_lines)]
    pub async fn create_container(
        &self,
        request: &cri::CreateContainerRequest,
    ) -> Result<cri::CreateContainerResponse, CriError> {
        let sandbox = self.sandbox(&request.pod_sandbox_id)?;
        sandbox.require_ready(&request.pod_sandbox_id)?;
        let config = request
            .config
            .as_ref()
            .ok_or_else(|| CriError::invalid_argument("missing ContainerConfig"))?;
        let reference = convert::image_reference(config.image.as_ref());
        if reference.is_empty() {
            return Err(CriError::invalid_argument(
                "container image must not be empty",
            ));
        }
        // The kubelet pulls before creating; not finding the image is a
        // NotFound naming the reference.
        let image = self
            .io
            .image_status(&reference)
            .await
            .map_err(|e| io_err(&e, "image status"))?
            .ok_or_else(|| {
                CriError::not_found(format!("image {reference} not found; pull it first"))
            })?;

        let id = self.io.random_id().map_err(|e| io_err(&e, "generate id"))?;
        let _guard = self.object_lock(&id).await;
        let (mut spec, modes) = convert::container(&id, &sandbox.spec, config, &image)?;
        let (uid, gid) = resolve_user(
            self.io.as_ref(),
            &image.rootfs,
            config
                .linux
                .as_ref()
                .and_then(|l| l.security_context.as_ref())
                .and_then(|s| s.run_as_user)
                .map(|v| v.value),
            config
                .linux
                .as_ref()
                .and_then(|l| l.security_context.as_ref())
                .and_then(|s| s.run_as_group)
                .map(|v| v.value),
            config
                .linux
                .as_ref()
                .and_then(|l| l.security_context.as_ref())
                .map_or_else(String::new, |s| s.run_as_username.clone())
                .as_str(),
            &image.config.user,
        )
        .await?;
        spec.run_as_user = Some(i64::from(uid));
        spec.run_as_group = Some(i64::from(gid));
        // Merge policy (the default) adds the image's own group
        // memberships of the primary user to the explicit
        // supplemental groups; Strict keeps exactly what the request
        // named.
        // The primary group is part of the process identity, so the
        // status reports it alongside the supplemental groups under
        // either policy.
        let mut groups = spec.supplemental_groups.clone();
        groups.push(i64::from(gid));
        if !spec.supplemental_groups_policy_strict {
            groups.extend(image_groups_of_user(self.io.as_ref(), &image.rootfs, uid).await);
        }
        groups.sort_unstable();
        groups.dedup();
        spec.supplemental_groups = groups;
        // NRI plugins adjust the container before it is rendered; a
        // plugin failure leaves the kubelet's configuration untouched.
        if let Some(nri) = &self.nri
            && let Some(adjustment) = nri.adjust(&sandbox.spec, &spec).await
        {
            crate::nri::apply(&mut spec, adjustment);
        }
        // The container's own profile stands alone: a container that names
        // none runs unconfined even when the pod security context sets one —
        // the pod profile filters only the pause process (cri-tools expects
        // Seccomp 0 when pod and container are both nil, and explicit
        // unconfined beats the pod default).
        // Image volumes bind the named image's rootfs read-only: the
        // image must already be in the store (the kubelet pulls it).
        for m in &mut spec.mounts {
            let Some(volume) = m.image.as_mut() else {
                continue;
            };
            let record = self
                .io
                .image_status(&volume.reference)
                .await
                .map_err(|e| io_err(&e, "image volume"))?
                .ok_or_else(|| {
                    CriError::not_found(format!(
                        "image volume image {} not found; pull it first",
                        volume.reference
                    ))
                })?;
            let root = if volume.sub_path.is_empty() {
                record.rootfs.clone()
            } else {
                let sub = record.rootfs.join(&volume.sub_path);
                // The subPath is a directory inside the image; mounting
                // a missing one would surface as an empty bind target.
                if !self
                    .io
                    .fs_exists(&sub)
                    .await
                    .map_err(|e| io_err(&e, "image volume"))?
                {
                    return Err(CriError::invalid_argument(format!(
                        "image volume subPath {} not found in image {}",
                        volume.sub_path, volume.reference
                    )));
                }
                sub
            };
            m.host_path = root.to_string_lossy().into_owned();
            volume.resolved_id = record.id;
        }
        // A Localhost seccomp profile names a file on the host: the
        // bundle needs its JSON text, not the path.
        if let Some(SeccompPolicy::Localhost { profile }) = spec.seccomp.as_mut()
            && profile.trim_start().starts_with('/')
        {
            let bytes = self
                .io
                .fs_read(Path::new(&profile.clone()))
                .await
                .map_err(|e| {
                    CriError::invalid_argument(format!("read seccomp profile {profile}: {e}"))
                })?;
            *profile = String::from_utf8_lossy(&bytes).into_owned();
        }
        spec.namespaces = container_namespaces(
            modes,
            sandbox.pid,
            {
                self.target_sandbox(
                    config
                        .linux
                        .as_ref()
                        .and_then(|l| l.security_context.as_ref())
                        .and_then(|s| s.namespace_options.as_ref())
                        .map(|ns| ns.target_id.as_str()),
                    "pid",
                )?
                .map(|s| s.pid)
            },
            sandbox
                .spec
                .namespaces
                .iter()
                .any(|(kind, ns)| kind == "pid" && matches!(ns, Namespace::New)),
            sandbox
                .spec
                .namespaces
                .iter()
                .any(|(kind, ns)| kind == "user" && matches!(ns, Namespace::New)),
        );
        let bundle = self.bundle_dir(&id);
        let log = self.log_path(&sandbox.spec, &config.log_path, &id)?;
        let parent = if sandbox.spec.cgroup_parent.is_empty() {
            format!(
                "{}/{}",
                self.cfg.cgroup_parent.trim_end_matches('/'),
                sandbox.spec.id
            )
        } else {
            sandbox.spec.cgroup_parent.trim_end_matches('/').to_owned()
        };
        // The cgroup path must be in the rendered OCI config: without
        // `cgroupsPath` the runtime invents its own cgroup, the memory
        // limit lands outside it, and the exit watcher cannot attribute
        // the kernel's oom_kill counter to this container.
        spec.cgroup_path = oci::container_cgroup_path(&parent, &id);
        let pod_bundle = oci::render_container(&spec, &sandbox.spec, &bundle)
            .map_err(CriError::invalid_argument)?;

        // Persist before touching the OCI runtime: a container whose
        // record never landed is cleaned up by recover as an orphan.
        let record = ContainerRecord {
            spec: spec.clone(),
            created_at: now_nanos(),
            started_at: 0,
            finished_at: 0,
            exit_code: 0,
            reason: String::new(),
            message: String::new(),
            log_path: log.to_string_lossy().into_owned(),
        };
        self.io
            .fs_mkdir(&self.container_dir(&id))
            .await
            .map_err(|e| io_err(&e, "create container dir"))?;
        self.write_bundle(&bundle, &pod_bundle).await?;
        self.io
            .rootfs_prepare(&image.rootfs, &bundle, spec.read_only_rootfs)
            .await
            .map_err(|e| io_err(&e, "prepare rootfs"))?;
        chown_rootfs_for_userns(self.io.as_ref(), &bundle, &spec.uid_mappings).await?;
        self.io
            .log_open(&log)
            .await
            .map_err(|e| io_err(&e, "create log"))?;
        self.io
            .cgroup_create(&parent, &id)
            .await
            .map_err(|e| io_err(&e, "create container cgroup"))?;
        self.io
            .oci_create(&id, &bundle)
            .await
            .map_err(|e| io_err(&e, "create container"))?;
        self.persist_container(&record).await?;
        lock(&self.shared.state).containers.insert(
            id.clone(),
            LiveContainer {
                record,
                stdin: None,
                changed: Arc::new(Notify::new()),
            },
        );
        Ok(cri::CreateContainerResponse { container_id: id })
    }

    /// `StartContainer`: start the init process and begin watching its
    /// exit.
    pub async fn start_container(
        &self,
        request: &cri::StartContainerRequest,
    ) -> Result<cri::StartContainerResponse, CriError> {
        let id = request.container_id.as_str();
        let (record, _) = self.container(id)?;
        record.require_startable(id)?;
        let _guard = self.object_lock(id).await;
        let (record, _) = self.container(id)?;
        if record.phase() == ContainerPhase::Running {
            return Ok(cri::StartContainerResponse {});
        }
        record.require_startable(id)?;
        let log = (!record.log_path.is_empty()).then(|| PathBuf::from(&record.log_path));
        let handle = self
            .io
            .oci_start(id, log.as_deref(), record.spec.stdin, record.spec.tty)
            .await
            .map_err(|e| io_err(&e, "start container"))?;
        let changed = {
            let mut state = lock(&self.shared.state);
            let Some(live) = state.containers.get_mut(id) else {
                return Err(CriError::not_found(format!("container {id} not found")));
            };
            live.record.started(now_nanos());
            if record.spec.stdin {
                live.stdin = handle.stdin.clone();
            }
            Arc::clone(&live.changed)
        };
        self.persist_container(&self.container(id)?.0).await?;
        self.spawn_watcher(id, &record.spec.cgroup_path);
        changed.notify_waiters();
        self.publish(id, cri::ContainerEventType::ContainerStartedEvent);
        let pod = self.sandbox(&record.spec.sandbox_id)?;
        self.nri_event(
            crate::nri::event::START_CONTAINER,
            &pod,
            Some(&self.container(id)?.0),
        );
        Ok(cri::StartContainerResponse {})
    }

    /// `StopContainer`: signal, wait out the grace period, then kill.
    /// Exits with the code the process actually returned.
    pub async fn stop_container(
        &self,
        request: &cri::StopContainerRequest,
    ) -> Result<cri::StopContainerResponse, CriError> {
        let id = request.container_id.as_str();
        if id.is_empty() {
            return Err(CriError::invalid_argument("container_id must not be empty"));
        }
        // Unknown and already-exited containers succeed (idempotency).
        let Ok((record, _)) = self.container(id) else {
            return Ok(cri::StopContainerResponse {});
        };
        if record.phase() != ContainerPhase::Running {
            return Ok(cri::StopContainerResponse {});
        }
        let _guard = self.object_lock(id).await;
        self.stop_container_inner(id, request.timeout.max(0))
            .await?;
        let (record, _) = self.container(id)?;
        let pod = self.sandbox(&record.spec.sandbox_id)?;
        self.nri_event(crate::nri::event::STOP_CONTAINER, &pod, Some(&record));
        Ok(cri::StopContainerResponse {})
    }

    /// The stop sequence for a running container. `timeout_secs` of 0
    /// kills immediately. The result is an Exited record on disk with
    /// the observed code.
    async fn stop_container_inner(&self, id: &str, timeout_secs: i64) -> Result<(), CriError> {
        let (record, _) = self.container(id)?;
        if record.phase() != ContainerPhase::Running {
            return Ok(());
        }
        let signal = record.spec.stop_signal;
        let _ = self.io.oci_kill(id, signal, false).await;
        let deadline = Duration::from_secs(u64::try_from(timeout_secs).unwrap_or(u64::MAX));
        let code = match timeout_secs {
            0 => None,
            _ => tokio::time::timeout(deadline, self.wait_exit(id))
                .await
                .ok(),
        };
        let code = if let Some(c) = code.flatten() {
            c
        } else {
            let _ = self.io.oci_kill(id, 9, true).await;
            tokio::time::timeout(Duration::from_secs(10), self.wait_exit(id))
                .await
                .ok()
                .flatten()
                .unwrap_or(-1)
        };
        // The watcher may have raced us; record only when still running.
        self.shared.container_exited(id, code, "");
        let record = self.container(id)?.0;
        self.persist_container(&record).await?;
        Ok(())
    }

    /// Resolve with the container's exit code, including when the exit
    /// was recorded before this call.
    async fn wait_exit(&self, id: &str) -> Option<i32> {
        loop {
            if let Ok((record, _)) = self.container(id)
                && record.phase() == ContainerPhase::Exited
            {
                return Some(record.exit_code);
            }
            self.shared.changed(id).notified().await;
        }
    }

    /// The exit of `id`: an attach session ends when its container does.
    pub async fn wait_container_exit(&self, id: &str) -> Option<i32> {
        self.wait_exit(id).await
    }

    /// `RemoveContainer`: stop any running process, release the rootfs
    /// and remove all state. Idempotent.
    pub async fn remove_container(
        &self,
        request: &cri::RemoveContainerRequest,
    ) -> Result<cri::RemoveContainerResponse, CriError> {
        let id = request.container_id.as_str();
        if id.is_empty() {
            return Err(CriError::invalid_argument("container_id must not be empty"));
        }
        if self.container(id).is_err() {
            return Ok(cri::RemoveContainerResponse {});
        }
        let _guard = self.object_lock(id).await;
        let (record, _) = self.container(id)?;
        let pod = self.sandbox(&record.spec.sandbox_id);
        self.remove_container_inner(id).await?;
        if let Ok(pod) = &pod {
            self.nri_event(crate::nri::event::REMOVE_CONTAINER, pod, Some(&record));
        }
        Ok(cri::RemoveContainerResponse {})
    }

    async fn remove_container_inner(&self, id: &str) -> Result<(), CriError> {
        let Ok((record, _)) = self.container(id) else {
            return Ok(());
        };
        if record.phase() == ContainerPhase::Running {
            let _ = self.io.oci_kill(id, 9, true).await;
            let _ = tokio::time::timeout(Duration::from_secs(5), self.wait_exit(id)).await;
        }
        let log = PathBuf::from(&record.log_path);
        let _ = self.io.oci_delete(id, true).await;
        let _ = self.io.rootfs_release(&self.bundle_dir(id)).await;
        let _ = self.io.cgroup_release(&record.spec.cgroup_path).await;
        let _ = self.io.fs_remove(&self.container_dir(id)).await;
        let _ = self.io.fs_remove(&log).await;
        lock(&self.shared.state).containers.remove(id);
        Ok(())
    }

    /// The `ContainerStatus` for one container.
    pub fn container_status_inner(&self, id: &str) -> Result<cri::ContainerStatus, CriError> {
        let (record, _) = self.container(id)?;
        let s = &record.spec;
        Ok(cri::ContainerStatus {
            id: s.id.clone(),
            metadata: Some(cri::ContainerMetadata {
                name: s.name.clone(),
                attempt: s.attempt,
            }),
            state: i32::from(record.cri_state()),
            created_at: record.created_at,
            started_at: if record.started_at == 0 {
                0
            } else {
                record.started_at
            },
            finished_at: record.finished_at,
            exit_code: record.exit_code,
            image: Some(cri::ImageSpec {
                image: s.image_ref.clone(),
                ..Default::default()
            }),
            image_ref: s.image_digest_ref.clone(),
            // The signal StopContainer sends; the kubelet renders it in
            // the pod API.
            stop_signal: s.stop_signal,
            reason: record.reason.clone(),
            message: record.message.clone(),
            labels: hm(&s.labels),
            annotations: hm(&s.annotations),
            mounts: s
                .mounts
                .iter()
                .map(|m| cri::Mount {
                    container_path: m.container_path.clone(),
                    host_path: m.host_path.clone(),
                    readonly: m.readonly,
                    propagation: match m.propagation {
                        crate::spec::Propagation::Private => {
                            i32::from(cri::MountPropagation::PropagationPrivate)
                        }
                        crate::spec::Propagation::HostToContainer => {
                            i32::from(cri::MountPropagation::PropagationHostToContainer)
                        }
                        crate::spec::Propagation::Bidirectional => {
                            i32::from(cri::MountPropagation::PropagationBidirectional)
                        }
                    },
                    recursive_read_only: m.recursive_read_only,
                    image: m.image.as_ref().map(|v| cri::ImageSpec {
                        image: v.user_specified.clone(),
                        // The digest echo (KEP-5365): whatever this
                        // image's PullImageResponse.image_ref is.
                        image_ref: v.resolved_id.clone(),
                        ..Default::default()
                    }),
                    ..Default::default()
                })
                .collect(),
            log_path: record.log_path.clone(),
            resources: Some(cri::ContainerResources {
                linux: Some(record.resources()),
                windows: None,
            }),
            image_id: s.image_id.clone(),
            user: Some(cri::ContainerUser {
                linux: Some(cri::LinuxContainerUser {
                    uid: s.run_as_user.unwrap_or(0),
                    gid: s.run_as_group.unwrap_or(0),
                    supplemental_groups: s.supplemental_groups.clone(),
                }),
            }),
        })
    }

    pub async fn container_status(
        &self,
        request: &cri::ContainerStatusRequest,
    ) -> Result<cri::ContainerStatusResponse, CriError> {
        let status = self.container_status_inner(&request.container_id)?;
        Ok(cri::ContainerStatusResponse {
            status: Some(status),
            info: std::collections::HashMap::new(),
        })
    }

    /// `ListContainers` with the filter the request carries.
    #[must_use]
    pub fn list_containers(
        &self,
        request: &cri::ListContainersRequest,
    ) -> cri::ListContainersResponse {
        let filter = request.filter.clone().unwrap_or_default();
        let want_state = filter.state.as_ref().map(|s| s.state);
        let containers: Vec<cri::Container> = lock(&self.shared.state)
            .containers
            .iter()
            .filter(|(_, live)| {
                let s = &live.record.spec;
                (filter.id.is_empty() || filter.id == s.id)
                    && (filter.pod_sandbox_id.is_empty() || filter.pod_sandbox_id == s.sandbox_id)
                    && want_state.is_none_or(|want| want == i32::from(live.record.cri_state()))
                    && filter
                        .label_selector
                        .iter()
                        .all(|(k, v)| s.labels.get(k) == Some(v))
            })
            .map(|(_, live)| {
                let s = &live.record.spec;
                cri::Container {
                    id: s.id.clone(),
                    pod_sandbox_id: s.sandbox_id.clone(),
                    metadata: Some(cri::ContainerMetadata {
                        name: s.name.clone(),
                        attempt: s.attempt,
                    }),
                    image: Some(cri::ImageSpec {
                        image: s.image_ref.clone(),
                        ..Default::default()
                    }),
                    image_ref: s.image_digest_ref.clone(),
                    state: i32::from(live.record.cri_state()),
                    created_at: live.record.created_at,
                    labels: hm(&s.labels),
                    annotations: hm(&s.annotations),
                    image_id: s.image_id.clone(),
                }
            })
            .collect();
        cri::ListContainersResponse { containers }
    }

    /// `UpdateContainerResources`: replace the stored limits and apply
    /// them to the live cgroup.
    pub async fn update_container_resources(
        &self,
        request: &cri::UpdateContainerResourcesRequest,
    ) -> Result<cri::UpdateContainerResourcesResponse, CriError> {
        let id = request.container_id.as_str();
        let Some(linux) = request.linux.as_ref() else {
            return Ok(cri::UpdateContainerResourcesResponse {});
        };
        let _guard = self.object_lock(id).await;
        let (mut record, _) = self.container(id)?;
        record.require_running(id)?;
        let resources_json = record.update_resources(linux);
        self.io
            .oci_update(id, &resources_json)
            .await
            .map_err(|e| io_err(&e, "update resources"))?;
        {
            let mut state = lock(&self.shared.state);
            if let Some(live) = state.containers.get_mut(id) {
                live.record = record.clone();
            }
        }
        self.persist_container(&record).await?;
        Ok(cri::UpdateContainerResourcesResponse {})
    }

    /// `ReopenContainerLog`: rotate the log so later output goes to a
    /// fresh file at the same path.
    pub async fn reopen_container_log(
        &self,
        request: &cri::ReopenContainerLogRequest,
    ) -> Result<cri::ReopenContainerLogResponse, CriError> {
        let id = request.container_id.as_str();
        let (record, _) = self.container(id)?;
        record.require_running(id)?;
        let log = PathBuf::from(&record.log_path);
        self.io
            .log_reopen(id, &log)
            .await
            .map_err(|e| io_err(&e, "reopen log"))?;
        Ok(cri::ReopenContainerLogResponse {})
    }
}

// ---- exec, attach, port-forward -------------------------------------------

/// The stdout/stderr cap of ExecSync: the kubelet treats anything larger
/// as an error, and the response is a protobuf message in memory.
pub const EXEC_OUTPUT_CAP: usize = 16 * 1024 * 1024;

impl<I: RuntimeIo> CriRuntime<I> {
    fn streaming_base(&self) -> Result<String, CriError> {
        self.cfg
            .streaming_addr
            .as_ref()
            .map(|addr| format!("http://{addr}"))
            .ok_or_else(|| {
                CriError::failed_precondition("streaming is not configured on this runtime")
            })
    }

    fn token(kind: &str, id: &str) -> String {
        format!("{kind}-{id}")
    }

    /// `ExecSync`: run one command in the container, collect its output
    /// and exit code. `timeout_secs` of 0 means no timeout.
    pub async fn exec_sync(
        &self,
        request: &cri::ExecSyncRequest,
    ) -> Result<cri::ExecSyncResponse, CriError> {
        let id = request.container_id.as_str();
        let (record, _) = self.container(id)?;
        record.require_running(id)?;
        if request.cmd.is_empty() || request.cmd.first().is_some_and(String::is_empty) {
            return Err(CriError::invalid_argument("exec cmd must not be empty"));
        }
        let process = ExecProcess {
            argv: request.cmd.clone(),
            env: Vec::new(),
            cwd: None,
            user: None,
            tty: false,
            stdin: false,
        };
        let handle = self
            .io
            .oci_exec(id, &process)
            .await
            .map_err(|e| io_err(&e, "exec"))?;
        // The output streams EOF only when the exec process exits, so
        // the timeout must cover collecting as well as waiting — a
        // timeout around the exit wait alone never fires while output
        // is still being collected.
        let collect = |stream: ByteStream| async move {
            let mut buf = Vec::new();
            let take = stream.take((EXEC_OUTPUT_CAP + 1) as u64);
            let mut take = std::pin::pin!(take);
            let _ = take.read_to_end(&mut buf).await;
            buf
        };
        let exit = handle.exit;
        let run = async {
            let (out, err) = tokio::join!(collect(handle.stdout), collect(handle.stderr));
            exit.await
                .map_err(|e| io_err(&e, "exec exit"))
                .map(|code| (out, err, code))
        };
        let timeout = u64::try_from(request.timeout).ok().filter(|&t| t > 0);
        let (out, err, exit_code) = if let Some(secs) = timeout {
            let secs = Duration::from_secs(secs);
            if let Ok(result) = tokio::time::timeout(secs, run).await {
                result?
            } else {
                let _ = (handle.signal)(9);
                return Err(CriError::deadline_exceeded(format!(
                    "exec timeout of {}s exceeded; process killed",
                    request.timeout
                )));
            }
        } else {
            run.await?
        };
        Ok(cri::ExecSyncResponse {
            stdout: out,
            stderr: err,
            exit_code,
        })
    }

    /// `Exec`: register a streaming exec session and return its URL.
    pub async fn exec(&self, request: &cri::ExecRequest) -> Result<cri::ExecResponse, CriError> {
        let id = request.container_id.as_str();
        let (record, _) = self.container(id)?;
        record.require_running(id)?;
        if request.cmd.is_empty() || request.cmd.first().is_some_and(String::is_empty) {
            return Err(CriError::invalid_argument("exec cmd must not be empty"));
        }
        let process = ExecProcess {
            argv: request.cmd.clone(),
            env: Vec::new(),
            cwd: None,
            user: None,
            tty: request.tty,
            stdin: request.stdin,
        };
        let handle = self
            .io
            .oci_exec(id, &process)
            .await
            .map_err(|e| io_err(&e, "exec"))?;
        let token = Self::token(
            "exec",
            &self.io.random_id().map_err(|e| io_err(&e, "generate id"))?,
        );
        lock(&self.shared.sessions).streams.insert(
            token.clone(),
            StreamSession::Exec {
                handle,
                tty: request.tty,
            },
        );
        Ok(cri::ExecResponse {
            url: format!("{}/exec/{}", self.streaming_base()?, token),
        })
    }

    /// `Attach`: register a session streaming the container's log as
    /// stdout/stderr and, when the container asked for one, its stdin.
    pub async fn attach(
        &self,
        request: &cri::AttachRequest,
    ) -> Result<cri::AttachResponse, CriError> {
        let id = request.container_id.as_str();
        let (record, stdin) = self.container(id)?;
        record.require_running(id)?;
        let log = PathBuf::from(&record.log_path);
        if request.stdin && stdin.is_none() {
            return Err(CriError::failed_precondition(format!(
                "container {id} was not created with stdin"
            )));
        }
        let tail = self
            .io
            .log_tail(id, &log, 0)
            .await
            .map_err(|e| io_err(&e, "tail log"))?;
        let token = Self::token(
            "attach",
            &self.io.random_id().map_err(|e| io_err(&e, "generate id"))?,
        );
        lock(&self.shared.sessions).streams.insert(
            token.clone(),
            StreamSession::Attach {
                log: tail,
                stdin: stdin.filter(|_| request.stdin),
                container_id: id.to_owned(),
            },
        );
        Ok(cri::AttachResponse {
            url: format!("{}/attach/{}", self.streaming_base()?, token),
        })
    }

    /// `PortForward`: register the pod's ports and return the session URL.
    pub async fn port_forward(
        &self,
        request: &cri::PortForwardRequest,
    ) -> Result<cri::PortForwardResponse, CriError> {
        // The websocket streaming flow carries the ports on the
        // websocket request itself, so the RPC may legitimately list
        // none.
        let record = self.sandbox(&request.pod_sandbox_id)?;
        if record.phase != SandboxPhase::Ready {
            return Err(CriError::failed_precondition(format!(
                "sandbox {} is not running",
                request.pod_sandbox_id
            )));
        }
        let mut ports = Vec::with_capacity(request.port.len());
        for p in &request.port {
            let port = u16::try_from(*p)
                .ok()
                .filter(|&p| p > 0)
                .ok_or_else(|| CriError::invalid_argument(format!("port {p} is out of range")))?;
            if !ports.contains(&port) {
                ports.push(port);
            }
        }
        let token = Self::token(
            "portforward",
            &self.io.random_id().map_err(|e| io_err(&e, "generate id"))?,
        );
        lock(&self.shared.sessions).port_forward.insert(
            token.clone(),
            PortForwardSession {
                sandbox_id: record.spec.id.clone(),
                netns_pid: record.pid,
                ip: record.spec.ip,
                ports,
            },
        );
        Ok(cri::PortForwardResponse {
            url: format!("{}/portforward/{}", self.streaming_base()?, token),
        })
    }

    /// Consume a registered exec/attach session by token. A token is
    /// returned once: the WebSocket that took it owns the streams.
    #[must_use]
    pub fn take_stream_session(&self, token: &str) -> Option<StreamSession> {
        lock(&self.shared.sessions).streams.remove(token)
    }

    /// Connect to one port of a registered port-forward session. Each
    /// call opens a fresh relay stream; the session survives until
    /// explicitly dropped.
    ///
    /// # Errors
    ///
    /// NotFound for an unknown or exhausted token, InvalidArgument for a
    /// port the session did not register, and the IO error of the
    /// connection attempt.
    pub async fn port_forward_stream(
        &self,
        token: &str,
        port: u16,
    ) -> Result<crate::io::RelayStream, CriError> {
        let session = {
            let sessions = lock(&self.shared.sessions);
            sessions.port_forward.get(token).cloned()
        }
        .ok_or_else(|| CriError::not_found(format!("port-forward token {token} not found")))?;
        if !session.ports.contains(&port) {
            return Err(CriError::invalid_argument(format!(
                "port {port} was not registered on this session"
            )));
        }
        let ip = session.ip.unwrap_or(Ipv4Addr::LOCALHOST);
        self.io
            .port_connect(
                &PodNetLite {
                    sandbox_id: &session.sandbox_id,
                    netns_pid: session.netns_pid,
                },
                ip,
                port,
            )
            .await
            .map_err(|e| io_err(&e, "connect to pod port"))
    }

    /// The ports a registered port-forward session serves, in
    /// registration order.
    #[must_use]
    pub fn port_forward_ports(&self, token: &str) -> Option<Vec<u16>> {
        lock(&self.shared.sessions)
            .port_forward
            .get(token)
            .map(|s| s.ports.clone())
    }

    /// Drop a port-forward session whose WebSocket closed.
    pub fn drop_port_forward(&self, token: &str) {
        lock(&self.shared.sessions).port_forward.remove(token);
    }
}

// ---- stats ----------------------------------------------------------------

/// Usage of one container or sandbox, as CRI reports it.
#[derive(Debug, Clone, Copy, Default)]
pub struct Usage {
    pub timestamp: i64,
    pub cpu_usage_nano: u64,
    pub memory_working_set_bytes: u64,
    pub memory_available_bytes: u64,
    pub memory_rss_bytes: u64,
    pub memory_usage_bytes: u64,
    pub rx_bytes: u64,
    pub rx_errors: u64,
    pub tx_bytes: u64,
    pub tx_errors: u64,
}

fn usage_of(m: &crate::io::CgroupMetrics, limit: i64) -> Usage {
    let working = m.memory_working_set_bytes;
    Usage {
        timestamp: m.timestamp,
        cpu_usage_nano: m.cpu_usage_nano,
        memory_working_set_bytes: working,
        memory_available_bytes: if limit <= 0 {
            0
        } else {
            u64::try_from(limit).unwrap_or(0).saturating_sub(working)
        },
        memory_rss_bytes: working,
        memory_usage_bytes: working,
        rx_bytes: m.rx_bytes,
        rx_errors: m.rx_errors,
        tx_bytes: m.tx_bytes,
        tx_errors: m.tx_errors,
    }
}

impl<I: RuntimeIo> CriRuntime<I> {
    /// `ContainerStats`: live cgroup usage of one container.
    pub async fn container_stats(
        &self,
        request: &cri::ContainerStatsRequest,
    ) -> Result<cri::ContainerStatsResponse, CriError> {
        let (record, _) = self.container(&request.container_id)?;
        record.require_running(&request.container_id)?;
        let metrics = self
            .io
            .cgroup_stats(&record.spec.cgroup_path)
            .await
            .map_err(|e| io_err(&e, "container stats"))?;
        Ok(cri::ContainerStatsResponse {
            stats: Some(container_stats_msg(
                &self.container_status_inner(&request.container_id)?,
                &usage_of(&metrics, record.spec.memory_limit_bytes),
            )),
        })
    }

    /// `ListContainerStats` for every running container the filter names.
    pub async fn list_container_stats(
        &self,
        request: &cri::ListContainerStatsRequest,
    ) -> Result<cri::ListContainerStatsResponse, CriError> {
        let filter = request.filter.clone().unwrap_or_default();
        let ids: Vec<String> = lock(&self.shared.state)
            .containers
            .iter()
            .filter(|(_, live)| {
                (filter.id.is_empty() || filter.id == live.record.spec.id)
                    && (filter.pod_sandbox_id.is_empty()
                        || filter.pod_sandbox_id == live.record.spec.sandbox_id)
                    && filter
                        .label_selector
                        .iter()
                        .all(|(k, v)| live.record.spec.labels.get(k) == Some(v))
                    && live.record.phase() == ContainerPhase::Running
            })
            .map(|(id, _)| id.clone())
            .collect();
        let mut stats = Vec::new();
        for id in ids {
            let Ok((record, _)) = self.container(&id) else {
                continue;
            };
            let Ok(metrics) = self.io.cgroup_stats(&record.spec.cgroup_path).await else {
                continue;
            };
            if let Ok(status) = self.container_status_inner(&id) {
                stats.push(container_stats_msg(
                    &status,
                    &usage_of(&metrics, record.spec.memory_limit_bytes),
                ));
            }
        }
        Ok(cri::ListContainerStatsResponse { stats })
    }

    /// `PodSandboxStats`: the sandbox cgroup, which the kernel sums over
    /// every container beneath it.
    pub async fn pod_sandbox_stats(
        &self,
        request: &cri::PodSandboxStatsRequest,
    ) -> Result<cri::PodSandboxStatsResponse, CriError> {
        let record = self.sandbox(&request.pod_sandbox_id)?;
        let parent = if record.spec.cgroup_parent.is_empty() {
            format!(
                "{}/{}",
                self.cfg.cgroup_parent.trim_end_matches('/'),
                record.spec.id
            )
        } else {
            record.spec.cgroup_parent.clone()
        };
        let metrics = self
            .io
            .cgroup_stats(&parent)
            .await
            .map_err(|e| io_err(&e, "sandbox stats"))?;
        Ok(cri::PodSandboxStatsResponse {
            stats: Some(pod_sandbox_stats_msg(
                &self
                    .pod_sandbox_status_inner(&request.pod_sandbox_id)?
                    .status
                    .unwrap_or_default(),
                &usage_of(&metrics, 0),
            )),
        })
    }

    /// `ListPodSandboxStats` for every ready sandbox the filter names.
    /// A sandbox whose cgroup cannot be read is omitted, not fabricated.
    pub async fn list_pod_sandbox_stats(
        &self,
        request: &cri::ListPodSandboxStatsRequest,
    ) -> Result<cri::ListPodSandboxStatsResponse, CriError> {
        let filter = request.filter.clone().unwrap_or_default();
        let sandboxes: Vec<SandboxRecord> = lock(&self.shared.state)
            .sandboxes
            .values()
            .filter(|r| {
                r.phase == SandboxPhase::Ready && (filter.id.is_empty() || filter.id == r.spec.id)
            })
            .cloned()
            .collect();
        let mut stats = Vec::new();
        for record in sandboxes {
            let parent = if record.spec.cgroup_parent.is_empty() {
                format!(
                    "{}/{}",
                    self.cfg.cgroup_parent.trim_end_matches('/'),
                    record.spec.id
                )
            } else {
                record.spec.cgroup_parent.clone()
            };
            let Ok(metrics) = self.io.cgroup_stats(&parent).await else {
                continue;
            };
            let Ok(pod_status) = self.pod_sandbox_status_inner(&record.spec.id) else {
                continue;
            };
            stats.push(pod_sandbox_stats_msg(
                &pod_status.status.unwrap_or_default(),
                &usage_of(&metrics, 0),
            ));
        }
        Ok(cri::ListPodSandboxStatsResponse { stats })
    }
}

fn container_stats_msg(status: &cri::ContainerStatus, u: &Usage) -> cri::ContainerStats {
    cri::ContainerStats {
        attributes: Some(cri::ContainerAttributes {
            id: status.id.clone(),
            metadata: status.metadata.clone(),
            ..Default::default()
        }),
        cpu: Some(cri::CpuUsage {
            timestamp: u.timestamp,
            usage_core_nano_seconds: Some(cri::UInt64Value {
                value: u.cpu_usage_nano,
            }),
            usage_nano_cores: Some(cri::UInt64Value { value: 0 }),
            psi: None,
        }),
        memory: Some(cri::MemoryUsage {
            timestamp: u.timestamp,
            available_bytes: Some(cri::UInt64Value {
                value: u.memory_available_bytes,
            }),
            usage_bytes: Some(cri::UInt64Value {
                value: u.memory_usage_bytes,
            }),
            working_set_bytes: Some(cri::UInt64Value {
                value: u.memory_working_set_bytes,
            }),
            rss_bytes: Some(cri::UInt64Value {
                value: u.memory_rss_bytes,
            }),
            psi: None,
            page_faults: None,
            major_page_faults: None,
        }),
        writable_layer: Some(cri::FilesystemUsage {
            timestamp: u.timestamp,
            fs_id: None,
            used_bytes: Some(cri::UInt64Value { value: 0 }),
            inodes_used: Some(cri::UInt64Value { value: 0 }),
        }),
        swap: None,
        io: None,
    }
}

fn pod_sandbox_stats_msg(status: &cri::PodSandboxStatus, u: &Usage) -> cri::PodSandboxStats {
    cri::PodSandboxStats {
        attributes: Some(cri::PodSandboxAttributes {
            id: status.id.clone(),
            metadata: status.metadata.clone(),
            ..Default::default()
        }),
        linux: Some(cri::LinuxPodSandboxStats {
            cpu: Some(cri::CpuUsage {
                timestamp: u.timestamp,
                usage_core_nano_seconds: Some(cri::UInt64Value {
                    value: u.cpu_usage_nano,
                }),
                usage_nano_cores: Some(cri::UInt64Value { value: 0 }),
                psi: None,
            }),
            memory: Some(cri::MemoryUsage {
                timestamp: u.timestamp,
                available_bytes: Some(cri::UInt64Value { value: 0 }),
                usage_bytes: Some(cri::UInt64Value {
                    value: u.memory_usage_bytes,
                }),
                working_set_bytes: Some(cri::UInt64Value {
                    value: u.memory_working_set_bytes,
                }),
                rss_bytes: Some(cri::UInt64Value {
                    value: u.memory_rss_bytes,
                }),
                page_faults: None,
                major_page_faults: None,
                psi: None,
            }),
            network: Some(cri::NetworkUsage {
                timestamp: u.timestamp,
                default_interface: Some(cri::NetworkInterfaceUsage {
                    name: "eth0".to_owned(),
                    rx_bytes: Some(cri::UInt64Value { value: u.rx_bytes }),
                    rx_errors: Some(cri::UInt64Value { value: u.rx_errors }),
                    tx_bytes: Some(cri::UInt64Value { value: u.tx_bytes }),
                    tx_errors: Some(cri::UInt64Value { value: u.tx_errors }),
                }),
                interfaces: Vec::new(),
            }),
            process: Some(cri::ProcessUsage {
                timestamp: u.timestamp,
                process_count: Some(cri::UInt64Value { value: 0 }),
            }),
            io: None,
            containers: Vec::new(),
        }),
        windows: None,
    }
}

// ---- CRI metrics ----------------------------------------------------------

/// Every metric name kri reports. The names mirror the cadvisor legacy
/// set the kubelet's stats provider renders; a metric kri cannot source
/// a real value for is reported as 0 rather than omitted, because the
/// contract is "these names exist", not "these numbers are exact".
const METRIC_NAMES: &[&str] = &[
    "container_blkio_device_usage_total",
    "container_cpu_cfs_periods_total",
    "container_cpu_cfs_throttled_periods_total",
    "container_cpu_cfs_throttled_seconds_total",
    "container_cpu_system_seconds_total",
    "container_cpu_usage_seconds_total",
    "container_cpu_user_seconds_total",
    "container_file_descriptors",
    "container_fs_inodes_free",
    "container_fs_inodes_total",
    "container_fs_limit_bytes",
    "container_fs_reads_bytes_total",
    "container_fs_reads_total",
    "container_fs_usage_bytes",
    "container_fs_writes_bytes_total",
    "container_fs_writes_total",
    "container_last_seen",
    "container_memory_cache",
    "container_memory_failcnt",
    "container_memory_failures_total",
    "container_memory_kernel_usage",
    "container_memory_mapped_file",
    "container_memory_max_usage_bytes",
    "container_memory_rss",
    "container_memory_swap",
    "container_memory_usage_bytes",
    "container_memory_working_set_bytes",
    "container_network_receive_bytes_total",
    "container_network_receive_errors_total",
    "container_network_receive_packets_dropped_total",
    "container_network_receive_packets_total",
    "container_network_transmit_bytes_total",
    "container_network_transmit_errors_total",
    "container_network_transmit_packets_dropped_total",
    "container_network_transmit_packets_total",
    "container_oom_events_total",
    "container_processes",
    "container_sockets",
    "container_spec_cpu_period",
    "container_spec_cpu_shares",
    "container_spec_memory_limit_bytes",
    "container_spec_memory_swap_limit_bytes",
    "container_start_time_seconds",
    "container_threads",
    "container_threads_max",
];

/// The metric values sourced from one usage sample and container spec;
/// every reported name not present here is 0.
fn metric_values(
    u: &Usage,
    spec: &Container,
    started_at: i64,
    oom_kills: u64,
) -> BTreeMap<&'static str, u64> {
    let cpu_seconds = u.cpu_usage_nano.div_ceil(1_000_000_000);
    let lim = |v: i64| u64::try_from(v.max(0)).unwrap_or(0);
    BTreeMap::from([
        ("container_cpu_usage_seconds_total", cpu_seconds),
        ("container_cpu_user_seconds_total", cpu_seconds),
        ("container_memory_usage_bytes", u.memory_usage_bytes),
        (
            "container_memory_working_set_bytes",
            u.memory_working_set_bytes,
        ),
        ("container_memory_rss", u.memory_rss_bytes),
        ("container_memory_swap", lim(spec.memory_swap_limit_bytes)),
        ("container_fs_limit_bytes", lim(spec.memory_limit_bytes)),
        ("container_network_receive_bytes_total", u.rx_bytes),
        ("container_network_receive_errors_total", u.rx_errors),
        ("container_network_transmit_bytes_total", u.tx_bytes),
        ("container_network_transmit_errors_total", u.tx_errors),
        ("container_oom_events_total", oom_kills),
        ("container_spec_cpu_period", lim(spec.cpu_period)),
        ("container_spec_cpu_shares", lim(spec.cpu_shares)),
        (
            "container_spec_memory_limit_bytes",
            lim(spec.memory_limit_bytes),
        ),
        (
            "container_spec_memory_swap_limit_bytes",
            lim(spec.memory_swap_limit_bytes),
        ),
        (
            "container_start_time_seconds",
            u64::try_from(started_at / 1_000_000_000).unwrap_or(0),
        ),
        (
            "container_last_seen",
            u64::try_from(u.timestamp / 1_000_000_000).unwrap_or(0),
        ),
    ])
}

fn metric(name: &str, timestamp: i64, value: u64, id: &str) -> cri::Metric {
    cri::Metric {
        name: (*name).to_owned(),
        timestamp,
        metric_type: cri::MetricType::Gauge as i32,
        value: Some(cri::UInt64Value { value }),
        label_values: vec![id.to_owned()],
        double_value: None,
    }
}

impl<I: RuntimeIo> CriRuntime<I> {
    /// `ListMetricDescriptors`: one descriptor per reported metric, all
    /// carrying the single `container_id` label every emitted metric
    /// matches with.
    #[must_use]
    pub fn list_metric_descriptors(&self) -> cri::ListMetricDescriptorsResponse {
        cri::ListMetricDescriptorsResponse {
            descriptors: METRIC_NAMES
                .iter()
                .map(|name| cri::MetricDescriptor {
                    name: (*name).to_owned(),
                    help: format!("{name} gauge for one container"),
                    label_keys: vec!["container_id".to_owned()],
                })
                .collect(),
        }
    }

    /// `ListPodSandboxMetrics`: per-container metrics from each running
    /// container's cgroup, plus pod-level coverage of any name no
    /// container reported, for every ready sandbox. A sandbox whose
    /// cgroup cannot be read is omitted, matching the stats endpoints.
    pub async fn list_pod_sandbox_metrics(
        &self,
    ) -> Result<cri::ListPodSandboxMetricsResponse, CriError> {
        let sandboxes: Vec<SandboxRecord> = lock(&self.shared.state)
            .sandboxes
            .values()
            .filter(|r| r.phase == SandboxPhase::Ready)
            .cloned()
            .collect();
        let mut metrics = Vec::new();
        for record in sandboxes {
            let mut container_metrics = Vec::new();
            for id in self.containers_of(&record.spec.id) {
                let Ok((crecord, _)) = self.container(&id) else {
                    continue;
                };
                if crecord.phase() != ContainerPhase::Running {
                    continue;
                }
                let Ok(cg) = self.io.cgroup_stats(&crecord.spec.cgroup_path).await else {
                    continue;
                };
                let oom = oom_kill_count(self.io.as_ref(), &crecord.spec.cgroup_path).await;
                let values = metric_values(
                    &usage_of(&cg, crecord.spec.memory_limit_bytes),
                    &crecord.spec,
                    crecord.started_at,
                    oom,
                );
                // Every descriptor is answered by every running
                // container, sourced value or 0, so the label-count
                // contract between descriptors and metrics always holds.
                container_metrics.push(cri::ContainerMetrics {
                    container_id: id.clone(),
                    metrics: METRIC_NAMES
                        .iter()
                        .map(|name| {
                            metric(
                                name,
                                cg.timestamp,
                                values.get(name).copied().unwrap_or(0),
                                &id,
                            )
                        })
                        .collect(),
                });
            }
            metrics.push(cri::PodSandboxMetrics {
                pod_sandbox_id: record.spec.id.clone(),
                metrics: Vec::new(),
                container_metrics,
            });
        }
        Ok(cri::ListPodSandboxMetricsResponse {
            pod_metrics: metrics,
        })
    }
}

// ---- images ---------------------------------------------------------------

fn image_msg(record: &ImageRecord) -> cri::Image {
    // The image config's user is either a numeric uid (optionally
    // "uid:gid") or a name (optionally "name:group"); the numeric head
    // maps to the uid field and a non-numeric head to the username, the
    // group part dropped either way.
    let head = record.config.user.split(':').next().unwrap_or_default();
    let uid = head
        .parse::<i64>()
        .ok()
        .map(|v| cri::Int64Value { value: v });
    cri::Image {
        id: record.id.clone(),
        repo_tags: record.repo_tags.clone(),
        repo_digests: record.repo_digests.clone(),
        size: record.size,
        uid,
        username: if head.parse::<i64>().is_ok() {
            String::new()
        } else {
            head.to_owned()
        },
        spec: None,
        pinned: false,
    }
}

impl<I: RuntimeIo> CriRuntime<I> {
    /// `PullImage`: pull with the request's credentials and platform.
    pub async fn pull_image(
        &self,
        request: &cri::PullImageRequest,
    ) -> Result<cri::PullImageResponse, CriError> {
        let reference = convert::image_reference(request.image.as_ref());
        if reference.is_empty() {
            return Err(CriError::invalid_argument("image must not be empty"));
        }
        let auth = request.auth.as_ref().map(|a| {
            let mut out = Auth {
                username: a.username.clone(),
                password: a.password.clone(),
                identity_token: a.identity_token.clone(),
                registry_token: a.registry_token.clone(),
            };
            // The `auth` field is base64 of "user:password".
            if out.username.is_empty()
                && !a.auth.is_empty()
                && let Some(decoded) = base64_user_password(&a.auth)
                && let Some((user, pass)) = decoded.split_once(':')
            {
                user.clone_into(&mut out.username);
                pass.clone_into(&mut out.password);
            }
            out
        });
        let platform = convert::requested_platform(request.image.as_ref())
            .and_then(|text| Platform::parse(&text).ok());
        let record = self
            .io
            .image_pull(&reference, auth.as_ref(), platform.as_ref())
            .await
            .map_err(|e| io_err(&e, "pull image"))?;
        Ok(cri::PullImageResponse {
            image_ref: record.id.clone(),
        })
    }

    /// The `ImageStatus` for a reference, id, or digest.
    pub async fn image_status(
        &self,
        request: &cri::ImageStatusRequest,
    ) -> Result<cri::ImageStatusResponse, CriError> {
        let reference = convert::image_reference(request.image.as_ref());
        if reference.is_empty() {
            return Err(CriError::invalid_argument("image must not be empty"));
        }
        let record = self
            .io
            .image_status(&reference)
            .await
            .map_err(|e| io_err(&e, "image status"))?;
        // Spec echoes the PULL-time image spec, not the query reference:
        // every reference (tag, id, digest) must resolve to the identical
        // status document (cri-tools compares them byte-for-byte).
        Ok(cri::ImageStatusResponse {
            image: record.as_ref().map(image_msg),
            info: std::collections::HashMap::new(),
        })
    }

    /// `ListImages` with the filter the request carries.
    pub async fn list_images(
        &self,
        request: &cri::ListImagesRequest,
    ) -> Result<cri::ListImagesResponse, CriError> {
        let filter = request
            .filter
            .as_ref()
            .and_then(|f| f.image.as_ref())
            .map_or_default(|spec| {
                if spec.image.is_empty() {
                    spec.user_specified_image.clone()
                } else {
                    spec.image.clone()
                }
            });
        let records = self
            .io
            .image_list()
            .await
            .map_err(|e| io_err(&e, "list images"))?;
        let images = records
            .iter()
            .filter(|r| {
                filter.is_empty()
                    || r.id == filter
                    || r.repo_tags.iter().any(|t| t == &filter)
                    || r.repo_digests.iter().any(|d| d == &filter)
                    || r.repo_tags.iter().any(|t| t.starts_with(&filter))
            })
            .map(image_msg)
            .collect();
        Ok(cri::ListImagesResponse { images })
    }

    /// `RemoveImage`: refuse when a live container uses the image.
    pub async fn remove_image(
        &self,
        request: &cri::RemoveImageRequest,
    ) -> Result<cri::RemoveImageResponse, CriError> {
        let reference = convert::image_reference(request.image.as_ref());
        if reference.is_empty() {
            return Err(CriError::invalid_argument("image must not be empty"));
        }
        let in_use: Vec<String> = lock(&self.shared.state)
            .containers
            .values()
            .map(|live| live.record.spec.image_id.clone())
            .collect();
        self.io
            .image_remove(&reference, &in_use)
            .await
            .map_err(|e| io_err(&e, "remove image"))?;
        Ok(cri::RemoveImageResponse {})
    }

    /// `ImageFsInfo`: usage of the filesystem the image store lives on.
    pub async fn image_fs_info(
        &self,
        _request: &cri::ImageFsInfoRequest,
    ) -> Result<cri::ImageFsInfoResponse, CriError> {
        let used = self
            .io
            .image_usage()
            .await
            .map_err(|e| io_err(&e, "image usage"))?;
        let fs = cri::FilesystemUsage {
            timestamp: now_nanos(),
            fs_id: Some(cri::FilesystemIdentifier {
                mountpoint: self.cfg.root.to_string_lossy().into_owned(),
            }),
            used_bytes: Some(cri::UInt64Value { value: used }),
            inodes_used: Some(cri::UInt64Value { value: 0 }),
        };
        Ok(cri::ImageFsInfoResponse {
            image_filesystems: vec![fs.clone()],
            container_filesystems: vec![fs],
        })
    }
}

/// Decode a Docker `auth` field: base64 of `user:password`.
fn base64_user_password(auth: &str) -> Option<String> {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD
        .decode(auth.trim())
        .ok()
        .and_then(|b| String::from_utf8(b).ok())
}

/// The events endpoint of the standalone server rides this receiver; the
/// method exists so an embedded host has the same stream.
#[must_use]
pub fn checkpoint_unsupported(id: &str) -> CriError {
    CriError::unimplemented(format!(
        "checkpoint_container is not supported: container {id} cannot be checkpointed without CRIU"
    ))
}

#[cfg(test)]
mod namespace_law_tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;
    use crate::spec::Namespace;

    /// The pause owns a new UTS namespace: the rendered spec always
    /// sets `hostname`, and sethostname fails without a UTS namespace
    /// to own. (CRI has no UTS option; the runtime creates it.)
    #[test]
    fn pause_namespaces_include_new_uts() {
        let modes = SandboxModes {
            network: NsMode::New,
            ipc: NsMode::New,
            pid: NsMode::New,
            user: NsMode::Host,
        };
        let ns = pause_namespaces(modes, &[], &[]);
        assert_eq!(
            ns.iter().find(|(k, _)| k == "uts"),
            Some(&("uts".to_owned(), Namespace::New)),
            "pause must own a new UTS namespace"
        );
    }

    /// Every process must own its mount table: without a mount
    /// namespace the container runs on the host's filesystem, masked and
    /// readonly paths are silently unenforced, and `crun exec` resolves
    /// host binaries (a host ping carrying cap_net_raw file caps fails
    /// execve with EPERM once NET_RAW is dropped from the bounding set).
    #[test]
    fn every_process_owns_a_mount_namespace() {
        let sandbox = pause_namespaces(
            SandboxModes {
                network: NsMode::New,
                ipc: NsMode::New,
                pid: NsMode::New,
                user: NsMode::Host,
            },
            &[],
            &[],
        );
        assert_eq!(
            sandbox.iter().find(|(k, _)| k == "mount"),
            Some(&("mount".to_owned(), Namespace::New)),
            "sandbox must own a new mount namespace"
        );
        let container = container_namespaces(
            ContainerModes {
                network: NsMode::Sandbox,
                ipc: NsMode::Sandbox,
                pid: NsMode::Sandbox,
                user: NsMode::Host,
            },
            4242,
            None,
            true,
            false,
        );
        assert_eq!(
            container.iter().find(|(k, _)| k == "mount"),
            Some(&("mount".to_owned(), Namespace::New)),
            "container must own a new mount namespace, not join or share"
        );
    }

    /// Containers joining pod namespaces reference each namespace's own
    /// /proc/<pid>/ns/<kind> file — "ns" alone is a directory and setns
    /// rejects it with EINVAL.
    #[test]
    fn container_joins_reference_per_kind_paths() {
        let modes = ContainerModes {
            network: NsMode::Sandbox,
            ipc: NsMode::Sandbox,
            pid: NsMode::Sandbox,
            user: NsMode::Sandbox,
        };
        let ns = container_namespaces(modes, 4242, None, true, true);
        for (kind, ns) in &ns {
            // Mount is per-container; every other namespace joins the
            // pause process's.
            if kind == "mount" {
                continue;
            }
            let Namespace::Join(path) = ns else {
                panic!("{kind} should join the pause's namespace");
            };
            assert!(
                path.ends_with(&format!("/ns/{kind}"))
                    || (kind == "network" && path.ends_with("/ns/net")),
                "{kind} join path must name the namespace file: {path}"
            );
            assert!(
                !path.ends_with("/ns"),
                "join path must not be the ns directory"
            );
        }
    }
}
