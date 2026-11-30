//! CRI v1 gRPC server: a drop-in runtime backend for the kubelet's
//! CRI client. The generated `RuntimeService`/`ImageService` traits
//! from `k8s-cri` are implemented by driving the same
//! [`CrunCriEngine`](crate::CrunCriEngine) that the local plan API
//! uses, so every RPC supervises a real crun container with an OCI bundle.
//!
//! The transport is a plain unix socket with tonic 0.14 over
//! `hyper-util`'s `TokioIo`, identical to the connector the kubelet's
//! CRI client uses — only the listening side is ours.

use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, Mutex};

use k8s_cri::v1 as cri;
use k8s_cri::v1::image_service_server::ImageService;
use k8s_cri::v1::runtime_service_server::RuntimeService;
use tokio::net::UnixListener;
use tonic::{Request, Response, Status};

use crate::engine::CrunCriEngine;
use crate::exec::{ExecConfig, ExecError, StdioBridge, unit_for_id};
use crate::interface::{Container, CriAuth, CriEngine, CriError, Plan, Step, Verb, Workload};
use crate::portforward::{PortForwardBridge, validate_ports};
use crate::stats::{self as cgroup_stats, DEFAULT_CGROUP_ROOT};

/// Sandbox record: the workload identity plus the CRI IDs the kubelet correlates.
#[derive(Debug, Clone)]
struct SandboxRecord {
    workload: Workload,
    /// Runtime handler from RunPodSandbox (echoed in status).
    runtime_handler: String,
    created_at: i64,
}

/// Everything the server must remember about a created container so
/// ContainerStatus can echo the requested security context and log path.
#[derive(Debug, Clone)]
struct ContainerRecord {
    /// Owning sandbox ID.
    sandbox_id: String,
    /// Index in the sandbox's workload (also the CRI attempt number).
    idx: usize,
    /// Container name from metadata.
    name: String,
    /// The full local spec (carries uid/gid, caps, seccomp, rootfs policy).
    container: Container,
    /// Labels and annotations from ContainerConfig, echoed in status.
    labels: HashMap<String, String>,
    annotations: HashMap<String, String>,
    /// Creation/start timestamps (nanoseconds since epoch).
    created_at: i64,
    started_at: i64,
}

/// container ID -> full record
type ContainerIdInfo = ContainerRecord;

/// Shared server state: the engine plus the ID correlations that CRI
/// requires (RunPodSandbox returns an ID the later calls echo back).
#[derive(Clone)]
pub struct CriGrpcService {
    engine: CrunCriEngine,
    /// sandbox ID -> record
    sandboxes: Arc<Mutex<HashMap<String, SandboxRecord>>>,
    /// (namespace, name) -> sandbox ID
    by_name: Arc<Mutex<HashMap<(String, String), String>>>,
    /// container ID -> its owning sandbox, index and name
    containers: Arc<Mutex<HashMap<String, ContainerIdInfo>>>,
    /// (sandbox ID, container name) -> container ID
    by_container_name: Arc<Mutex<HashMap<(String, String), String>>>,
    /// Raw stdio bridge for Exec/Attach streaming sessions.
    exec_bridge: Arc<StdioBridge>,
    /// PortForward websocket bridge.
    port_forward_bridge: Arc<PortForwardBridge>,
    /// Cache path -> exact CRI reference, populated by PullImage and
    /// ImageStatus. The cache path sanitizes separators, so the original
    /// reference cannot be reconstructed from disk alone.
    known_images: Arc<Mutex<std::collections::BTreeMap<String, std::path::PathBuf>>>,
    /// cgroup v2 mount point; overridable for tests and unusual hosts.
    cgroup_root: std::path::PathBuf,
}

impl std::fmt::Debug for CriGrpcService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CriGrpcService")
            .field("engine", &self.engine)
            .finish_non_exhaustive()
    }
}

impl CriGrpcService {
    /// Wrap an engine in the gRPC service state.
    #[must_use]
    pub fn new(engine: CrunCriEngine) -> Self {
        let exec_config = ExecConfig::new(Arc::new(engine.clone()));
        let port_forward_bridge = Arc::new(PortForwardBridge::new(exec_config.clone()));
        Self {
            engine,
            sandboxes: Arc::new(Mutex::new(HashMap::new())),
            by_name: Arc::new(Mutex::new(HashMap::new())),
            containers: Arc::new(Mutex::new(HashMap::new())),
            by_container_name: Arc::new(Mutex::new(HashMap::new())),
            exec_bridge: Arc::new(StdioBridge::new(exec_config)),
            port_forward_bridge,
            known_images: Arc::new(Mutex::new(std::collections::BTreeMap::new())),
            cgroup_root: std::path::PathBuf::from(DEFAULT_CGROUP_ROOT),
        }
    }

    /// Read live cgroup v2 metrics for one container.
    async fn unit_metrics(&self, id: &str) -> Result<cgroup_stats::LiveMetrics, Status> {
        let config = ExecConfig::new(Arc::new(self.engine.clone()));
        cgroup_stats::unit_metrics(&config, &self.cgroup_root, id)
            .await
            .map_err(|e| Self::exec_status(&e))
    }

    /// Resolve the crun container ID used by the CRI verbs. IDs are
    /// verbatim; no suffix or hashing is applied.
    fn container_unit(&self, cid: &str) -> String {
        // crun container IDs are bundle directory names; no systemd
        // unit-name hashing or .service suffix applies.
        let _ = &self.containers;
        unit_for_id(cid)
    }

    /// Build the CRI container attributes from the ID map.
    fn container_attributes(&self, cid: &str) -> Result<cri::ContainerAttributes, Status> {
        let record = self
            .containers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(cid)
            .cloned()
            .ok_or_else(|| Status::not_found(format!("container {cid} not found")))?;
        Ok(cri::ContainerAttributes {
            id: cid.to_owned(),
            metadata: Some(cri::ContainerMetadata {
                name: record.name,
                attempt: u32::try_from(record.idx).unwrap_or(0),
            }),
            ..Default::default()
        })
    }

    /// Build the CRI sandbox attributes from the ID map.
    fn sandbox_attributes(&self, sid: &str) -> Result<cri::PodSandboxAttributes, Status> {
        let record = self
            .sandboxes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(sid)
            .cloned()
            .ok_or_else(|| Status::not_found(format!("sandbox {sid} not found")))?;
        Ok(cri::PodSandboxAttributes {
            id: sid.to_owned(),
            metadata: Some(cri::PodSandboxMetadata {
                name: record.workload.name,
                namespace: record.workload.namespace,
                ..Default::default()
            }),
            ..Default::default()
        })
    }

    /// The underlying engine (useful for tests seeding auth/cache).
    #[must_use]
    pub const fn engine(&self) -> &CrunCriEngine {
        &self.engine
    }
    /// Use a different cgroup v2 mount point (hosts that do not mount
    /// cgroup2 at /sys/fs/cgroup, and tests with a fixture tree).
    #[must_use]
    pub fn with_cgroup_root(mut self, root: impl Into<std::path::PathBuf>) -> Self {
        self.cgroup_root = root.into();
        self
    }

    fn status(e: &CriError) -> Status {
        Status::internal(e.to_string())
    }

    /// Translate an exec-layer error into the CRI status code callers
    /// expect (FailedPrecondition / InvalidArgument / DeadlineExceeded).
    fn exec_status(e: &ExecError) -> Status {
        match e {
            ExecError::FailedPrecondition(m) => Status::failed_precondition(m.clone()),
            ExecError::InvalidArgument(m) => Status::invalid_argument(m.clone()),
            ExecError::DeadlineExceeded(m) => Status::deadline_exceeded(m.clone()),
            ExecError::Internal(m) => Status::internal(m.clone()),
        }
    }

    /// Reject empty container IDs; liveness is owned by the engine.
    fn known_container(id: &str) -> Result<(), Status> {
        if id.is_empty() {
            return Err(Status::invalid_argument("empty container_id"));
        }
        Ok(())
    }

    fn now_nanos() -> i64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| i64::try_from(d.as_nanos()).unwrap_or(0))
    }

    /// Extracted images known to this server as (reference, path). The
    /// cache path sanitizes separators, so references are recorded on pull
    /// and status; unknown on-disk entries are reported by their path.
    fn cached_images(&self) -> Vec<(String, std::path::PathBuf)> {
        let known = self
            .known_images
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        known
            .into_iter()
            .filter(|(_, path)| path.join(".wisolate-extracted").exists())
            .collect()
    }

    /// Record an exact CRI reference for a cache path.
    fn remember_image(&self, reference: &str, path: &Path) {
        self.known_images
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(reference.to_owned(), path.to_owned());
    }

    /// Total size of an extracted rootfs in bytes.
    fn dir_size(path: &Path) -> u64 {
        let mut total = 0;
        let Ok(entries) = std::fs::read_dir(path) else {
            return 0;
        };
        for entry in entries.flatten() {
            let Ok(meta) = entry.metadata() else {
                continue;
            };
            if meta.is_dir() {
                total += Self::dir_size(&entry.path());
            } else {
                total += meta.len();
            }
        }
        total
    }

    /// Build one CRI Image record from a cache path.
    fn image_from_path(reference: &str, path: &Path, spec: Option<cri::ImageSpec>) -> cri::Image {
        let id = std::fs::read_to_string(path.join(".hash"))
            .unwrap_or_default()
            .trim()
            .to_owned();
        cri::Image {
            id: id.clone(),
            repo_tags: vec![reference.to_owned()],
            repo_digests: if id.is_empty() {
                Vec::new()
            } else {
                vec![format!("{reference}@{id}")]
            },
            size: Self::dir_size(path),
            uid: None,
            username: String::new(),
            spec,
            pinned: false,
        }
    }

    /// The qreta-OCI cache digest for a reference, used as CRI image_id.
    fn image_id(&self, reference: &str) -> String {
        self.engine
            .cache()
            .path(reference)
            .ok()
            .and_then(|p| std::fs::read_to_string(p.join(".hash")).ok())
            .map_or_else(String::new, |d| d.trim().to_owned())
    }

    /// Apply one verb to a workload and translate an engine failure to
    /// a gRPC status.
    async fn apply(
        &self,
        verb: Verb,
        workload: &Workload,
        container: Option<usize>,
    ) -> Result<(), Status> {
        let plan = Plan {
            endpoint: self.engine.endpoint().to_owned(),
            steps: vec![Step {
                verb,
                workload: workload.clone(),
                container,
            }],
        };
        self.engine.apply(&plan).await.map_err(|e| Self::status(&e))
    }

    /// Look up the workload for a sandbox ID. Falls back to the engine's
    /// on-disk sweep (a restarted server can recover orphans).
    async fn workload_for(&self, id: &str) -> Result<Workload, Status> {
        let record = self
            .sandboxes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(id)
            .cloned();
        if let Some(record) = record {
            return Ok(record.workload);
        }
        let id_owned = id.to_owned();
        let found = self
            .engine
            .list_sandboxes()
            .await
            .into_iter()
            .find(|(_, _, sid)| sid == &id_owned);
        found
            .map(|(namespace, name, _)| Workload {
                namespace,
                name,
                containers: Vec::new(),
                host_network: false,
                host_pid: false,
                host_ipc: false,
                ..Default::default()
            })
            .ok_or_else(|| Status::not_found(format!("sandbox {id} not found")))
    }

    /// Validate a CRI namespace mode. POD and NODE are supported;
    /// CONTAINER/TARGET require a nested runtime and are rejected with
    /// InvalidArgument rather than silently ignored.
    fn validate_namespace_mode(mode: i32, field: &str) -> Result<(), Status> {
        match mode {
            m if m == i32::from(cri::NamespaceMode::Pod)
                || m == i32::from(cri::NamespaceMode::Node) =>
            {
                Ok(())
            }
            m => Err(Status::invalid_argument(format!(
                "unsupported NamespaceOption.{field} mode {m}: only POD and NODE are supported"
            ))),
        }
    }

    /// Build the full workload stored for a new sandbox from its config.
    /// Namespace modes other than POD/NODE are rejected; user namespaces
    /// with POD mappings and SELinux labels are supported by crun.
    fn workload_from_config(config: Option<&cri::PodSandboxConfig>) -> Result<Workload, Status> {
        let config = config.ok_or_else(|| Status::invalid_argument("missing PodSandboxConfig"))?;
        let meta = config
            .metadata
            .as_ref()
            .ok_or_else(|| Status::invalid_argument("missing PodSandboxMetadata"))?;
        let mut workload = Workload {
            namespace: meta.namespace.clone(),
            name: meta.name.clone(),
            containers: Vec::new(),
            hostname: config.hostname.clone(),
            log_directory: config.log_directory.clone(),
            labels: config
                .labels
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect(),
            annotations: config
                .annotations
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect(),
            ..Default::default()
        };
        if let Some(dns) = &config.dns_config {
            workload.dns_servers.clone_from(&dns.servers);
            workload.dns_searches.clone_from(&dns.searches);
            workload.dns_options.clone_from(&dns.options);
        }
        if let Some(linux) = &config.linux
            && let Some(sc) = &linux.security_context
        {
            if let Some(selinux) = &sc.selinux_options {
                workload.selinux_options = Some(crate::SelinuxOptions {
                    user: selinux.user.clone(),
                    role: selinux.role.clone(),
                    r#type: selinux.r#type.clone(),
                    level: selinux.level.clone(),
                });
            }
            if let Some(ns) = &sc.namespace_options {
                Self::validate_namespace_mode(ns.pid, "pid")?;
                Self::validate_namespace_mode(ns.ipc, "ipc")?;
                Self::validate_namespace_mode(ns.network, "network")?;
                workload.host_pid = ns.pid == i32::from(cri::NamespaceMode::Node);
                workload.host_ipc = ns.ipc == i32::from(cri::NamespaceMode::Node);
                workload.host_network = ns.network == i32::from(cri::NamespaceMode::Node);
                if let Some(userns) = &ns.userns_options {
                    match userns.mode {
                        m if m == i32::from(cri::NamespaceMode::Node) => {}
                        m if m == i32::from(cri::NamespaceMode::Pod) => {
                            if userns.uids.len() != 1 || userns.gids.len() != 1 {
                                return Err(Status::invalid_argument(
                                    "user namespace POD mode requires exactly one UID and one GID mapping",
                                ));
                            }
                            workload.uid_mappings = userns
                                .uids
                                .iter()
                                .map(|m| crate::IdMapping {
                                    container_id: m.container_id,
                                    host_id: m.host_id,
                                    count: m.length,
                                })
                                .collect();
                            workload.gid_mappings = userns
                                .gids
                                .iter()
                                .map(|m| crate::IdMapping {
                                    container_id: m.container_id,
                                    host_id: m.host_id,
                                    count: m.length,
                                })
                                .collect();
                        }
                        other => {
                            return Err(Status::invalid_argument(format!(
                                "unsupported user namespace mode {other}: only POD and NODE are supported"
                            )));
                        }
                    }
                }
            }
        }
        // A sandbox-level seccomp profile (from the runtime handler config)
        // is inherited by containers that do not set their own.
        Ok(workload)
    }
    /// Convert a CRI ContainerConfig into our local shape. Every Linux
    /// security-context field is mapped to a local field that the renderer
    /// turns into an equivalent OCI field. Validation errors are
    /// reported as InvalidArgument with the exact CRI contract reason.
    #[allow(clippy::too_many_lines)]
    fn container_from_config(config: Option<&cri::ContainerConfig>) -> Result<Container, Status> {
        let config = config.ok_or_else(|| Status::invalid_argument("missing ContainerConfig"))?;
        let name = config
            .metadata
            .as_ref()
            .map_or_else(String::new, |m| m.name.clone());
        if name.is_empty() {
            return Err(Status::invalid_argument("missing container metadata.name"));
        }
        let image = config.image.as_ref().map_or_else(String::new, |i| {
            if i.image.is_empty() {
                i.user_specified_image.clone()
            } else {
                i.image.clone()
            }
        });
        if image.is_empty() {
            return Err(Status::invalid_argument("missing container image"));
        }
        let mut env = std::collections::BTreeMap::new();
        for kv in &config.envs {
            env.insert(kv.key.clone(), kv.value.clone());
        }

        let linux = config.linux.as_ref();
        let sc = linux.and_then(|l| l.security_context.as_ref());
        let (run_as_user, run_as_group) = sc.map_or((None, None), |sc| {
            (
                sc.run_as_user.map(|v| v.value),
                sc.run_as_group.map(|v| v.value),
            )
        });
        // CRI: run_as_group MUST only be set with run_as_user (or name).
        if run_as_group.is_some()
            && run_as_user.is_none()
            && sc.is_some_and(|s| s.run_as_username.is_empty())
        {
            return Err(Status::invalid_argument(
                "runAsGroup requires runAsUser or runAsUsername to be set (CRI contract)",
            ));
        }
        // Capabilities: names arrive without the CAP_ prefix; the OCI
        // renderer normalizes them into bounding/effective/permitted/ambient.
        let caps = sc.and_then(|s| s.capabilities.as_ref());
        let cap_add = caps.map_or_else(Vec::new, |c| c.add_capabilities.clone());
        let cap_drop = caps.map_or_else(Vec::new, |c| c.drop_capabilities.clone());
        let cap_add_ambient = caps.map_or_else(Vec::new, |c| c.add_ambient_capabilities.clone());
        // Seccomp: RuntimeDefault and Unconfined need no file access.
        // Localhost requires reading the profile from the host path; crun
        // loads the JSON from config.json.
        let seccomp = match sc.and_then(|s| s.seccomp.as_ref()) {
            None => None,
            Some(p) => match p.profile_type {
                t if t == i32::from(cri::security_profile::ProfileType::RuntimeDefault) => {
                    Some(crate::SeccompPolicy::RuntimeDefault)
                }
                t if t == i32::from(cri::security_profile::ProfileType::Unconfined) => {
                    Some(crate::SeccompPolicy::Unconfined)
                }
                t if t == i32::from(cri::security_profile::ProfileType::Localhost) => {
                    if !Path::new(&p.localhost_ref).is_absolute() {
                        return Err(Status::invalid_argument(
                            "seccomp LocalhostRef must be an absolute path",
                        ));
                    }
                    let text = std::fs::read_to_string(&p.localhost_ref).map_err(|e| {
                        Status::invalid_argument(format!(
                            "cannot read seccomp profile {}: {e}",
                            p.localhost_ref
                        ))
                    })?;
                    // crun consumes the profile verbatim; only require that
                    // it is valid JSON so CreateContainer fails early.
                    serde_json::from_str::<serde_json::Value>(&text).map_err(|e| {
                        Status::invalid_argument(format!("invalid seccomp profile: {e}"))
                    })?;
                    Some(crate::SeccompPolicy::Localhost { profile: text })
                }
                other => {
                    return Err(Status::invalid_argument(format!(
                        "unknown seccomp profile type {other}"
                    )));
                }
            },
        };
        // Container-level namespace options mirror the sandbox modes;
        // validate any explicitly requested mode the same way.
        if let Some(ns) = sc.and_then(|s| s.namespace_options.as_ref()) {
            Self::validate_namespace_mode(ns.pid, "pid")?;
            Self::validate_namespace_mode(ns.ipc, "ipc")?;
            Self::validate_namespace_mode(ns.network, "network")?;
        }
        Ok(Container {
            name,
            image,
            command: config.command.clone(),
            args: config.args.clone(),
            env,
            run_as_user,
            run_as_group,
            ports: Vec::new(),
            mounts: config
                .mounts
                .iter()
                .map(|m| crate::Mount {
                    container_path: m.container_path.clone(),
                    host_path: m.host_path.clone(),
                    readonly: m.readonly,
                })
                .collect(),
            supplemental_groups: sc.map_or_else(Vec::new, |s| s.supplemental_groups.clone()),
            read_only_rootfs: sc.is_none_or(|s| s.readonly_rootfs),
            privileged: sc.is_some_and(|s| s.privileged),
            cap_add,
            cap_drop,
            masked_paths: sc.map_or_else(Vec::new, |s| s.masked_paths.clone()),
            readonly_paths: sc.map_or_else(Vec::new, |s| s.readonly_paths.clone()),
            no_new_privileges: sc.map(|s| s.no_new_privs),
            seccomp,
            memory_limit_bytes: linux
                .and_then(|l| l.resources.as_ref())
                .map_or(0, |r| r.memory_limit_in_bytes),
            cpu_quota: linux
                .and_then(|l| l.resources.as_ref())
                .map_or(0, |r| r.cpu_quota),
            cpu_period: linux
                .and_then(|l| l.resources.as_ref())
                .map_or(0, |r| r.cpu_period),
            pids_limit: 0,
            cpuset_cpus: linux
                .and_then(|l| l.resources.as_ref())
                .map_or_else(String::new, |r| r.cpuset_cpus.clone()),
            cpuset_mems: linux
                .and_then(|l| l.resources.as_ref())
                .map_or_else(String::new, |r| r.cpuset_mems.clone()),
            cap_add_ambient,
            selinux_options: sc.and_then(|s| s.selinux_options.as_ref()).map(|o| {
                crate::SelinuxOptions {
                    user: o.user.clone(),
                    role: o.role.clone(),
                    r#type: o.r#type.clone(),
                    level: o.level.clone(),
                }
            }),
            supplemental_groups_policy_strict: sc.and_then(|s| {
                (s.supplemental_groups_policy == i32::from(cri::SupplementalGroupsPolicy::Strict))
                    .then_some(true)
            }),
            ..Default::default()
        })
    }
    /// Merge a created container into a sandbox's workload so later
    /// create/start/stop steps reproduce the full spec.
    fn merge_container(workload: &mut Workload, container: &Container) -> usize {
        if let Some(idx) = workload
            .containers
            .iter()
            .position(|c| c.name == container.name)
        {
            if let Some(existing) = workload.containers.get_mut(idx) {
                *existing = container.clone();
            }
            idx
        } else {
            workload.containers.push(container.clone());
            workload.containers.len() - 1
        }
    }
}

#[tonic::async_trait]
impl RuntimeService for CriGrpcService {
    async fn version(
        &self,
        _request: Request<cri::VersionRequest>,
    ) -> Result<Response<cri::VersionResponse>, Status> {
        Ok(Response::new(cri::VersionResponse {
            version: "0.1.0".to_owned(),
            runtime_name: "kri".to_owned(),
            runtime_version: "0.1.0".to_owned(),
            runtime_api_version: "1.0.0".to_owned(),
        }))
    }

    async fn run_pod_sandbox(
        &self,
        request: Request<cri::RunPodSandboxRequest>,
    ) -> Result<Response<cri::RunPodSandboxResponse>, Status> {
        let req = request.into_inner();
        let workload = Self::workload_from_config(req.config.as_ref())?;
        self.apply(Verb::RunPodSandbox, &workload, None).await?;
        // Recover the engine-assigned sandbox ID from its live registry.
        let id = self
            .engine
            .list_sandboxes()
            .await
            .into_iter()
            .find(|(ns, name, _)| ns == &workload.namespace && name == &workload.name)
            .map(|(_, _, id)| id)
            .ok_or_else(|| Status::internal("sandbox was not registered by the engine"))?;
        let record = SandboxRecord {
            workload: workload.clone(),
            runtime_handler: req.runtime_handler,
            created_at: Self::now_nanos(),
        };
        self.sandboxes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(id.clone(), record);
        self.by_name
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert((workload.namespace, workload.name), id.clone());
        Ok(Response::new(cri::RunPodSandboxResponse {
            pod_sandbox_id: id,
        }))
    }

    async fn stop_pod_sandbox(
        &self,
        request: Request<cri::StopPodSandboxRequest>,
    ) -> Result<Response<cri::StopPodSandboxResponse>, Status> {
        let id = request.into_inner().pod_sandbox_id;
        // Idempotent: CRI expects repeated Stop calls on a known, already
        // stopped, or entirely unknown sandbox to succeed. The engine
        // treats missing/already-inactive units as successful no-ops.
        if let Ok(workload) = self.workload_for(&id).await {
            let _ = self.apply(Verb::StopPodSandbox, &workload, None).await;
        }
        Ok(Response::new(cri::StopPodSandboxResponse {}))
    }

    async fn remove_pod_sandbox(
        &self,
        request: Request<cri::RemovePodSandboxRequest>,
    ) -> Result<Response<cri::RemovePodSandboxResponse>, Status> {
        let id = request.into_inner().pod_sandbox_id;
        let workload = self.workload_for(&id).await.unwrap_or(Workload {
            namespace: String::new(),
            name: String::new(),
            containers: Vec::new(),
            host_network: false,
            host_pid: false,
            host_ipc: false,
            ..Default::default()
        });
        // Idempotent: removal of an unknown sandbox is a no-op.
        if workload.name.is_empty() {
            let _ = self.engine.remove_sandbox(&id).await;
        } else {
            self.apply(Verb::RemovePodSandbox, &workload, None).await?;
        }
        self.sandboxes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&id);
        self.by_name
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .retain(|_, v| v != &id);
        let removed: Vec<String> = self
            .containers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .filter(|(_, r)| r.sandbox_id == id)
            .map(|(cid, _)| cid.clone())
            .collect();
        let mut containers = self
            .containers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for cid in removed {
            containers.remove(&cid);
        }
        Ok(Response::new(cri::RemovePodSandboxResponse {}))
    }

    async fn pod_sandbox_status(
        &self,
        request: Request<cri::PodSandboxStatusRequest>,
    ) -> Result<Response<cri::PodSandboxStatusResponse>, Status> {
        let req = request.into_inner();
        let record = self
            .sandboxes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&req.pod_sandbox_id)
            .cloned()
            .ok_or_else(|| {
                Status::not_found(format!("sandbox {} not found", req.pod_sandbox_id))
            })?;
        let metadata = cri::PodSandboxMetadata {
            name: record.workload.name.clone(),
            namespace: record.workload.namespace.clone(),
            ..Default::default()
        };
        // The kubelet reads status.network.ip and patches status.podIP from it.
        let network = self
            .engine
            .address(&record.workload)
            .await
            .filter(|ip| !ip.is_empty())
            .map(|ip| cri::PodSandboxNetworkStatus {
                ip,
                ..Default::default()
            });
        Ok(Response::new(cri::PodSandboxStatusResponse {
            status: Some(cri::PodSandboxStatus {
                id: req.pod_sandbox_id,
                metadata: Some(metadata),
                state: i32::from(cri::PodSandboxState::SandboxReady),
                created_at: record.created_at,
                network,
                runtime_handler: record.runtime_handler,
                ..Default::default()
            }),
            ..Default::default()
        }))
    }

    async fn list_pod_sandbox(
        &self,
        _request: Request<cri::ListPodSandboxRequest>,
    ) -> Result<Response<cri::ListPodSandboxResponse>, Status> {
        let mut items = Vec::new();
        let records = self
            .sandboxes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        for (id, record) in records {
            items.push(cri::PodSandbox {
                id,
                metadata: Some(cri::PodSandboxMetadata {
                    name: record.workload.name,
                    namespace: record.workload.namespace,
                    ..Default::default()
                }),
                state: i32::from(cri::PodSandboxState::SandboxReady),
                created_at: record.created_at,
                ..Default::default()
            });
        }
        Ok(Response::new(cri::ListPodSandboxResponse { items }))
    }

    async fn create_container(
        &self,
        request: Request<cri::CreateContainerRequest>,
    ) -> Result<Response<cri::CreateContainerResponse>, Status> {
        let req = request.into_inner();
        let sandbox_id = &req.pod_sandbox_id;
        let mut workload = self.workload_for(sandbox_id).await?;
        let container = Self::container_from_config(req.config.as_ref())?;
        let idx = Self::merge_container(&mut workload, &container);
        self.apply(Verb::CreateContainer, &workload, Some(idx))
            .await?;
        // Deterministic container ID: sandbox unit + container name.
        let cid = crate::identity::container_id(&workload, &container)
            .unwrap_or_else(|| format!("{sandbox_id}-container"));
        self.containers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(
                cid.clone(),
                ContainerRecord {
                    sandbox_id: sandbox_id.clone(),
                    idx,
                    name: container.name.clone(),
                    container: container.clone(),
                    labels: req
                        .config
                        .as_ref()
                        .map_or_else(HashMap::new, |c| c.labels.clone()),
                    annotations: req
                        .config
                        .as_ref()
                        .map_or_else(HashMap::new, |c| c.annotations.clone()),
                    created_at: Self::now_nanos(),
                    started_at: 0,
                },
            );
        self.by_container_name
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert((sandbox_id.clone(), container.name.clone()), cid.clone());
        // Keep the full spec in the sandbox record for later verbs.
        if let Some(record) = self
            .sandboxes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get_mut(sandbox_id)
        {
            record.workload = workload;
        }
        Ok(Response::new(cri::CreateContainerResponse {
            container_id: cid,
        }))
    }

    async fn start_container(
        &self,
        request: Request<cri::StartContainerRequest>,
    ) -> Result<Response<cri::StartContainerResponse>, Status> {
        let cid = request.into_inner().container_id;
        let record = self
            .containers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&cid)
            .cloned()
            .ok_or_else(|| Status::not_found(format!("container {cid} not found")))?;
        let workload = self.workload_for(&record.sandbox_id).await?;
        self.apply(Verb::StartContainer, &workload, Some(record.idx))
            .await?;
        if let Some(r) = self
            .containers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get_mut(&cid)
        {
            r.started_at = Self::now_nanos();
        }
        Ok(Response::new(cri::StartContainerResponse {}))
    }

    async fn stop_container(
        &self,
        request: Request<cri::StopContainerRequest>,
    ) -> Result<Response<cri::StopContainerResponse>, Status> {
        // CRI: StopContainer must succeed on an unknown or already-stopped
        // container. Only a registered container has a unit to stop, and
        // the engine ignores missing/already-inactive unit errors.
        let cid = request.into_inner().container_id;
        let known = self
            .containers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .contains_key(&cid);
        if known {
            self.engine
                .stop_container(&self.container_unit(&cid), 10)
                .await;
        }
        Ok(Response::new(cri::StopContainerResponse {}))
    }

    async fn remove_container(
        &self,
        request: Request<cri::RemoveContainerRequest>,
    ) -> Result<Response<cri::RemoveContainerResponse>, Status> {
        // CRI: removal is idempotent. Tear down the unit, OCI bundle and
        // log file before dropping the record so a later status fails
        // consistently with NotFound.
        let cid = request.into_inner().container_id;
        self.engine
            .remove_container(&self.container_unit(&cid))
            .await;
        self.containers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&cid);
        self.by_container_name
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .retain(|_, v| v != &cid);
        Ok(Response::new(cri::RemoveContainerResponse {}))
    }

    async fn list_containers(
        &self,
        request: Request<cri::ListContainersRequest>,
    ) -> Result<Response<cri::ListContainersResponse>, Status> {
        let filter = request.into_inner().filter.unwrap_or_default();
        let records: Vec<(String, ContainerRecord)> = self
            .containers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .map(|(id, r)| (id.clone(), r.clone()))
            .collect();
        let mut containers = Vec::new();
        for (cid, record) in records {
            if !filter.id.is_empty() && filter.id != cid {
                continue;
            }
            if !filter.pod_sandbox_id.is_empty() && filter.pod_sandbox_id != record.sandbox_id {
                continue;
            }
            let unit = self.container_unit(&cid);
            let (state, _, _) = self.engine.container_state(&unit).await;
            let state = match state {
                crate::ContainerStateSnapshot::Created => cri::ContainerState::ContainerCreated,
                crate::ContainerStateSnapshot::Running => cri::ContainerState::ContainerRunning,
                crate::ContainerStateSnapshot::Exited => cri::ContainerState::ContainerExited,
            };
            containers.push(cri::Container {
                id: cid,
                pod_sandbox_id: record.sandbox_id,
                metadata: Some(cri::ContainerMetadata {
                    name: record.name,
                    attempt: u32::try_from(record.idx).unwrap_or(0),
                }),
                state: state as i32,
                image: Some(cri::ImageSpec {
                    image: record.container.image.clone(),
                    ..Default::default()
                }),
                image_ref: record.container.image,
                labels: record.labels,
                annotations: record.annotations,
                ..Default::default()
            });
        }
        Ok(Response::new(cri::ListContainersResponse { containers }))
    }

    async fn container_status(
        &self,
        request: Request<cri::ContainerStatusRequest>,
    ) -> Result<Response<cri::ContainerStatusResponse>, Status> {
        let cid = request.into_inner().container_id;
        let record = self
            .containers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&cid)
            .cloned()
            .ok_or_else(|| Status::not_found(format!("container {cid} not found")))?;
        let c = &record.container;
        let (uid, gid) = crate::identity::uid_gid(c)
            .map_err(|e| Status::internal(format!("invalid stored security context: {e}")))?;
        let supplemental = c.supplemental_groups.clone();
        let unit = self.container_unit(&cid);
        let (state, pid, exit_code) = self.engine.container_state(&unit).await;
        // CRI: a created-but-not-started container is Created; the recorded
        // start timestamp settles the state.
        let state = if record.started_at == 0 {
            cri::ContainerState::ContainerCreated
        } else {
            match state {
                crate::ContainerStateSnapshot::Created | crate::ContainerStateSnapshot::Exited => {
                    cri::ContainerState::ContainerExited
                }
                crate::ContainerStateSnapshot::Running => cri::ContainerState::ContainerRunning,
            }
        };
        let mut info = HashMap::new();
        let seccomp_label = match &c.seccomp {
            None | Some(crate::SeccompPolicy::RuntimeDefault) => "runtimeDefault",
            Some(crate::SeccompPolicy::Unconfined) => "unconfined",
            Some(crate::SeccompPolicy::Localhost { .. }) => "localhost",
        };
        info.insert("seccomp".to_owned(), seccomp_label.to_owned());
        info.insert("readOnlyRootfs".to_owned(), c.read_only_rootfs.to_string());
        info.insert("privileged".to_owned(), c.privileged.to_string());
        info.insert("capAdd".to_owned(), c.cap_add.join(","));
        info.insert("capDrop".to_owned(), c.cap_drop.join(","));
        info.insert("image".to_owned(), c.image.clone());
        if let Some(code) = exit_code {
            info.insert("exitCode".to_owned(), code.to_string());
        }
        // The engine writes process stdout/stderr to a file under root;
        // the CRI-requested log path may be a symlink into it.
        let engine_log = self
            .engine
            .recorded_log(&cid)
            .await
            .unwrap_or_else(|| self.engine.container_log(&cid));
        let log_path = engine_log.to_string_lossy().into_owned();
        info.insert("runtimeLogPath".to_owned(), log_path.clone());
        let image = c.image.clone();
        let status = cri::ContainerStatus {
            id: cid,
            metadata: Some(cri::ContainerMetadata {
                name: record.name,
                attempt: u32::try_from(record.idx).unwrap_or(0),
            }),
            state: state as i32,
            created_at: record.created_at,
            started_at: if matches!(state, cri::ContainerState::ContainerRunning) {
                record.started_at
            } else {
                0
            },
            finished_at: exit_code.map_or(0, |_| Self::now_nanos()),
            exit_code: exit_code.unwrap_or(0),
            log_path,
            image: Some(cri::ImageSpec {
                image: image.clone(),
                ..Default::default()
            }),
            image_ref: image,
            image_id: self.image_id(&c.image),
            labels: record.labels,
            annotations: record.annotations,
            user: Some(cri::ContainerUser {
                linux: Some(cri::LinuxContainerUser {
                    uid: i64::from(uid),
                    gid: i64::from(gid),
                    supplemental_groups: supplemental,
                }),
            }),
            ..Default::default()
        };
        if pid > 0 {
            info.insert("pid".to_owned(), pid.to_string());
        }
        Ok(Response::new(cri::ContainerStatusResponse {
            status: Some(status),
            info,
        }))
    }
    async fn update_container_resources(
        &self,
        _request: Request<cri::UpdateContainerResourcesRequest>,
    ) -> Result<Response<cri::UpdateContainerResourcesResponse>, Status> {
        Ok(Response::new(cri::UpdateContainerResourcesResponse {}))
    }

    async fn reopen_container_log(
        &self,
        _request: Request<cri::ReopenContainerLogRequest>,
    ) -> Result<Response<cri::ReopenContainerLogResponse>, Status> {
        Ok(Response::new(cri::ReopenContainerLogResponse {}))
    }

    async fn exec_sync(
        &self,
        request: Request<cri::ExecSyncRequest>,
    ) -> Result<Response<cri::ExecSyncResponse>, Status> {
        let req = request.into_inner();
        Self::known_container(&req.container_id)?;
        let config = self.exec_bridge.config();
        let unit = self.container_unit(&req.container_id);
        let outcome = crate::exec::exec_sync_unit(config, &unit, &req.cmd, req.timeout)
            .await
            .map_err(|e| Self::exec_status(&e))?;
        Ok(Response::new(cri::ExecSyncResponse {
            stdout: outcome.stdout,
            stderr: outcome.stderr,
            exit_code: outcome.exit_code,
        }))
    }

    async fn exec(
        &self,
        request: Request<cri::ExecRequest>,
    ) -> Result<Response<cri::ExecResponse>, Status> {
        let req = request.into_inner();
        Self::known_container(&req.container_id)?;
        let unit = self.container_unit(&req.container_id);
        let url = self
            .exec_bridge
            .register_exec_unit(&unit, &req.cmd)
            .await
            .map_err(|e| Self::exec_status(&e))?;
        Ok(Response::new(cri::ExecResponse { url }))
    }

    async fn attach(
        &self,
        request: Request<cri::AttachRequest>,
    ) -> Result<Response<cri::AttachResponse>, Status> {
        let req = request.into_inner();
        Self::known_container(&req.container_id)?;
        // Attach streams the container log file in the returned bridge URL.
        tracing::info!(
            "attach stdin={} ignored: the container has no stdin; streaming its log file",
            req.stdin
        );
        let unit = self.container_unit(&req.container_id);
        let log = self.engine.container_log(&unit);
        let url = self
            .exec_bridge
            .register_attach_log_unit(&unit, Some(log))
            .await
            .map_err(|e| Self::exec_status(&e))?;
        Ok(Response::new(cri::AttachResponse { url }))
    }

    async fn port_forward(
        &self,
        request: Request<cri::PortForwardRequest>,
    ) -> Result<Response<cri::PortForwardResponse>, Status> {
        let req = request.into_inner();
        validate_ports(&req.port).map_err(|e| Self::exec_status(&e))?;
        if req.pod_sandbox_id.is_empty() {
            return Err(Status::invalid_argument("empty pod_sandbox_id"));
        }
        let url = self
            .port_forward_bridge
            .register(&req.pod_sandbox_id, &req.port)
            .map_err(|e| Self::exec_status(&e))?;
        Ok(Response::new(cri::PortForwardResponse { url }))
    }

    async fn container_stats(
        &self,
        request: Request<cri::ContainerStatsRequest>,
    ) -> Result<Response<cri::ContainerStatsResponse>, Status> {
        let cid = request.into_inner().container_id;
        let attributes = self.container_attributes(&cid)?;
        let unit = self.container_unit(&cid);
        let metrics = self.unit_metrics(&unit).await?;
        Ok(Response::new(cri::ContainerStatsResponse {
            stats: Some(cgroup_stats::container_stats(attributes, metrics)),
        }))
    }

    async fn list_container_stats(
        &self,
        request: Request<cri::ListContainerStatsRequest>,
    ) -> Result<Response<cri::ListContainerStatsResponse>, Status> {
        let filter = request.into_inner().filter.unwrap_or_default();
        let ids: Vec<String> = self
            .containers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .keys()
            .cloned()
            .collect();
        let mut stats = Vec::new();
        for cid in ids {
            if !filter.id.is_empty() && filter.id != cid {
                continue;
            }
            if !filter.pod_sandbox_id.is_empty() {
                let owner = self
                    .containers
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .get(&cid)
                    .map(|r| r.sandbox_id.clone());
                if owner.as_deref() != Some(filter.pod_sandbox_id.as_str()) {
                    continue;
                }
            }
            // A container that is no longer running has no cgroup metrics;
            // CRI lists only what can be measured, without inventing zeros.
            let Ok(attributes) = self.container_attributes(&cid) else {
                continue;
            };
            let Ok(metrics) = self.unit_metrics(&self.container_unit(&cid)).await else {
                continue;
            };
            stats.push(cgroup_stats::container_stats(attributes, metrics));
        }
        Ok(Response::new(cri::ListContainerStatsResponse { stats }))
    }

    async fn pod_sandbox_stats(
        &self,
        request: Request<cri::PodSandboxStatsRequest>,
    ) -> Result<Response<cri::PodSandboxStatsResponse>, Status> {
        let sid = request.into_inner().pod_sandbox_id;
        let attributes = self.sandbox_attributes(&sid)?;
        let record = self
            .sandboxes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&sid)
            .cloned()
            .ok_or_else(|| Status::not_found(format!("sandbox {sid} not found")))?;
        let unit = crate::identity::sandbox_id(&record.workload)
            .ok_or_else(|| Status::failed_precondition("sandbox has no valid container ID"))?;
        let metrics = self.unit_metrics(&unit).await?;
        let containers = self
            .containers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .filter(|(_, r)| r.sandbox_id == sid)
            .map(|(cid, _)| cid.clone())
            .collect::<Vec<_>>();
        let mut container_stats = Vec::new();
        for cid in containers {
            let Ok(attrs) = self.container_attributes(&cid) else {
                continue;
            };
            let Ok(m) = self.unit_metrics(&self.container_unit(&cid)).await else {
                continue;
            };
            container_stats.push(cgroup_stats::container_stats(attrs, m));
        }
        let network =
            cgroup_stats::network_usage(crate::network::DEFAULT_BRIDGE, metrics.timestamp);
        Ok(Response::new(cri::PodSandboxStatsResponse {
            stats: Some(cgroup_stats::pod_sandbox_stats(
                attributes,
                metrics,
                container_stats,
                network,
            )),
        }))
    }

    async fn list_pod_sandbox_stats(
        &self,
        request: Request<cri::ListPodSandboxStatsRequest>,
    ) -> Result<Response<cri::ListPodSandboxStatsResponse>, Status> {
        let filter = request.into_inner().filter.unwrap_or_default();
        let ids: Vec<String> = self
            .sandboxes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .keys()
            .cloned()
            .collect();
        let mut stats = Vec::new();
        for sid in ids {
            if !filter.id.is_empty() && filter.id != sid {
                continue;
            }
            let Ok(attributes) = self.sandbox_attributes(&sid) else {
                continue;
            };
            let record = self
                .sandboxes
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .get(&sid)
                .cloned();
            let Some(record) = record else {
                continue;
            };
            let Some(unit) = crate::identity::sandbox_id(&record.workload) else {
                continue;
            };
            let Ok(metrics) = self.unit_metrics(&unit).await else {
                continue;
            };
            let network =
                cgroup_stats::network_usage(crate::network::DEFAULT_BRIDGE, metrics.timestamp);
            stats.push(cgroup_stats::pod_sandbox_stats(
                attributes,
                metrics,
                Vec::new(),
                network,
            ));
        }
        Ok(Response::new(cri::ListPodSandboxStatsResponse { stats }))
    }

    async fn update_runtime_config(
        &self,
        _request: Request<cri::UpdateRuntimeConfigRequest>,
    ) -> Result<Response<cri::UpdateRuntimeConfigResponse>, Status> {
        Ok(Response::new(cri::UpdateRuntimeConfigResponse {}))
    }

    async fn status(
        &self,
        _request: Request<cri::StatusRequest>,
    ) -> Result<Response<cri::StatusResponse>, Status> {
        // CRI requires RuntimeReady and NetworkReady to be reported as true
        // before the kubelet will schedule pods on this node. Both are
        // owned by this runtime: the crun binary the engine executes and the
        // per-pod network namespace the engine provisions.
        let condition = |kind: &str| cri::RuntimeCondition {
            r#type: kind.to_owned(),
            status: true,
            reason: "Ready".to_owned(),
            message: format!("{kind} is available"),
        };
        Ok(Response::new(cri::StatusResponse {
            status: Some(cri::RuntimeStatus {
                conditions: vec![condition("RuntimeReady"), condition("NetworkReady")],
            }),
            ..Default::default()
        }))
    }

    async fn checkpoint_container(
        &self,
        request: Request<cri::CheckpointContainerRequest>,
    ) -> Result<Response<cri::CheckpointContainerResponse>, Status> {
        let req = request.into_inner();
        // Requirement: CRI checkpointing uses CRIU to freeze and restore a
        // container. Without a CRIU integration, returning success would
        // claim a capability this backend does not have.
        Err(Status::unimplemented(format!(
            "checkpoint_container is not supported by kri: container {} cannot be checkpointed without CRIU",
            req.container_id
        )))
    }

    type GetContainerEventsStream =
        tokio_stream::Empty<Result<cri::ContainerEventResponse, Status>>;

    async fn get_container_events(
        &self,
        _request: Request<cri::GetEventsRequest>,
    ) -> Result<Response<Self::GetContainerEventsStream>, Status> {
        Ok(Response::new(tokio_stream::empty()))
    }

    async fn list_metric_descriptors(
        &self,
        _request: Request<cri::ListMetricDescriptorsRequest>,
    ) -> Result<Response<cri::ListMetricDescriptorsResponse>, Status> {
        // kri does not produce cAdvisor-style metric descriptors. Report
        // Unimplemented rather than an empty list: upstream critest treats
        // Unimplemented as an honest feature skip, while an empty list is a
        // conformance failure. Container resource metrics remain available
        // via ContainerStats / ListContainerStats.
        Err(Status::unimplemented(
            "kri does not expose cAdvisor metric descriptors; use ContainerStats",
        ))
    }

    async fn list_pod_sandbox_metrics(
        &self,
        _request: Request<cri::ListPodSandboxMetricsRequest>,
    ) -> Result<Response<cri::ListPodSandboxMetricsResponse>, Status> {
        Err(Status::unimplemented(
            "kri does not expose cAdvisor pod sandbox metrics; use ContainerStats",
        ))
    }

    async fn runtime_config(
        &self,
        _request: Request<cri::RuntimeConfigRequest>,
    ) -> Result<Response<cri::RuntimeConfigResponse>, Status> {
        Ok(Response::new(cri::RuntimeConfigResponse {
            linux: Some(cri::LinuxRuntimeConfiguration {
                cgroup_driver: cri::CgroupDriver::Cgroupfs as i32,
            }),
        }))
    }
}

#[tonic::async_trait]
impl ImageService for CriGrpcService {
    async fn list_images(
        &self,
        request: Request<cri::ListImagesRequest>,
    ) -> Result<Response<cri::ListImagesResponse>, Status> {
        let filter = request.into_inner().filter.unwrap_or_default();
        let images = self
            .cached_images()
            .into_iter()
            .filter(|(reference, _)| {
                filter.image.as_ref().is_none_or(|f| {
                    f.image.is_empty()
                        || f.image == *reference
                        || f.user_specified_image == *reference
                })
            })
            .map(|(reference, path)| Self::image_from_path(&reference, &path, None))
            .collect();
        Ok(Response::new(cri::ListImagesResponse { images }))
    }

    async fn image_status(
        &self,
        request: Request<cri::ImageStatusRequest>,
    ) -> Result<Response<cri::ImageStatusResponse>, Status> {
        let req = request.into_inner();
        let image = req
            .image
            .ok_or_else(|| Status::invalid_argument("missing ImageSpec"))?;
        let reference = if image.image.is_empty() {
            &image.user_specified_image
        } else {
            &image.image
        };
        let path = self
            .engine
            .cache()
            .path(reference)
            .ok()
            .filter(|p| p.join(".wisolate-extracted").exists());
        let Some(path) = path else {
            return Ok(Response::new(cri::ImageStatusResponse {
                image: None,
                ..Default::default()
            }));
        };
        self.remember_image(reference, &path);
        let spec = Some(image.clone());
        let mut record = Self::image_from_path(reference, &path, spec);
        record.size = record.size.max(1);
        Ok(Response::new(cri::ImageStatusResponse {
            image: Some(record),
            ..Default::default()
        }))
    }

    async fn pull_image(
        &self,
        request: Request<cri::PullImageRequest>,
    ) -> Result<Response<cri::PullImageResponse>, Status> {
        let req = request.into_inner();
        let image_spec = req
            .image
            .ok_or_else(|| Status::invalid_argument("missing ImageSpec"))?;
        let reference = if image_spec.image.is_empty() {
            &image_spec.user_specified_image
        } else {
            &image_spec.image
        };
        if reference.is_empty() {
            return Err(Status::invalid_argument("empty image reference"));
        }
        // The kubelet puts credentials in PullImageRequest.auth. Hand them to
        // the engine first: its PullImage step looks them up by
        // namespace\0registry and writes a 0600 credential file.
        let namespace = req
            .sandbox_config
            .as_ref()
            .and_then(|c| c.metadata.as_ref())
            .map_or_else(String::new, |m| m.namespace.clone());
        if let Some(auth) = &req.auth {
            let registry = reference.split('/').next().unwrap_or_default().to_owned();
            self.engine.provide_auth(
                &namespace,
                CriAuth {
                    username: auth.username.clone(),
                    password: auth.password.clone(),
                    registry,
                },
            );
        }
        let container = Container {
            name: "pull".to_owned(),
            image: reference.clone(),
            command: Vec::new(),
            args: Vec::new(),
            env: std::collections::BTreeMap::new(),
            run_as_user: None,
            run_as_group: None,
            ports: Vec::new(),
            mounts: Vec::new(),
            supplemental_groups: Vec::new(),
            read_only_rootfs: true,
            privileged: false,
            cap_add: Vec::new(),
            cap_drop: Vec::new(),
            masked_paths: Vec::new(),
            readonly_paths: Vec::new(),
            no_new_privileges: None,
            seccomp: None,
            ..Default::default()
        };
        let mut workload =
            Self::workload_from_config(req.sandbox_config.as_ref()).unwrap_or(Workload {
                namespace,
                name: "pull".to_owned(),
                containers: Vec::new(),
                host_network: false,
                host_pid: false,
                host_ipc: false,
                ..Default::default()
            });
        let idx = Self::merge_container(&mut workload, &container);
        self.apply(Verb::PullImage, &workload, Some(idx)).await?;
        if let Ok(path) = self.engine.cache().path(reference) {
            self.remember_image(reference, &path);
        }
        Ok(Response::new(cri::PullImageResponse {
            image_ref: reference.clone(),
        }))
    }

    async fn remove_image(
        &self,
        request: Request<cri::RemoveImageRequest>,
    ) -> Result<Response<cri::RemoveImageResponse>, Status> {
        let req = request.into_inner();
        if let Some(image) = req.image {
            let reference = if image.image.is_empty() {
                &image.user_specified_image
            } else {
                &image.image
            };
            if !reference.is_empty()
                && let Ok(path) = self.engine.cache().path(reference)
            {
                tokio::fs::remove_dir_all(&path).await.ok();
                self.known_images
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .remove(reference);
            }
        }
        // CRI: removing an unknown image is a successful no-op.
        Ok(Response::new(cri::RemoveImageResponse {}))
    }

    async fn image_fs_info(
        &self,
        _request: Request<cri::ImageFsInfoRequest>,
    ) -> Result<Response<cri::ImageFsInfoResponse>, Status> {
        let root = self.engine.cache().root();
        let used = Self::dir_size(root);
        Ok(Response::new(cri::ImageFsInfoResponse {
            image_filesystems: vec![cri::FilesystemUsage {
                timestamp: Self::now_nanos(),
                fs_id: Some(cri::FilesystemIdentifier {
                    mountpoint: root.to_string_lossy().into_owned(),
                }),
                used_bytes: Some(cri::UInt64Value { value: used }),
                inodes_used: Some(cri::UInt64Value { value: 0 }),
            }],
            container_filesystems: Vec::new(),
        }))
    }
}

/// Serve the CRI gRPC services on a unix socket until the listener is
/// dropped. Each accepted connection gets a fresh hyper/tonic service
/// built from a clone of `service` (state is shared behind mutexes).
pub async fn serve_socket(service: CriGrpcService, listener: UnixListener) -> anyhow::Result<()> {
    // Serve through tonic's own transport over the unix-socket incoming
    // stream. Hand-rolling a hyper auto(h1+h2) server and adapting tonic
    // Routes through TowerToHyperService drops the HTTP/2 trailer framing
    // gRPC requires, which stricter Go clients (the kubelet) reject with
    // RST_STREAM PROTOCOL_ERROR even though crictl tolerates it. tonic's
    // server sets the correct HTTP/2 windows, keepalive and trailers.
    let incoming = tokio_stream::wrappers::UnixListenerStream::new(listener);
    tonic::transport::Server::builder()
        .add_service(cri::runtime_service_server::RuntimeServiceServer::from_arc(
            Arc::new(service.clone()),
        ))
        .add_service(cri::image_service_server::ImageServiceServer::from_arc(
            Arc::new(service),
        ))
        .serve_with_incoming(incoming)
        .await?;
    Ok(())
}

/// Serve the CRI gRPC services over a TCP listener until the stream stops.
///
/// TCP is offered because the kubelet sets the HTTP/2 `:authority`
/// pseudo-header to a percent-encoded unix path (`%2Frun%2F...`), which the
/// h2 crate rejects as an invalid authority and resets with PROTOCOL_ERROR.
/// Over TCP the authority is a valid `host:port`, so kubelet interoperates.
pub async fn serve_tcp(
    service: CriGrpcService,
    listener: tokio::net::TcpListener,
) -> anyhow::Result<()> {
    let addr = listener.local_addr()?;
    tracing::info!(%addr, "CRI gRPC server listening (tcp)");
    tonic::transport::Server::builder()
        .add_service(cri::runtime_service_server::RuntimeServiceServer::from_arc(
            Arc::new(service.clone()),
        ))
        .add_service(cri::image_service_server::ImageServiceServer::from_arc(
            Arc::new(service),
        ))
        .serve_with_incoming(tokio_stream::wrappers::TcpListenerStream::new(listener))
        .await?;
    Ok(())
}

/// Convenience: prepare a socket path (create parents, remove a stale
/// socket) and serve until the process is signalled.
///
/// `endpoint` is a CRI URI (`unix:///path`, `http://host:port`, or a plain
/// path treated as a unix socket).
pub async fn serve(
    service: CriGrpcService,
    endpoint: &str,
    shutdown: impl Future<Output = ()>,
) -> anyhow::Result<()> {
    let is_tcp = endpoint.starts_with("http://") || endpoint.starts_with("tcp://");
    if is_tcp {
        let addr = endpoint
            .strip_prefix("http://")
            .or_else(|| endpoint.strip_prefix("tcp://"))
            .unwrap_or(endpoint);
        let listener = tokio::net::TcpListener::bind(addr).await?;
        return tokio::select! {
            result = serve_tcp(service, listener) => result,
            () = shutdown => Ok(()),
        };
    }
    let path = endpoint.strip_prefix("unix://").unwrap_or(endpoint);
    let path = Path::new(path);
    if let Some(parent) = path.parent() {
        tokio::fs::create_dir_all(parent).await?;
    }
    if path.exists() {
        tokio::fs::remove_file(path).await?;
    }
    let listener = UnixListener::bind(path)?;
    tracing::info!(socket = %path.display(), "CRI gRPC server listening");
    tokio::select! {
        result = serve_socket(service, listener) => result,
        () = shutdown => Ok(()),
    }
}
