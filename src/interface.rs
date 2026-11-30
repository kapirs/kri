//! The CRI interface, mirrored locally so this crate is INDEPENDENT of
//! any Kubernetes distribution/controller. The shapes mirror the kubelet
//! CRI contract field-for-field (same verbs, same plan law, same auth
//! shape): a caller can turn a kubelet plan into a `Plan` here with a
//! serialization round-trip, or reimplement the tiny conversion in its own
//! glue. No k8s-cri or tonic dependency rides on this crate — the only
//! runtime dependency is the OCI cache.
//!
//! The law stays where it belongs: a plan is an ordered list of verbs;
//! an engine applies them in order and stops at the first failure.

use std::collections::BTreeMap;
use std::fmt;

use async_trait::async_trait;

/// The CRI verbs a workload's birth/retirement plan carries, in the
/// order the plan applies them.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, serde::Serialize, serde::Deserialize,
)]
pub enum Verb {
    RunPodSandbox,
    PullImage,
    CreateContainer,
    StartContainer,
    StopPodSandbox,
    RemovePodSandbox,
}

impl fmt::Display for Verb {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Self::RunPodSandbox => "RunPodSandbox",
            Self::PullImage => "PullImage",
            Self::CreateContainer => "CreateContainer",
            Self::StartContainer => "StartContainer",
            Self::StopPodSandbox => "StopPodSandbox",
            Self::RemovePodSandbox => "RemovePodSandbox",
        };
        f.write_str(s)
    }
}

/// A container port declaration.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, serde::Serialize, serde::Deserialize)]
pub struct Port {
    pub container_port: i32,
    /// Empty = TCP (the CRI/OCI default protocol).
    #[serde(default)]
    pub protocol: String,
    /// Fixed host port (0 = let the runtime choose).
    #[serde(default)]
    pub host_port: i32,
}

/// A reusable `hostPath` volume mounted into a container.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, serde::Serialize, serde::Deserialize)]
pub struct Mount {
    pub container_path: String,
    pub host_path: String,
    #[serde(default)]
    pub readonly: bool,
}

/// Default for `Container.read_only_rootfs`: the hardened backend keeps
/// the image rootfs read-only unless the CRI request explicitly opts out.
#[must_use]
pub fn default_read_only_rootfs() -> bool {
    true
}

/// Seccomp policy selected by `LinuxContainerSecurityContext.seccomp` (or
/// the sandbox-level profile inherited by its containers). The Localhost
/// variant carries the profile JSON text, which crun loads from config.json.
/// RuntimeDefault and unset install a hardened OCI seccomp denylist.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum SeccompPolicy {
    /// CRI `RuntimeDefault`: keep the runtime's default syscall filter.
    RuntimeDefault,
    /// CRI `Unconfined`: no syscall filtering.
    Unconfined,
    /// CRI `Localhost`: the resolved profile JSON text. The gRPC layer
    /// reads the referenced host path; the renderer only sees the text.
    Localhost { profile: String },
}

/// A single UID/GID mapping from CRI `UsernsOptions`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct IdMapping {
    pub container_id: u32,
    pub host_id: u32,
    pub count: u32,
}

/// SELinux labels from CRI `SELinuxOptions` (applied by crun as the
/// process label and, for the mount label, through the OCI mount options).
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SelinuxOptions {
    #[serde(default)]
    pub user: String,
    #[serde(default)]
    pub role: String,
    #[serde(default)]
    pub r#type: String,
    #[serde(default)]
    pub level: String,
}

/// One container of the workload pod template.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Container {
    pub name: String,
    pub image: String,
    #[serde(default)]
    pub command: Vec<String>,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    /// `securityContext.runAsUser` / `runAsGroup`. `None` means the
    /// hardened default (see `security::DEFAULT_UID`), never root.
    #[serde(default)]
    pub run_as_user: Option<i64>,
    #[serde(default)]
    pub run_as_group: Option<i64>,
    #[serde(default)]
    pub ports: Vec<Port>,
    #[serde(default)]
    pub mounts: Vec<Mount>,

    // ---- CRI LinuxContainerSecurityContext fields -----------------------
    /// Group IDs applied to the container's first process as OCI
    /// `process.user.additionalGids`.
    #[serde(default)]
    pub supplemental_groups: Vec<i64>,
    /// CRI `readonly_rootfs`. Default true (hardened backend); an explicit
    /// false omits `/` from OCI `linux.readonlyPaths`.
    #[serde(default = "default_read_only_rootfs")]
    pub read_only_rootfs: bool,
    /// CRI `privileged`: drop capability restrictions and hardening.
    #[serde(default)]
    pub privileged: bool,
    /// Capabilities to add on top of the backend default set.
    #[serde(default)]
    pub cap_add: Vec<String>,
    /// Capabilities to remove from the backend default set.
    #[serde(default)]
    pub cap_drop: Vec<String>,
    /// Extra paths to mask via OCI `linux.maskedPaths`.
    #[serde(default)]
    pub masked_paths: Vec<String>,
    /// Extra paths to make read-only via OCI `linux.readonlyPaths`.
    #[serde(default)]
    pub readonly_paths: Vec<String>,
    /// CRI `no_new_privs`. `None` means the hardened default (yes), so
    /// an explicit false can be distinguished from an unset field.
    #[serde(default)]
    pub no_new_privileges: Option<bool>,
    /// CRI seccomp selection; `None` means the hardened default filter.
    #[serde(default)]
    pub seccomp: Option<SeccompPolicy>,

    // ---- Fields carried into the OCI bundle ------------------------------
    /// CRI `LinuxContainerResources.memory_limit_in_bytes` (0 = unset).
    #[serde(default)]
    pub memory_limit_bytes: i64,
    /// CRI `LinuxContainerResources.cpu_quota` and `cpu_period`.
    #[serde(default)]
    pub cpu_quota: i64,
    #[serde(default)]
    pub cpu_period: i64,
    /// CRI `LinuxContainerResources.pids_limit` (0 = unset).
    #[serde(default)]
    pub pids_limit: i64,
    /// CRI `LinuxContainerResources.cpuset_cpus` (empty = unset).
    #[serde(default)]
    pub cpuset_cpus: String,
    /// CRI `LinuxContainerResources.cpuset_mems` (empty = unset).
    #[serde(default)]
    pub cpuset_mems: String,
    /// CRI capabilities not covered by `cap_add`/`cap_drop`.
    #[serde(default)]
    pub cap_add_ambient: Vec<String>,
    /// CRI SELinux options; applied as the OCI process label.
    #[serde(default)]
    pub selinux_options: Option<SelinuxOptions>,
    /// CRI `SupplementalGroupsPolicy_Strict`. `None` = default (Merge).
    #[serde(default)]
    pub supplemental_groups_policy_strict: Option<bool>,
    /// Additional mounts that must be bind-mounted into the container
    /// (secrets, hostname/hosts/resolv.conf) as (host, container, readonly).
    #[serde(default)]
    pub oci_mounts: Vec<OciMount>,
    /// POSIX rlimits applied by crun to the container process.
    #[serde(default)]
    pub rlimits: Vec<Rlimit>,
}

/// An OCI POSIX rlimit from CRI `LinuxContainerResources.rlimits`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Rlimit {
    pub r#type: String,
    pub soft: u64,
    pub hard: u64,
}

/// A bind mount that belongs in the OCI spec (hostPath volumes,
/// /etc/hostname, /etc/hosts, /etc/resolv.conf, secrets).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct OciMount {
    pub host_path: String,
    pub container_path: String,
    #[serde(default)]
    pub readonly: bool,
}

impl Default for Container {
    fn default() -> Self {
        Self {
            name: String::new(),
            image: String::new(),
            command: Vec::new(),
            args: Vec::new(),
            env: BTreeMap::new(),
            run_as_user: None,
            run_as_group: None,
            ports: Vec::new(),
            mounts: Vec::new(),
            supplemental_groups: Vec::new(),
            read_only_rootfs: default_read_only_rootfs(),
            privileged: false,
            cap_add: Vec::new(),
            cap_drop: Vec::new(),
            masked_paths: Vec::new(),
            readonly_paths: Vec::new(),
            no_new_privileges: None,
            seccomp: None,
            memory_limit_bytes: 0,
            cpu_quota: 0,
            cpu_period: 0,
            pids_limit: 0,
            cpuset_cpus: String::new(),
            cpuset_mems: String::new(),
            cap_add_ambient: Vec::new(),
            selinux_options: None,
            supplemental_groups_policy_strict: None,
            oci_mounts: Vec::new(),
            rlimits: Vec::new(),
        }
    }
}

/// The workload a plan acts on (a Pod, the canonical CRI object).
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Workload {
    pub namespace: String,
    pub name: String,
    #[serde(default)]
    pub containers: Vec<Container>,
    /// Share the host's network namespace (gateway-style services).
    #[serde(default)]
    pub host_network: bool,
    /// Share the host's PID namespace (CRI `NamespaceOption.pid = NODE`).
    #[serde(default)]
    pub host_pid: bool,
    /// Share the host's IPC namespace (CRI `NamespaceOption.ipc = NODE`).
    #[serde(default)]
    pub host_ipc: bool,
    /// CRI `PodSandboxConfig.hostname`. Written into the container's
    /// /etc/hostname bind mount and set in the OCI spec.
    #[serde(default)]
    pub hostname: String,
    /// CRI sandbox log directory; container stdout/stderr are written
    /// here so `ContainerStatus.log_path` points at real content.
    #[serde(default)]
    pub log_directory: String,
    /// CRI sandbox labels/annotations (reported in status).
    #[serde(default)]
    pub labels: BTreeMap<String, String>,
    #[serde(default)]
    pub annotations: BTreeMap<String, String>,
    /// CRI `LinuxSandboxSecurityContext.cgroup_parent`.
    #[serde(default)]
    pub cgroup_parent: String,
    /// CRI `UsernsOptions` (POD mode) UID/GID mappings.
    #[serde(default)]
    pub uid_mappings: Vec<IdMapping>,
    #[serde(default)]
    pub gid_mappings: Vec<IdMapping>,
    /// Sandbox-level SELinux options inherited by containers.
    #[serde(default)]
    pub selinux_options: Option<SelinuxOptions>,
    /// Sandbox-level seccomp profile inherited by containers with no
    /// explicit per-container selection.
    #[serde(default)]
    pub seccomp: Option<SeccompPolicy>,
    /// DNS servers/search domains/options from `DNSConfig`.
    #[serde(default)]
    pub dns_servers: Vec<String>,
    #[serde(default)]
    pub dns_searches: Vec<String>,
    #[serde(default)]
    pub dns_options: Vec<String>,
    /// The allocated pod IP, used to generate /etc/hosts.
    #[serde(default)]
    pub pod_ip: Option<String>,
}

/// One ordered step of a plan.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Step {
    pub verb: Verb,
    pub workload: Workload,
    /// Container index for CreateContainer/StartContainer; `None` for
    /// the sandbox/image/retire verbs.
    #[serde(default)]
    pub container: Option<usize>,
}

/// An apply-able plan.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Plan {
    /// The endpoint the plan is addressed to (a binding must match).
    pub endpoint: String,
    pub steps: Vec<Step>,
}

impl Plan {
    /// The birth plan, in CRI order: sandbox, one pull per distinct
    /// image, then create/start pairs in spec order.
    #[must_use]
    pub fn start(endpoint: &str, workload: &Workload) -> Self {
        let mut steps = vec![Step {
            verb: Verb::RunPodSandbox,
            workload: workload.clone(),
            container: None,
        }];
        for (i, c) in workload.containers.iter().enumerate() {
            if workload
                .containers
                .iter()
                .take(i)
                .all(|p| p.image != c.image)
            {
                steps.push(Step {
                    verb: Verb::PullImage,
                    workload: workload.clone(),
                    container: Some(i),
                });
            }
        }
        for i in 0..workload.containers.len() {
            for verb in [Verb::CreateContainer, Verb::StartContainer] {
                steps.push(Step {
                    verb,
                    workload: workload.clone(),
                    container: Some(i),
                });
            }
        }
        Self {
            endpoint: endpoint.to_owned(),
            steps,
        }
    }

    /// The retirement plan: stop then remove the sandbox.
    #[must_use]
    pub fn stop(endpoint: &str, workload: &Workload) -> Self {
        Self {
            endpoint: endpoint.to_owned(),
            steps: [Verb::StopPodSandbox, Verb::RemovePodSandbox]
                .into_iter()
                .map(|verb| Step {
                    verb,
                    workload: workload.clone(),
                    container: None,
                })
                .collect(),
        }
    }

    /// The verbs, verbatim — the law's ordered verb sequence.
    #[must_use]
    pub fn verbs(&self) -> Vec<Verb> {
        self.steps.iter().map(|s| s.verb).collect()
    }
}

/// A failure from an engine step. The apply stops here.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct CriError {
    pub verb: Verb,
    pub message: String,
}

impl fmt::Display for CriError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "CRI {} failed: {}", self.verb, self.message)
    }
}

impl std::error::Error for CriError {}

/// Registry credentials, resolved upstream from imagePullSecrets. The
/// engine never puts these on a command line (see `credentials`).
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct CriAuth {
    pub username: String,
    pub password: String,
    /// The registry these credentials belong to. Empty = unspecified.
    #[serde(default)]
    pub registry: String,
}

/// The engine seam. Object-safe: a caller can hold a
/// `Box<dyn CriEngine>`, or use this crate's concrete engine.
#[async_trait]
pub trait CriEngine: Send + Sync + fmt::Debug {
    /// Perform one plan step. Failure stops the apply.
    async fn call(&self, step: &Step) -> Result<(), CriError>;

    /// The endpoint this engine is bound to. A plan addressed elsewhere
    /// is an error, never a silent reroute.
    #[allow(clippy::unnecessary_literal_bound)]
    fn endpoint(&self) -> &str {
        ""
    }

    /// Hand the engine pull credentials for a namespace. Called before
    /// a plan runs; the engine writes them to a 0600 EnvironmentFile
    /// held by the engine for registry-scoped pulls.
    fn provide_auth(&self, namespace: &str, auth: CriAuth) {
        let _ = (namespace, auth);
    }

    /// The live pod's address (set when the sandbox is up).
    async fn address(&self, workload: &Workload) -> Option<String> {
        let _ = workload;
        None
    }

    /// Every sandbox this engine owns, as (namespace, name, sandbox_id).
    async fn list_sandboxes(&self) -> Vec<(String, String, String)> {
        Vec::new()
    }

    /// Stop and remove a sandbox by ID (orphan sweep). Returns true when
    /// something was actually removed.
    async fn remove_sandbox(&self, id: &str) -> bool {
        let _ = id;
        false
    }

    /// Apply the whole plan in order, stopping at the first failure.
    async fn apply(&self, plan: &Plan) -> Result<(), CriError> {
        if !self.endpoint().is_empty() && self.endpoint() != plan.endpoint {
            return Err(CriError {
                verb: plan.steps.first().map_or(Verb::RunPodSandbox, |s| s.verb),
                message: format!(
                    "plan addressed to {} but engine is {}",
                    plan.endpoint,
                    self.endpoint()
                ),
            });
        }
        for step in &plan.steps {
            self.call(step).await?;
        }
        Ok(())
    }
}
