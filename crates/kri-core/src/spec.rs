//! The resolved specification of a sandbox and of one container.
//!
//! These types are what the state machine reasons about and what the
//! OCI bundle renderer consumes. They are "resolved": image defaults
//! (entrypoint, command, environment, user, working directory) are
//! already folded in and every namespace mode is already a concrete
//! target, so nothing downstream consults the image store or the CRI
//! request again. They serialize, which is how a container survives a
//! runtime restart without its request being replayed.

use std::collections::BTreeMap;
use std::net::Ipv4Addr;

use serde::{Deserialize, Serialize};

/// A declared or mapped container port.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Port {
    pub container_port: i32,
    /// `tcp` (the default), `udp` or `sctp`.
    #[serde(default)]
    pub protocol: String,
    /// Host port to map it to; 0 leaves it unpublished.
    #[serde(default)]
    pub host_port: i32,
    /// Host address to publish on; empty means all addresses.
    #[serde(default)]
    pub host_ip: String,
}

/// How mounts made inside the container propagate back to the host.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum Propagation {
    /// The default: the mount is private to the container.
    #[default]
    Private,
    /// `rslave`: host mounts propagate in, container mounts do not out.
    HostToContainer,
    /// `rshared`: mounts propagate both ways.
    Bidirectional,
}

/// A path from the host mounted into a container.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Mount {
    pub host_path: String,
    pub container_path: String,
    #[serde(default)]
    pub readonly: bool,
    #[serde(default)]
    pub propagation: Propagation,
    /// `true` makes the whole mount tree read-only.
    #[serde(default)]
    pub recursive_read_only: bool,
    /// An image volume: the request names an image instead of a host
    /// path, and the runtime binds the image's rootfs read-only.
    #[serde(default)]
    pub image: Option<ImageVolume>,
}

/// The image an image-volume mount shows, as the request named it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImageVolume {
    /// The reference to resolve (digest ref, tag, or id).
    pub reference: String,
    /// The user-visible name echoed back in status.
    #[serde(default)]
    pub user_specified: String,
    /// The store id the reference resolved to, filled at container
    /// creation; empty until then.
    #[serde(default)]
    pub resolved_id: String,
    /// The subdirectory of the image rootfs that is mounted instead of
    /// the rootfs itself; empty mounts the whole rootfs.
    #[serde(default)]
    pub sub_path: String,
}

/// The protobuf default of `readonly_rootfs`: false. The kubelet sets
/// the field explicitly from the pod spec.
#[must_use]
pub const fn default_read_only_rootfs() -> bool {
    false
}

/// SIGTERM: the signal every OCI runtime and the kubelet assume.
#[must_use]
pub const fn default_stop_signal() -> i32 {
    15
}

/// Seccomp policy selected by `LinuxContainerSecurityContext.seccomp`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SeccompPolicy {
    /// CRI `RuntimeDefault`: the runtime's default syscall filter.
    RuntimeDefault,
    /// CRI `Unconfined`: no syscall filtering.
    Unconfined,
    /// CRI `Localhost`: the profile JSON text, embedded in the bundle.
    Localhost { profile: String },
}

/// AppArmor policy selected by `LinuxContainerSecurityContext.apparmor`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ApparmorPolicy {
    /// The runtime's default profile.
    Default,
    /// No AppArmor confinement.
    Unconfined,
    /// A profile already loaded on the host.
    Localhost { profile: String },
}

/// One UID or GID mapping from `UsernsOptions`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdMapping {
    pub container_id: u32,
    pub host_id: u32,
    pub count: u32,
}

/// SELinux labels from `SELinuxOptions`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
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

/// A POSIX rlimit from `LinuxContainerResources.rlimits`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rlimit {
    pub r#type: String,
    pub soft: u64,
    pub hard: u64,
}

/// A device node to make available inside the container.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinuxDevice {
    pub path: String,
    /// `c` (char), `b` (block), `u` (unchar) or `p` (fifo).
    pub kind: String,
    pub major: i64,
    pub minor: i64,
}

/// One OCI hook: a host binary run by the OCI runtime at a lifecycle
/// stage, receiving the container state on stdin.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Hook {
    pub path: String,
    pub args: Vec<String>,
    pub env: Vec<String>,
    /// Seconds; `None` is the runtime default.
    pub timeout: Option<i64>,
}

/// A mount the runtime adds on the kubelet's behalf (hostname, hosts,
/// resolv.conf), as host path and container path.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OciMount {
    pub host_path: String,
    pub container_path: String,
    #[serde(default)]
    pub readonly: bool,
}

/// Where a namespace comes from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Namespace {
    /// A new namespace for this container.
    New,
    /// The host's namespace.
    Host,
    /// An existing namespace, by path such as `/proc/42/ns/net`.
    Join(String),
}

/// One resolved container.
#[allow(clippy::struct_excessive_bools)] // the CRI contract carries these flags
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Container {
    pub id: String,
    pub sandbox_id: String,
    pub name: String,
    /// The container's own metadata attempt, echoed verbatim.
    #[serde(default)]
    pub attempt: u32,
    /// The reference the kubelet asked for, verbatim.
    pub image_ref: String,
    /// The `<repo>@sha256:...` form the pull resolved to.
    pub image_digest_ref: String,
    /// Id of the image's rootfs in the store.
    pub image_id: String,
    /// Entry point followed by arguments, with image defaults applied.
    pub argv: Vec<String>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    #[serde(default)]
    pub working_dir: String,
    /// `runAsUser` / `runAsGroup` resolved against the image config.
    /// `None` is the hardened default, never root.
    #[serde(default)]
    pub run_as_user: Option<i64>,
    #[serde(default)]
    pub run_as_group: Option<i64>,
    #[serde(default)]
    pub ports: Vec<Port>,
    #[serde(default)]
    pub mounts: Vec<Mount>,
    #[serde(default)]
    pub supplemental_groups: Vec<i64>,
    #[serde(default = "default_read_only_rootfs")]
    pub read_only_rootfs: bool,
    #[serde(default)]
    pub privileged: bool,
    #[serde(default)]
    pub cap_add: Vec<String>,
    #[serde(default)]
    pub cap_drop: Vec<String>,
    /// Capabilities granted through `add_ambient_capabilities`.
    #[serde(default)]
    pub cap_add_ambient: Vec<String>,
    #[serde(default)]
    pub masked_paths: Vec<String>,
    #[serde(default)]
    pub readonly_paths: Vec<String>,
    /// `None` is the hardened default (set).
    #[serde(default)]
    pub no_new_privileges: Option<bool>,
    #[serde(default)]
    pub seccomp: Option<SeccompPolicy>,
    #[serde(default)]
    pub apparmor: Option<ApparmorPolicy>,
    #[serde(default)]
    pub selinux_options: Option<SelinuxOptions>,
    /// `SupplementalGroupsPolicy` Strict: groups that exist in the
    /// container's own group database are dropped from the process.
    #[serde(default)]
    pub supplemental_groups_policy_strict: bool,
    #[serde(default)]
    pub memory_limit_bytes: i64,
    #[serde(default)]
    pub memory_swap_limit_bytes: i64,
    #[serde(default)]
    pub cpu_quota: i64,
    #[serde(default)]
    pub cpu_period: i64,
    #[serde(default)]
    pub cpu_shares: i64,
    #[serde(default)]
    pub oom_score_adj: i64,
    #[serde(default)]
    pub pids_limit: i64,
    #[serde(default)]
    pub cpuset_cpus: String,
    #[serde(default)]
    pub cpuset_mems: String,
    #[serde(default)]
    pub hugepage_limits: BTreeMap<String, u64>,
    #[serde(default)]
    pub unified: BTreeMap<String, String>,
    #[serde(default)]
    pub rlimits: Vec<Rlimit>,
    #[serde(default)]
    pub devices: Vec<LinuxDevice>,
    /// Signal `StopContainer` sends first.
    #[serde(default = "default_stop_signal")]
    pub stop_signal: i32,
    #[serde(default)]
    pub tty: bool,
    #[serde(default)]
    pub stdin: bool,
    /// Close stdin once the first attach client disconnects.
    #[serde(default)]
    pub stdin_once: bool,
    /// Absolute cgroup path from the cgroup root.
    #[serde(default)]
    pub cgroup_path: String,
    /// Resolved namespaces in the order the bundle lists them.
    #[serde(default)]
    pub namespaces: Vec<(String, Namespace)>,
    /// User-namespace ID mappings, only when the user namespace is new.
    #[serde(default)]
    pub uid_mappings: Vec<IdMapping>,
    #[serde(default)]
    pub gid_mappings: Vec<IdMapping>,
    /// Mounts added by the runtime on the kubelet's behalf.
    #[serde(default)]
    pub oci_mounts: Vec<OciMount>,
    /// OCI hooks attached by NRI plugins, in `(stage, hook)` pairs.
    /// Stages are the OCI hook names (`preStart`, `createRuntime`, …).
    #[serde(default)]
    pub hooks: Vec<(String, Hook)>,
    /// Sandbox `sysctls` that are namespaced and so apply per container.
    #[serde(default)]
    pub sysctls: BTreeMap<String, String>,
    /// Labels and annotations from the container request, echoed in status.
    #[serde(default)]
    pub labels: BTreeMap<String, String>,
    #[serde(default)]
    pub annotations: BTreeMap<String, String>,
}

impl Default for Container {
    fn default() -> Self {
        Self {
            id: String::new(),
            sandbox_id: String::new(),
            name: String::new(),
            attempt: 0,
            image_ref: String::new(),
            image_digest_ref: String::new(),
            image_id: String::new(),
            argv: Vec::new(),
            env: BTreeMap::new(),
            working_dir: String::new(),
            run_as_user: None,
            run_as_group: None,
            ports: Vec::new(),
            mounts: Vec::new(),
            supplemental_groups: Vec::new(),
            read_only_rootfs: default_read_only_rootfs(),
            privileged: false,
            cap_add: Vec::new(),
            cap_drop: Vec::new(),
            cap_add_ambient: Vec::new(),
            masked_paths: Vec::new(),
            readonly_paths: Vec::new(),
            no_new_privileges: None,
            seccomp: None,
            apparmor: None,
            selinux_options: None,
            supplemental_groups_policy_strict: false,
            memory_limit_bytes: 0,
            memory_swap_limit_bytes: 0,
            cpu_quota: 0,
            cpu_period: 0,
            cpu_shares: 0,
            oom_score_adj: 0,
            pids_limit: 0,
            cpuset_cpus: String::new(),
            cpuset_mems: String::new(),
            hugepage_limits: BTreeMap::new(),
            unified: BTreeMap::new(),
            rlimits: Vec::new(),
            devices: Vec::new(),
            stop_signal: default_stop_signal(),
            tty: false,
            stdin: false,
            stdin_once: false,
            cgroup_path: String::new(),
            namespaces: Vec::new(),
            uid_mappings: Vec::new(),
            gid_mappings: Vec::new(),
            oci_mounts: Vec::new(),
            hooks: Vec::new(),
            sysctls: BTreeMap::new(),
            labels: BTreeMap::new(),
            annotations: BTreeMap::new(),
        }
    }
}

/// One resolved pod sandbox.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Sandbox {
    pub id: String,
    pub namespace: String,
    pub name: String,
    pub uid: String,
    pub attempt: u32,
    #[serde(default)]
    pub hostname: String,
    #[serde(default)]
    pub log_directory: String,
    #[serde(default)]
    pub labels: BTreeMap<String, String>,
    #[serde(default)]
    pub annotations: BTreeMap<String, String>,
    #[serde(default)]
    pub dns_servers: Vec<String>,
    #[serde(default)]
    pub dns_searches: Vec<String>,
    #[serde(default)]
    pub dns_options: Vec<String>,
    /// Cgroup every container of the pod is placed under.
    #[serde(default)]
    pub cgroup_parent: String,
    #[serde(default)]
    pub port_mappings: Vec<Port>,
    #[serde(default)]
    pub runtime_handler: String,
    /// Pod address; `None` for a host-network pod.
    #[serde(default)]
    pub ip: Option<Ipv4Addr>,
    /// Namespaces the sandbox's own process holds.
    #[serde(default)]
    pub namespaces: Vec<(String, Namespace)>,
    #[serde(default)]
    pub uid_mappings: Vec<IdMapping>,
    #[serde(default)]
    pub gid_mappings: Vec<IdMapping>,
    #[serde(default)]
    pub selinux_options: Option<SelinuxOptions>,
    /// Profile containers without their own selection inherit.
    #[serde(default)]
    pub seccomp: Option<SeccompPolicy>,
    #[serde(default)]
    pub sysctls: BTreeMap<String, String>,
    /// OCI id of the process holding the pod's namespaces.
    #[serde(default)]
    pub pause_id: String,
}
