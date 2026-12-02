//! Turning CRI requests into resolved specs.
//!
//! This is where the kubelet's words become the runtime's: image
//! defaults are folded into argv, environment and user; namespace modes
//! become concrete targets; every security-context field is carried over
//! or reported as an `InvalidArgument` naming the CRI rule it breaks.
//! Nothing here does IO.

use std::collections::BTreeMap;

use k8s_cri::v1 as cri;
use kri_store::ImageRecord;

use crate::error::CriError;
use crate::spec::{
    ApparmorPolicy, Container, IdMapping, Mount, Port, Propagation, Sandbox, SeccompPolicy,
    SelinuxOptions,
};

/// What a namespace mode asks for, before it becomes a path.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum NsMode {
    /// A new namespace of this container's own.
    New,
    /// The host's namespace.
    Host,
    /// The pod's namespace, held by the sandbox process.
    Sandbox,
    /// Another sandbox's namespace.
    Target,
}

/// Namespace choices of a sandbox process.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SandboxModes {
    pub network: NsMode,
    pub ipc: NsMode,
    pub pid: NsMode,
    pub user: NsMode,
}

/// The container argv: command replaces the image entrypoint, args
/// replace the image CMD. The image defaults are only inherited for the
/// parts the request leaves unset entirely — an explicit command with no
/// args must not pick up the image CMD (critest runs `top` with empty
/// args; appending busybox's `sh` CMD makes top print its usage and
/// exit, so every exec/attach against it sees Exited).
fn resolve_argv(
    command: &[String],
    args: &[String],
    entrypoint: &[String],
    cmd: &[String],
) -> (Vec<String>, Vec<String>) {
    match (!command.is_empty(), !args.is_empty()) {
        (true, _) => (command.to_vec(), args.to_vec()),
        (false, true) => (entrypoint.to_vec(), args.to_vec()),
        (false, false) => (entrypoint.to_vec(), cmd.to_vec()),
    }
}

/// Namespace choices of a container.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ContainerModes {
    pub network: NsMode,
    pub ipc: NsMode,
    pub pid: NsMode,
    pub user: NsMode,
}

fn invalid(message: impl std::fmt::Display) -> CriError {
    CriError::invalid_argument(message)
}

fn require_metadata(
    ns: Option<&str>,
    name: &str,
    what: &str,
) -> Result<(String, String), CriError> {
    let ns = ns.unwrap_or_default();
    if name.is_empty() {
        return Err(invalid(format!(
            "metadata.name must not be empty in {what}"
        )));
    }
    if ns.is_empty() {
        return Err(invalid(format!(
            "metadata.namespace must not be empty in {what}"
        )));
    }
    Ok((ns.to_owned(), name.to_owned()))
}

fn sandbox_mode(mode: i32, kind: &str) -> Result<NsMode, CriError> {
    match cri::NamespaceMode::try_from(mode) {
        Ok(cri::NamespaceMode::Pod) => Ok(NsMode::New),
        Ok(cri::NamespaceMode::Node) => Ok(NsMode::Host),
        Ok(cri::NamespaceMode::Target) => Ok(NsMode::Target),
        // pid CONTAINER: the pod shares no PID namespace — the pause
        // process stays in the host's and every container creates its
        // own (container_mode maps POD to a new namespace in that case).
        Ok(cri::NamespaceMode::Container) if kind == "pid" => Ok(NsMode::Host),
        Ok(cri::NamespaceMode::Container) => Err(invalid(format!(
            "NamespaceOption.{kind} CONTAINER is not valid for a sandbox"
        ))),
        Err(_) => Err(invalid(format!(
            "unknown NamespaceOption.{kind} mode {mode} for a sandbox"
        ))),
    }
}

fn container_mode(mode: i32, kind: &str) -> Result<NsMode, CriError> {
    match cri::NamespaceMode::try_from(mode) {
        Ok(cri::NamespaceMode::Pod) => Ok(NsMode::Sandbox),
        Ok(cri::NamespaceMode::Node) => Ok(NsMode::Host),
        Ok(cri::NamespaceMode::Container) => Ok(NsMode::New),
        Ok(cri::NamespaceMode::Target) => Ok(NsMode::Target),
        Err(_) => Err(invalid(format!(
            "unknown NamespaceOption.{kind} mode {mode} for a container"
        ))),
    }
}

fn mappings(list: &[cri::IdMapping], what: &str) -> Result<Vec<IdMapping>, CriError> {
    let mut out = Vec::with_capacity(list.len());
    for m in list {
        if m.length == 0 {
            return Err(invalid(format!(
                "{what} mapping length must be greater than 0"
            )));
        }
        if m.container_id.checked_add(m.length).is_none() {
            return Err(invalid(format!(
                "{what} mapping overflows the container id range"
            )));
        }
        out.push(IdMapping {
            container_id: m.container_id,
            host_id: m.host_id,
            count: m.length,
        });
    }
    Ok(out)
}

/// The image reference a request names: `image` when set, else what the
/// user wrote.
#[must_use]
pub fn image_reference(spec: Option<&cri::ImageSpec>) -> String {
    spec.map_or_else(String::new, |i| {
        if i.image.is_empty() {
            i.user_specified_image.clone()
        } else {
            i.image.clone()
        }
    })
}

/// The platform annotation a pull request carries, if any.
#[must_use]
pub fn requested_platform(spec: Option<&cri::ImageSpec>) -> Option<String> {
    let spec = spec?;
    ["io.kubernetes.image.platform", "imagekit.k8s.io/platform"]
        .iter()
        .find_map(|key| spec.annotations.get(*key))
        .cloned()
}

fn ports(config: &cri::PodSandboxConfig) -> Result<Vec<Port>, CriError> {
    let mut ports = Vec::with_capacity(config.port_mappings.len());
    for m in &config.port_mappings {
        if m.container_port < 1 || m.container_port > 65535 {
            return Err(invalid(format!(
                "port mapping container_port {} is out of range",
                m.container_port
            )));
        }
        if m.host_port < 0 || m.host_port > 65535 {
            return Err(invalid(format!(
                "port mapping host_port {} is out of range",
                m.host_port
            )));
        }
        ports.push(Port {
            container_port: m.container_port,
            protocol: match cri::Protocol::try_from(m.protocol).unwrap_or_default() {
                cri::Protocol::Udp => "udp".to_owned(),
                cri::Protocol::Sctp => "sctp".to_owned(),
                cri::Protocol::Tcp => "tcp".to_owned(),
            },
            host_port: m.host_port,
            host_ip: m.host_ip.clone(),
        });
    }
    Ok(ports)
}

/// Resolve a `PodSandboxConfig` into a sandbox. `id` is the CRI sandbox
/// id, `pause_id` the OCI id of the process that will hold its
/// namespaces, and `ip` the pod address already allocated for it.
///
/// # Errors
///
/// `InvalidArgument` for missing metadata, an unsupported namespace
/// mode, an invalid user-namespace mapping, or a port mapping out of
/// range.
pub fn sandbox(
    id: &str,
    pause_id: &str,
    config: &cri::PodSandboxConfig,
    runtime_handler: &str,
    ip: Option<std::net::Ipv4Addr>,
) -> Result<(Sandbox, SandboxModes), CriError> {
    let meta = config
        .metadata
        .as_ref()
        .ok_or_else(|| invalid("missing PodSandboxMetadata"))?;
    let (namespace, name) =
        require_metadata(Some(&meta.namespace), &meta.name, "PodSandboxMetadata")?;
    let linux = config.linux.as_ref();
    let sc = linux.and_then(|l| l.security_context.as_ref());
    let ns = sc.and_then(|s| s.namespace_options.as_ref());
    let mut modes = SandboxModes {
        network: NsMode::New,
        ipc: NsMode::New,
        pid: NsMode::New,
        user: NsMode::Host,
    };
    let mut uid_mappings = Vec::new();
    let mut gid_mappings = Vec::new();
    if let Some(ns) = ns {
        modes.network = sandbox_mode(ns.network, "network")?;
        modes.ipc = sandbox_mode(ns.ipc, "ipc")?;
        modes.pid = sandbox_mode(ns.pid, "pid")?;
        if let Some(userns) = &ns.userns_options {
            // A pod user namespace is either a new one with the
            // kubelet's single mapping or the host's own; CONTAINER and
            // TARGET have no pod meaning.
            modes.user = match cri::NamespaceMode::try_from(userns.mode) {
                Ok(cri::NamespaceMode::Pod) => NsMode::New,
                Ok(cri::NamespaceMode::Node) => NsMode::Host,
                _ => {
                    return Err(invalid(format!(
                        "NamespaceOption.userns {:?} is not valid for a sandbox",
                        userns.mode
                    )));
                }
            };
            if modes.user == NsMode::New {
                // The kubelet sends exactly one UID and one GID mapping
                // and container id 0 must be inside it — a userns where
                // root of the container is unmapped cannot run anything.
                if userns.uids.len() != 1 || userns.gids.len() != 1 {
                    return Err(invalid(
                        "a POD user namespace requires exactly one UID and one GID mapping",
                    ));
                }
                for m in userns.uids.iter().chain(userns.gids.iter()) {
                    if m.container_id != 0 {
                        return Err(invalid("a POD user namespace must map container id 0"));
                    }
                }
                uid_mappings = mappings(&userns.uids, "UID")?;
                gid_mappings = mappings(&userns.gids, "GID")?;
            }
        }
    }
    let dns = config.dns_config.as_ref();
    Ok((
        Sandbox {
            id: id.to_owned(),
            namespace,
            name,
            uid: meta.uid.clone(),
            attempt: meta.attempt,
            hostname: if config.hostname.is_empty() {
                meta.name.clone()
            } else {
                config.hostname.clone()
            },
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
            dns_servers: dns.map_or_else(Vec::new, |d| d.servers.clone()),
            dns_searches: dns.map_or_else(Vec::new, |d| d.searches.clone()),
            dns_options: dns.map_or_else(Vec::new, |d| d.options.clone()),
            cgroup_parent: linux.map_or_else(String::new, |l| l.cgroup_parent.clone()),
            port_mappings: ports(config)?,
            runtime_handler: runtime_handler.to_owned(),
            ip,
            namespaces: Vec::new(),
            uid_mappings,
            gid_mappings,
            selinux_options: sc.and_then(|s| s.selinux_options.as_ref()).map(selinux),
            seccomp: None,
            sysctls: linux.map_or_else(BTreeMap::new, |l| {
                l.sysctls
                    .iter()
                    .map(|(k, v)| (k.clone(), v.clone()))
                    .collect()
            }),
            pause_id: pause_id.to_owned(),
        },
        modes,
    ))
}

fn selinux(o: &cri::SeLinuxOption) -> SelinuxOptions {
    SelinuxOptions {
        user: o.user.clone(),
        role: o.role.clone(),
        r#type: o.r#type.clone(),
        level: o.level.clone(),
    }
}

/// Sysctls that are namespaced, and so may be set on one container
/// rather than the whole host.
const NAMESPACED_SYSCTLS: &[&str] = &[
    "kernel.msgmax",
    "kernel.msgmnb",
    "kernel.msgmni",
    "kernel.sem",
    "kernel.shmall",
    "kernel.shmmax",
    "kernel.shmmni",
    "kernel.shm_rmid_forced",
];

fn seccomp(p: &cri::SecurityProfile) -> Result<SeccompPolicy, CriError> {
    match cri::security_profile::ProfileType::try_from(p.profile_type).unwrap_or_default() {
        cri::security_profile::ProfileType::RuntimeDefault => Ok(SeccompPolicy::RuntimeDefault),
        cri::security_profile::ProfileType::Unconfined => Ok(SeccompPolicy::Unconfined),
        cri::security_profile::ProfileType::Localhost => {
            if !std::path::Path::new(&p.localhost_ref).is_absolute() {
                return Err(invalid("seccomp LocalhostRef must be an absolute path"));
            }
            Ok(SeccompPolicy::Localhost {
                profile: p.localhost_ref.clone(),
            })
        }
        cri::security_profile::ProfileType::Oci => {
            Err(invalid("OCI-pulled seccomp profiles are not supported"))
        }
    }
}

#[allow(clippy::unnecessary_wraps)]
fn apparmor(p: &cri::SecurityProfile) -> Result<ApparmorPolicy, CriError> {
    match cri::security_profile::ProfileType::try_from(p.profile_type).unwrap_or_default() {
        cri::security_profile::ProfileType::RuntimeDefault => Ok(ApparmorPolicy::Default),
        cri::security_profile::ProfileType::Unconfined => Ok(ApparmorPolicy::Unconfined),
        cri::security_profile::ProfileType::Localhost => Ok(ApparmorPolicy::Localhost {
            profile: p.localhost_ref.clone(),
        }),
        // OCI-pulled profiles are seccomp-only (KEP-6061); AppArmor must
        // reject them with InvalidArgument.
        cri::security_profile::ProfileType::Oci => {
            Err(invalid("OCI-pulled AppArmor profiles are not supported"))
        }
    }
}

/// The user a container runs as: the request's numeric ids win; a
/// request or image naming a user by name leaves it to the caller to
/// resolve against the image's `passwd` and `group`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ImageUser {
    pub uid: Option<i64>,
    pub gid: Option<i64>,
    /// `user` and optional `group` to look up by name.
    pub names: Option<(String, Option<String>)>,
}

/// Combine the security context's user fields with the image's `User`.
pub fn resolve_user(
    run_as_user: Option<i64>,
    run_as_group: Option<i64>,
    run_as_username: &str,
    image_user: &str,
) -> Result<ImageUser, CriError> {
    let mut out = ImageUser::default();
    for part in image_user.split(':') {
        if part.is_empty() {
            continue;
        }
        match part.parse::<i64>() {
            Ok(n) if out.uid.is_none() => out.uid = Some(n),
            Ok(n) => out.gid = Some(n),
            Err(_) if out.names.is_none() => {
                out.names = Some((
                    part.to_owned(),
                    image_user.split_once(':').map(|(_, g)| g.to_owned()),
                ));
            }
            Err(_) => {}
        }
    }
    if !run_as_username.is_empty() {
        out.uid = None;
        out.names = Some((run_as_username.to_owned(), out.names.and_then(|(_, g)| g)));
    }
    if let Some(uid) = run_as_user {
        out.uid = Some(uid);
        out.names = None;
    }
    if let Some(gid) = run_as_group {
        if out.uid.is_none() && out.names.is_none() {
            return Err(invalid(
                "runAsGroup requires runAsUser or runAsUsername to be set",
            ));
        }
        out.gid = Some(gid);
    }
    for v in [out.uid, out.gid].into_iter().flatten() {
        if !(0..=i64::from(u32::MAX)).contains(&v) {
            return Err(invalid(format!("user or group id {v} is out of range")));
        }
    }
    Ok(out)
}

/// Find a user by name in `/etc/passwd` text: its uid and primary gid.
#[must_use]
pub fn lookup_uid(passwd: &str, name: &str) -> Option<(i64, i64)> {
    passwd.lines().find_map(|line| {
        let f: Vec<&str> = line.split(':').collect();
        if f.first() != Some(&name) {
            return None;
        }
        Some((f.get(2)?.parse().ok()?, f.get(3)?.parse().ok()?))
    })
}

/// Find a group by name in `/etc/group` text.
#[must_use]
pub fn lookup_gid(group: &str, name: &str) -> Option<i64> {
    group.lines().find_map(|line| {
        let f: Vec<&str> = line.split(':').collect();
        if f.first() != Some(&name) {
            return None;
        }
        f.get(2)?.parse().ok()
    })
}

/// A signal number from the name the kubelet puts in `STOP_SIGNAL`
/// (`SIGTERM`, `SIGUSR1`) or from a decimal number.
#[must_use]
pub fn signal_number(name: &str) -> Option<i32> {
    let name = name.trim().trim_start_matches("SIG").to_ascii_uppercase();
    Some(match name.as_str() {
        "HUP" => 1,
        "INT" => 2,
        "QUIT" => 3,
        "ILL" => 4,
        "TRAP" => 5,
        "ABRT" => 6,
        "BUS" => 7,
        "FPE" => 8,
        "KILL" => 9,
        "USR1" => 10,
        "SEGV" => 11,
        "USR2" => 12,
        "PIPE" => 13,
        "ALRM" => 14,
        "TERM" => 15,
        "STKFLT" => 16,
        "CHLD" => 17,
        "CONT" => 18,
        "STOP" => 19,
        "TSTP" => 20,
        "TTIN" => 21,
        "TTOU" => 22,
        "URG" => 23,
        "XCPU" => 24,
        "XFSZ" => 25,
        "VTALRM" => 26,
        "PROF" => 27,
        "WINCH" => 28,
        "IO" => 29,
        "PWR" => 30,
        "SYS" => 31,
        decimal => decimal.parse().ok().filter(|n| (1..=64).contains(n))?,
    })
}

/// Resolve a `ContainerConfig` into a container. `image` is the image
/// the request resolved to.
///
/// # Errors
///
/// `InvalidArgument` for a missing name or image, a security-context
/// field that breaks a CRI rule, a path that is not absolute, or a
/// device or CDI request this runtime does not serve.
#[allow(clippy::too_many_lines)]
pub fn container(
    id: &str,
    sandbox: &Sandbox,
    config: &cri::ContainerConfig,
    image: &ImageRecord,
) -> Result<(Container, ContainerModes), CriError> {
    let name = config
        .metadata
        .as_ref()
        .map_or_else(String::new, |m| m.name.clone());
    if name.is_empty() {
        return Err(invalid("ContainerConfig.metadata.name must not be empty"));
    }
    let linux = config.linux.as_ref();
    let sc = linux.and_then(|l| l.security_context.as_ref());
    let res = linux.and_then(|l| l.resources.as_ref());

    // The kubelet's argv: command replaces the image entrypoint, args
    // replace the image CMD. The image defaults are only inherited for
    // the parts the request leaves unset entirely — an explicit command
    // with no args must not pick up the image CMD (critest runs `top`
    // with empty args; appending busybox's `sh` CMD makes top print its
    // usage and exit, so every exec/attach against it sees Exited).
    let image_config = &image.config;
    let (entry, mut cmd) = resolve_argv(
        &config.command,
        &config.args,
        &image_config.entrypoint,
        &image_config.cmd,
    );
    let mut argv = entry;
    argv.append(&mut cmd);
    let mut env: BTreeMap<String, String> = BTreeMap::new();
    for kv in &image_config.env {
        if let Some((k, v)) = kv.split_once('=') {
            env.insert(k.to_owned(), v.to_owned());
        }
    }
    for kv in &config.envs {
        env.insert(
            kv.key.clone(),
            String::from_utf8_lossy(&kv.value).into_owned(),
        );
    }
    let stop_signal = env
        .get("STOP_SIGNAL")
        .and_then(|s| signal_number(s))
        .unwrap_or(crate::spec::default_stop_signal());

    let mut modes = ContainerModes {
        network: NsMode::Sandbox,
        ipc: NsMode::Sandbox,
        pid: NsMode::New,
        user: NsMode::Sandbox,
    };
    if let Some(ns) = sc.and_then(|s| s.namespace_options.as_ref()) {
        modes.network = container_mode(ns.network, "network")?;
        modes.ipc = container_mode(ns.ipc, "ipc")?;
        modes.pid = container_mode(ns.pid, "pid")?;
        if let Some(userns) = &ns.userns_options {
            // A container joins the pod's user namespace (POD) or the
            // host's (NODE); it never owns one, and TARGET has no
            // container meaning.
            modes.user = match cri::NamespaceMode::try_from(userns.mode) {
                Ok(cri::NamespaceMode::Pod) => NsMode::Sandbox,
                Ok(cri::NamespaceMode::Node) => NsMode::Host,
                _ => {
                    return Err(invalid(format!(
                        "NamespaceOption.userns {:?} is not valid for a container; use NODE or POD",
                        userns.mode
                    )));
                }
            };
        }
    }

    let caps = sc.and_then(|s| s.capabilities.as_ref());
    let seccomp = match sc.and_then(|s| s.seccomp.as_ref()) {
        Some(p) => Some(seccomp(p)?),
        None => None,
    };
    // The deprecated free-form fields are honored only when the typed
    // profile is absent.
    #[allow(deprecated)]
    let seccomp = match (seccomp, sc.map(|s| s.seccomp_profile_path.as_str())) {
        (None, Some(path)) if !path.is_empty() => Some(SeccompPolicy::Localhost {
            profile: path.to_owned(),
        }),
        (p, _) => p,
    };
    let apparmor = match sc.and_then(|s| s.apparmor.as_ref()) {
        Some(p) => Some(apparmor(p)?),
        // The deprecated free-form field is honored only when the typed
        // profile is absent.
        None => sc
            .filter(|s| {
                #[allow(deprecated)]
                !s.apparmor_profile.is_empty()
            })
            .map(|s| ApparmorPolicy::Localhost {
                #[allow(deprecated)]
                profile: s.apparmor_profile.clone(),
            }),
    };

    let mut mounts = Vec::with_capacity(config.mounts.len());
    for m in &config.mounts {
        if m.container_path.is_empty() {
            return Err(invalid("mount container_path must not be empty"));
        }
        // An image volume names an image instead of a host path and is
        // per-feature read-only: a writable request is a configuration
        // error, not a best effort.
        let image = m
            .image
            .as_ref()
            .map(|i| -> Result<crate::spec::ImageVolume, CriError> {
                if !m.readonly {
                    return Err(invalid("image volume mounts must be read-only"));
                }
                Ok(crate::spec::ImageVolume {
                    reference: i.image.clone(),
                    user_specified: if i.user_specified_image.is_empty() {
                        i.image.clone()
                    } else {
                        i.user_specified_image.clone()
                    },
                    resolved_id: String::new(),
                    sub_path: m.image_sub_path.clone(),
                })
            });
        let image = match image {
            Some(Err(e)) => return Err(e),
            Some(Ok(image)) => Some(image),
            None => None,
        };
        // A recursive read-only bind is read-only over the whole
        // subtree: requesting it writable, or over a mount tree that
        // propagates, contradicts the feature.
        if m.recursive_read_only && !m.readonly {
            return Err(invalid("recursive_read_only mount must set readonly"));
        }
        if m.recursive_read_only
            && m.propagation != i32::from(cri::MountPropagation::PropagationPrivate)
        {
            return Err(invalid(
                "recursive_read_only mount must use PROPAGATION_PRIVATE",
            ));
        }
        mounts.push(Mount {
            host_path: m.host_path.clone(),
            container_path: m.container_path.clone(),
            readonly: m.readonly,
            propagation: match cri::MountPropagation::try_from(m.propagation).unwrap_or_default() {
                cri::MountPropagation::PropagationPrivate => Propagation::Private,
                cri::MountPropagation::PropagationHostToContainer => Propagation::HostToContainer,
                cri::MountPropagation::PropagationBidirectional => Propagation::Bidirectional,
            },
            recursive_read_only: m.recursive_read_only,
            image,
        });
    }
    // Device requests are served by bind-mounting the host device node.
    for d in &config.devices {
        if !d.host_path.starts_with("/dev/") {
            return Err(invalid(format!(
                "device host_path {} must be under /dev",
                d.host_path
            )));
        }
        mounts.push(Mount {
            container_path: if d.container_path.is_empty() {
                d.host_path.clone()
            } else {
                d.container_path.clone()
            },
            host_path: d.host_path.clone(),
            readonly: !d.permissions.contains('r') || !d.permissions.contains('w'),
            propagation: Propagation::Private,
            recursive_read_only: false,
            image: None,
        });
    }
    if !config.cdi_devices.is_empty() {
        return Err(CriError::unimplemented(
            "CDI devices are not supported by this runtime",
        ));
    }

    let image_digest_ref = image
        .repo_digests
        .first()
        .cloned()
        .unwrap_or_else(|| image.id.clone());

    let container = Container {
        id: id.to_owned(),
        sandbox_id: sandbox.id.clone(),
        name,
        attempt: config.metadata.as_ref().map_or(0, |m| m.attempt),
        image_ref: config.image.as_ref().map_or_else(String::new, |i| {
            if i.user_specified_image.is_empty() {
                i.image.clone()
            } else {
                i.user_specified_image.clone()
            }
        }),
        image_digest_ref,
        image_id: image.id.clone(),
        argv,
        env: env.clone(),
        working_dir: if config.working_dir.is_empty() {
            image_config.working_dir.clone()
        } else {
            config.working_dir.clone()
        },
        run_as_user: None,
        run_as_group: None,
        ports: Vec::new(),
        mounts,
        supplemental_groups: sc.map_or_else(Vec::new, |s| s.supplemental_groups.clone()),
        read_only_rootfs: sc.is_some_and(|s| s.readonly_rootfs),
        privileged: sc.is_some_and(|s| s.privileged),
        cap_add: caps.map_or_else(Vec::new, |c| c.add_capabilities.clone()),
        cap_drop: caps.map_or_else(Vec::new, |c| c.drop_capabilities.clone()),
        cap_add_ambient: caps.map_or_else(Vec::new, |c| c.add_ambient_capabilities.clone()),
        masked_paths: sc.map_or_else(Vec::new, |s| s.masked_paths.clone()),
        readonly_paths: sc.map_or_else(Vec::new, |s| s.readonly_paths.clone()),
        no_new_privileges: sc.map(|s| s.no_new_privs),
        seccomp,
        apparmor,
        selinux_options: sc.and_then(|s| s.selinux_options.as_ref()).map(selinux),
        supplemental_groups_policy_strict: sc.is_some_and(|s| {
            s.supplemental_groups_policy == i32::from(cri::SupplementalGroupsPolicy::Strict)
        }),
        memory_limit_bytes: res.map_or(0, |r| r.memory_limit_in_bytes),
        memory_swap_limit_bytes: res.map_or(0, |r| r.memory_swap_limit_in_bytes),
        cpu_quota: res.map_or(0, |r| r.cpu_quota),
        cpu_period: res.map_or(0, |r| r.cpu_period),
        cpu_shares: res.map_or(0, |r| r.cpu_shares),
        oom_score_adj: res.map_or(0, |r| r.oom_score_adj),
        pids_limit: 0,
        cpuset_cpus: res.map_or_else(String::new, |r| r.cpuset_cpus.clone()),
        cpuset_mems: res.map_or_else(String::new, |r| r.cpuset_mems.clone()),
        hugepage_limits: res.map_or_default(|r| {
            r.hugepage_limits
                .iter()
                .map(|h| (h.page_size.clone(), h.limit))
                .collect()
        }),
        unified: res.map_or_default(|r| {
            r.unified
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect()
        }),
        rlimits: Vec::new(),
        devices: Vec::new(),
        stop_signal,
        tty: config.tty,
        stdin: config.stdin,
        stdin_once: config.stdin_once,
        cgroup_path: String::new(),
        namespaces: Vec::new(),
        uid_mappings: sandbox.uid_mappings.clone(),
        gid_mappings: sandbox.gid_mappings.clone(),
        oci_mounts: Vec::new(),
        sysctls: sandbox
            .sysctls
            .iter()
            .filter(|(k, _)| NAMESPACED_SYSCTLS.contains(&k.as_str()))
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect(),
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
    };
    Ok((container, modes))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_owned()).collect()
    }

    /// Requirement: command+args replace the image's entrypoint+CMD as
    /// a pair — no cross-inheritance. An explicit command with empty
    /// args runs alone (`top` stays `top`), and only a fully empty
    /// request falls back to the image defaults.
    #[test]
    fn argv_overrides_are_wholesale() {
        let entrypoint = v(&["/entry"]);
        let cmd = v(&["sh"]);
        assert_eq!(
            resolve_argv(&v(&["top"]), &[], &entrypoint, &cmd),
            (v(&["top"]), Vec::<String>::new()),
            "command without args must not inherit the image CMD"
        );
        assert_eq!(
            resolve_argv(&[], &v(&["-x"]), &entrypoint, &cmd),
            (v(&["/entry"]), v(&["-x"]))
        );
        assert_eq!(
            resolve_argv(&v(&["run"]), &v(&["-d"]), &entrypoint, &cmd),
            (v(&["run"]), v(&["-d"]))
        );
        assert_eq!(
            resolve_argv(&[], &[], &entrypoint, &cmd),
            (entrypoint, cmd),
            "both empty takes the image defaults"
        );
    }
}
