//! The OCI bundle renderer.
//!
//! `config.json` is the payload security boundary: UID/GID, capabilities,
//! `noNewPrivileges`, seccomp, AppArmor, masked and read-only paths,
//! SELinux labels, user-namespace mappings, devices and cgroup limits all
//! live here, where crun applies them directly to the container process.
//!
//! Rendering is a pure function of a resolved [`Container`] and [`Sandbox`]
//! and the directory the bundle will live in: it returns the bytes of
//! every file, and writing them is the IO layer's job.

use std::path::Path;

use serde_json::{Map, Value, json};
use std::fmt::Write as _;

use crate::identity;
use crate::spec::{
    ApparmorPolicy, Container, IdMapping, Namespace, Propagation, Sandbox, SeccompPolicy,
    default_stop_signal,
};

/// The OCI runtime spec version written into every `config.json`.
///
/// 1.0.2 is understood by every crun a distribution ships. A newer
/// version string makes an older crun refuse the bundle before it reads
/// any other field.
const OCI_VERSION: &str = "1.0.2";

/// Paths hidden from every unprivileged container.
const DEFAULT_MASKED_PATHS: &[&str] = &[
    "/proc/acpi",
    "/proc/asound",
    "/proc/kcore",
    "/proc/keys",
    "/proc/latency_stats",
    "/proc/timer_list",
    "/proc/timer_stats",
    "/proc/sched_debug",
    "/proc/scsi",
    "/sys/firmware",
    "/sys/devices/virtual/powercap",
];

/// Paths made read-only in every unprivileged container.
const DEFAULT_READONLY_PATHS: &[&str] = &[
    "/proc/bus",
    "/proc/fs",
    "/proc/irq",
    "/proc/sys",
    "/proc/sysrq-trigger",
];

/// Device nodes present in every unprivileged container, as
/// (path, major, minor).
const DEFAULT_DEVICES: &[(&str, i64, i64)] = &[
    ("/dev/null", 1, 3),
    ("/dev/zero", 1, 5),
    ("/dev/full", 1, 7),
    ("/dev/random", 1, 8),
    ("/dev/urandom", 1, 9),
    ("/dev/tty", 5, 0),
    ("/dev/console", 5, 1),
];

/// One generated file that accompanies `config.json` in a bundle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BundleFile {
    /// Path relative to the bundle directory.
    pub name: String,
    pub contents: Vec<u8>,
    /// Permission bits.
    pub mode: u32,
}

/// A complete OCI bundle, ready to be written to a directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Bundle {
    pub config_json: String,
    pub files: Vec<BundleFile>,
}

/// A bind mount. Must be absolute and free of `.`/`..` components: a
/// hostile path must never escape its root.
fn safe_absolute(path: &str) -> Result<&str, String> {
    let p = Path::new(path);
    if !p.is_absolute()
        || p.components().any(|c| {
            matches!(
                c,
                std::path::Component::ParentDir | std::path::Component::CurDir
            )
        })
    {
        return Err(format!("path must be absolute and normalized: {path:?}"));
    }
    Ok(path)
}

fn bind_mount(
    host: &str,
    target: &str,
    readonly: bool,
    propagation: Propagation,
) -> Result<Value, String> {
    recursive_bind_mount(host, target, readonly, propagation, false)
}

/// A recursive read-only bind (`rro`) requires the kernel to apply the
/// read-only attribute to the mounted subtree itself (5.12+); it is
/// only ever valid combined with a plain read-only bind.
#[allow(clippy::too_many_arguments)]
fn recursive_bind_mount(
    host: &str,
    target: &str,
    readonly: bool,
    propagation: Propagation,
    recursive_read_only: bool,
) -> Result<Value, String> {
    let mut options = vec![
        "rbind".to_owned(),
        match propagation {
            Propagation::Private => "rprivate".to_owned(),
            Propagation::HostToContainer => "rslave".to_owned(),
            Propagation::Bidirectional => "rshared".to_owned(),
        },
    ];
    if recursive_read_only {
        // `rro` subsumes `ro` for the top directory and recurses into
        // the mounts beneath it.
        options.push("rro".to_owned());
    } else {
        options.push(if readonly {
            "ro".to_owned()
        } else {
            "rw".to_owned()
        });
    }
    Ok(json!({
        "destination": safe_absolute(target)?,
        "type": "bind",
        "source": safe_absolute(host)?,
        "options": options,
    }))
}

fn generated_mounts(bundle: &Path) -> Result<Vec<Value>, String> {
    let file = |name: &str| bundle.join(name).to_string_lossy().into_owned();
    Ok(vec![
        bind_mount(
            &file("hostname"),
            "/etc/hostname",
            true,
            Propagation::Private,
        )?,
        bind_mount(&file("hosts"), "/etc/hosts", true, Propagation::Private)?,
        bind_mount(
            &file("resolv.conf"),
            "/etc/resolv.conf",
            true,
            Propagation::Private,
        )?,
    ])
}

/// The filesystems every container has, independent of its image.
fn base_mounts(read_only_rootfs: bool) -> Vec<Value> {
    vec![
        json!({
            "destination": "/dev",
            "type": "tmpfs",
            "source": "tmpfs",
            "options": ["nosuid", "strictatime", "mode=755", "size=65536k"],
        }),
        json!({
            "destination": "/dev/shm",
            "type": "tmpfs",
            "source": "shm",
            "options": ["nosuid", "noexec", "nodev", "mode=1777", "size=65536k"],
        }),
        json!({
            "destination": "/dev/mqueue",
            "type": "mqueue",
            "source": "mqueue",
            "options": ["nosuid", "noexec", "nodev"],
        }),
        json!({
            "destination": "/dev/pts",
            "type": "devpts",
            "source": "devpts",
            "options": ["nosuid", "noexec", "newinstance", "ptmxmode=0666", "mode=0620", "gid=5"],
        }),
        json!({
            "destination": "/proc",
            "type": "proc",
            "source": "proc",
            "options": ["nosuid", "noexec", "nodev"],
        }),
        // A fresh sysfs mount cannot be remounted read-only once the
        // rootfs was remounted read-only (the kernel answers EINVAL and
        // the container fails to start), so a read-only-rootfs container
        // relies on the root mount alone.
        json!({
            "destination": "/sys",
            "type": "sysfs",
            "source": "sysfs",
            "options": if read_only_rootfs {
                vec!["nosuid", "noexec", "nodev"]
            } else {
                vec!["nosuid", "noexec", "nodev", "ro"]
            },
        }),
    ]
}

/// Syscalls denied by the default profile: the host-affecting groups
/// (mount, module, swap, clock, CPU emulation, debug, raw I/O, reboot,
/// obsolete) and hostname changes. crun applies the filter after the
/// payload has exec'd.
const DEFAULT_DENIED_SYSCALLS: &[&str] = &[
    // @mount
    "mount",
    "umount",
    "umount2",
    "pivot_root",
    // @module
    "init_module",
    "finit_module",
    "delete_module",
    // @swap
    "swapon",
    "swapoff",
    // @clock
    "clock_settime",
    "clock_adjtime",
    "settimeofday",
    "adjtimex",
    // @cpu-emulation
    "modify_ldt",
    "vm86",
    "vm86old",
    // @debug
    "ptrace",
    "process_vm_readv",
    "process_vm_writev",
    "perf_event_open",
    "bpf",
    "lookup_dcookie",
    // @raw-io
    "ioperm",
    "iopl",
    "_sysctl",
    "pciconfig_read",
    "pciconfig_write",
    "pciconfig_iobase",
    // @reboot
    "reboot",
    "kexec_load",
    "kexec_file_load",
    // @obsolete
    "break",
    "oldfstat",
    "oldlstat",
    "oldolduname",
    "oldstat",
    "olduname",
    // hostname changes escape the container's UTS namespace policy
    "sethostname",
    "setdomainname",
];

/// A default-allow OCI seccomp profile denying the host-affecting
/// syscall groups. `SCMP_ACT_ERRNO` without `errnoRet` is EPERM.
fn default_seccomp_profile() -> Value {
    json!({
        "defaultAction": "SCMP_ACT_ALLOW",
        "syscalls": [{
            "names": DEFAULT_DENIED_SYSCALLS,
            "action": "SCMP_ACT_ERRNO",
        }],
    })
}

/// The pause process's filter: the default deny-list minus the
/// hostname syscalls. It OWNS the pod's UTS namespace, and crun sets
/// the spec hostname inside it — sethostname fails under the default
/// filter even with CAP_SYS_ADMIN.
fn pause_seccomp_profile() -> Value {
    let names: Vec<&str> = DEFAULT_DENIED_SYSCALLS
        .iter()
        .copied()
        .filter(|s| *s != "sethostname" && *s != "setdomainname")
        .collect();
    json!({
        "defaultAction": "SCMP_ACT_ALLOW",
        "syscalls": [{
            "names": names,
            "action": "SCMP_ACT_ERRNO",
        }],
    })
}

/// Resolve the payload seccomp profile. Unconfined — an explicit
/// Unconfined policy or a request that names no profile at all — omits
/// the field, so `/proc` reports `Seccomp: 0`; Localhost embeds the
/// profile JSON verbatim (the runtime reads the referenced file before
/// rendering); RuntimeDefault installs the default. A privileged
/// container is never filtered.
///
/// The sandbox profile is deliberately NOT consulted: at the CRI level
/// the pod security context filters only the pause process; a container
/// with no profile of its own is unconfined (cri-tools expects
/// `Seccomp: 0` when both pod and container name no profile).
fn seccomp_profile(container: &Container) -> Result<Option<Value>, String> {
    if container.privileged {
        return Ok(None);
    }
    match container.seccomp.as_ref() {
        None | Some(SeccompPolicy::Unconfined) => Ok(None),
        Some(SeccompPolicy::Localhost { profile }) => {
            Ok(Some(serde_json::from_str(profile).map_err(|e| {
                format!("seccomp profile is not valid JSON: {e}")
            })?))
        }
        Some(SeccompPolicy::RuntimeDefault) => Ok(Some(default_seccomp_profile())),
    }
}

fn selinux_label(container: &Container, sandbox: &Sandbox) -> Option<String> {
    let opts = container
        .selinux_options
        .as_ref()
        .or(sandbox.selinux_options.as_ref())?;
    let label = [
        ("user", opts.user.as_str()),
        ("role", opts.role.as_str()),
        ("type", opts.r#type.as_str()),
        ("level", opts.level.as_str()),
    ]
    .into_iter()
    .filter(|(_, value)| !value.is_empty())
    .map(|(key, value)| format!("{key}:{value}"))
    .collect::<Vec<_>>()
    .join(":");
    (!label.is_empty()).then_some(label)
}

fn id_mappings(mappings: &[IdMapping]) -> Vec<Value> {
    mappings
        .iter()
        .map(|m| json!({"containerID": m.container_id, "hostID": m.host_id, "size": m.count}))
        .collect()
}

/// OCI `linux.resources`: every CRI limit, each omitted when unset.
#[must_use]
pub fn resources(container: &Container) -> Value {
    let mut out = Map::new();
    if container.memory_limit_bytes > 0 {
        out.insert(
            "memory".to_owned(),
            json!({"limit": container.memory_limit_bytes}),
        );
    }
    if container.pids_limit > 0 {
        out.insert("pids".to_owned(), json!({"limit": container.pids_limit}));
    }
    let mut cpu = Map::new();
    if container.cpu_period > 0 {
        cpu.insert("period".to_owned(), json!(container.cpu_period));
    }
    if container.cpu_quota > 0 {
        cpu.insert("quota".to_owned(), json!(container.cpu_quota));
    }
    if container.cpu_shares > 0 {
        cpu.insert("shares".to_owned(), json!(container.cpu_shares));
    }
    if !cpu.is_empty() {
        out.insert("cpu".to_owned(), Value::Object(cpu));
    }
    let mut cpuset = Map::new();
    if !container.cpuset_cpus.is_empty() {
        cpuset.insert("cpus".to_owned(), json!(container.cpuset_cpus));
    }
    if !container.cpuset_mems.is_empty() {
        cpuset.insert("mems".to_owned(), json!(container.cpuset_mems));
    }
    if !cpuset.is_empty() {
        out.insert("cpuset".to_owned(), Value::Object(cpuset));
    }
    if !container.hugepage_limits.is_empty() {
        let limits: Vec<Value> = container
            .hugepage_limits
            .iter()
            .map(|(size, limit)| json!({"page_size": size, "limit": limit}))
            .collect();
        out.insert("hugepageLimits".to_owned(), json!(limits));
    }
    if !container.unified.is_empty() {
        out.insert("unified".to_owned(), json!(container.unified));
    }
    Value::Object(out)
}

fn namespaces(container: &Container) -> Vec<Value> {
    container
        .namespaces
        .iter()
        .map(|(kind, ns)| match ns {
            Namespace::New => json!({"type": kind}),
            Namespace::Host => Value::Null,
            Namespace::Join(path) => json!({"type": kind, "path": path}),
        })
        .filter(|v| !v.is_null())
        .collect()
}

/// Render the bundle of one application container.
///
/// # Errors
///
/// Any path that is not absolute and normalized, a capability or user id
/// that is out of range, or a Localhost seccomp profile that is not
/// valid JSON.
#[allow(clippy::too_many_lines)]
pub fn render_container(
    container: &Container,
    sandbox: &Sandbox,
    bundle: &Path,
) -> Result<Bundle, String> {
    if container.argv.is_empty() {
        return Err(
            "container has no command: the image declares no entrypoint or command".to_owned(),
        );
    }
    let mut process = Map::new();
    process.insert("args".to_owned(), json!(container.argv));
    // An empty PATH makes crun resolve argv by exact name and fail even
    // when the binary is in the image, so supply the standard default.
    let mut env = container.env.clone();
    env.entry("PATH".to_owned()).or_insert_with(|| {
        "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin".to_owned()
    });
    process.insert(
        "env".to_owned(),
        json!(
            env.iter()
                .map(|(k, v)| format!("{k}={v}"))
                .collect::<Vec<_>>()
        ),
    );
    // OCI requires cwd even when the image and the request leave it
    // unset (busybox images carry no working_dir).
    process.insert(
        "cwd".to_owned(),
        json!(if container.working_dir.is_empty() {
            "/"
        } else {
            container.working_dir.as_str()
        }),
    );
    let (uid, gid) = identity::uid_gid(container)?;
    process.insert(
        "user".to_owned(),
        json!({
            "uid": uid,
            "gid": gid,
            "additionalGids": identity::supplementary_groups(&container.supplemental_groups)?,
        }),
    );
    let caps = identity::capability_set(container)?;
    let ambient = identity::ambient_capabilities(container)?;
    process.insert(
        "capabilities".to_owned(),
        json!({
            "bounding": caps,
            "effective": caps,
            "permitted": caps,
            "inheritable": [],
            "ambient": ambient,
        }),
    );
    process.insert(
        "noNewPrivileges".to_owned(),
        // An explicit NoNewPrivs=false must be honored — the payload
        // may legitimately rely on setuid escalation — while an unset
        // one keeps the safe runtime default unless privileged.
        json!(match container.no_new_privileges {
            Some(false) => false,
            Some(true) => true,
            None => !container.privileged,
        }),
    );
    if container.tty {
        process.insert("terminal".to_owned(), json!(true));
    }
    if container.oom_score_adj != 0 {
        process.insert("oomScoreAdj".to_owned(), json!(container.oom_score_adj));
    }
    if let Some(label) = selinux_label(container, sandbox) {
        process.insert("selinuxLabel".to_owned(), json!(label));
    }
    let apparmor = match container.apparmor.as_ref() {
        Some(ApparmorPolicy::Unconfined) => Some("unconfined".to_owned()),
        Some(ApparmorPolicy::Localhost { profile }) => Some(profile.clone()),
        Some(ApparmorPolicy::Default) | None => None,
    };
    if let Some(profile) = apparmor {
        process.insert("apparmorProfile".to_owned(), json!(profile));
    }
    let rlimits: Vec<Value> = container
        .rlimits
        .iter()
        .map(|r| json!({"type": r.r#type, "soft": r.soft, "hard": r.hard}))
        .collect();
    if !rlimits.is_empty() {
        process.insert("rlimits".to_owned(), json!(rlimits));
    }

    let mut mounts = generated_mounts(bundle)?;
    mounts.extend(base_mounts(container.read_only_rootfs));
    for m in &container.mounts {
        mounts.push(recursive_bind_mount(
            &m.host_path,
            &m.container_path,
            m.readonly,
            m.propagation,
            m.recursive_read_only,
        )?);
    }
    for m in &container.oci_mounts {
        mounts.push(bind_mount(
            &m.host_path,
            &m.container_path,
            m.readonly,
            Propagation::Private,
        )?);
    }

    let mut linux = Map::new();
    let ns = namespaces(container);
    if !ns.is_empty() {
        linux.insert("namespaces".to_owned(), json!(ns));
    }
    // The OCI runtime defaults the container's whole mount tree to
    // rprivate, which silently drops the peer groups of every bind
    // copy — host mounts made after container start would never reach
    // the container even with `rshared` mount options (crun demotes
    // them). A mount that requests propagation therefore needs the
    // rootfs tree itself set to at least that propagation.
    let propagation = container
        .mounts
        .iter()
        .map(|m| m.propagation)
        .max_by_key(|p| match p {
            Propagation::Private => 0,
            Propagation::HostToContainer => 1,
            Propagation::Bidirectional => 2,
        });
    if let Some(propagation) = propagation {
        match propagation {
            Propagation::Private => {}
            Propagation::HostToContainer => {
                linux.insert("rootfsPropagation".to_owned(), json!("rslave"));
            }
            Propagation::Bidirectional => {
                linux.insert("rootfsPropagation".to_owned(), json!("rshared"));
            }
        }
    }
    if matches!(
        container
            .namespaces
            .iter()
            .find(|(kind, _)| kind == "user")
            .map(|(_, ns)| ns),
        Some(Namespace::New)
    ) {
        linux.insert(
            "uidMappings".to_owned(),
            json!(id_mappings(&container.uid_mappings)),
        );
        linux.insert(
            "gidMappings".to_owned(),
            json!(id_mappings(&container.gid_mappings)),
        );
    }
    if let Some(profile) = seccomp_profile(container)? {
        linux.insert("seccomp".to_owned(), profile);
    }
    if !container.privileged {
        let mut masked: Vec<String> = DEFAULT_MASKED_PATHS
            .iter()
            .map(|p| (*p).to_owned())
            .collect();
        masked.extend(container.masked_paths.iter().cloned());
        let mut readonly: Vec<String> = DEFAULT_READONLY_PATHS
            .iter()
            .map(|p| (*p).to_owned())
            .collect();
        readonly.extend(container.readonly_paths.iter().cloned());
        if container.read_only_rootfs {
            readonly.push("/".to_owned());
        }
        for list in [&mut masked, &mut readonly] {
            list.sort();
            list.dedup();
        }
        linux.insert("maskedPaths".to_owned(), json!(masked));
        linux.insert("readonlyPaths".to_owned(), json!(readonly));
        let devices: Vec<Value> = DEFAULT_DEVICES
            .iter()
            .map(|(path, major, minor)| json!({"path": path, "type": "c", "major": major, "minor": minor}))
            .collect();
        linux.insert("devices".to_owned(), json!(devices));
    }
    let res = resources(container);
    if res.as_object().is_some_and(|m| !m.is_empty()) {
        linux.insert("resources".to_owned(), res);
    }
    if !container.cgroup_path.is_empty() {
        linux.insert("cgroupsPath".to_owned(), json!(container.cgroup_path));
    }
    if !container.sysctls.is_empty() {
        linux.insert("sysctl".to_owned(), json!(container.sysctls));
    }

    let mut spec = Map::new();
    spec.insert("ociVersion".to_owned(), json!(OCI_VERSION));
    spec.insert("process".to_owned(), Value::Object(process));
    spec.insert(
        "root".to_owned(),
        json!({"path": "rootfs", "readonly": container.read_only_rootfs}),
    );
    spec.insert("hostname".to_owned(), json!(hostname(&sandbox.hostname)));
    if !container.annotations.is_empty() {
        spec.insert("annotations".to_owned(), json!(container.annotations));
    }
    spec.insert("mounts".to_owned(), json!(mounts));
    spec.insert("linux".to_owned(), Value::Object(linux));
    // Plugin-attached OCI hooks render under their stage names; the
    // spec carries none unless a plugin added them.
    if !container.hooks.is_empty() {
        let mut hooks: Map<String, Value> = Map::new();
        for (stage, hook) in &container.hooks {
            let mut hook_json = json!({"path": hook.path, "args": hook.args, "env": hook.env});
            if let Some(timeout) = hook.timeout
                && let Value::Object(fields) = &mut hook_json
            {
                fields.insert("timeout".to_owned(), json!(timeout));
            }
            let entry = hooks
                .entry(stage.clone())
                .or_insert_with(|| Value::Array(Vec::new()));
            if let Value::Array(list) = entry {
                list.push(hook_json);
            }
        }
        spec.insert("hooks".to_owned(), Value::Object(hooks));
    }
    let config_json = serde_json::to_string_pretty(&Value::Object(spec))
        .map_err(|e| format!("cannot serialize OCI spec: {e}"))?;
    Ok(Bundle {
        config_json,
        files: etc_files(sandbox)?,
    })
}

#[cfg(test)]
mod pause_sysctl_render_tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;
    use crate::spec::Sandbox;
    use std::collections::BTreeMap;

    /// The pause owns the pod's namespaces, so pod sysctls are written
    /// by its spec: a sysctl the request sets must appear in the
    /// rendered pause spec, or /proc/sys never shows it in the pod.
    #[test]
    fn pause_spec_carries_pod_sysctls() {
        let mut sysctls = BTreeMap::new();
        sysctls.insert("kernel.msgmnb".to_owned(), "100".to_owned());
        let sandbox = Sandbox {
            hostname: "t".to_owned(),
            sysctls,
            ..Sandbox::default()
        };
        let dir = std::env::temp_dir().join("kri-pause-sysctl");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let bundle = render_pause(&sandbox, &dir, Path::new("/bin/true")).unwrap();
        let spec: serde_json::Value = serde_json::from_str(&bundle.config_json).unwrap();
        assert_eq!(
            spec["linux"]["sysctl"]["kernel.msgmnb"], "100",
            "pod sysctls must be set by the pause spec"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// Kernel hostnames are limited to HOST_NAME_MAX (64) bytes, and
/// sethostname fails with EINVAL beyond that — truncate the pod name.
#[must_use]
fn hostname(name: &str) -> String {
    name.chars().take(63).collect()
}

/// The `/etc` files of a pod: its hostname, the hosts line for the pod
/// address, and the pod's DNS configuration.
pub fn etc_files(sandbox: &Sandbox) -> Result<Vec<BundleFile>, String> {
    let mut hosts =
        String::from("127.0.0.1\tlocalhost\n::1\tlocalhost ip6-localhost ip6-loopback\n");
    if let Some(ip) = sandbox.ip {
        use std::fmt::Write as _;
        let _ = writeln!(hosts, "{ip}\t{}", sandbox.hostname);
    }
    let mut resolv = String::new();
    for server in &sandbox.dns_servers {
        let _ = writeln!(resolv, "nameserver {server}");
    }
    if !sandbox.dns_searches.is_empty() {
        let _ = writeln!(resolv, "search {}", sandbox.dns_searches.join(" "));
    }
    if !sandbox.dns_options.is_empty() {
        let _ = writeln!(resolv, "options {}", sandbox.dns_options.join(" "));
    }
    Ok(vec![
        BundleFile {
            name: "hostname".to_owned(),
            contents: format!("{}\n", sandbox.hostname).into_bytes(),
            mode: 0o644,
        },
        BundleFile {
            name: "hosts".to_owned(),
            contents: hosts.into_bytes(),
            mode: 0o644,
        },
        BundleFile {
            name: "resolv.conf".to_owned(),
            contents: resolv.into_bytes(),
            mode: 0o644,
        },
    ])
}

/// Render the bundle of the sandbox's own process, whose only job is to
/// hold the pod's namespaces. The runtime's own binary is bound in at
/// `/pause` and run as `/pause pause` — the `pause` subcommand blocks
/// forever — on a private tmpfs root, with no capabilities.
///
/// # Errors
///
/// A `pause_binary` that is not absolute and normalized.
pub fn render_pause(
    sandbox: &Sandbox,
    bundle: &Path,
    pause_binary: &Path,
) -> Result<Bundle, String> {
    let pause = pause_binary.to_string_lossy().into_owned();
    let mut mounts = generated_mounts(bundle)?;
    // The root tmpfs must stay executable: the pause binary itself is
    // bound in at /pause and runs from it (noexec here fails the exec
    // with EACCES and the sandbox dies before its first state read).
    mounts.push(json!({
        "destination": "/",
        "type": "tmpfs",
        "source": "tmpfs",
        "options": ["nosuid", "nodev", "mode=0755", "size=4096k"],
    }));
    mounts.push(json!({
        "destination": "/pause",
        "type": "bind",
        "source": safe_absolute(&pause)?,
        "options": ["rbind", "rprivate", "ro"],
    }));
    // The pause binary is the (dynamically linked) runtime itself, and
    // its tmpfs root has no loader: the kernel resolves PT_INTERP
    // (/lib64/ld-linux-*.so.2) and glibc multiarch (/lib/*-linux-gnu/*)
    // INSIDE the container, so the host's /lib64 and /lib must be bound
    // in or the exec dies before crun's sync socket connects.
    mounts.push(json!({
        "destination": "/lib64",
        "type": "bind",
        "source": "/lib64",
        "options": ["bind", "private", "ro"],
    }));
    mounts.push(json!({
        "destination": "/lib",
        "type": "bind",
        "source": "/lib",
        "options": ["rbind", "rprivate", "ro"],
    }));
    mounts.extend(base_mounts(false));
    let mut linux = Map::new();
    let ns = namespaces(&Container {
        namespaces: sandbox.namespaces.clone(),
        ..Default::default()
    });
    if !ns.is_empty() {
        linux.insert("namespaces".to_owned(), json!(ns));
    }
    let has_user_ns = sandbox
        .namespaces
        .iter()
        .any(|(kind, ns)| kind == "user" && matches!(ns, Namespace::New));
    if has_user_ns {
        linux.insert(
            "uidMappings".to_owned(),
            json!(id_mappings(&sandbox.uid_mappings)),
        );
        linux.insert(
            "gidMappings".to_owned(),
            json!(id_mappings(&sandbox.gid_mappings)),
        );
    }
    linux.insert("seccomp".to_owned(), pause_seccomp_profile());
    if !sandbox.sysctls.is_empty() {
        // The pause owns the pod's namespaces, so pod sysctls are
        // written by ITS spec; crun applies them while it still holds
        // CAP_SYS_ADMIN in the new namespaces.
        linux.insert("sysctl".to_owned(), json!(sandbox.sysctls));
    }
    linux.insert("maskedPaths".to_owned(), json!(DEFAULT_MASKED_PATHS));
    linux.insert("readonlyPaths".to_owned(), json!(DEFAULT_READONLY_PATHS));
    if !sandbox.cgroup_path().is_empty() {
        linux.insert("cgroupsPath".to_owned(), json!(sandbox.cgroup_path()));
    }
    let spec = json!({
        "ociVersion": OCI_VERSION,
        "process": {
            "args": ["/pause", "pause"],
            "env": ["PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"],
            "cwd": "/",
            "user": {"uid": 0, "gid": 0},
            // CAP_SYS_ADMIN is the one capability the pause process
            // needs: crun sets `hostname` in its new UTS namespace and
            // sethostname fails without CAP_SYS_ADMIN there.
            "capabilities": {
                "bounding": ["CAP_SYS_ADMIN"], "effective": ["CAP_SYS_ADMIN"],
                "permitted": ["CAP_SYS_ADMIN"], "inheritable": [], "ambient": [],
            },
            "noNewPrivileges": true,
            "rlimits": [{"type": "RLIMIT_NOFILE", "soft": 1024, "hard": 1024}],
        },
        "root": {"path": "rootfs", "readonly": true},
        "hostname": hostname(&sandbox.hostname),
        "mounts": mounts,
        "linux": Value::Object(linux),
    });
    let config_json = serde_json::to_string_pretty(&spec)
        .map_err(|e| format!("cannot serialize OCI spec: {e}"))?;
    Ok(Bundle {
        config_json,
        files: etc_files(sandbox)?,
    })
}

impl Sandbox {
    /// The cgroup path of the sandbox's own process.
    #[must_use]
    pub fn cgroup_path(&self) -> String {
        if self.cgroup_parent.is_empty() {
            String::new()
        } else {
            format!(
                "{}/{}",
                self.cgroup_parent.trim_end_matches('/'),
                self.pause_id
            )
        }
    }
}

/// The OCI `linux.resources` of a container as JSON, the form
/// `crun update` reads.
#[must_use]
pub fn resources_json(container: &Container) -> String {
    serde_json::to_string(&resources(container)).unwrap_or_else(|_| "{}".to_owned())
}

/// The per-container cgroup path under a sandbox's parent.
#[must_use]
pub fn container_cgroup_path(parent: &str, container_id: &str) -> String {
    format!("{}/{}", parent.trim_end_matches('/'), container_id)
}

/// Parse `/etc/resolv.conf` text into (servers, searches, options).
/// Only the three directive kinds resolv.conf defines are read.
#[must_use]
pub fn parse_resolv_conf(text: &str) -> (Vec<String>, Vec<String>, Vec<String>) {
    let mut servers = Vec::new();
    let mut searches = Vec::new();
    let mut options = Vec::new();
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or_default().trim();
        let mut words = line.split_whitespace();
        match words.next() {
            Some("nameserver") => servers.extend(words.map(str::to_owned)),
            Some("search" | "domain") => {
                if searches.is_empty() {
                    searches = words.map(str::to_owned).collect();
                }
            }
            Some("options") => options.extend(words.map(str::to_owned)),
            _ => {}
        }
    }
    (servers, searches, options)
}

/// The stop signal of a container: SIGTERM unless it named another.
#[must_use]
pub fn stop_signal_of(container: &Container) -> i32 {
    if container.stop_signal == 0 {
        default_stop_signal()
    } else {
        container.stop_signal
    }
}

#[cfg(test)]
mod seccomp_render_tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;
    use crate::spec::{Container, Sandbox};

    fn render_with(
        seccomp: Option<&SeccompPolicy>,
        sandbox_seccomp: Option<&SeccompPolicy>,
    ) -> serde_json::Value {
        let container = Container {
            argv: vec!["true".to_owned()],
            seccomp: seccomp.cloned(),
            ..Container::default()
        };
        let sandbox = Sandbox {
            hostname: "t".to_owned(),
            seccomp: sandbox_seccomp.cloned(),
            ..Sandbox::default()
        };
        let dir = std::env::temp_dir().join("kri-seccomp-render");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let bundle = render_container(&container, &sandbox, &dir).unwrap();
        serde_json::from_str(&bundle.config_json).unwrap()
    }

    /// A container that names no profile — and one that explicitly says
    /// unconfined — must run unfiltered: /proc reports Seccomp mode 0.
    /// The pod's own profile filters only the pause process, so a
    /// RuntimeDefault sandbox must NOT leak its filter into a profile-less
    /// container (cri-tools expects Seccomp 0 when pod and container are
    /// both nil).
    #[test]
    fn absent_or_unconfined_seccomp_omits_the_filter() {
        for (seccomp, sandbox_seccomp) in [
            (None, None),
            (Some(&SeccompPolicy::Unconfined), None),
            (None, Some(&SeccompPolicy::RuntimeDefault)),
        ] {
            let spec = render_with(seccomp, sandbox_seccomp);
            assert!(
                spec["linux"].get("seccomp").is_none(),
                "no seccomp filter may be installed: container {seccomp:?}, sandbox {sandbox_seccomp:?}"
            );
        }
    }

    /// RuntimeDefault installs a filter: /proc reports Seccomp mode 2.
    #[test]
    fn runtime_default_installs_the_filter() {
        let spec = render_with(Some(&SeccompPolicy::RuntimeDefault), None);
        assert_eq!(
            spec["linux"]["seccomp"]["defaultAction"], "SCMP_ACT_ALLOW",
            "the default profile is allow-with-deny-list"
        );
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;
    use crate::spec::Sandbox;

    /// The sandbox process's root tmpfs must not be `noexec`: the pause
    /// binary is bound in at /pause and executed from it, and a noexec
    /// root fails that exec with EACCES — the sandbox dies before its
    /// first state read and every RunPodSandbox fails.
    #[test]
    fn pause_root_tmpfs_is_executable() {
        let dir = std::env::temp_dir().join("kri-pause-spec-test");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let sandbox = Sandbox {
            hostname: "test".to_owned(),
            ..Sandbox::default()
        };
        let bundle = render_pause(&sandbox, &dir, Path::new("/usr/local/bin/kri")).unwrap();
        let spec: serde_json::Value = serde_json::from_str(&bundle.config_json).unwrap();
        let root = spec["mounts"]
            .as_array()
            .unwrap()
            .iter()
            .find(|m| m["destination"] == "/")
            .expect("pause bundle has a root mount");
        let options = root["options"].as_array().unwrap();
        assert!(
            !options.iter().any(|o| o == "noexec"),
            "pause root tmpfs must be executable: {options:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod hostname_render_tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;
    use crate::spec::{Container, Sandbox};

    /// A container render always carries cwd (OCI requires it) and a
    /// kernel-safe hostname: pod names exceed HOST_NAME_MAX and crun
    /// fails sethostname with EINVAL beyond 64 bytes.
    #[test]
    fn container_cwd_and_hostname_limits() {
        let dir = std::env::temp_dir().join("kri-render-limits");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let long_name = "securitycontext-runasuser-with-a-very-long-generated-name";
        let sandbox = Sandbox {
            hostname: long_name.to_owned(),
            ..Sandbox::default()
        };
        let container = Container {
            argv: vec!["true".to_owned()],
            ..Container::default()
        };
        let bundle = render_container(&container, &sandbox, &dir).unwrap();
        let spec: serde_json::Value = serde_json::from_str(&bundle.config_json).unwrap();
        let cwd = spec["process"]["cwd"].as_str().expect("cwd present");
        assert_eq!(cwd, "/");
        let hostname = spec["hostname"].as_str().expect("hostname present");
        assert!(
            hostname.len() < 64,
            "kernel hostname must fit HOST_NAME_MAX: {hostname}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod rootfs_propagation_tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )]

    use super::*;
    use crate::spec::{Container, Mount, Sandbox};

    fn spec_for(mounts: Vec<Mount>) -> serde_json::Value {
        let dir = std::env::temp_dir().join("kri-propagation-spec-test");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let container = Container {
            argv: vec!["true".to_owned()],
            mounts,
            ..Container::default()
        };
        let bundle = render_container(&container, &Sandbox::default(), &dir).unwrap();
        serde_json::from_str(&bundle.config_json).unwrap()
    }

    /// Requirement: a mount requesting host-to-container propagation
    /// must make the container's whole mount tree `rslave`. The OCI
    /// runtime demotes every bind copy to private under the default
    /// rprivate rootfs propagation, so host mounts made after the
    /// container started would never appear in the container — which
    /// is exactly what the CRI mount-propagation contract requires.
    #[test]
    fn host_to_container_mount_sets_rslave_rootfs() {
        let spec = spec_for(vec![Mount {
            host_path: "/tmp/host".to_owned(),
            container_path: "/mnt".to_owned(),
            readonly: false,
            propagation: Propagation::HostToContainer,
            recursive_read_only: false,
            image: None,
        }]);
        assert_eq!(spec["linux"]["rootfsPropagation"], "rslave");
    }

    /// Requirement: a bidirectional mount must make the tree `rshared`,
    /// so container mounts also reach the host (and `rshared` wins over
    /// `rslave` when mounts mix propagations).
    #[test]
    fn bidirectional_mount_sets_rshared_rootfs() {
        let spec = spec_for(vec![
            Mount {
                host_path: "/tmp/host".to_owned(),
                container_path: "/mnt".to_owned(),
                readonly: false,
                propagation: Propagation::HostToContainer,
                recursive_read_only: false,
                image: None,
            },
            Mount {
                host_path: "/tmp/host2".to_owned(),
                container_path: "/mnt2".to_owned(),
                readonly: false,
                propagation: Propagation::Bidirectional,
                recursive_read_only: false,
                image: None,
            },
        ]);
        assert_eq!(spec["linux"]["rootfsPropagation"], "rshared");
    }

    /// Requirement: with only private mounts the tree stays at the
    /// runtime default (rprivate) — a shared tree would leak container
    /// mounts to the host without any mount asking for it.
    #[test]
    fn private_mounts_leave_rootfs_propagation_unset() {
        let spec = spec_for(vec![Mount {
            host_path: "/tmp/host".to_owned(),
            container_path: "/mnt".to_owned(),
            readonly: false,
            propagation: Propagation::Private,
            recursive_read_only: false,
            image: None,
        }]);
        assert!(spec["linux"]["rootfsPropagation"].is_null());
    }
}

#[cfg(test)]
mod readonly_rootfs_mount_tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )]

    use super::*;
    use crate::spec::{Container, Sandbox};

    fn sysfs_options(read_only_rootfs: bool) -> Vec<String> {
        let dir = std::env::temp_dir().join("kri-ro-rootfs-test");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let container = Container {
            argv: vec!["true".to_owned()],
            read_only_rootfs,
            ..Container::default()
        };
        let bundle = render_container(&container, &Sandbox::default(), &dir).unwrap();
        let spec: serde_json::Value = serde_json::from_str(&bundle.config_json).unwrap();
        spec["mounts"]
            .as_array()
            .unwrap()
            .iter()
            .find(|m| m["destination"] == "/sys")
            .expect("every container mounts /sys")["options"]
            .as_array()
            .unwrap()
            .iter()
            .map(|o| o.as_str().unwrap().to_owned())
            .collect()
    }

    /// Requirement: a read-only-rootfs container must still start. A
    /// fresh sysfs mount cannot be remounted read-only once the rootfs
    /// was remounted read-only (the kernel answers EINVAL and the
    /// container dies at startup), so the `/sys` mount must not carry
    /// its own `ro` option there.
    #[test]
    fn readonly_rootfs_sysfs_mount_has_no_ro_option() {
        let options = sysfs_options(true);
        assert!(
            !options.iter().any(|o| o == "ro"),
            "sysfs must not request ro under a read-only rootfs: {options:?}"
        );
    }

    /// Requirement: a writable container's `/sys` stays read-only.
    #[test]
    fn writable_rootfs_sysfs_mount_stays_read_only() {
        let options = sysfs_options(false);
        assert!(
            options.iter().any(|o| o == "ro"),
            "sysfs must be read-only for a writable rootfs: {options:?}"
        );
    }
}

#[cfg(test)]
mod no_new_privs_tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )]

    use super::*;
    use crate::spec::{Container, Sandbox};

    fn nnp(privileged: bool, no_new_privileges: Option<bool>) -> bool {
        let dir = std::env::temp_dir().join("kri-nnp-test");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let container = Container {
            argv: vec!["true".to_owned()],
            privileged,
            no_new_privileges,
            ..Container::default()
        };
        let bundle = render_container(&container, &Sandbox::default(), &dir).unwrap();
        let spec: serde_json::Value = serde_json::from_str(&bundle.config_json).unwrap();
        let Some(v) = spec["process"].get("noNewPrivileges") else {
            panic!("noNewPrivileges missing from process: {}", spec["process"]);
        };
        v.as_bool().expect("noNewPrivileges is a bool")
    }

    /// Requirement: an explicit NoNewPrivs=false must reach the OCI
    /// process unchanged — a payload relying on setuid escalation stops
    /// working if the runtime silently upgrades the setting to true.
    #[test]
    fn explicit_no_new_privs_false_is_honored() {
        assert!(!nnp(false, Some(false)));
    }

    /// Requirement: an unset NoNewPrivs keeps the safe default (true)
    /// for an unprivileged container and is off for a privileged one.
    #[test]
    fn unset_no_new_privs_follows_the_privileged_default() {
        assert!(nnp(false, None));
        assert!(!nnp(true, None));
    }
}
