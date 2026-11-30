//! OCI 1.0.2 config.json renderer and bundle writer for crun containers.
//!
//! The config.json is the payload security boundary: UID/GID, supplemental
//! groups, capabilities, noNewPrivileges, seccomp, masked/read-only paths,
//! SELinux labels, user-namespace ID mappings and cgroup limits all live
//! here, where crun applies them directly to the container process.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use serde_json::{Map, Value, json};

use crate::interface::{Container, IdMapping, SeccompPolicy, Workload};

/// The OCI runtime spec version written into every config.json.
///
/// 1.0.2 is understood by every runtime, including the older crun shipped
/// by distro packages. A newer version string makes crun refuse the bundle
/// with "unknown version specified" before it looks at any other field.
const OCI_VERSION: &str = "1.0.2";

/// CRI treats an empty ContainerConfig.command/args as "use the image's
/// Entrypoint/Cmd". The cache stores only the extracted rootfs, not the
/// image config, so a lifecycle/status-only container gets a shell that
/// can be started and stopped without failing CreateContainer.
const EMPTY_COMMAND_FALLBACK: &str = "/bin/sh";

/// A path bound into the OCI mount namespace. Must be absolute and free
/// of . or .. components; a hostile hostPath must never escape the root.
fn safe_absolute(path: &str) -> Result<String, String> {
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
    Ok(path.to_owned())
}

/// One bind mount needed to build the container rootfs (generated /etc
/// files and declared hostPath volumes). Payload read-only policy is in
/// `linux.readonlyPaths`; these mounts only make files visible.
fn bind_mount(host: &str, target: &str) -> Value {
    json!({
        "destination": target,
        "type": "bind",
        "source": host,
        "options": ["rbind", "nosuid", "nodev"],
    })
}

/// Generated files that accompany config.json in a bundle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BundleFiles {
    pub hostname: PathBuf,
    pub hosts: PathBuf,
    pub resolv: PathBuf,
}

/// Namespace declarations crun needs to build the OCI mount namespace.
fn namespaces(workload: &Workload) -> Vec<Value> {
    let mut out = vec![json!({ "type": "mount" }), json!({ "type": "uts" })];
    if !workload.host_pid {
        out.push(json!({ "type": "pid" }));
    }
    if workload.host_network {
        out.push(json!({ "type": "network", "path": "/proc/1/ns/net" }));
    } else {
        out.push(json!({ "type": "network" }));
    }
    if !workload.uid_mappings.is_empty() || !workload.gid_mappings.is_empty() {
        out.push(json!({ "type": "user" }));
    }
    out
}

fn id_mappings(mappings: &[IdMapping]) -> Vec<Value> {
    mappings
        .iter()
        .map(|m| {
            json!({
                "container_id": m.container_id,
                "host_id": m.host_id,
                "count": m.count,
            })
        })
        .collect()
}

/// SELinux label string from CRI SELinuxOptions, applied by crun to the
/// container process.
fn selinux_label(container: &Container, workload: &Workload) -> Option<String> {
    let opts = container
        .selinux_options
        .as_ref()
        .or(workload.selinux_options.as_ref())?;
    let label = [
        ("user", opts.user.as_str()),
        ("role", opts.role.as_str()),
        ("type", opts.r#type.as_str()),
        ("level", opts.level.as_str()),
    ]
    .iter()
    .filter(|(_, value)| !value.is_empty())
    .map(|(key, value)| format!("{key}:{value}"))
    .collect::<Vec<_>>()
    .join(":");
    (!label.is_empty()).then_some(label)
}

/// Syscalls denied by the hardened default profile: host-affecting groups
/// (mount, module, swap, clock, CPU-emulation, debug, raw-io, reboot,
/// obsolete) and hostname changes. crun applies the filter to the container
/// process after it has finished mounting and pivoting into the rootfs.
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
    // hostname changes are a host-policy escape from the container UTS namespace
    "sethostname",
    "setdomainname",
];

/// A default-allow OCI seccomp profile denying the host-affecting syscall
/// groups. SCMP_ACT_ERRNO with no errnoRet defaults to EPERM, which libseccomp
/// applies uniformly; the resulting /proc status is Seccomp: 2 (filter).
fn default_seccomp_profile() -> Value {
    json!({
        "defaultAction": "SCMP_ACT_ALLOW",
        "syscalls": [{
            "names": DEFAULT_DENIED_SYSCALLS,
            "action": "SCMP_ACT_ERRNO",
        }],
    })
}

/// Resolve the payload seccomp profile. Unconfined omits the field so
/// /proc reports Seccomp: 0; Localhost embeds the JSON verbatim; unset and
/// RuntimeDefault install the hardened baseline. A privileged container is
/// always unconfined.
fn seccomp_profile(container: &Container, workload: &Workload) -> Option<Value> {
    if container.privileged {
        return None;
    }
    match container.seccomp.as_ref().or(workload.seccomp.as_ref()) {
        Some(SeccompPolicy::Unconfined) => None,
        Some(SeccompPolicy::Localhost { profile }) => {
            // grpc validated this JSON when the container was created.
            serde_json::from_str(profile).ok()
        }
        None | Some(SeccompPolicy::RuntimeDefault) => Some(default_seccomp_profile()),
    }
}

/// Resource limits applied by crun to the container process. Zero means
/// the CRI field was unset.
fn resource_limits(container: &Container) -> Option<Value> {
    let mut limits = Map::new();
    if container.memory_limit_bytes > 0 {
        limits.insert(
            "memory".to_owned(),
            json!({ "limit": container.memory_limit_bytes }),
        );
    }
    if container.pids_limit > 0 {
        limits.insert("pids".to_owned(), json!({ "limit": container.pids_limit }));
    }
    (!limits.is_empty()).then_some(Value::Object(limits))
}
/// Render the OCI spec that sets up the container and enforces all payload
/// isolation: uid/gid, capabilities, noNewPrivileges, seccomp, masked and
/// read-only paths and resource limits are all present here.
#[allow(clippy::too_many_lines)]
pub fn render_config(
    container: &Container,
    workload: &Workload,
    files: &BundleFiles,
) -> Result<String, String> {
    let mut argv = container
        .command
        .iter()
        .chain(container.args.iter())
        .cloned()
        .collect::<Vec<_>>();
    if argv.is_empty() {
        argv.push(EMPTY_COMMAND_FALLBACK.to_owned());
    }
    let mut process = Map::new();
    process.insert("args".to_owned(), json!(argv));
    // An empty PATH makes crun resolve argv by exact name and fail even
    // when the binary is present in the image. CRI requests rarely set
    // PATH, so supply the standard default unless the request provides one.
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
    process.insert("cwd".to_owned(), json!("/"));
    let (uid, gid) = crate::identity::uid_gid(container)?;
    process.insert(
        "user".to_owned(),
        json!({
            "uid": uid,
            "gid": gid,
            "additionalGids": crate::identity::supplementary_groups(&container.supplemental_groups)?,
        }),
    );
    let caps = crate::identity::capability_set(container)?;
    if !caps.is_empty() {
        process.insert(
            "capabilities".to_owned(),
            json!({
                "bounding": caps,
                "effective": caps,
                "permitted": caps,
                "inheritable": [],
            }),
        );
    }
    process.insert(
        "noNewPrivileges".to_owned(),
        json!(!container.privileged && container.no_new_privileges.unwrap_or(true)),
    );
    if let Some(label) = selinux_label(container, workload) {
        process.insert("selinuxLabel".to_owned(), json!(label));
    }

    let mut mounts = vec![
        bind_mount(&files.hostname.to_string_lossy(), "/etc/hostname"),
        bind_mount(&files.hosts.to_string_lossy(), "/etc/hosts"),
        bind_mount(&files.resolv.to_string_lossy(), "/etc/resolv.conf"),
        // Required for the declared pid namespace: without a fresh procfs
        // mount, tools that enumerate processes (critest's `top`) see an
        // empty or host /proc and fail.
        json!({
            "destination": "/proc",
            "type": "proc",
            "source": "proc",
            "options": ["nosuid", "noexec", "nodev"],
        }),
    ];
    for m in &container.mounts {
        mounts.push(bind_mount(
            &safe_absolute(&m.host_path)?,
            &safe_absolute(&m.container_path)?,
        ));
    }
    for m in &container.oci_mounts {
        mounts.push(bind_mount(
            &safe_absolute(&m.host_path)?,
            &safe_absolute(&m.container_path)?,
        ));
    }

    let mut linux = Map::new();
    linux.insert("namespaces".to_owned(), json!(namespaces(workload)));
    if !workload.uid_mappings.is_empty() || !workload.gid_mappings.is_empty() {
        // CRI UsernsOptions POD mode maps container IDs to host IDs.
        linux.insert(
            "uidMappings".to_owned(),
            json!(id_mappings(&workload.uid_mappings)),
        );
        linux.insert(
            "gidMappings".to_owned(),
            json!(id_mappings(&workload.gid_mappings)),
        );
    }
    if let Some(profile) = seccomp_profile(container, workload) {
        linux.insert("seccomp".to_owned(), profile);
    }
    let mut masked = container.masked_paths.clone();
    masked.sort();
    masked.dedup();
    if !masked.is_empty() {
        linux.insert("maskedPaths".to_owned(), json!(masked));
    }
    let mut readonly = container.readonly_paths.clone();
    if container.read_only_rootfs {
        readonly.push("/".to_owned());
    }
    readonly.sort();
    readonly.dedup();
    if !readonly.is_empty() {
        linux.insert("readonlyPaths".to_owned(), json!(readonly));
    }
    if let Some(resources) = resource_limits(container) {
        linux.insert("resources".to_owned(), resources);
    }

    let mut spec = Map::new();
    spec.insert("ociVersion".to_owned(), json!(OCI_VERSION));
    spec.insert("process".to_owned(), Value::Object(process));
    spec.insert(
        "root".to_owned(),
        json!({ "path": "rootfs", "readonly": container.read_only_rootfs }),
    );
    spec.insert("hostname".to_owned(), json!(workload.hostname));
    spec.insert("mounts".to_owned(), json!(mounts));
    spec.insert("linux".to_owned(), Value::Object(linux));
    serde_json::to_string_pretty(&Value::Object(spec))
        .map_err(|e| format!("cannot serialize OCI spec: {e}"))
}

/// Write a complete OCI bundle for one container. The rootfs is a symlink
/// into the shared qreta-OCI cache; crun resolves it without copying.
/// The original CRI container ID is written to .id so a shortened bundle
/// name can be reversed to its identity on restart.
pub fn write_bundle(
    dir: &Path,
    container: &Container,
    workload: &Workload,
    rootfs: &Path,
    original_id: &str,
) -> Result<BundleFiles, String> {
    std::fs::create_dir_all(dir).map_err(|e| format!("create bundle {}: {e}", dir.display()))?;
    let files = BundleFiles {
        hostname: dir.join("hostname"),
        hosts: dir.join("hosts"),
        resolv: dir.join("resolv.conf"),
    };
    let hostname = if workload.hostname.is_empty() {
        workload.name.clone()
    } else {
        workload.hostname.clone()
    };
    std::fs::write(&files.hostname, format!("{hostname}\n"))
        .map_err(|e| format!("write hostname: {e}"))?;
    let mut hosts = String::from("127.0.0.1 localhost\n::1 localhost ip6-localhost\n");
    if let Some(ip) = &workload.pod_ip {
        let _ = writeln!(hosts, "{ip} {hostname}");
    }
    std::fs::write(&files.hosts, hosts).map_err(|e| format!("write hosts: {e}"))?;
    let mut resolv = String::new();
    for server in &workload.dns_servers {
        let _ = writeln!(resolv, "nameserver {server}");
    }
    if !workload.dns_searches.is_empty() {
        let _ = writeln!(resolv, "search {}", workload.dns_searches.join(" "));
    }
    if !workload.dns_options.is_empty() {
        let _ = writeln!(resolv, "options {}", workload.dns_options.join(" "));
    }
    std::fs::write(&files.resolv, resolv).map_err(|e| format!("write resolv.conf: {e}"))?;
    std::fs::write(dir.join(".id"), original_id).map_err(|e| format!("write bundle id: {e}"))?;

    let link = dir.join("rootfs");
    if std::fs::symlink_metadata(&link).is_ok() {
        std::fs::remove_file(&link).map_err(|e| format!("replace rootfs symlink: {e}"))?;
    }
    std::os::unix::fs::symlink(rootfs, &link)
        .map_err(|e| format!("symlink rootfs {}: {e}", rootfs.display()))?;

    let config = render_config(container, workload, &files)?;
    std::fs::write(dir.join("config.json"), config)
        .map_err(|e| format!("write config.json: {e}"))?;
    Ok(files)
}

/// Hash a long CRI-generated name into a short, stable crun container ID.
/// Names longer than 100 characters are hashed to a 16-hex-digit suffix,
/// keeping the ID bounded for Linux interface and crun state directory
/// names. The bundle .id marker preserves the original identity.
#[must_use]
pub fn short_id_name(prefix: &str, original: &str, suffix: &str) -> String {
    let full = format!("{prefix}{original}{suffix}");
    if full.chars().count() <= 100 {
        return full;
    }
    let digest = sha256_hex(original.as_bytes());
    format!("cri-{prefix}{}{suffix}", &digest[..16])
}

/// A minimal SHA-256 for container-ID hashing: only a stable digest of a
/// CRI name is needed, and std has no digest primitive.
#[allow(
    clippy::many_single_char_names,
    clippy::unreadable_literal,
    clippy::chunks_exact_to_as_chunks,
    clippy::indexing_slicing
)]
fn sha256_hex(data: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = data.to_vec();
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in msg.chunks_exact(64) {
        let mut w = [0_u32; 64];
        for (i, word) in w.iter_mut().enumerate().take(16) {
            *word = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for (i, &word) in w.iter().enumerate() {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(word);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }
    h.iter().fold(String::with_capacity(64), |mut acc, v| {
        let _ = write!(acc, "{v:08x}");
        acc
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::interface::{Container, IdMapping, Mount, OciMount, SelinuxOptions};
    use std::collections::BTreeMap;

    fn container() -> Container {
        Container {
            name: "web".to_owned(),
            image: "nginx:v1".to_owned(),
            command: vec!["/bin/app".to_owned()],
            args: vec!["--serve".to_owned()],
            env: BTreeMap::from([("PORT".to_owned(), "8080".to_owned())]),
            run_as_user: Some(1000),
            run_as_group: Some(1001),
            mounts: vec![Mount {
                container_path: "/data".to_owned(),
                host_path: "/srv/data".to_owned(),
                readonly: true,
            }],
            supplemental_groups: vec![3000, 2000],
            read_only_rootfs: true,
            cap_add: vec!["NET_ADMIN".to_owned()],
            no_new_privileges: Some(true),
            masked_paths: vec!["/bin/ls".to_owned()],
            readonly_paths: vec!["/tmp".to_owned()],
            oci_mounts: vec![OciMount {
                host_path: "/run/secrets/token".to_owned(),
                container_path: "/etc/token".to_owned(),
                readonly: true,
            }],
            ..Default::default()
        }
    }

    fn workload() -> Workload {
        Workload {
            namespace: "org".to_owned(),
            name: "games".to_owned(),
            hostname: "games".to_owned(),
            dns_servers: vec!["10.88.0.1".to_owned()],
            dns_searches: vec!["cluster.local".to_owned()],
            dns_options: vec!["ndots:5".to_owned()],
            pod_ip: Some("10.88.0.2".to_owned()),
            ..Default::default()
        }
    }

    fn files() -> BundleFiles {
        BundleFiles {
            hostname: PathBuf::from("/bundle/hostname"),
            hosts: PathBuf::from("/bundle/hosts"),
            resolv: PathBuf::from("/bundle/resolv.conf"),
        }
    }

    fn spec(c: &Container, w: &Workload) -> Value {
        serde_json::from_str(&render_config(c, w, &files()).unwrap()).unwrap()
    }

    /// Requirement: the bundle declares OCI 1.0.2 so older distro crun
    /// binaries accept it. A 1.1/1.2 version string makes crun exit with
    /// "unknown version specified" before it reads anything else.
    #[test]
    fn config_declares_universally_supported_oci_version() {
        let s = spec(&container(), &workload());
        assert_eq!(s["ociVersion"], "1.0.2");
        assert!(
            render_config(&container(), &workload(), &files())
                .unwrap()
                .contains("\"ociVersion\": \"1.0.2\"")
        );
    }

    /// Requirement: the declared pid namespace must have a fresh procfs
    /// mount so process-enumerating tools inside the container see only
    /// the container's own processes.
    #[test]
    fn config_mounts_proc_inside_the_container() {
        let s = spec(&container(), &workload());
        assert!(
            s["linux"]["namespaces"]
                .as_array()
                .unwrap()
                .iter()
                .any(|ns| ns["type"] == "pid")
        );
        let mounts = s["mounts"].as_array().unwrap();
        let proc = mounts
            .iter()
            .find(|m| m["destination"] == "/proc")
            .expect("proc mount");
        assert_eq!(proc["type"], "proc");
        assert_eq!(proc["source"], "proc");
    }

    /// Requirement: every payload security control lives in config.json,
    /// so the runtime cannot enforce them outside the bundle.
    #[test]
    fn spec_carries_all_payload_security() {
        let s = spec(&container(), &workload());
        assert_eq!(s["process"]["user"]["uid"], 1000);
        assert_eq!(s["process"]["user"]["gid"], 1001);
        assert_eq!(s["process"]["user"]["additionalGids"], json!([2000, 3000]));
        let caps = s["process"]["capabilities"].as_object().unwrap();
        assert_eq!(
            caps["bounding"],
            json!([
                "CAP_CHOWN",
                "CAP_DAC_OVERRIDE",
                "CAP_NET_ADMIN",
                "CAP_NET_BIND_SERVICE",
                "CAP_SETGID",
                "CAP_SETUID"
            ])
        );
        assert_eq!(caps["effective"], caps["bounding"]);
        assert_eq!(caps["permitted"], caps["bounding"]);
        assert_eq!(caps["inheritable"], json!([]));
        assert!(caps.get("ambient").is_none(), "ambient caps are OCI 1.1+");
        assert_eq!(s["process"]["noNewPrivileges"], true);
        assert_eq!(s["linux"]["maskedPaths"], json!(["/bin/ls"]));
        assert_eq!(s["linux"]["readonlyPaths"], json!(["/", "/tmp"]));
        assert_eq!(s["root"]["path"], "rootfs");
        assert_eq!(s["root"]["readonly"], true);
        // OCI 1.0.2 has no fields beyond the whitelist below.
        let mut keys = s.as_object().unwrap().keys().cloned().collect::<Vec<_>>();
        keys.sort();
        assert_eq!(
            keys,
            vec![
                "hostname",
                "linux",
                "mounts",
                "ociVersion",
                "process",
                "root"
            ]
        );
        let mut pkeys = s["process"]
            .as_object()
            .unwrap()
            .keys()
            .cloned()
            .collect::<Vec<_>>();
        pkeys.sort();
        assert_eq!(
            pkeys,
            vec![
                "args",
                "capabilities",
                "cwd",
                "env",
                "noNewPrivileges",
                "user"
            ]
        );
        let mut lkeys = s["linux"]
            .as_object()
            .unwrap()
            .keys()
            .cloned()
            .collect::<Vec<_>>();
        lkeys.sort();
        assert_eq!(
            lkeys,
            vec!["maskedPaths", "namespaces", "readonlyPaths", "seccomp"]
        );
    }

    /// Requirement: noNewPrivileges is true by default, false when explicitly
    /// requested, and false for privileged containers.
    #[test]
    fn no_new_privileges_maps_to_oci_process() {
        let mut c = container();
        c.no_new_privileges = None;
        assert_eq!(spec(&c, &workload())["process"]["noNewPrivileges"], true);
        c.no_new_privileges = Some(false);
        assert_eq!(spec(&c, &workload())["process"]["noNewPrivileges"], false);
        c.no_new_privileges = Some(true);
        c.privileged = true;
        assert_eq!(spec(&c, &workload())["process"]["noNewPrivileges"], false);
    }

    /// Requirement: privileged payloads run as root with all capabilities;
    /// a default payload never runs as root.
    #[test]
    fn privileged_and_default_user_map_to_oci_process() {
        let mut c = container();
        c.run_as_user = None;
        c.run_as_group = None;
        let s = spec(&c, &workload());
        assert_eq!(s["process"]["user"]["uid"], 65532);
        assert_eq!(s["process"]["user"]["gid"], 65532);
        c.privileged = true;
        let s = spec(&c, &workload());
        assert_eq!(s["process"]["user"]["uid"], 0);
        assert_eq!(s["process"]["user"]["gid"], 0);
        assert_eq!(
            s["process"]["capabilities"]["bounding"]
                .as_array()
                .unwrap()
                .len(),
            41
        );
    }

    /// Requirement: RuntimeDefault and unset carry the hardened OCI
    /// denylist; Unconfined and privileged omit seccomp so /proc reports 0.
    #[test]
    fn seccomp_profile_modes_map_to_oci() {
        let mut c = container();
        c.seccomp = None;
        let s = spec(&c, &workload());
        assert_eq!(s["linux"]["seccomp"]["defaultAction"], "SCMP_ACT_ALLOW");
        let names = s["linux"]["seccomp"]["syscalls"][0]["names"]
            .as_array()
            .unwrap();
        assert!(names.iter().any(|n| n == "sethostname"));
        assert!(names.iter().any(|n| n == "mount"));
        assert_eq!(
            s["linux"]["seccomp"]["syscalls"][0]["action"],
            "SCMP_ACT_ERRNO"
        );
        c.seccomp = Some(SeccompPolicy::RuntimeDefault);
        assert!(spec(&c, &workload())["linux"].get("seccomp").is_some());
        c.seccomp = Some(SeccompPolicy::Unconfined);
        assert!(spec(&c, &workload())["linux"].get("seccomp").is_none());
        c.privileged = true;
        c.seccomp = Some(SeccompPolicy::RuntimeDefault);
        assert!(spec(&c, &workload())["linux"].get("seccomp").is_none());
    }

    /// Requirement: a Localhost profile file is embedded verbatim in
    /// config.json; the gRPC boundary rejects invalid JSON before render.
    #[test]
    fn seccomp_profile_file_is_crun_owned() {
        let mut c = container();
        c.seccomp = Some(SeccompPolicy::Localhost {
            profile: r#"{"defaultAction":"SCMP_ACT_ALLOW","syscalls":[{"names":["sethostname"],"action":"SCMP_ACT_ERRNO"}]}"#.to_owned(),
        });
        let s = spec(&c, &workload());
        assert_eq!(s["linux"]["seccomp"]["defaultAction"], "SCMP_ACT_ALLOW");
        assert_eq!(
            s["linux"]["seccomp"]["syscalls"][0]["names"],
            json!(["sethostname"])
        );
        assert_eq!(
            s["linux"]["seccomp"]["syscalls"][0]["action"],
            "SCMP_ACT_ERRNO"
        );
    }

    /// Requirement: user namespace ID mappings are expressed to crun.
    #[test]
    fn userns_mappings_are_crun_owned() {
        let mut w = workload();
        w.uid_mappings.push(IdMapping {
            container_id: 0,
            host_id: 1000,
            count: 1,
        });
        let s = spec(&container(), &w);
        assert_eq!(s["linux"]["uidMappings"][0]["host_id"], 1000);
        assert!(
            s["linux"]["namespaces"]
                .as_array()
                .unwrap()
                .iter()
                .any(|n| n["type"] == "user")
        );
    }

    /// Requirement: SELinux labels are applied by crun to the process.
    #[test]
    fn selinux_label_is_crun_owned() {
        let mut c = container();
        c.selinux_options = Some(SelinuxOptions {
            user: "system_u".to_owned(),
            role: "system_r".to_owned(),
            r#type: "container_t".to_owned(),
            level: "s0:c1,c2".to_owned(),
        });
        assert_eq!(
            spec(&c, &workload())["process"]["selinuxLabel"],
            "user:system_u:role:system_r:type:container_t:level:s0:c1,c2"
        );
    }

    /// Requirement: CRI resource limits become OCI linux.resources fields.
    #[test]
    fn resource_limits_map_to_oci() {
        let mut c = container();
        c.memory_limit_bytes = 256 * 1024 * 1024;
        c.pids_limit = 128;
        let s = spec(&c, &workload());
        assert_eq!(
            s["linux"]["resources"]["memory"]["limit"],
            256 * 1024 * 1024
        );
        assert_eq!(s["linux"]["resources"]["pids"]["limit"], 128);
        c.memory_limit_bytes = 0;
        c.pids_limit = 0;
        assert!(spec(&c, &workload())["linux"].get("resources").is_none());
    }

    /// Requirement: only rootfs setup mounts appear; a traversal hostPath
    /// is rejected before a bundle is created.
    #[test]
    fn rootfs_mounts_and_generated_files() {
        let s = spec(&container(), &workload());
        let mounts = s["mounts"].as_array().unwrap();
        assert!(
            mounts
                .iter()
                .any(|m| m["destination"] == "/data" && m["source"] == "/srv/data")
        );
        assert!(mounts.iter().any(|m| m["destination"] == "/etc/hosts"));
        assert!(mounts.iter().any(|m| m["destination"] == "/etc/token"));
        let mut c = container();
        c.mounts[0].host_path = "/srv/../../etc".to_owned();
        assert!(render_config(&c, &workload(), &files()).is_err());
    }

    /// Requirement: CRI CreateContainer accepts an empty command; the
    /// rendered OCI config must still carry a valid argv.
    #[test]
    fn empty_command_renders_a_valid_config() {
        let mut c = container();
        c.command.clear();
        c.args.clear();
        let text = render_config(&c, &workload(), &files()).unwrap();
        let s: Value = serde_json::from_str(&text).unwrap();
        let args = s["process"]["args"].as_array().unwrap();
        assert_eq!(args.len(), 1, "{text}");
        assert_eq!(args[0], EMPTY_COMMAND_FALLBACK);
    }

    /// Requirement: crun resolves the payload argv with PATH. A request
    /// without PATH must still find ordinary image binaries.
    #[test]
    fn config_supplies_default_path() {
        let mut c = container();
        c.env.clear();
        let text = render_config(&c, &workload(), &files()).unwrap();
        let s: Value = serde_json::from_str(&text).unwrap();
        let env = s["process"]["env"].as_array().unwrap();
        assert!(
            env.iter().any(|v| v
                .as_str()
                .unwrap_or_default()
                .starts_with("PATH=/usr/local/sbin:")),
            "{text}"
        );
        c.env.insert("PATH".to_owned(), "/custom".to_owned());
        let text = render_config(&c, &workload(), &files()).unwrap();
        let s: Value = serde_json::from_str(&text).unwrap();
        let env = s["process"]["env"].as_array().unwrap();
        assert!(env.iter().any(|v| v.as_str() == Some("PATH=/custom")));
    }

    /// Requirement: container IDs stay bounded for crun state directories
    /// and veth interface names, and the hash is stable across restarts.
    #[test]
    fn short_id_name_is_stable_and_bounded() {
        let long = "kapi-".to_owned() + &"a".repeat(400);
        let a = short_id_name("kapi-", &long, "");
        assert_eq!(a, short_id_name("kapi-", &long, ""));
        assert!(a.len() <= 100);
        assert_eq!(short_id_name("kapi-", "org-games", ""), "kapi-org-games");
        let ctr = "a".repeat(220);
        assert!(short_id_name("kapi-", &ctr, "").len() <= 100);
    }

    /// Requirement: a bundle contains config.json, a rootfs symlink and
    /// generated /etc files; the original ID is recoverable.
    #[test]
    fn bundle_writes_all_files() {
        let dir = tempfile::tempdir().unwrap();
        let rootfs = dir.path().join("cached-rootfs");
        std::fs::create_dir_all(&rootfs).unwrap();
        let bundle = dir.path().join("bundle");
        write_bundle(
            &bundle,
            &container(),
            &workload(),
            &rootfs,
            "original-container-id",
        )
        .unwrap();
        assert!(bundle.join("config.json").exists());
        assert_eq!(
            std::fs::read_to_string(bundle.join(".id")).unwrap(),
            "original-container-id"
        );
        assert_eq!(std::fs::read_link(bundle.join("rootfs")).unwrap(), rootfs);
        let hosts = std::fs::read_to_string(bundle.join("hosts")).unwrap();
        assert!(hosts.contains("10.88.0.2 games"));
    }
}
