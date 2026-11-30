//! Pure OCI identity helpers shared by the config renderer and the CRI
//! server. No systemd concepts live here: the CRI identity becomes the
//! crun container ID and the OCI bundle directory name directly.

use crate::interface::{Container, Workload};

/// Default payload UID. An unprivileged container never runs as root
/// unless the CRI request asks for it explicitly.
pub const DEFAULT_UID: u32 = 65532;
/// Default payload GID.
pub const DEFAULT_GID: u32 = 65532;

/// Capabilities an ordinary unprivileged payload needs. Everything else
/// is dropped from the OCI process capability sets.
const KEEP_CAPS: &str = "CAP_CHOWN CAP_DAC_OVERRIDE CAP_SETGID CAP_SETUID CAP_NET_BIND_SERVICE";

/// Every Linux capability, used for privileged mode and cap_add=ALL.
const ALL_CAPS: &[&str] = &[
    "CAP_CHOWN",
    "CAP_DAC_OVERRIDE",
    "CAP_DAC_READ_SEARCH",
    "CAP_FOWNER",
    "CAP_FSETID",
    "CAP_KILL",
    "CAP_SETGID",
    "CAP_SETUID",
    "CAP_SETPCAP",
    "CAP_LINUX_IMMUTABLE",
    "CAP_NET_BIND_SERVICE",
    "CAP_NET_BROADCAST",
    "CAP_NET_ADMIN",
    "CAP_NET_RAW",
    "CAP_IPC_LOCK",
    "CAP_IPC_OWNER",
    "CAP_SYS_MODULE",
    "CAP_SYS_RAWIO",
    "CAP_SYS_CHROOT",
    "CAP_SYS_PTRACE",
    "CAP_SYS_PACCT",
    "CAP_SYS_ADMIN",
    "CAP_SYS_BOOT",
    "CAP_SYS_NICE",
    "CAP_SYS_RESOURCE",
    "CAP_SYS_TIME",
    "CAP_SYS_TTY_CONFIG",
    "CAP_MKNOD",
    "CAP_LEASE",
    "CAP_AUDIT_WRITE",
    "CAP_AUDIT_CONTROL",
    "CAP_SETFCAP",
    "CAP_MAC_OVERRIDE",
    "CAP_MAC_ADMIN",
    "CAP_SYSLOG",
    "CAP_WAKE_ALARM",
    "CAP_BLOCK_SUSPEND",
    "CAP_AUDIT_READ",
    "CAP_PERFMON",
    "CAP_BPF",
    "CAP_CHECKPOINT_RESTORE",
];

/// Sanitize a CRI name into a path-safe token. Rejects empty and dot
/// names so a hostPath can never be forged from a pod label.
#[must_use]
pub fn safe_token(s: &str) -> Option<String> {
    if s.is_empty() {
        return None;
    }
    let out: String = s
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                c
            } else {
                '_'
            }
        })
        .collect();
    if out == "." || out == ".." || out.starts_with('.') {
        return None;
    }
    Some(out)
}

/// Deterministic crun container ID for a sandbox (namespace/name).
#[must_use]
pub fn sandbox_id(workload: &Workload) -> Option<String> {
    let ns = safe_token(&workload.namespace)?;
    let name = safe_token(&workload.name)?;
    Some(crate::oci::short_id_name(
        "kapi-",
        &format!("{ns}-{name}"),
        "",
    ))
}

/// Deterministic crun container ID for one container of a sandbox.
#[must_use]
pub fn container_id(workload: &Workload, container: &Container) -> Option<String> {
    let ns = safe_token(&workload.namespace)?;
    let pod = safe_token(&workload.name)?;
    let ctr = safe_token(&container.name)?;
    Some(crate::oci::short_id_name(
        "kapi-",
        &format!("{ns}-{pod}-{ctr}"),
        "",
    ))
}

/// Numeric UID/GID from a CRI security context. Out-of-range values are
/// rejected instead of wrapping into root.
pub fn uid_gid(container: &Container) -> Result<(u32, u32), String> {
    let pick = |v: Option<i64>, default: u32, field: &str| -> Result<u32, String> {
        match v {
            None => Ok(default),
            Some(n) => {
                u32::try_from(n).map_err(|_| format!("{field} must be 0..=u32::MAX, got {n}"))
            }
        }
    };
    Ok((
        pick(
            container.run_as_user,
            if container.privileged { 0 } else { DEFAULT_UID },
            "runAsUser",
        )?,
        pick(
            container.run_as_group,
            if container.privileged { 0 } else { DEFAULT_GID },
            "runAsGroup",
        )?,
    ))
}

/// Normalize a CRI capability name to the OCI CAP_* spelling.
fn cap_name(name: &str) -> Result<String, String> {
    let trimmed = name.trim();
    if trimmed.eq_ignore_ascii_case("all") {
        return Ok("ALL".to_owned());
    }
    let upper = trimmed.to_ascii_uppercase();
    let stripped = upper.strip_prefix("CAP_").unwrap_or(&upper);
    if !stripped
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'_')
    {
        return Err(format!("unsafe capability name: {name:?}"));
    }
    Ok(format!("CAP_{stripped}"))
}

/// Final capability set carried by the OCI process config.
pub fn capability_set(container: &Container) -> Result<Vec<String>, String> {
    if container.privileged {
        return Ok(ALL_CAPS.iter().map(|c| (*c).to_owned()).collect());
    }
    let defaults: Vec<String> = KEEP_CAPS.split_whitespace().map(str::to_owned).collect();
    let drops = container
        .cap_drop
        .iter()
        .map(|c| cap_name(c))
        .collect::<Result<Vec<_>, _>>()?;
    let adds = container
        .cap_add
        .iter()
        .map(|c| cap_name(c))
        .collect::<Result<Vec<_>, _>>()?;
    if adds.iter().any(|c| c == "ALL") {
        return Ok(ALL_CAPS.iter().map(|c| (*c).to_owned()).collect());
    }
    if drops.iter().any(|c| c == "ALL") {
        return Ok(Vec::new());
    }
    let mut set: Vec<String> = defaults
        .into_iter()
        .filter(|c| !drops.contains(c))
        .collect();
    for cap in adds {
        if !set.contains(&cap) {
            set.push(cap);
        }
    }
    set.sort();
    set.dedup();
    Ok(set)
}

/// Numeric supplemental groups for OCI process.user.additionalGids.
pub fn supplementary_groups(groups: &[i64]) -> Result<Vec<u32>, String> {
    let mut rendered = Vec::with_capacity(groups.len());
    for g in groups {
        rendered.push(
            u32::try_from(*g)
                .map_err(|_| format!("supplemental group must be 0..=u32::MAX, got {g}"))?,
        );
    }
    rendered.sort_unstable();
    rendered.dedup();
    Ok(rendered)
}
