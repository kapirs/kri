//! Process identity helpers shared by the bundle renderer and the CRI
//! layer: the CRI identity is the crun container ID and the OCI bundle
//! directory name directly.

use crate::spec::Container;

/// Capabilities every unprivileged container has, matching what CRI-O,
/// containerd and Docker grant by default. A kubelet's `drop: [ALL]`
/// removes them all; anything else must be added explicitly.
const KEEP_CAPS: &[&str] = &[
    "CAP_AUDIT_WRITE",
    "CAP_CHOWN",
    "CAP_DAC_OVERRIDE",
    "CAP_FOWNER",
    "CAP_FSETID",
    "CAP_KILL",
    "CAP_MKNOD",
    "CAP_NET_BIND_SERVICE",
    "CAP_NET_RAW",
    "CAP_SETFCAP",
    "CAP_SETGID",
    "CAP_SETPCAP",
    "CAP_SETUID",
    "CAP_SYS_CHROOT",
];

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

/// Numeric UID/GID of the container process. An unset field means the
/// image's user, resolved when the container was created, or root when
/// the image declares none — the CRI contract. Out-of-range values are
/// rejected instead of wrapping into a different user.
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
        pick(container.run_as_user, 0, "runAsUser")?,
        pick(container.run_as_group, 0, "runAsGroup")?,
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
    let defaults: Vec<String> = KEEP_CAPS.iter().map(|c| (*c).to_owned()).collect();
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

/// Capabilities granted through `add_ambient_capabilities`: kept across
/// non-root `execve`, so they must also be inheritable and permitted.
/// An ambient capability the container does not hold is dropped rather
/// than granted.
pub fn ambient_capabilities(container: &Container) -> Result<Vec<String>, String> {
    if container.privileged {
        return Ok(Vec::new());
    }
    let held = capability_set(container)?;
    let mut ambient = Vec::new();
    for cap in &container.cap_add_ambient {
        let cap = cap_name(cap)?;
        if held.contains(&cap) && !ambient.contains(&cap) {
            ambient.push(cap);
        }
    }
    Ok(ambient)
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
