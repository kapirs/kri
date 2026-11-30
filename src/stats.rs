//! Live cgroup v2 resource stats for containers supervised by crun.
//!
//! The PID comes from the engine live container state; metrics are read
//! from that process cgroup v2 files under /sys/fs/cgroup. No values are
//! invented: when a metric cannot be read the caller gets FailedPrecondition.

use std::path::{Path, PathBuf};

use k8s_cri::v1 as cri;

use crate::exec::{ExecConfig, ExecError};

/// cgroup v2 root. Tests and hosts may override the mount point.
pub const DEFAULT_CGROUP_ROOT: &str = "/sys/fs/cgroup";

/// Parsed cpu.stat: cumulative CPU time in nanoseconds.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CpuStat {
    pub usage_ns: u64,
}

/// Parse the cpu.stat format: one key/value pair per line. Only
/// usage_usec is consumed (microseconds -> nanoseconds); unknown keys
/// are ignored so new kernel counters do not break parsing.
#[must_use]
pub fn parse_cpu_stat(text: &str) -> Option<CpuStat> {
    let usec = text.lines().find_map(|line| {
        let mut parts = line.split_whitespace();
        let key = parts.next()?;
        let value = parts.next()?;
        (key == "usage_usec")
            .then(|| value.parse::<u64>().ok())
            .flatten()
    })?;
    Some(CpuStat {
        usage_ns: usec.saturating_mul(1_000),
    })
}

/// Parse memory.current: a single decimal byte count.
#[must_use]
pub fn parse_memory_current(text: &str) -> Option<u64> {
    text.trim().parse::<u64>().ok()
}

/// Parse pids.current: a single decimal process count.
#[must_use]
pub fn parse_pids_current(text: &str) -> Option<u64> {
    text.trim().parse::<u64>().ok()
}

/// Parse /sys/class/net statistics counters; both directions required.
#[must_use]
pub fn parse_network_bytes(rx: &str, tx: &str) -> Option<(u64, u64)> {
    Some((
        rx.trim().parse::<u64>().ok()?,
        tx.trim().parse::<u64>().ok()?,
    ))
}

/// Resolve the live cgroup directory from the process own /proc entry.
/// No slice layout is assumed: crun chooses the cgroup path.
fn unit_cgroup(root: &Path, unit: &str, pid: u32) -> PathBuf {
    let proc = format!("/proc/{pid}/cgroup");
    let from_proc = std::fs::read_to_string(&proc).ok().and_then(|text| {
        text.lines().find_map(|line| {
            let mut parts = line.split(':');
            let hierarchy = parts.next()?;
            let _controllers = parts.next()?;
            let cgroup = parts.next()?;
            (hierarchy == "0" && !cgroup.is_empty())
                .then(|| root.join(cgroup.trim_start_matches('/')))
        })
    });
    from_proc
        .filter(|p| p.join("cpu.stat").exists())
        .unwrap_or_else(|| root.join(unit))
}

/// Read a live metric, failing the precondition when it is absent.
async fn read_metric(path: &Path, what: &str) -> Result<String, ExecError> {
    tokio::fs::read_to_string(path).await.map_err(|e| {
        ExecError::FailedPrecondition(format!("cannot read {what} at {}: {e}", path.display()))
    })
}

/// Live metrics for one container.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LiveMetrics {
    pub timestamp: i64,
    pub cpu_ns: u64,
    pub memory_bytes: u64,
    pub pids: u64,
}

/// Resolve the container PID from the engine and read its cgroup v2 metrics.
pub async fn unit_metrics(
    config: &ExecConfig,
    cgroup_root: &Path,
    unit: &str,
) -> Result<LiveMetrics, ExecError> {
    let pid = crate::exec::main_pid(config, unit).await?;
    let dir = unit_cgroup(cgroup_root, unit, pid);
    let cpu = parse_cpu_stat(&read_metric(&dir.join("cpu.stat"), "cpu.stat").await?).ok_or_else(
        || {
            ExecError::FailedPrecondition(format!(
                "{} has no usage_usec",
                dir.join("cpu.stat").display()
            ))
        },
    )?;
    let memory =
        parse_memory_current(&read_metric(&dir.join("memory.current"), "memory.current").await?)
            .ok_or_else(|| {
                ExecError::FailedPrecondition(format!(
                    "{} is not a decimal byte count",
                    dir.join("memory.current").display()
                ))
            })?;
    let pids = parse_pids_current(&read_metric(&dir.join("pids.current"), "pids.current").await?)
        .ok_or_else(|| {
        ExecError::FailedPrecondition(format!(
            "{} is not a decimal count",
            dir.join("pids.current").display()
        ))
    })?;
    let timestamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(1, |d| {
            i64::try_from(d.as_nanos()).unwrap_or(i64::MAX).max(1)
        });
    Ok(LiveMetrics {
        timestamp,
        cpu_ns: cpu.usage_ns,
        memory_bytes: memory,
        pids,
    })
}

fn uint64_value(value: u64) -> cri::UInt64Value {
    cri::UInt64Value { value }
}

/// Build CRI ContainerStats from live metrics. No field is guessed.
#[must_use]
pub fn container_stats(
    attributes: cri::ContainerAttributes,
    m: LiveMetrics,
) -> cri::ContainerStats {
    cri::ContainerStats {
        attributes: Some(attributes),
        cpu: Some(cri::CpuUsage {
            timestamp: m.timestamp,
            usage_core_nano_seconds: Some(uint64_value(m.cpu_ns)),
            usage_nano_cores: None,
        }),
        memory: Some(cri::MemoryUsage {
            timestamp: m.timestamp,
            working_set_bytes: Some(uint64_value(m.memory_bytes)),
            usage_bytes: Some(uint64_value(m.memory_bytes)),
            ..Default::default()
        }),
        ..Default::default()
    }
}

/// Build PodSandboxStats from live metrics, container stats and optional
/// host network counters.
#[must_use]
pub fn pod_sandbox_stats(
    attributes: cri::PodSandboxAttributes,
    m: LiveMetrics,
    containers: Vec<cri::ContainerStats>,
    network: Option<cri::NetworkUsage>,
) -> cri::PodSandboxStats {
    cri::PodSandboxStats {
        attributes: Some(attributes),
        linux: Some(cri::LinuxPodSandboxStats {
            cpu: Some(cri::CpuUsage {
                timestamp: m.timestamp,
                usage_core_nano_seconds: Some(uint64_value(m.cpu_ns)),
                usage_nano_cores: None,
            }),
            memory: Some(cri::MemoryUsage {
                timestamp: m.timestamp,
                working_set_bytes: Some(uint64_value(m.memory_bytes)),
                usage_bytes: Some(uint64_value(m.memory_bytes)),
                ..Default::default()
            }),
            network,
            process: Some(cri::ProcessUsage {
                timestamp: m.timestamp,
                process_count: Some(uint64_value(m.pids)),
            }),
            containers,
        }),
        windows: None,
    }
}

/// Best-effort network counters from a named host interface. Returns None
/// when the interface or counters are unavailable: pod network stats are
/// optional in CRI and must not be fabricated.
#[must_use]
pub fn network_usage(interface: &str, timestamp: i64) -> Option<cri::NetworkUsage> {
    let base = Path::new("/sys/class/net")
        .join(interface)
        .join("statistics");
    let rx = std::fs::read_to_string(base.join("rx_bytes")).ok()?;
    let tx = std::fs::read_to_string(base.join("tx_bytes")).ok()?;
    let (rx_bytes, tx_bytes) = parse_network_bytes(&rx, &tx)?;
    Some(cri::NetworkUsage {
        timestamp,
        default_interface: Some(cri::NetworkInterfaceUsage {
            name: interface.to_owned(),
            rx_bytes: Some(uint64_value(rx_bytes)),
            tx_bytes: Some(uint64_value(tx_bytes)),
            ..Default::default()
        }),
        ..Default::default()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Requirement: cpu.stat usage_usec is converted to nanoseconds with
    /// saturation, and unrelated kernel counters are ignored.
    #[test]
    fn cpu_stat_parses_usage_and_ignores_unknown_keys() {
        let text = "usage_usec 1234\nuser_usec 9999\nsystem_usec 1\nnr_periods 4\n";
        assert_eq!(
            parse_cpu_stat(text),
            Some(CpuStat {
                usage_ns: 1_234_000
            })
        );
        assert_eq!(
            parse_cpu_stat("usage_usec 18446744073709551615\n"),
            Some(CpuStat { usage_ns: u64::MAX })
        );
        assert_eq!(parse_cpu_stat("user_usec 12\n"), None);
        assert_eq!(parse_cpu_stat("usage_usec not-a-number\n"), None);
    }

    /// Requirement: memory.current and pids.current are decimal byte/process
    /// counts; whitespace is tolerated but non-numeric input is rejected.
    #[test]
    fn scalar_cgroup_files_are_strict_decimals() {
        assert_eq!(parse_memory_current(" 4096 \n"), Some(4096));
        assert_eq!(parse_memory_current("max\n"), None);
        assert_eq!(parse_pids_current("7\n"), Some(7));
        assert_eq!(parse_pids_current("-1\n"), None);
    }

    /// Requirement: network stats require both counters; a missing counter
    /// yields no stats rather than a zero-filled guess.
    #[test]
    fn network_counters_require_both_directions() {
        assert_eq!(parse_network_bytes("10\n", "20\n"), Some((10, 20)));
        assert_eq!(parse_network_bytes("10\n", "nope\n"), None);
    }

    /// Requirement: CRI timestamps are positive and cumulative CPU usage
    /// maps to usage_core_nano_seconds in nanoseconds.
    #[test]
    fn container_stats_carry_live_values_and_positive_timestamp() {
        let m = LiveMetrics {
            timestamp: 42,
            cpu_ns: 9_000,
            memory_bytes: 1024,
            pids: 3,
        };
        let stats = container_stats(
            cri::ContainerAttributes {
                id: "c1".to_owned(),
                ..Default::default()
            },
            m,
        );
        assert_eq!(stats.attributes.map(|a| a.id), Some("c1".to_owned()));
        let cpu = stats.cpu.unwrap();
        assert_eq!(cpu.timestamp, 42);
        assert_eq!(cpu.usage_core_nano_seconds.unwrap().value, 9_000);
        let mem = stats.memory.unwrap();
        assert_eq!(mem.working_set_bytes.unwrap().value, 1024);
        assert_eq!(mem.usage_bytes.unwrap().value, 1024);
    }
}
