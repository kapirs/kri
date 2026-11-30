//! cgroup v2 bookkeeping: one cgroup per container under the pod's
//! parent, controllers enabled down the tree, and the usage reads the
//! stats layer reports.

use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use kri_core::io::{CgroupMetrics, IoError};

/// The usual cgroup v2 mount point, overridable with `KRI_CGROUP_ROOT`.
pub const DEFAULT_CGROUP_ROOT: &str = "/sys/fs/cgroup";

fn context(e: &std::io::Error, what: &str) -> IoError {
    IoError::Failed(format!("{what}: {e}"))
}

/// The cgroup v2 tree the runtime manages.
#[derive(Debug)]
pub struct Cgroups {
    root: PathBuf,
}

impl Cgroups {
    #[must_use]
    pub fn new() -> Self {
        Self::with_root(
            std::env::var("KRI_CGROUP_ROOT").unwrap_or_else(|_| DEFAULT_CGROUP_ROOT.to_owned()),
        )
    }

    #[must_use]
    pub fn with_root(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    fn path(&self, rel: &str) -> PathBuf {
        self.root.join(rel.trim_start_matches('/'))
    }

    async fn read(&self, rel: &str, file: &str) -> Result<String, IoError> {
        tokio::fs::read_to_string(self.path(rel).join(file))
            .await
            .map(|s| s.trim().to_owned())
            .map_err(|e| context(&e, "read cgroup"))
    }

    async fn write(&self, rel: &str, file: &str, contents: &str) -> Result<(), IoError> {
        tokio::fs::write(self.path(rel).join(file), contents)
            .await
            .map_err(|e| context(&e, "write cgroup"))
    }

    /// Create the cgroup at `rel` and enable the controllers every
    /// level needs. Controllers only pass down a hierarchy once enabled
    /// in the parent's `cgroup.subtree_control`, so each level from the
    /// root is written.
    pub async fn create(&self, rel: &str) -> Result<(), IoError> {
        let rel = rel.trim_start_matches('/');
        if rel.is_empty() {
            return Ok(());
        }
        // Enable controllers down the chain, skipping the level that
        // will hold processes directly.
        let mut acc = String::new();
        let mut levels: Vec<&str> = rel.split('/').collect();
        if let Some(last) = levels.last() {
            let leaf = *last;
            levels.pop();
            for level in levels {
                if !level.is_empty() {
                    acc.push('/');
                    acc.push_str(level);
                }
                for controller in ["memory", "cpu", "pids", "cpuset", "io"] {
                    let _ = self
                        .write(
                            acc.trim_start_matches('/'),
                            "cgroup.subtree_control",
                            &format!("+{controller}"),
                        )
                        .await;
                }
            }
            acc.push('/');
            acc.push_str(leaf);
        }
        let target = acc.trim_start_matches('/');
        tokio::fs::create_dir_all(self.path(target))
            .await
            .map_err(|e| context(&e, "create cgroup"))?;
        Ok(())
    }

    /// Remove a cgroup. Succeeds when absent; a cgroup that still holds
    /// processes is left alone rather than force-killed here.
    pub async fn release(&self, rel: &str) -> Result<(), IoError> {
        let rel = rel.trim_start_matches('/');
        if rel.is_empty() {
            return Ok(());
        }
        match tokio::fs::remove_dir(self.path(rel)).await {
            Ok(()) | Err(_) => Ok(()),
        }
    }

    /// Live usage of one cgroup.
    ///
    /// # Errors
    ///
    /// The cgroup does not exist (its container never ran here) or a
    /// read failed.
    pub async fn stats(&self, rel: &str) -> Result<CgroupMetrics, IoError> {
        let rel = rel.trim_start_matches('/');
        let cpu_stat = self.read(rel, "cpu.stat").await?;
        let mut usage_nano = 0_u64;
        for line in cpu_stat.lines() {
            if let Some(value) = line.strip_prefix("usage_usec ") {
                usage_nano = value.trim().parse().unwrap_or(0) * 1000;
            }
        }
        let mem_current: u64 = self
            .read(rel, "memory.current")
            .await
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        let _ = mem_current;
        let mem_stat = self.read(rel, "memory.stat").await.unwrap_or_default();
        let mut anon = 0_u64;
        let mut file = 0_u64;
        let mut inactive = 0_u64;
        for line in mem_stat.lines() {
            let mut parts = line.split_whitespace();
            let (Some(key), Some(value)) = (parts.next(), parts.next()) else {
                continue;
            };
            let parsed = value.parse::<u64>().unwrap_or(0);
            match key {
                "anon" => anon = parsed,
                "file" => file = parsed,
                "inactive_file" => inactive = parsed,
                _ => {}
            }
        }
        // Working set = memory in use that is not reclaimable cache.
        let working = (anon + file).saturating_sub(inactive);
        let limit: i64 = self
            .read(rel, "memory.max")
            .await
            .ok()
            .and_then(|s| {
                if s == "max" {
                    Some(i64::MAX)
                } else {
                    s.parse().ok()
                }
            })
            .unwrap_or(i64::MAX);
        let quota: i64 = self
            .read(rel, "cpu.max")
            .await
            .ok()
            .and_then(|s| {
                let mut words = s.split_whitespace();
                let quota = words.next()?;
                let period: i64 = words.next()?.parse().ok()?;
                match quota {
                    "max" => Some(0),
                    q => q.parse::<i64>().ok().map(|q| q * 1_000_000 / period.max(1)),
                }
            })
            .unwrap_or(0);
        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| i64::try_from(d.as_nanos()).unwrap_or(0));
        Ok(CgroupMetrics {
            timestamp,
            cpu_usage_nano: usage_nano,
            cpu_quota_nano: quota,
            cpu_period_nano: 0,
            memory_working_set_bytes: working,
            memory_limit_bytes: limit,
            rx_bytes: 0,
            tx_bytes: 0,
            rx_errors: 0,
            tx_errors: 0,
        })
    }

    /// Whether cgroup v2 is mounted where this runtime looks for it.
    #[must_use]
    pub fn available(&self) -> bool {
        Path::new(&self.root).join("cgroup.controllers").exists()
    }
}

impl Default for Cgroups {
    fn default() -> Self {
        Self::new()
    }
}
