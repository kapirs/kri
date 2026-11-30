//! What the runtime remembers about a pod and a container, and the
//! lifecycle rules each one obeys.
//!
//! A record is pure data: it serializes to disk and is the runtime's
//! only memory across a restart. The methods below are the whole of the
//! CRI lifecycle law — which phase follows which, and what a call on the
//! wrong phase must report — with no IO, so the law is tested directly.

use k8s_cri::v1 as cri;
use serde::{Deserialize, Serialize};

use crate::error::CriError;
use crate::oci;
use crate::spec::{Container, Sandbox};

/// Lifecycle phase of a container. A removed container has no record.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ContainerPhase {
    Created,
    Running,
    Exited,
}

/// Everything known about one container.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContainerRecord {
    pub spec: Container,
    /// Nanoseconds since the epoch.
    pub created_at: i64,
    /// 0 until the container is started.
    pub started_at: i64,
    /// 0 while the container has not exited.
    pub finished_at: i64,
    pub exit_code: i32,
    /// Short, machine-readable last transition cause (`Error`, `OOMKilled`).
    pub reason: String,
    /// Human-readable detail for `reason`.
    pub message: String,
    /// Absolute path of the container's log.
    pub log_path: String,
}

impl ContainerRecord {
    #[must_use]
    pub const fn phase(&self) -> ContainerPhase {
        if self.finished_at != 0 {
            ContainerPhase::Exited
        } else if self.started_at != 0 {
            ContainerPhase::Running
        } else {
            ContainerPhase::Created
        }
    }

    #[must_use]
    pub fn cri_state(&self) -> cri::ContainerState {
        match self.phase() {
            ContainerPhase::Created => cri::ContainerState::ContainerCreated,
            ContainerPhase::Running => cri::ContainerState::ContainerRunning,
            ContainerPhase::Exited => cri::ContainerState::ContainerExited,
        }
    }

    /// A container may be started only from Created. A running one is
    /// reported with the class the kubelet treats as "already done";
    /// an exited one cannot be restarted under CRI.
    pub fn require_startable(&self, id: &str) -> Result<(), CriError> {
        match self.phase() {
            ContainerPhase::Created => Ok(()),
            ContainerPhase::Running => Err(CriError::new(
                crate::error::Code::AlreadyExists,
                format!("container {id} is already running"),
            )),
            ContainerPhase::Exited => Err(CriError::failed_precondition(format!(
                "container {id} has exited and cannot be restarted"
            ))),
        }
    }

    /// Exec, attach, stats and updates need a running container.
    pub fn require_running(&self, id: &str) -> Result<(), CriError> {
        match self.phase() {
            ContainerPhase::Running => Ok(()),
            ContainerPhase::Created => Err(CriError::failed_precondition(format!(
                "container {id} is created, not running"
            ))),
            ContainerPhase::Exited => Err(CriError::failed_precondition(format!(
                "container {id} is not running"
            ))),
        }
    }

    pub fn started(&mut self, now: i64) {
        self.started_at = now;
        self.finished_at = 0;
        self.exit_code = 0;
        self.reason.clear();
        self.message.clear();
    }

    /// Record an exit. `reason` is empty for an ordinary exit.
    pub fn exited(&mut self, code: i32, now: i64, reason: impl Into<String>) {
        if self.started_at == 0 {
            self.started_at = now;
        }
        self.finished_at = now;
        self.exit_code = code;
        self.reason = reason.into();
    }

    /// The resources in effect, for `ContainerStatus.resources`.
    #[must_use]
    pub fn resources(&self) -> cri::LinuxContainerResources {
        let c = &self.spec;
        cri::LinuxContainerResources {
            cpu_period: c.cpu_period,
            cpu_quota: c.cpu_quota,
            cpu_shares: c.cpu_shares,
            memory_limit_in_bytes: c.memory_limit_bytes,
            oom_score_adj: c.oom_score_adj,
            cpuset_cpus: c.cpuset_cpus.clone(),
            cpuset_mems: c.cpuset_mems.clone(),
            hugepage_limits: c
                .hugepage_limits
                .iter()
                .map(|(page_size, limit)| cri::HugepageLimit {
                    page_size: page_size.clone(),
                    limit: *limit,
                })
                .collect(),
            unified: c.unified.clone().into_iter().collect(),
            memory_swap_limit_in_bytes: c.memory_swap_limit_bytes,
        }
    }

    /// Apply a `UpdateContainerResources` request to the stored limits.
    /// Only the fields the request sets are replaced; the CRI message
    /// carries no presence for its scalars, so zero means "unset".
    pub fn update_resources(&mut self, r: &cri::LinuxContainerResources) -> String {
        let c = &mut self.spec;
        c.cpu_period = r.cpu_period;
        c.cpu_quota = r.cpu_quota;
        c.cpu_shares = r.cpu_shares;
        c.memory_limit_bytes = r.memory_limit_in_bytes;
        c.memory_swap_limit_bytes = r.memory_swap_limit_in_bytes;
        c.cpuset_cpus.clone_from(&r.cpuset_cpus);
        c.cpuset_mems.clone_from(&r.cpuset_mems);
        c.hugepage_limits = r
            .hugepage_limits
            .iter()
            .map(|h| (h.page_size.clone(), h.limit))
            .collect();
        c.unified = r
            .unified
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        // The renderer is the single definition of the OCI shape.
        oci::resources_json(&self.spec)
    }
}

/// Lifecycle phase of a pod sandbox.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SandboxPhase {
    /// The sandbox process holds the pod's namespaces.
    Ready,
    /// Stopped: the namespaces are gone, containers cannot be created.
    NotReady,
}

/// Everything known about one pod sandbox.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxRecord {
    pub spec: Sandbox,
    /// Nanoseconds since the epoch.
    pub created_at: i64,
    pub phase: SandboxPhase,
    /// PID of the sandbox process; 0 once it has exited.
    pub pid: u32,
}

impl SandboxRecord {
    #[must_use]
    pub fn cri_state(&self) -> cri::PodSandboxState {
        match self.phase {
            SandboxPhase::Ready => cri::PodSandboxState::SandboxReady,
            SandboxPhase::NotReady => cri::PodSandboxState::SandboxNotready,
        }
    }

    /// Containers can be created only into a ready sandbox.
    pub fn require_ready(&self, id: &str) -> Result<(), CriError> {
        if self.phase == SandboxPhase::Ready {
            Ok(())
        } else {
            Err(CriError::failed_precondition(format!(
                "sandbox {id} is not ready"
            )))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn container() -> ContainerRecord {
        ContainerRecord {
            spec: Container {
                argv: vec!["/bin/sh".to_owned()],
                ..Default::default()
            },
            created_at: 1,
            started_at: 0,
            finished_at: 0,
            exit_code: 0,
            reason: String::new(),
            message: String::new(),
            log_path: String::new(),
        }
    }

    fn sandbox() -> SandboxRecord {
        SandboxRecord {
            spec: Sandbox {
                id: "a".to_owned(),
                namespace: "default".to_owned(),
                name: "web".to_owned(),
                uid: "u".to_owned(),
                attempt: 0,
                ..Default::default()
            },
            created_at: 1,
            phase: SandboxPhase::Ready,
            pid: 7,
        }
    }

    /// CRI requirement: CreateContainer → StartContainer → exit is the
    /// only legal lifecycle; the phase follows the timestamps alone.
    #[test]
    fn created_running_exited_follow_the_timestamps() {
        let mut c = container();
        assert_eq!(c.phase(), ContainerPhase::Created);
        assert_eq!(c.cri_state(), cri::ContainerState::ContainerCreated);
        c.started(10);
        assert_eq!(c.phase(), ContainerPhase::Running);
        c.exited(3, 20, "");
        assert_eq!(c.phase(), ContainerPhase::Exited);
        assert_eq!(c.exit_code, 3);
        assert_eq!(c.cri_state(), cri::ContainerState::ContainerExited);
    }

    /// CRI requirement: StartContainer on a running container reports
    /// AlreadyExists and leaves the first start time intact.
    #[test]
    fn start_on_running_is_already_exists() {
        let mut c = container();
        c.started(10);
        assert_eq!(
            c.require_startable("x").unwrap_err().code,
            crate::error::Code::AlreadyExists
        );
        assert_eq!(c.started_at, 10);
    }

    /// CRI requirement: an exited container cannot be restarted.
    #[test]
    fn start_on_exited_is_refused() {
        let mut c = container();
        c.started(10);
        c.exited(0, 20, "");
        assert_eq!(
            c.require_startable("x").unwrap_err().code,
            crate::error::Code::FailedPrecondition
        );
    }

    /// CRI requirement: exec, attach and stats on anything but a running
    /// container report FailedPrecondition.
    #[test]
    fn running_only_operations_are_refused_when_not_running() {
        let mut c = container();
        assert_eq!(
            c.require_running("x").unwrap_err().code,
            crate::error::Code::FailedPrecondition
        );
        c.started(10);
        assert!(c.require_running("x").is_ok());
        c.exited(137, 20, "OOMKilled");
        assert_eq!(
            c.require_running("x").unwrap_err().code,
            crate::error::Code::FailedPrecondition
        );
        assert_eq!(c.reason, "OOMKilled");
    }

    /// CRI requirement: a container that exits before it was recorded as
    /// started still reports a start time.
    #[test]
    fn exit_without_start_records_the_time() {
        let mut c = container();
        c.exited(1, 30, "");
        assert_eq!(c.started_at, 30);
        assert_eq!(c.finished_at, 30);
    }

    /// CRI requirement: containers can be created only into a ready
    /// sandbox; a stopped sandbox reports FailedPrecondition.
    #[test]
    fn only_a_ready_sandbox_accepts_containers() {
        let mut s = sandbox();
        assert_eq!(s.cri_state(), cri::PodSandboxState::SandboxReady);
        assert!(s.require_ready("a").is_ok());
        s.phase = SandboxPhase::NotReady;
        s.pid = 0;
        assert_eq!(s.cri_state(), cri::PodSandboxState::SandboxNotready);
        assert_eq!(
            s.require_ready("a").unwrap_err().code,
            crate::error::Code::FailedPrecondition
        );
    }

    /// CRI requirement: UpdateContainerResources replaces every limit it
    /// carries, and the stored limits are what the OCI runtime is given.
    #[test]
    fn update_resources_replaces_limits() {
        let mut c = container();
        c.update_resources(&cri::LinuxContainerResources {
            cpu_quota: 50000,
            cpu_period: 100_000,
            memory_limit_in_bytes: 1 << 20,
            ..Default::default()
        });
        assert_eq!(c.spec.cpu_quota, 50000);
        assert_eq!(c.resources().memory_limit_in_bytes, 1 << 20);
        let json: serde_json::Value =
            serde_json::from_str(&c.update_resources(&c.resources())).unwrap();
        assert_eq!(json["cpu"]["quota"], 50000);
        assert_eq!(json["memory"]["limit"], 1 << 20);
    }

    /// Requirement: a record round-trips through JSON unchanged, so a
    /// restart loses nothing about a live container.
    #[test]
    fn records_round_trip() {
        let c = container();
        assert_eq!(
            serde_json::from_str::<ContainerRecord>(&serde_json::to_string(&c).unwrap()).unwrap(),
            c
        );
        let s = sandbox();
        assert_eq!(
            serde_json::from_str::<SandboxRecord>(&serde_json::to_string(&s).unwrap()).unwrap(),
            s
        );
    }
}
