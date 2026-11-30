//! Pure, testable CRI lifecycle state machines.
//!
//! The CRI contract defines legal container and sandbox transitions without
//! reference to crun, images, or a runtime process. These types encode that
//! contract so correctness can be checked without a container runtime.

use crate::ContainerStateSnapshot;
use crate::interface::{CriError, Verb};

/// Lifecycle of one container under the CRI contract.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ContainerPhase {
    /// No container with this ID is registered, or it was removed.
    Removed,
    /// CreateContainer succeeded; StartContainer has not run.
    Created,
    /// StartContainer succeeded. `started_at` is nanoseconds since the epoch.
    Running { started_at: i64, pid: u32 },
    /// The container stopped. `finished_at` is nanoseconds since the epoch;
    /// `exit_code` is the observed process result.
    Exited {
        started_at: i64,
        finished_at: i64,
        exit_code: i32,
    },
}

/// Lifecycle of one pod sandbox under the CRI contract.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SandboxPhase {
    /// No sandbox with this ID is registered, or it was removed.
    Removed,
    /// RunPodSandbox succeeded.
    Ready,
    /// StopPodSandbox succeeded.
    Stopped,
}

/// CRI-relevant status fields of a container, independent of any process.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ContainerStatus {
    pub state: ContainerStateSnapshot,
    pub pid: Option<u32>,
    pub started_at: Option<i64>,
    pub finished_at: Option<i64>,
    pub exit_code: Option<i32>,
}

fn err(verb: Verb, message: &str) -> CriError {
    CriError {
        verb,
        message: message.to_owned(),
    }
}

/// Pure state machine for the CRI container lifecycle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContainerMachine {
    phase: ContainerPhase,
}

impl Default for ContainerMachine {
    fn default() -> Self {
        Self {
            phase: ContainerPhase::Removed,
        }
    }
}

impl ContainerMachine {
    /// A container ID with no registered lifecycle (absent).
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub const fn phase(&self) -> &ContainerPhase {
        &self.phase
    }

    /// PID of a running container, if one has been started.
    #[must_use]
    pub const fn pid(&self) -> Option<u32> {
        match self.phase {
            ContainerPhase::Running { pid, .. } => Some(pid),
            _ => None,
        }
    }

    /// Register a container. Repeating CreateContainer on an already-created
    /// container is a no-op; a live or exited container must be removed first.
    pub fn create(&mut self) -> Result<(), CriError> {
        match self.phase {
            ContainerPhase::Removed => {
                self.phase = ContainerPhase::Created;
                Ok(())
            }
            ContainerPhase::Created => Ok(()),
            ContainerPhase::Running { .. } | ContainerPhase::Exited { .. } => Err(err(
                Verb::CreateContainer,
                "container already exists and must be removed before re-create",
            )),
        }
    }

    /// Start a created container. Repeating StartContainer on a running
    /// container keeps the first PID and start time. An exited container
    /// cannot be restarted under CRI.
    pub fn start(&mut self, pid: u32, now: i64) -> Result<(), CriError> {
        match self.phase {
            ContainerPhase::Created => {
                self.phase = ContainerPhase::Running {
                    started_at: now,
                    pid,
                };
                Ok(())
            }
            ContainerPhase::Running { .. } => Ok(()),
            ContainerPhase::Exited { .. } => Err(err(
                Verb::StartContainer,
                "exited container cannot be restarted",
            )),
            ContainerPhase::Removed => Err(err(Verb::StartContainer, "container does not exist")),
        }
    }

    /// Stop a container. A created container stops with the given exit code.
    /// Repeating StopContainer on an exited or removed container is a no-op.
    pub fn stop(&mut self, exit_code: i32, now: i64) -> Result<(), CriError> {
        match self.phase {
            ContainerPhase::Created => {
                self.phase = ContainerPhase::Exited {
                    started_at: 0,
                    finished_at: now,
                    exit_code,
                };
                Ok(())
            }
            ContainerPhase::Running { started_at, .. } => {
                self.phase = ContainerPhase::Exited {
                    started_at,
                    finished_at: now,
                    exit_code,
                };
                Ok(())
            }
            ContainerPhase::Exited { .. } | ContainerPhase::Removed => Ok(()),
        }
    }

    /// Remove a container from any phase. Idempotent.
    pub fn remove(&mut self) -> Result<(), CriError> {
        self.phase = ContainerPhase::Removed;
        Ok(())
    }

    /// CRI status fields for the current phase.
    #[must_use]
    pub fn status(&self) -> ContainerStatus {
        match self.phase {
            ContainerPhase::Removed => ContainerStatus {
                state: ContainerStateSnapshot::Exited,
                pid: None,
                started_at: None,
                finished_at: None,
                exit_code: None,
            },
            ContainerPhase::Created => ContainerStatus {
                state: ContainerStateSnapshot::Created,
                pid: None,
                started_at: None,
                finished_at: None,
                exit_code: None,
            },
            ContainerPhase::Running { started_at, pid } => ContainerStatus {
                state: ContainerStateSnapshot::Running,
                pid: Some(pid),
                started_at: Some(started_at),
                finished_at: None,
                exit_code: None,
            },
            ContainerPhase::Exited {
                started_at,
                finished_at,
                exit_code,
            } => ContainerStatus {
                state: ContainerStateSnapshot::Exited,
                pid: None,
                started_at: Some(started_at),
                finished_at: Some(finished_at),
                exit_code: Some(exit_code),
            },
        }
    }
}

/// Pure state machine for the CRI pod sandbox lifecycle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SandboxMachine {
    phase: SandboxPhase,
}

impl Default for SandboxMachine {
    fn default() -> Self {
        Self {
            phase: SandboxPhase::Removed,
        }
    }
}

impl SandboxMachine {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub const fn phase(&self) -> SandboxPhase {
        self.phase
    }

    /// RunPodSandbox makes the sandbox ready; repeating it is a no-op.
    pub fn run(&mut self) -> Result<(), CriError> {
        match self.phase {
            SandboxPhase::Removed => {
                self.phase = SandboxPhase::Ready;
                Ok(())
            }
            SandboxPhase::Ready | SandboxPhase::Stopped => Ok(()),
        }
    }

    /// StopPodSandbox moves a ready sandbox to stopped and is idempotent.
    pub fn stop(&mut self) -> Result<(), CriError> {
        match self.phase {
            SandboxPhase::Ready | SandboxPhase::Stopped | SandboxPhase::Removed => {
                self.phase = SandboxPhase::Stopped;
                Ok(())
            }
        }
    }

    /// RemovePodSandbox is legal from any phase and is idempotent.
    pub fn remove(&mut self) -> Result<(), CriError> {
        self.phase = SandboxPhase::Removed;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_ok(result: &Result<(), CriError>) {
        assert!(result.is_ok(), "unexpected transition error: {result:?}");
    }

    /// CRI requirement: CreateContainer registers a new container in Created.
    #[test]
    fn create_from_absent_yields_created() {
        let mut machine = ContainerMachine::new();
        assert_eq!(machine.phase(), &ContainerPhase::Removed);
        assert_ok(&machine.create());
        assert_eq!(machine.phase(), &ContainerPhase::Created);
    }

    /// CRI requirement: CreateContainer for an already-created container is
    /// idempotent and does not reset its lifecycle.
    #[test]
    fn create_is_idempotent_for_created_container() {
        let mut machine = ContainerMachine::new();
        assert_ok(&machine.create());
        assert_ok(&machine.create());
        assert_eq!(machine.phase(), &ContainerPhase::Created);
    }

    /// CRI requirement: a live or exited container ID cannot be recreated
    /// without an intervening RemoveContainer.
    #[test]
    fn create_rejects_existing_live_container() {
        let mut machine = ContainerMachine::new();
        assert_ok(&machine.create());
        assert_ok(&machine.start(11, 100));
        assert!(machine.create().is_err());
        assert_eq!(
            machine.phase(),
            &ContainerPhase::Running {
                started_at: 100,
                pid: 11
            }
        );
        assert_ok(&machine.stop(0, 200));
        assert!(machine.create().is_err());
    }

    /// CRI requirement: CreateContainer -> StartContainer -> StopContainer ->
    /// RemoveContainer is the legal lifecycle of a container.
    #[test]
    fn legal_lifecycle_create_start_stop_remove() {
        let mut machine = ContainerMachine::new();
        assert_ok(&machine.create());
        assert_ok(&machine.start(42, 1_000));
        assert_eq!(
            machine.phase(),
            &ContainerPhase::Running {
                started_at: 1_000,
                pid: 42
            }
        );
        assert_ok(&machine.stop(7, 2_000));
        assert_eq!(
            machine.phase(),
            &ContainerPhase::Exited {
                started_at: 1_000,
                finished_at: 2_000,
                exit_code: 7
            }
        );
        assert_ok(&machine.remove());
        assert_eq!(machine.phase(), &ContainerPhase::Removed);
    }

    /// CRI requirement: StopContainer on an unknown/removed container
    /// succeeds without changing state.
    #[test]
    fn stop_is_idempotent_on_unknown_container() {
        let mut machine = ContainerMachine::new();
        assert_ok(&machine.stop(1, 10));
        assert_eq!(machine.phase(), &ContainerPhase::Removed);
        assert_ok(&machine.create());
        assert_ok(&machine.start(5, 20));
        assert_ok(&machine.stop(0, 30));
        assert_ok(&machine.remove());
        assert_ok(&machine.stop(9, 40));
        assert_eq!(machine.phase(), &ContainerPhase::Removed);
    }

    /// CRI requirement: StopContainer on an already-exited container is
    /// idempotent and preserves the observed exit code and finish time.
    #[test]
    fn stop_is_idempotent_on_exited_container() {
        let mut machine = ContainerMachine::new();
        assert_ok(&machine.create());
        assert_ok(&machine.start(9, 100));
        assert_ok(&machine.stop(3, 200));
        assert_ok(&machine.stop(99, 999));
        assert_eq!(
            machine.phase(),
            &ContainerPhase::Exited {
                started_at: 100,
                finished_at: 200,
                exit_code: 3
            }
        );
    }

    /// CRI requirement: an exited container cannot be restarted;
    /// StartContainer must fail without changing the phase.
    #[test]
    fn start_on_exited_container_is_rejected() {
        let mut machine = ContainerMachine::new();
        assert_ok(&machine.create());
        assert_ok(&machine.start(1, 10));
        assert_ok(&machine.stop(0, 20));
        let before = machine.clone();
        assert!(machine.start(2, 30).is_err());
        assert_eq!(machine, before);
    }

    /// CRI requirement: repeating StartContainer on a running container is
    /// idempotent and keeps the first PID and start time.
    #[test]
    fn double_start_keeps_first_pid_and_started_at() {
        let mut machine = ContainerMachine::new();
        assert_ok(&machine.create());
        assert_ok(&machine.start(100, 500));
        assert_ok(&machine.start(200, 600));
        assert_eq!(
            machine.phase(),
            &ContainerPhase::Running {
                started_at: 500,
                pid: 100
            }
        );
    }

    /// CRI requirement: stopping a created-but-never-started container is
    /// legal and records exit code 0.
    #[test]
    fn stop_on_created_container_records_zero_exit_code() {
        let mut machine = ContainerMachine::new();
        assert_ok(&machine.create());
        assert_ok(&machine.stop(0, 777));
        assert_eq!(
            machine.phase(),
            &ContainerPhase::Exited {
                started_at: 0,
                finished_at: 777,
                exit_code: 0
            }
        );
    }

    /// CRI requirement: status reports the fields relevant to each phase and
    /// only those fields (no PID before start, no exit code before stop).
    #[test]
    fn status_fields_at_each_phase() {
        let mut machine = ContainerMachine::new();
        assert_eq!(
            machine.status(),
            ContainerStatus {
                state: ContainerStateSnapshot::Exited,
                pid: None,
                started_at: None,
                finished_at: None,
                exit_code: None
            }
        );
        assert_ok(&machine.create());
        assert_eq!(
            machine.status(),
            ContainerStatus {
                state: ContainerStateSnapshot::Created,
                pid: None,
                started_at: None,
                finished_at: None,
                exit_code: None
            }
        );
        assert_ok(&machine.start(33, 1_000));
        assert_eq!(
            machine.status(),
            ContainerStatus {
                state: ContainerStateSnapshot::Running,
                pid: Some(33),
                started_at: Some(1_000),
                finished_at: None,
                exit_code: None
            }
        );
        assert_ok(&machine.stop(4, 2_000));
        assert_eq!(
            machine.status(),
            ContainerStatus {
                state: ContainerStateSnapshot::Exited,
                pid: None,
                started_at: Some(1_000),
                finished_at: Some(2_000),
                exit_code: Some(4)
            }
        );
        assert_ok(&machine.remove());
        assert_eq!(machine.status().state, ContainerStateSnapshot::Exited);
        assert_eq!(machine.status().exit_code, None);
    }

    /// CRI requirement: RemoveContainer is legal from every phase and is
    /// idempotent.
    #[test]
    fn remove_from_any_phase_is_idempotent() {
        for seed in [0, 1, 2, 3] {
            let mut machine = ContainerMachine::new();
            match seed {
                1 => {
                    assert_ok(&machine.create());
                }
                2 => {
                    assert_ok(&machine.create());
                    assert_ok(&machine.start(1, 1));
                }
                3 => {
                    assert_ok(&machine.create());
                    assert_ok(&machine.start(1, 1));
                    assert_ok(&machine.stop(0, 2));
                }
                _ => {}
            }
            assert_ok(&machine.remove());
            assert_ok(&machine.remove());
            assert_eq!(machine.phase(), &ContainerPhase::Removed);
        }
    }

    /// CRI requirement: RunPodSandbox -> StopPodSandbox -> RemovePodSandbox
    /// is the legal lifecycle of a sandbox.
    #[test]
    fn sandbox_legal_lifecycle() {
        let mut machine = SandboxMachine::new();
        assert_eq!(machine.phase(), SandboxPhase::Removed);
        assert_ok(&machine.run());
        assert_eq!(machine.phase(), SandboxPhase::Ready);
        assert_ok(&machine.stop());
        assert_eq!(machine.phase(), SandboxPhase::Stopped);
        assert_ok(&machine.remove());
        assert_eq!(machine.phase(), SandboxPhase::Removed);
    }

    /// CRI requirement: StopPodSandbox is idempotent on a stopped or
    /// already-removed sandbox.
    #[test]
    fn sandbox_stop_is_idempotent() {
        let mut machine = SandboxMachine::new();
        assert_ok(&machine.run());
        assert_ok(&machine.stop());
        assert_ok(&machine.stop());
        assert_eq!(machine.phase(), SandboxPhase::Stopped);
        assert_ok(&machine.remove());
        assert_ok(&machine.stop());
        assert_eq!(machine.phase(), SandboxPhase::Stopped);
    }

    /// CRI requirement: RemovePodSandbox is legal from any phase and is
    /// idempotent; a removed sandbox can be run again.
    #[test]
    fn sandbox_remove_is_idempotent_from_any_phase() {
        for seed in [0, 1, 2] {
            let mut machine = SandboxMachine::new();
            match seed {
                1 => {
                    assert_ok(&machine.run());
                }
                2 => {
                    assert_ok(&machine.run());
                    assert_ok(&machine.stop());
                }
                _ => {}
            }
            assert_ok(&machine.remove());
            assert_ok(&machine.remove());
            assert_eq!(machine.phase(), SandboxPhase::Removed);
            assert_ok(&machine.run());
            assert_eq!(machine.phase(), SandboxPhase::Ready);
        }
    }
}
