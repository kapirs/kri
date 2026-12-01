//! The OCI-runtime IO layer: crun is the only runtime.
//!
//! There is no service manager. `create` stages a bundle, `start` forks
//! `crun run` as a child this process supervises — the container's
//! stdout/stderr append to its log file, an optional pipe feeds its
//! stdin — and the exit of that child is the container's exit. Execs
//! are `crun exec` children whose stdio is the exec's streams. A
//! container started by a previous process is adopted through
//! `crun state`; its exit code is no longer observable once its
//! supervising process is gone, so its disappearance is recorded as the
//! SIGKILL code.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use tokio::fs::File as AsyncFile;
use tokio::io::{AsyncReadExt as _, AsyncSeekExt as _, AsyncWriteExt as _, duplex};
use tokio::process::{Child, Command};
use tokio::sync::{Mutex, oneshot};

use kri_core::io::{
    ByteStream, ExecHandle, ExecProcess, IoError, OciState, OciStatus, RunHandle, StdinWriter,
};
use kri_core::logs::Stream;

fn context(e: &std::io::Error, what: &str) -> IoError {
    IoError::Failed(format!("{what}: {e}"))
}

/// One supervised container: its bundle, the `crun run` child while
/// this process owns it, and the init PID crun reported.
struct Supervised {
    bundle: PathBuf,
    child: Option<Child>,
    /// PID of the container's init process (not the crun process).
    pid: u32,
    exit_code: Option<i32>,
    exited: Option<oneshot::Sender<i32>>,
    stdin: Option<StdinWriter>,
    /// Started here (child supervised) versus adopted (exit unwatchable).
    owned: bool,
}

/// The crun-backed container registry and process wrapper.
pub struct Oci {
    root: PathBuf,
    crun: String,
    state: Mutex<BTreeMap<String, Supervised>>,
}

impl std::fmt::Debug for Oci {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Oci")
            .field("root", &self.root)
            .field("crun", &self.crun)
            .finish_non_exhaustive()
    }
}

impl Oci {
    #[must_use]
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self {
            root: root.into(),
            crun: std::env::var("KRI_CRUN_BIN").unwrap_or_else(|_| "crun".to_owned()),
            state: Mutex::new(BTreeMap::new()),
        }
    }

    /// The shared crun state directory: every container, owned or
    /// adopted, is visible here across restarts.
    fn crun_root(&self) -> PathBuf {
        self.root.join("crun")
    }

    async fn crun(&self, args: &[&str]) -> Result<String, IoError> {
        let out = Command::new(&self.crun)
            .arg("--root")
            .arg(self.crun_root())
            .args(args)
            .stdin(Stdio::null())
            .output()
            .await
            .map_err(|e| context(&e, "run crun"))?;
        if out.status.success() {
            return Ok(String::from_utf8_lossy(&out.stdout).into_owned());
        }
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_owned();
        // Case-insensitive: crun phrases the same absence several ways
        // ("container does not exist", "cannot open status file: No
        // such file or directory").
        let lower = stderr.to_lowercase();
        if lower.contains("no such") || lower.contains("not exist") || lower.contains("not found") {
            return Err(IoError::NotFound(stderr));
        }
        Err(IoError::Failed(format!(
            "crun {}: {}",
            args.first().copied().unwrap_or(""),
            stderr
        )))
    }

    /// The state of one container according to crun, which is the truth
    /// across restarts. crun 1.14's `state` only prints the table (no
    /// `--format json`), so parse `id pid status bundle created` off the
    /// first data line.
    async fn crun_state(&self, id: &str) -> Result<OciState, IoError> {
        let out = self.crun(&["state", id]).await?;
        parse_crun_state(&out, id)
    }

    /// Enrich a failed start with crun's own stderr, which the start
    /// run appends to `logs/start-<id>.err`.
    async fn start_error(&self, id: &str, e: IoError) -> IoError {
        let diag = self.root.join("logs").join(format!("start-{id}.err"));
        let detail = tokio::fs::read_to_string(&diag).await.unwrap_or_default();
        if detail.trim().is_empty() {
            return e;
        }
        IoError::Failed(format!(
            "{e}; crun: {}",
            detail.trim().chars().take(400).collect::<String>()
        ))
    }

    /// Create: validate the bundle and record the container as staged.
    pub async fn create(&self, id: &str, bundle: &Path) -> Result<(), IoError> {
        if !bundle.join("config.json").exists() {
            return Err(IoError::InvalidArgument(format!(
                "bundle {} has no config.json",
                bundle.display()
            )));
        }
        if let Err(e) = tokio::fs::metadata(bundle.join("rootfs")).await {
            return Err(IoError::Failed(format!(
                "bundle {} has no rootfs: {e}",
                bundle.display()
            )));
        }
        self.state.lock().await.insert(
            id.to_owned(),
            Supervised {
                bundle: bundle.to_path_buf(),
                child: None,
                pid: 0,
                exit_code: None,
                exited: None,
                stdin: None,
                owned: false,
            },
        );
        Ok(())
    }

    /// Start: fork `crun run` as a supervised child. The container's
    /// stdout and stderr append to `log`; its stdin, when requested, is
    /// the returned pipe.
    #[allow(clippy::too_many_lines)]
    pub async fn start(
        &self,
        id: &str,
        log: Option<&Path>,
        stdin: bool,
        tty: bool,
    ) -> Result<RunHandle, IoError> {
        let bundle = {
            let state = self.state.lock().await;
            state
                .get(id)
                .map(|s| s.bundle.clone())
                .ok_or_else(|| IoError::NotFound(format!("container {id} is not created")))?
        };
        let mut command = Command::new(&self.crun);
        command
            .arg("--root")
            .arg(self.crun_root())
            .arg("run")
            .arg("--bundle")
            .arg(&bundle);
        if tty {
            command.arg("--tty");
        }
        command.arg(id);
        command.stdin(if stdin { Stdio::piped() } else { Stdio::null() });
        let mut log_path: Option<&Path> = None;
        if let Some(path) = log {
            // The streams are pumped into the log as CRI records
            // ("<ts> <stream> F <line>"); the raw fd redirect cannot add
            // the per-line headers the CRI log readers require.
            command.stdout(Stdio::piped());
            command.stderr(Stdio::piped());
            log_path = Some(path);
        } else {
            // No container log: stderr still must not vanish. A failed
            // start is diagnosed from crun's own message (the rollback
            // deletes the bundle before the caller can inspect it).
            let diag = self.root.join("logs").join(format!("start-{id}.err"));
            if let Some(parent) = diag.parent() {
                let _ = tokio::fs::create_dir_all(parent).await;
            }
            let err_file = tokio::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(&diag)
                .await
                .map_err(|e| context(&e, "open start diagnostic log"))?
                .into_std()
                .await;
            command.stdout(Stdio::null());
            command.stderr(Stdio::from(err_file));
        }
        // The crun process and everything under it leave this process's
        // group, so a stop can target the payload without hitting kri.
        command.process_group(0);
        command.kill_on_drop(true);
        let mut child = command.spawn().map_err(|e| context(&e, "spawn crun run"))?;
        let stdin_writer: Option<StdinWriter> =
            child.stdin.take().map(|s| StdinWriter::new(Box::new(s)));
        if let Some(path) = log_path {
            let stdout = child.stdout.take();
            let stderr = child.stderr.take();
            if let Some(out) = stdout {
                tokio::spawn(pump_cri_log(out, path.to_path_buf(), Stream::Stdout));
            }
            if let Some(err) = stderr {
                tokio::spawn(pump_cri_log(err, path.to_path_buf(), Stream::Stderr));
            }
        }
        // The init PID appears once crun has forked the payload. A
        // NotFound in the first polls just means crun has not written
        // its state file yet — retry, and only give up when the polls
        // run out (the child's own stderr explains a real failure).
        let mut pid = 0;
        // 10s of 100ms polls: many sandboxes start at once on small
        // machines, and a slow start is far more common than a hang.
        // A Stopped state is a SUCCESSFUL start of a short-lived
        // container: `crun run` is synchronous and fast-exiting
        // payloads are gone before they are ever observed Running —
        // under CRI that is an Exited container, not a start failure.
        let mut exited: Option<i32> = None;
        for _ in 0..100 {
            // A payload that exits within one poll interval unregisters
            // itself: `crun run` removes the state file at exit, so the
            // registry can report NotFound forever. The run child's own
            // exit is then the only evidence the start happened — a CRI
            // start of an already-Exited container, pid 0. The child's
            // exit code is the payload's (crun run propagates it), so a
            // nonzero exit is still a successful start.
            if let Ok(Some(status)) = child.try_wait() {
                exited = Some(status.code().unwrap_or(-1));
                break;
            }
            match self.crun_state(id).await {
                Ok(state) if state.status == OciStatus::Running && state.pid > 0 => {
                    pid = state.pid;
                    break;
                }
                Ok(state) if state.status == OciStatus::Stopped => {
                    pid = state.pid;
                    exited = Some(-1);
                    break;
                }
                // Registered but not yet running, or not yet in the
                // registry at all: keep polling.
                Ok(_) | Err(IoError::NotFound(_)) => {}
                Err(e) => return Err(self.start_error(id, e).await),
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        if pid == 0 && exited.is_none() {
            let _ = child.start_kill();
            return Err(IoError::Failed(format!(
                "container {id} did not report a pid"
            )));
        }
        if exited.is_some() {
            // The payload is gone; reap the run child so the exit code
            // the CRI layer reports is the real one.
            let code = child.wait().await.map(|s| s.code().unwrap_or(-1));
            if let Ok(code) = code {
                exited = Some(code);
            }
        }
        {
            let mut state = self.state.lock().await;
            let Some(entry) = state.get_mut(id) else {
                let _ = child.start_kill();
                return Err(IoError::NotFound(format!("container {id} vanished")));
            };
            entry.child = Some(child);
            entry.pid = pid;
            entry.stdin.clone_from(&stdin_writer);
            entry.owned = true;
            if let Some(code) = exited {
                entry.exit_code = Some(code);
            }
        }
        Ok(RunHandle {
            pid,
            stdin: stdin_writer,
        })
    }

    /// The effective state of a container: our knowledge plus crun's.
    pub async fn state(&self, id: &str) -> Result<OciState, IoError> {
        let entry = self
            .state
            .lock()
            .await
            .get(id)
            .map(|s| (s.bundle.clone(), s.pid, s.exit_code, s.child.is_some()));
        let Some((bundle, pid, exit_code, owned)) = entry else {
            // Adopt anything crun still runs that we do not remember
            // (this process restarted over it).
            let state = self.crun_state(id).await?;
            self.adopt(id, state.pid).await;
            return Ok(state);
        };
        let _ = bundle;
        if let Some(code) = exit_code {
            return Ok(OciState {
                id: id.to_owned(),
                status: OciStatus::Stopped,
                pid,
                exit_code: Some(code),
            });
        }
        if pid == 0 {
            return Ok(OciState {
                id: id.to_owned(),
                status: OciStatus::Created,
                pid: 0,
                exit_code: None,
            });
        }
        // An owned container's exit is its child's exit; an adopted one
        // is running while its init pid exists.
        if owned || proc_alive(pid) {
            return Ok(OciState {
                id: id.to_owned(),
                status: OciStatus::Running,
                pid,
                exit_code: None,
            });
        }
        // Adopted and gone: the code died with the old process.
        Ok(OciState {
            id: id.to_owned(),
            status: OciStatus::Stopped,
            pid: 0,
            exit_code: Some(137),
        })
    }

    /// Remember a container that runs but is not our child.
    async fn adopt(&self, id: &str, pid: u32) {
        let bundle = self.crun_root().join("bundles").join(id);
        self.state.lock().await.insert(
            id.to_owned(),
            Supervised {
                bundle,
                child: None,
                pid,
                exit_code: None,
                exited: None,
                stdin: None,
                owned: false,
            },
        );
    }

    /// Every container crun knows.
    pub async fn list(&self) -> Result<Vec<OciState>, IoError> {
        let out = self.crun(&["list", "--format", "json"]).await?;
        let value: serde_json::Value = serde_json::from_str(out.trim())
            .map_err(|e| IoError::Failed(format!("crun list: {e}")))?;
        let mut out = Vec::new();
        for item in value.as_array().unwrap_or(&Vec::new()) {
            let Some(id) = item.get("id").and_then(serde_json::Value::as_str) else {
                continue;
            };
            let status = item
                .get("status")
                .and_then(serde_json::Value::as_str)
                .unwrap_or_default();
            let status = match status {
                "created" => OciStatus::Created,
                "running" | "paused" => OciStatus::Running,
                _ => OciStatus::Stopped,
            };
            out.push(OciState {
                id: id.to_owned(),
                status,
                pid: item
                    .get("pid")
                    .and_then(serde_json::Value::as_u64)
                    .and_then(|v| u32::try_from(v).ok())
                    .unwrap_or(0),
                exit_code: None,
            });
        }
        Ok(out)
    }

    /// Deliver a signal. `all` reaches every process of the container.
    pub async fn kill(&self, id: &str, signal: i32, all: bool) -> Result<(), IoError> {
        let pid = {
            let state = self.state.lock().await;
            state.get(id).map_or(0, |s| s.pid)
        };
        // Nothing started yet: no process to signal.
        if pid == 0 {
            return Ok(());
        }
        let refs: Vec<String> = kill_args(id, signal, all);
        let refs: Vec<&str> = refs.iter().map(String::as_str).collect();
        if let Err(e) = self.crun(&refs).await {
            // Idempotent on a container that has already exited.
            let already_stopped = matches!(&e, IoError::NotFound(_))
                || matches!(&e, IoError::Failed(m) if m.contains("not running"));
            if !already_stopped {
                return Err(e);
            }
        }
        Ok(())
    }

    /// Remove the container from crun, killing it when asked.
    pub async fn delete(&self, id: &str, force: bool) -> Result<(), IoError> {
        {
            let mut state = self.state.lock().await;
            if let Some(entry) = state.get_mut(id) {
                entry.stdin = None;
            }
        }
        let mut args = vec!["delete"];
        if force {
            args.push("--force");
        }
        args.push(id);
        match self.crun(&args).await {
            Ok(_) | Err(IoError::NotFound(_)) => {}
            Err(e) => return Err(e),
        }
        self.state.lock().await.remove(id);
        Ok(())
    }

    /// The exit of a container, resolving when it has exited — including
    /// when the exit is only observed later by the reaper.
    pub async fn wait(&self, id: &str) -> Result<i32, IoError> {
        let state = self.state.lock().await;
        let Some(entry) = state.get(id) else {
            return Err(IoError::NotFound(format!("container {id}")));
        };
        if let Some(code) = entry.exit_code {
            return Ok(code);
        }
        let pid = entry.pid;
        let owned = entry.owned && entry.child.is_some();
        drop(state);
        if !owned {
            // An adopted container's exit code died with the old
            // supervising process; poll until the init pid is gone.
            while proc_alive(pid) {
                tokio::time::sleep(Duration::from_millis(250)).await;
            }
            self.record_exit(id, 137).await;
            return Ok(137);
        }
        let rx = {
            let mut state = self.state.lock().await;
            let entry = state
                .get_mut(id)
                .ok_or_else(|| IoError::NotFound(format!("container {id}")))?;
            if let Some(code) = entry.exit_code {
                return Ok(code);
            }
            let (tx, rx) = oneshot::channel();
            entry.exited = Some(tx);
            rx
        };
        match rx.await {
            Ok(code) => Ok(code),
            // The reaper never fires for a deleted container.
            Err(_) => Err(IoError::NotFound(format!("container {id} was removed"))),
        }
    }

    async fn record_exit(&self, id: &str, code: i32) {
        let waiter = {
            let mut state = self.state.lock().await;
            let Some(entry) = state.get_mut(id) else {
                return;
            };
            entry.exit_code = Some(code);
            entry.child = None;
            entry.stdin = None;
            entry.exited.take()
        };
        if let Some(tx) = waiter {
            let _ = tx.send(code);
        }
    }

    /// Poll supervised children and record exits. Spawned once by the
    /// IO layer's constructor; `oci_wait` resolves through it.
    pub fn spawn_reaper(self: &Arc<Self>) {
        let oci = Arc::clone(self);
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_millis(200)).await;
                let mut exits: Vec<(String, i32)> = Vec::new();
                {
                    let mut state = oci.state.lock().await;
                    for (id, entry) in state.iter_mut() {
                        let Some(child) = entry.child.as_mut() else {
                            continue;
                        };
                        if let Ok(Some(status)) = child.try_wait() {
                            let code = status
                                .code()
                                .or_else(|| {
                                    std::os::unix::process::ExitStatusExt::signal(&status)
                                        .map(|s| 128 + s)
                                })
                                .unwrap_or(0);
                            exits.push((id.clone(), code));
                        }
                    }
                }
                for (id, code) in exits {
                    oci.record_exit(&id, code).await;
                }
            }
        });
    }

    /// Start a process inside a running container.
    #[allow(clippy::too_many_lines)]
    pub async fn exec(&self, id: &str, process: &ExecProcess) -> Result<ExecHandle, IoError> {
        let state = self.crun_state(id).await?;
        if state.status != OciStatus::Running {
            return Err(IoError::InvalidState(format!(
                "container {id} is not running"
            )));
        }
        // crun writes the exec'd process's pid here once it has forked:
        // a timeout must kill THAT process, not the crun exec front
        // end — the payload runs in its own process group inside the
        // container's namespaces.
        let pid_file = std::env::temp_dir().join(format!(
            "kri-exec-{}-{}.pid",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        let argv = exec_args(
            Path::new(&self.crun),
            &self.crun_root(),
            id,
            process,
            &pid_file,
        );
        let mut command = Command::new(argv.first().cloned().unwrap_or_default());
        command.args(argv.iter().skip(1));
        command.stdin(if process.stdin {
            Stdio::piped()
        } else {
            Stdio::null()
        });
        command.stdout(Stdio::piped());
        command.stderr(if process.tty {
            Stdio::null()
        } else {
            Stdio::piped()
        });
        command.process_group(0);
        command.kill_on_drop(true);
        let mut child = command
            .spawn()
            .map_err(|e| context(&e, "spawn crun exec"))?;
        let pid = child.id().unwrap_or(0);
        // Poll briefly for the payload's pid; the file appears as soon
        // as crun has forked, well before the process does real work.
        let payload_pid = {
            let mut found = 0_u32;
            for _ in 0..50 {
                if let Ok(v) = std::fs::read_to_string(&pid_file)
                    .unwrap_or_default()
                    .trim()
                    .parse::<u32>()
                {
                    found = v;
                    break;
                }
                if child.try_wait().is_ok_and(|s| s.is_some()) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            let _ = std::fs::remove_file(&pid_file);
            found
        };
        let stdin: Option<StdinWriter> = child.stdin.take().map(|s| StdinWriter::new(Box::new(s)));
        let stdout: ByteStream = Box::pin(
            child
                .stdout
                .take()
                .ok_or_else(|| IoError::Failed("no stdout".to_owned()))?,
        );
        let stderr: ByteStream = if let Some(stderr) = child.stderr.take() {
            Box::pin(stderr)
        } else {
            // A terminal merges stderr into stdout; give an empty stream.
            let (_tx, rx) = duplex(1024);
            Box::pin(rx)
        };
        let exit_pid = pid;
        let (exit_tx, exit_rx) = oneshot::channel::<i32>();
        tokio::spawn(async move {
            let code = match child.wait().await {
                Ok(status) => status
                    .code()
                    .or_else(|| {
                        std::os::unix::process::ExitStatusExt::signal(&status).map(|s| 128 + s)
                    })
                    .unwrap_or(0),
                Err(_) => 255,
            };
            let _ = exit_tx.send(code);
        });
        let exec_pid = exit_pid;
        Ok(ExecHandle {
            pid: exec_pid,
            stdin,
            stdout,
            stderr,
            signal: Arc::new(move |sig| {
                // The exec'd process leaves the front end's process
                // group: kill it directly when its pid is known, and
                // the front end's group as the fallback.
                let rc = if payload_pid > 0 {
                    unsafe { libc::kill(payload_pid.cast_signed(), sig) }
                } else {
                    unsafe { libc::kill(-exec_pid.cast_signed(), sig) }
                };
                if rc == 0 {
                    Ok(())
                } else {
                    Err(IoError::Failed(format!(
                        "signal {sig} to exec {exec_pid}: {rc}"
                    )))
                }
            }),
            resize: Arc::new(|_cols, _rows| {
                // Without a console socket a plain exec cannot be
                // resized; the runtime reports the limitation.
                Err(IoError::Failed(
                    "exec resize is not supported without a tty".to_owned(),
                ))
            }),
            exit: Box::pin(async move {
                exit_rx
                    .await
                    .map_err(|_| IoError::Failed("exec exit gone".to_owned()))
            }),
        })
    }

    /// Apply OCI `linux.resources` JSON to a running container. crun
    /// reads the resources from a file, so the JSON is staged in the
    /// bundle directory.
    pub async fn update(&self, id: &str, resources_json: &str) -> Result<(), IoError> {
        let bundle = {
            let state = self.state.lock().await;
            state.get(id).map(|s| s.bundle.clone())
        }
        .ok_or_else(|| IoError::NotFound(format!("container {id}")))?;
        let resources = bundle.join("resources.json");
        tokio::fs::write(&resources, resources_json)
            .await
            .map_err(|e| context(&e, "stage resources"))?;
        let path = resources.to_string_lossy().into_owned();
        self.crun(&["update", "--resources", &path, id]).await?;
        Ok(())
    }
}

/// Is a host PID alive?
/// The `crun kill` argv: subcommand first — crun only accepts its own
/// flags (like `--all`) AFTER the subcommand; before it they fail with
/// "unrecognized option" and the signal is never delivered.
/// The `crun exec` argv. Options and their values must all precede the
/// container id: crun takes everything after the id as the payload's
/// argv, so a stray flag would be executed as part of the command.
fn exec_args(
    crun: &Path,
    root: &Path,
    id: &str,
    process: &ExecProcess,
    pid_file: &Path,
) -> Vec<String> {
    let mut argv: Vec<String> = vec![
        crun.to_string_lossy().into_owned(),
        "--root".to_owned(),
        root.to_string_lossy().into_owned(),
        "exec".to_owned(),
    ];
    if process.tty {
        argv.push("--tty".to_owned());
    }
    if let Some((uid, gid)) = process.user {
        argv.push("--user".to_owned());
        argv.push(format!("{uid}:{gid}"));
    }
    if let Some(cwd) = process.cwd.as_deref().filter(|c| !c.is_empty()) {
        argv.push("--cwd".to_owned());
        argv.push(cwd.to_owned());
    }
    for env in &process.env {
        argv.push("--env".to_owned());
        argv.push(env.clone());
    }
    argv.push("--pid-file".to_owned());
    argv.push(pid_file.to_string_lossy().into_owned());
    argv.push(id.to_owned());
    argv.extend(process.argv.iter().cloned());
    argv
}

fn kill_args(id: &str, signal: i32, all: bool) -> Vec<String> {
    let mut args = vec!["kill".to_owned()];
    if all {
        args.push("--all".to_owned());
    }
    args.push(id.to_owned());
    args.push(signal.to_string());
    args
}

fn proc_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    Path::new(&format!("/proc/{pid}")).exists()
}

/// An in-memory stream collecting a capped amount of a reader.
pub async fn collect(stream: ByteStream, cap: usize) -> Vec<u8> {
    let mut out = Vec::new();
    let mut take = stream.take(cap as u64 + 1);
    let _ = take.read_to_end(&mut out).await;
    out
}

/// A reader that follows a file from `offset` until `done` says stop.
#[must_use]
pub fn file_tail(
    path: PathBuf,
    offset: u64,
    done: impl Fn() -> bool + Send + 'static,
) -> ByteStream {
    // A duplex pipe delivers EOF when the writing end is dropped.
    let (mut writer, reader) = duplex(64 * 1024);
    tokio::spawn(async move {
        let Ok(mut file) = tokio::fs::File::open(&path).await else {
            return;
        };
        if file.seek(std::io::SeekFrom::Start(offset)).await.is_err() {
            return;
        }
        let mut buf = vec![0_u8; 16 * 1024];
        loop {
            match file.read(&mut buf).await {
                Ok(0) => {
                    if done() {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(150)).await;
                }
                Ok(n) => {
                    let Some(chunk) = buf.get(..n) else {
                        break;
                    };
                    if writer.write_all(chunk).await.is_err() {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
    });
    Box::pin(reader)
}

/// Parse `crun state <id>` output. crun >= 1.2x prints JSON; crun
/// 1.14 printed the `id pid status bundle created` table — accept both.
///
/// # Errors
///
/// [`IoError::Failed`] when neither form parses.
pub fn parse_crun_state(out: &str, id: &str) -> Result<OciState, IoError> {
    if let Ok(value) = serde_json::from_str::<serde_json::Value>(out.trim()) {
        let status = match value.get("status").and_then(serde_json::Value::as_str) {
            Some("created") => OciStatus::Created,
            Some("running" | "paused") => OciStatus::Running,
            _ => OciStatus::Stopped,
        };
        return Ok(OciState {
            id: id.to_owned(),
            status,
            pid: value
                .get("pid")
                .and_then(serde_json::Value::as_u64)
                .and_then(|v| u32::try_from(v).ok())
                .unwrap_or(0),
            exit_code: None,
        });
    }
    let data = out
        .lines()
        .skip(1) // header
        .find(|line| !line.trim().is_empty())
        .ok_or_else(|| IoError::Failed(format!("crun state: no data line for {id}")))?;
    let fields: Vec<&str> = data.split_whitespace().collect();
    let status = match fields.get(2).copied().unwrap_or_default() {
        "created" => OciStatus::Created,
        "running" | "paused" => OciStatus::Running,
        _ => OciStatus::Stopped,
    };
    Ok(OciState {
        id: id.to_owned(),
        status,
        pid: fields
            .get(1)
            .and_then(|pid| pid.parse::<u64>().ok())
            .and_then(|v| u32::try_from(v).ok())
            .unwrap_or(0),
        exit_code: None,
    })
}

/// One CRI log line: `<RFC3339 UTC> <stream> F <data>`. `jiff` renders
/// the timestamp; RFC3339Nano parsers (kubelet, cri-tools) accept it.
fn cri_record(stream: Stream, line: &[u8], partial: bool) -> Vec<u8> {
    let stamp = jiff::Timestamp::from(jiff::Zoned::now()).to_string();
    // The CRI record is `<ts> <stream> <P|F> <message>\n`: everything
    // after the tag is the message, so the record terminator is the
    // only newline and messages are single-line. `P` marks a message
    // that continues in the next record — readers concatenate partial
    // records, so a write without a trailing newline must still land
    // in the log as it arrives.
    let mut out = Vec::with_capacity(line.len() + 64);
    out.extend_from_slice(stamp.as_bytes());
    out.push(b' ');
    out.extend_from_slice(stream.tag().as_bytes());
    out.extend_from_slice(if partial { b" P " } else { b" F " });
    if let Some(stripped) = line.strip_suffix(b"\n") {
        out.extend_from_slice(stripped);
    } else {
        out.extend_from_slice(line);
    }
    out.push(b'\n');
    out
}

/// Line buffering between a container stream and its CRI log: complete
/// lines are released as they arrive, and a trailing partial line is
/// flushed when the stream ends.
#[derive(Default)]
struct CriFramer {
    buf: Vec<u8>,
}

/// One segment of a container stream: a complete line, or the newly
/// arrived bytes of a line still being written.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Segment {
    Full(Vec<u8>),
    Partial(Vec<u8>),
}

impl CriFramer {
    /// Full lines are released as they arrive; whatever follows the
    /// last newline is released too, as partial bytes, so a reader of
    /// the log sees unterminated output without waiting for EOF. The
    /// released bytes are not re-released: each byte of the stream
    /// lands in exactly one record.
    fn push(&mut self, chunk: &[u8]) -> Vec<Segment> {
        let mut out = Vec::new();
        self.buf.extend_from_slice(chunk);
        while let Some(pos) = self.buf.iter().position(|b| *b == b'\n') {
            let line: Vec<u8> = self.buf.drain(..=pos).collect();
            out.push(Segment::Full(line));
        }
        if !self.buf.is_empty() {
            out.push(Segment::Partial(std::mem::take(&mut self.buf)));
        }
        out
    }

    /// What is left when the stream ends; `None` when everything was
    /// already line-terminated.
    fn finish(&mut self) -> Option<Vec<u8>> {
        if self.buf.is_empty() {
            None
        } else {
            Some(std::mem::take(&mut self.buf))
        }
    }
}

/// Copy one container stream into the shared log file as CRI records.
/// Failing pumps must not kill the container: the log just misses data.
async fn pump_cri_log<R: tokio::io::AsyncRead + Unpin>(
    mut reader: R,
    path: PathBuf,
    stream: Stream,
) {
    let mut framer = CriFramer::default();
    let mut buf = vec![0_u8; 8192];
    loop {
        match reader.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                let Some(mut file) = open_log(&path).await else {
                    return;
                };
                for segment in framer.push(buf.get(..n).unwrap_or_default()) {
                    let (bytes, partial) = match segment {
                        Segment::Full(bytes) => (bytes, false),
                        Segment::Partial(bytes) => (bytes, true),
                    };
                    let record = cri_record(stream, &bytes, partial);
                    if file.write_all(&record).await.is_err() {
                        return;
                    }
                }
                // Records are flushed per batch so a rotation
                // (ReopenContainerLog) cannot strand output in the
                // renamed file.
                if file.flush().await.is_err() {
                    return;
                }
            }
        }
    }
    if let Some(rest) = framer.finish()
        && let Some(mut file) = open_log(&path).await
    {
        let record = cri_record(stream, &rest, false);
        let _ = file.write_all(&record).await;
        let _ = file.flush().await;
    }
}

async fn open_log(path: &Path) -> Option<AsyncFile> {
    tokio::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .await
        .ok()
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )]

    use super::*;

    /// `--all` rides behind the `kill` subcommand: as a global flag crun
    /// rejects it, the kill is never delivered, and every stop waits out
    /// its full grace period before tearing the sandbox down.
    #[test]
    fn kill_all_flag_follows_subcommand() {
        assert_eq!(
            kill_args("pause-x", 9, true),
            ["kill", "--all", "pause-x", "9"]
        );
        assert_eq!(kill_args("ctr", 15, false), ["kill", "ctr", "15"]);
    }

    /// Every exec option — including `--pid-file <file>` — must sit
    /// before the container id: crun treats everything after the id as
    /// the payload's argv, and a stray flag turns `ls` into
    /// `ls --pid-file ...` (exit 1 on every ExecSync).
    #[test]
    fn exec_flags_precede_the_container_id() {
        let process = ExecProcess {
            argv: vec!["ls".to_owned(), "-A".to_owned(), "/tmp".to_owned()],
            env: vec!["PATH=/bin".to_owned()],
            cwd: None,
            user: None,
            tty: false,
            stdin: false,
        };
        let args = exec_args(
            Path::new("/usr/bin/crun"),
            Path::new("/var/lib/kri/crun"),
            "ctr0",
            &process,
            Path::new("/tmp/kri-exec.pid"),
        );
        let id_pos = args.iter().position(|a| a == "ctr0").unwrap();
        assert_eq!(args[id_pos + 1..], ["ls", "-A", "/tmp"]);
        let pf = args.iter().position(|a| a == "--pid-file").unwrap();
        assert!(pf < id_pos, "--pid-file must precede the container id");
    }

    /// The table contract: field order id, pid, status, bundle, created.
    #[test]
    fn state_table_running() {
        let out = "   ID    PID   STATUS   BUNDLE                        CREATED\n\
                   abc    4321  running  /var/lib/kri/pods/abc         2026-12-01T00:00:00Z\n";
        let state = parse_crun_state(out, "abc").unwrap();
        assert_eq!(state.pid, 4321);
        assert_eq!(state.status, OciStatus::Running);
    }

    #[test]
    fn state_table_created_maps_to_created() {
        let out = "   ID    PID   STATUS   BUNDLE  CREATED\nx      0     created  /b  t\n";
        assert_eq!(
            parse_crun_state(out, "x").unwrap().status,
            OciStatus::Created
        );
    }

    /// crun >= 1.2x prints JSON state; the pid and status must decode.
    #[test]
    fn state_json_running() {
        let out = r#"{
  "ociVersion": "1.0.0",
  "id": "abc",
  "pid": 2239016,
  "status": "running",
  "bundle": "/tmp/manual13",
  "rootfs": "rootfs",
  "created": "2026-11-30T20:43:30.404204Z"
}"#;
        let state = parse_crun_state(out, "abc").unwrap();
        assert_eq!(state.pid, 2_239_016);
        assert_eq!(state.status, OciStatus::Running);
    }

    /// Only `created`/`running`/`paused` are live; anything else
    /// (including a stopped/unknown word) counts as stopped.
    #[test]
    fn state_table_stopped() {
        let out = "ID PID STATUS BUNDLE CREATED\nx 7 stopped /b t\n";
        assert_eq!(
            parse_crun_state(out, "x").unwrap().status,
            OciStatus::Stopped
        );
    }

    #[test]
    fn state_table_no_data_line_is_error() {
        assert!(parse_crun_state("ID PID STATUS BUNDLE CREATED\n", "x").is_err());
    }
    /// Requirement: container logs are CRI records — every complete
    /// line carries `<ts> <stream> F`, chunk boundaries never split a
    /// record, and a trailing partial line is flushed once at EOF
    /// (kubelet and cri-tools parse this format; a raw fd redirect
    /// breaks every log-verification test).
    #[test]
    fn cri_log_lines_are_framed_across_chunks() {
        let mut framer = CriFramer::default();
        assert_eq!(framer.push(b"hel"), vec![Segment::Partial(b"hel".to_vec())]);
        let segments = framer.push(b"lo world\nsec");
        assert_eq!(
            segments,
            vec![
                Segment::Full(b"lo world\n".to_vec()),
                Segment::Partial(b"sec".to_vec())
            ]
        );
        assert_eq!(
            framer.push(b"ond\n"),
            vec![Segment::Full(b"ond\n".to_vec())]
        );
        assert_eq!(
            framer.push(b"third"),
            vec![Segment::Partial(b"third".to_vec())]
        );
        assert_eq!(framer.finish(), None);
    }

    #[test]
    fn cri_record_has_header_and_newline() {
        let record = String::from_utf8(cri_record(Stream::Stdout, b"hi", false)).unwrap();
        let (stamp, rest) = record.split_once(' ').unwrap();
        assert!(stamp.contains('T') && stamp.ends_with('Z'), "{stamp}");
        assert_eq!(rest, "stdout F hi\n");
        // A full line's newline is the message boundary, not part of
        // the message: the record stays single-line.
        let record = String::from_utf8(cri_record(Stream::Stderr, b"oops\n", false)).unwrap();
        assert!(record.ends_with("stderr F oops\n"), "{record}");
        let record = String::from_utf8(cri_record(Stream::Stdout, b"hel", true)).unwrap();
        assert!(record.ends_with("stdout P hel\n"), "{record}");
    }
}
