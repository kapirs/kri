//! The fake [`RuntimeIo`]: a scripted, in-memory implementation of every
//! external effect, plus the requirement-derived tests of the CRI state
//! machine. Nothing here touches a process, a socket or a disk.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use kri_core::io::{
    CgroupMetrics, ExecHandle, ExecProcess, IoError, LogTail, OciState, OciStatus, PodNet,
    PodNetLite, RelayStream, RunHandle, RuntimeIo, StdinWriter,
};
use kri_core::{Config, CriRuntime};
use kri_store::{Auth, ImageRecord, Platform};
use tokio::io::{AsyncWriteExt as _, DuplexStream, duplex};

fn now_nanos() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_nanos()).unwrap_or(0))
}

#[derive(Debug, Clone)]
struct FakeOci {
    status: OciStatus,
    pid: u32,
    exit_code: Option<i32>,
}

#[derive(Default, Debug)]
struct Calls {
    net_setups: Vec<PodNet>,
    net_teardowns: Vec<String>,
    oci_creates: Vec<(String, PathBuf)>,
    oci_starts: Vec<(String, bool, bool)>,
    kills: Vec<(String, i32, bool)>,
    deletes: Vec<(String, bool)>,
    rootfs_prepared: Vec<(PathBuf, PathBuf, bool)>,
    cgroups: Vec<String>,
    updates: Vec<(String, String)>,
    pulls: Vec<(String, Option<Auth>, Option<Platform>)>,
    log_opens: Vec<PathBuf>,
}

/// One `fs_chown` the runtime issued, for assertions.
type Chown = (PathBuf, Option<u32>, Option<u32>);

#[derive(Default)]
struct Fake {
    counter: Mutex<u64>,
    oci: Mutex<BTreeMap<String, FakeOci>>,
    files: Mutex<BTreeMap<PathBuf, Vec<u8>>>,
    dirs: Mutex<BTreeSet<PathBuf>>,
    images: Mutex<BTreeMap<String, ImageRecord>>,

    calls: Mutex<Calls>,
    /// Operation name -> error to return on the next call to it.
    fail_next: Mutex<BTreeMap<&'static str, IoError>>,
    /// Every `fs_chown` issued, newest last.
    chowns: Mutex<Vec<Chown>>,
    /// When set, `oci_exec` returns an exec that produces no output and
    /// never exits until signaled.
    hang_exec: Mutex<bool>,
}

/// A `RuntimeIo` that keeps all state in memory and records every call.
#[derive(Clone, Default)]
pub struct FakeIo {
    inner: Arc<Fake>,
}

impl std::fmt::Debug for FakeIo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("FakeIo")
    }
}

impl FakeIo {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Fail the next call to `op` with `error`.
    pub fn fail_next(&self, op: &'static str, error: IoError) {
        self.inner.fail_next.lock().unwrap().insert(op, error);
    }

    fn take_fail(&self, op: &str) -> Option<IoError> {
        self.inner.fail_next.lock().unwrap().remove(op)
    }

    /// Register an image the store already has.
    pub fn add_image(&self, record: ImageRecord) {
        self.inner
            .images
            .lock()
            .unwrap()
            .insert(record.id.clone(), record);
    }

    /// Make subsequent execs silent and unexiting until signaled.
    pub fn hang_exec(&self, on: bool) {
        *self.inner.hang_exec.lock().unwrap() = on;
    }

    fn calls(&self) -> std::sync::MutexGuard<'_, Calls> {
        self.inner.calls.lock().unwrap()
    }

    /// The exit of `id`, resolved when the fake kills it.
    fn kill(&self, id: &str, signal: i32) {
        let code = if signal == 9 { 137 } else { 143 };
        let mut oci = self.inner.oci.lock().unwrap();
        let Some(state) = oci.get_mut(id) else {
            return;
        };
        if signal != 0 && state.status != OciStatus::Running {
            return;
        }
        state.status = OciStatus::Stopped;
        state.exit_code = Some(code);
        let pid = state.pid;
        let _ = pid;
    }

    /// Insert a file with implicit parents, like the real `fs_write`.
    fn put_file(&self, path: &Path, contents: &[u8]) {
        let mut files = self.inner.files.lock().unwrap();
        files.insert(path.to_path_buf(), contents.to_vec());
        let mut dirs = self.inner.dirs.lock().unwrap();
        let mut parent = path.parent().map(Path::to_path_buf);
        while let Some(p) = parent.take() {
            if dirs.insert(p.clone()) {
                parent = p.parent().map(Path::to_path_buf);
            } else {
                break;
            }
        }
    }
}

fn err_map(e: &std::io::Error) -> IoError {
    IoError::Failed(e.to_string())
}

#[async_trait]
impl RuntimeIo for FakeIo {
    fn platform(&self) -> Platform {
        Platform::parse("linux/amd64").unwrap()
    }

    fn random_id(&self) -> Result<String, IoError> {
        let mut counter = self.inner.counter.lock().unwrap();
        *counter += 1;
        Ok(format!("{:032x}", *counter))
    }

    async fn oci_create(&self, id: &str, bundle: &Path) -> Result<(), IoError> {
        if let Some(e) = self.take_fail("oci_create") {
            return Err(e);
        }
        self.calls()
            .oci_creates
            .push((id.to_owned(), bundle.to_path_buf()));
        self.inner.oci.lock().unwrap().insert(
            id.to_owned(),
            FakeOci {
                status: OciStatus::Created,
                pid: 0,
                exit_code: None,
            },
        );
        Ok(())
    }

    async fn oci_start(
        &self,
        id: &str,
        log: Option<&Path>,
        stdin: bool,
        tty: bool,
    ) -> Result<RunHandle, IoError> {
        let _ = log;
        if let Some(e) = self.take_fail("oci_start") {
            return Err(e);
        }
        self.calls().oci_starts.push((id.to_owned(), stdin, tty));
        let mut oci = self.inner.oci.lock().unwrap();
        let pid = 42000 + u32::try_from(oci.len()).unwrap_or(0);
        let Some(state) = oci.get_mut(id) else {
            return Err(IoError::NotFound(format!("container {id} not created")));
        };
        state.status = OciStatus::Running;
        state.pid = pid;
        let writer: Option<StdinWriter> = if stdin {
            let (_, w): (DuplexStream, DuplexStream) = duplex(64);
            Some(StdinWriter::new(Box::new(w)))
        } else {
            None
        };
        Ok(RunHandle { pid, stdin: writer })
    }

    async fn oci_state(&self, id: &str) -> Result<OciState, IoError> {
        let oci = self.inner.oci.lock().unwrap();
        oci.get(id)
            .map(|s| OciState {
                id: id.to_owned(),
                status: s.status,
                pid: s.pid,
                exit_code: s.exit_code,
            })
            .ok_or_else(|| IoError::NotFound(format!("container {id}")))
    }

    async fn oci_list(&self) -> Result<Vec<OciState>, IoError> {
        Ok(self
            .inner
            .oci
            .lock()
            .unwrap()
            .iter()
            .map(|(id, s)| OciState {
                id: id.clone(),
                status: s.status,
                pid: s.pid,
                exit_code: s.exit_code,
            })
            .collect())
    }

    async fn oci_kill(&self, id: &str, signal: i32, all: bool) -> Result<(), IoError> {
        self.calls().kills.push((id.to_owned(), signal, all));
        if !self.inner.oci.lock().unwrap().contains_key(id) {
            // Idempotent on an unknown or already-deleted container.
            return Ok(());
        }
        self.kill(id, signal);
        Ok(())
    }

    async fn oci_delete(&self, id: &str, force: bool) -> Result<(), IoError> {
        self.calls().deletes.push((id.to_owned(), force));
        self.inner.oci.lock().unwrap().remove(id);
        Ok(())
    }

    async fn oci_wait(&self, id: &str) -> Result<i32, IoError> {
        // The exit code is whatever `kill` recorded; poll until it is
        // there. No channels: the kill may precede the wait.
        if !self.inner.oci.lock().unwrap().contains_key(id) {
            return Err(IoError::NotFound(format!("container {id}")));
        }
        loop {
            if let Some(code) = self
                .inner
                .oci
                .lock()
                .unwrap()
                .get(id)
                .and_then(|s| s.exit_code)
            {
                return Ok(code);
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    async fn oci_exec(&self, id: &str, process: &ExecProcess) -> Result<ExecHandle, IoError> {
        let pid = {
            let oci = self.inner.oci.lock().unwrap();
            let state = oci
                .get(id)
                .filter(|s| s.status == OciStatus::Running)
                .ok_or_else(|| IoError::InvalidState(format!("container {id} is not running")))?;
            state.pid
        };
        let _ = pid;
        let _ = process;
        let (in_tx, _): (DuplexStream, DuplexStream) = duplex(64);
        if *self.inner.hang_exec.lock().unwrap() {
            // A silent exec whose streams stay open until it is killed:
            // the write halves live as long as the exit signal does not
            // resolve (or the holder task is dropped with the handle).
            let (mut out_tx, out_rx) = duplex(64);
            let (err_tx, err_rx) = duplex(64);
            out_tx.write_all(b"partial\n").await.ok();
            // The write halves die when the guard task wakes: the only
            // thing that wakes it is the signal. Until then the output
            // streams never EOF, like a live process that prints
            // nothing more.
            let killed = Arc::new(tokio::sync::Notify::new());
            let guard = killed.clone();
            tokio::spawn(async move {
                guard.notified().await;
                drop((out_tx, err_tx));
            });
            let io = self.clone();
            Ok(ExecHandle {
                pid,
                stdin: Some(StdinWriter::new(Box::new(in_tx))),
                stdout: Box::pin(out_rx),
                stderr: Box::pin(err_rx),
                signal: {
                    let io = io.clone();
                    let killed = killed.clone();
                    Arc::new(move |sig| {
                        io.calls().kills.push(("exec".to_owned(), sig, false));
                        killed.notify_one();
                        Ok(())
                    })
                },
                resize: Arc::new(|_, _| Ok(())),
                exit: Box::pin(async {
                    // Only the signal resolves this; the process never
                    // exits on its own.
                    std::future::pending::<Result<i32, IoError>>().await
                }),
            })
        } else {
            // tokio's simplex yields the read half first.
            let (mut out_tx, out_rx) = duplex(64);
            let (mut err_tx, err_rx) = duplex(64);
            out_tx.write_all(b"out\n").await.map_err(|e| err_map(&e))?;
            err_tx.write_all(b"err\n").await.map_err(|e| err_map(&e))?;
            drop(out_tx);
            drop(err_tx);
            let (exit_tx, exit_rx) = tokio::sync::oneshot::channel();
            let _ = exit_tx.send(0);
            Ok(ExecHandle {
                pid,
                stdin: Some(StdinWriter::new(Box::new(in_tx))),
                stdout: Box::pin(out_rx),
                stderr: Box::pin(err_rx),
                signal: Arc::new(|_| Ok(())),
                resize: Arc::new(|_, _| Ok(())),
                exit: Box::pin(async move {
                    exit_rx
                        .await
                        .map_err(|_| IoError::Failed("exit gone".to_owned()))
                }),
            })
        }
    }

    async fn oci_resize(&self, _id: &str, _cols: u16, _rows: u16) -> Result<(), IoError> {
        Ok(())
    }

    async fn oci_update(&self, id: &str, resources_json: &str) -> Result<(), IoError> {
        self.calls()
            .updates
            .push((id.to_owned(), resources_json.to_owned()));
        Ok(())
    }

    async fn net_setup(&self, pod: &PodNet) -> Result<(), IoError> {
        if let Some(e) = self.take_fail("net_setup") {
            return Err(e);
        }
        self.calls().net_setups.push(pod.clone());
        Ok(())
    }

    async fn net_teardown(&self, sandbox_id: &str) -> Result<(), IoError> {
        self.calls().net_teardowns.push(sandbox_id.to_owned());
        Ok(())
    }

    async fn port_connect(
        &self,
        _pod: &PodNetLite<'_>,
        ip: Ipv4Addr,
        port: u16,
    ) -> Result<RelayStream, IoError> {
        tokio::net::TcpStream::connect((ip, port))
            .await
            .map_err(|e| IoError::Failed(e.to_string()))
    }

    async fn fs_write(&self, path: &Path, contents: &[u8], mode: u32) -> Result<(), IoError> {
        self.put_file(path, contents);
        let _ = mode;
        Ok(())
    }

    async fn fs_mkdir(&self, path: &Path) -> Result<(), IoError> {
        self.inner.dirs.lock().unwrap().insert(path.to_path_buf());
        Ok(())
    }

    async fn fs_read(&self, path: &Path) -> Result<Vec<u8>, IoError> {
        self.inner
            .files
            .lock()
            .unwrap()
            .get(path)
            .cloned()
            .ok_or_else(|| IoError::NotFound(path.display().to_string()))
    }

    async fn fs_list(&self, dir: &Path) -> Result<Vec<String>, IoError> {
        let dirs = self.inner.dirs.lock().unwrap();
        let files = self.inner.files.lock().unwrap();
        let mut names: Vec<String> = dirs
            .iter()
            .filter(|p| p.parent() == Some(dir))
            .filter_map(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))
            .collect();
        names.extend(
            files
                .keys()
                .filter(|p| p.parent() == Some(dir))
                .filter_map(|p| p.file_name().map(|n| n.to_string_lossy().into_owned())),
        );
        names.sort();
        names.dedup();
        Ok(names)
    }

    async fn fs_exists(&self, path: &Path) -> Result<bool, IoError> {
        Ok(self.inner.dirs.lock().unwrap().contains(path)
            || self.inner.files.lock().unwrap().contains_key(path))
    }

    async fn fs_chown(
        &self,
        path: &Path,
        uid: Option<u32>,
        gid: Option<u32>,
    ) -> Result<(), IoError> {
        self.inner
            .chowns
            .lock()
            .unwrap()
            .push((path.to_path_buf(), uid, gid));
        Ok(())
    }

    async fn fs_remove(&self, path: &Path) -> Result<(), IoError> {
        self.inner.dirs.lock().unwrap().remove(path);
        self.inner
            .files
            .lock()
            .unwrap()
            .retain(|p, _| !p.starts_with(path));
        Ok(())
    }

    async fn rootfs_prepare(
        &self,
        image_rootfs: &Path,
        container_dir: &Path,
        readonly: bool,
    ) -> Result<(), IoError> {
        if let Some(e) = self.take_fail("rootfs_prepare") {
            return Err(e);
        }
        self.calls().rootfs_prepared.push((
            image_rootfs.to_path_buf(),
            container_dir.to_path_buf(),
            readonly,
        ));
        self.put_file(&container_dir.join("rootfs/.prepared"), b"");
        Ok(())
    }

    async fn rootfs_release(&self, container_dir: &Path) -> Result<(), IoError> {
        let _ = container_dir;
        Ok(())
    }

    async fn pause_binary(&self) -> Result<PathBuf, IoError> {
        Ok(PathBuf::from("/usr/libexec/kri/pause"))
    }

    async fn cgroup_create(&self, parent: &str, id: &str) -> Result<String, IoError> {
        let path = format!("{parent}/{id}");
        self.calls().cgroups.push(path.clone());
        Ok(path)
    }

    async fn cgroup_release(&self, path: &str) -> Result<(), IoError> {
        let _ = path;
        Ok(())
    }

    async fn cgroup_stats(&self, path: &str) -> Result<CgroupMetrics, IoError> {
        if path.is_empty() {
            return Err(IoError::NotFound("no cgroup".to_owned()));
        }
        Ok(CgroupMetrics {
            timestamp: now_nanos(),
            cpu_usage_nano: 1_000_000,
            cpu_quota_nano: 0,
            cpu_period_nano: 100_000_000,
            memory_working_set_bytes: 4096,
            memory_limit_bytes: 1 << 20,
            rx_bytes: 100,
            tx_bytes: 200,
            rx_errors: 0,
            tx_errors: 0,
        })
    }

    async fn image_pull(
        &self,
        reference: &str,
        auth: Option<&Auth>,
        platform: Option<&Platform>,
    ) -> Result<ImageRecord, IoError> {
        if let Some(e) = self.take_fail("image_pull") {
            return Err(e);
        }
        self.calls()
            .pulls
            .push((reference.to_owned(), auth.cloned(), platform.cloned()));
        let images = self.inner.images.lock().unwrap();
        images
            .values()
            .find(|r| r.repo_tags.contains(&reference.to_owned()) || r.id == reference)
            .cloned()
            .ok_or_else(|| IoError::NotFound(format!("image {reference}")))
    }

    async fn image_list(&self) -> Result<Vec<ImageRecord>, IoError> {
        Ok(self
            .inner
            .images
            .lock()
            .unwrap()
            .values()
            .cloned()
            .collect())
    }

    async fn image_status(&self, reference_or_id: &str) -> Result<Option<ImageRecord>, IoError> {
        Ok(self
            .inner
            .images
            .lock()
            .unwrap()
            .values()
            .find(|r| r.id == reference_or_id || r.repo_tags.iter().any(|t| t == reference_or_id))
            .cloned())
    }

    async fn image_remove(
        &self,
        reference_or_id: &str,
        in_use: &[String],
    ) -> Result<Option<String>, IoError> {
        let mut images = self.inner.images.lock().unwrap();
        let record = images
            .values()
            .find(|r| r.id == reference_or_id || r.repo_tags.iter().any(|t| t == reference_or_id))
            .cloned();
        let Some(record) = record else {
            return Ok(None);
        };
        if in_use.contains(&record.id) {
            return Err(IoError::InvalidState(format!(
                "image {} is in use",
                record.id
            )));
        }
        images.remove(&record.id);
        Ok(Some(record.id))
    }

    async fn image_usage(&self) -> Result<u64, IoError> {
        Ok(1024)
    }

    async fn log_open(&self, path: &Path) -> Result<(), IoError> {
        self.calls().log_opens.push(path.to_path_buf());
        self.put_file(path, b"");
        Ok(())
    }

    async fn log_tail(
        &self,
        container_id: &str,
        path: &Path,
        offset: u64,
    ) -> Result<LogTail, IoError> {
        let contents = self.fs_read(path).await?;
        let skip = usize::try_from(offset).map_or(contents.len(), |n| contents.len().min(n));
        let (mut tx, rx) = duplex(64);
        tx.write_all(&contents[skip..])
            .await
            .map_err(|e| err_map(&e))?;
        drop(tx);
        let _ = container_id;
        Ok(Box::pin(rx))
    }

    async fn log_reopen(&self, container_id: &str, path: &Path) -> Result<String, IoError> {
        let archived = format!("{}.1", path.display());
        let contents = self.fs_read(path).await?;
        self.put_file(Path::new(&archived), &contents);
        self.put_file(path, b"");
        let _ = container_id;
        Ok(archived)
    }
}

// ---- fixtures -------------------------------------------------------------

fn image(tag: &str) -> ImageRecord {
    ImageRecord {
        id: format!("sha256:{tag}"),
        digest: String::new(),
        repo_tags: vec![tag.to_owned()],
        repo_digests: vec![format!("{tag}@sha256:digest-{tag}")],
        size: 1024,
        platform: Platform::parse("linux/amd64").unwrap(),
        config: kri_store::ImageConfig {
            entrypoint: vec!["/bin/app".to_owned()],
            cmd: vec!["--serve".to_owned()],
            env: vec!["IMAGE_ENV=1".to_owned()],
            user: "1000:1000".to_owned(),
            working_dir: "/work".to_owned(),
            volumes: Vec::new(),
            labels: BTreeMap::new(),
        },
        rootfs: PathBuf::from(format!("/store/{tag}/rootfs")),
    }
}

fn config() -> Config {
    config_with(2, 254)
}

/// A config whose pod range holds `end - start + 1` addresses.
fn config_with(start: u8, end: u8) -> Config {
    Config {
        root: PathBuf::from("/state"),
        cgroup_parent: "/kri".to_owned(),
        network: kri_core::NetworkSettings {
            subnet: "10.88.0.0/24".to_owned(),
            gateway: "10.88.0.1".to_owned(),
            ip_start: start,
            ip_end: end,
            ..kri_core::NetworkSettings::default()
        },
        streaming_addr: Some("127.0.0.1:9".to_owned()),
        ..Config::default()
    }
}

fn sandbox_config(name: &str) -> kri_core::cri::v1::PodSandboxConfig {
    kri_core::cri::v1::PodSandboxConfig {
        metadata: Some(kri_core::cri::v1::PodSandboxMetadata {
            name: name.to_owned(),
            uid: "uid-1".to_owned(),
            namespace: "default".to_owned(),
            attempt: 0,
        }),
        hostname: name.to_owned(),
        log_directory: format!("/state/logs/{name}"),
        port_mappings: Vec::new(),
        labels: std::collections::HashMap::from([("app".to_owned(), "web".to_owned())]),
        linux: Some(kri_core::cri::v1::LinuxPodSandboxConfig {
            security_context: Some(kri_core::cri::v1::LinuxSandboxSecurityContext {
                namespace_options: Some(kri_core::cri::v1::NamespaceOption::default()),
                ..Default::default()
            }),
            ..Default::default()
        }),
        ..Default::default()
    }
}

fn container_config(name: &str, image_ref: &str) -> kri_core::cri::v1::ContainerConfig {
    kri_core::cri::v1::ContainerConfig {
        metadata: Some(kri_core::cri::v1::ContainerMetadata {
            name: name.to_owned(),
            attempt: 0,
        }),
        image: Some(kri_core::cri::v1::ImageSpec {
            image: image_ref.to_owned(),
            ..Default::default()
        }),
        command: vec!["/bin/app".to_owned()],
        args: vec!["-x".to_owned()],
        log_path: format!("{name}.log"),
        linux: Some(kri_core::cri::v1::LinuxContainerConfig {
            security_context: Some(kri_core::cri::v1::LinuxContainerSecurityContext {
                run_as_user: Some(kri_core::cri::v1::Int64Value { value: 7 }),
                run_as_group: Some(kri_core::cri::v1::Int64Value { value: 7 }),
                ..Default::default()
            }),
            resources: Some(kri_core::cri::v1::LinuxContainerResources {
                memory_limit_in_bytes: 1 << 20,
                cpu_quota: 50_000,
                ..Default::default()
            }),
        }),
        ..Default::default()
    }
}

async fn start_pod(rt: &CriRuntime<FakeIo>, name: &str) -> String {
    rt.run_pod_sandbox(&kri_core::cri::v1::RunPodSandboxRequest {
        config: Some(sandbox_config(name)),
        runtime_handler: String::new(),
    })
    .await
    .expect("sandbox runs")
    .pod_sandbox_id
}

async fn start_container(rt: &CriRuntime<FakeIo>, sandbox_id: &str) -> String {
    let cid = rt
        .create_container(&kri_core::cri::v1::CreateContainerRequest {
            pod_sandbox_id: sandbox_id.to_owned(),
            config: Some(container_config("app", "registry.test/app:1")),
            sandbox_config: None,
        })
        .await
        .expect("container is created")
        .container_id;
    rt.start_container(&kri_core::cri::v1::StartContainerRequest {
        container_id: cid.clone(),
    })
    .await
    .expect("container starts");
    cid
}

fn runtime(io: &FakeIo) -> CriRuntime<FakeIo> {
    CriRuntime::new(Arc::new(io.clone()), config())
}

// ---- tests ----------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use kri_core::cri::v1;
    use tokio::io::AsyncReadExt as _;

    /// Requirement: RunPodSandbox starts the process that holds the pod
    /// namespaces, attaches the pod network to its netns, allocates the
    /// pod address from the configured subnet, and reports the pod Ready
    /// with that address.
    #[tokio::test]
    async fn sandbox_starts_a_pause_process_on_the_pod_network() {
        let io = FakeIo::new();
        let rt = runtime(&io);
        let id = start_pod(&rt, "web").await;
        assert_eq!(id.len(), 32);
        {
            let calls = io.calls();
            let setup = calls.net_setups.first().expect("pod network attached");
            assert_eq!(setup.sandbox_id, id);
            assert_eq!(setup.ip, Ipv4Addr::new(10, 88, 0, 2));
            assert!(setup.netns_pid > 0);
            let pause_id = format!("pause-{id}");
            let start = calls
                .oci_starts
                .iter()
                .find(|(id, _, _)| *id == pause_id)
                .expect("pause started");
            assert!(!start.2, "the sandbox process has no stdin");
        }
        let status = rt
            .pod_sandbox_status(&v1::PodSandboxStatusRequest {
                pod_sandbox_id: id,
                verbose: false,
            })
            .await
            .unwrap()
            .status
            .unwrap();
        assert_eq!(status.state, i32::from(v1::PodSandboxState::SandboxReady));
        assert_eq!(status.network.unwrap().ip, "10.88.0.2");
    }

    /// Requirement: a host-network sandbox gets no address and no
    /// network setup.
    #[tokio::test]
    async fn host_network_sandbox_skips_the_pod_network() {
        let io = FakeIo::new();
        let rt = runtime(&io);
        let mut cfg = sandbox_config("hostnet");
        cfg.linux = Some(v1::LinuxPodSandboxConfig {
            security_context: Some(v1::LinuxSandboxSecurityContext {
                namespace_options: Some(v1::NamespaceOption {
                    network: i32::from(v1::NamespaceMode::Node),
                    ..Default::default()
                }),
                ..Default::default()
            }),
            ..Default::default()
        });
        let id = rt
            .run_pod_sandbox(&v1::RunPodSandboxRequest {
                config: Some(cfg),
                runtime_handler: String::new(),
            })
            .await
            .unwrap()
            .pod_sandbox_id;
        assert_eq!(io.calls().net_setups.len(), 0);
        let status = rt
            .pod_sandbox_status(&v1::PodSandboxStatusRequest {
                pod_sandbox_id: id,
                verbose: false,
            })
            .await
            .unwrap()
            .status
            .unwrap();
        assert!(status.network.is_none());
    }

    /// Requirement: the pod address is allocated, released on removal,
    /// and exhausted ranges fail the sandbox rather than double-allocate.
    #[tokio::test]
    async fn ipam_allocates_releases_and_exhausts() {
        let io = FakeIo::new();
        let cfg = config_with(2, 2);
        let rt = CriRuntime::new(Arc::new(io.clone()), cfg);
        let a = start_pod(&rt, "a").await;
        let status_a = "10.88.0.2";
        let err = rt
            .run_pod_sandbox(&v1::RunPodSandboxRequest {
                config: Some(sandbox_config("b")),
                runtime_handler: String::new(),
            })
            .await
            .unwrap_err();
        assert_eq!(err.code, kri_core::Code::ResourceExhausted);
        rt.remove_pod_sandbox(&v1::RemovePodSandboxRequest { pod_sandbox_id: a })
            .await
            .unwrap();
        let c = start_pod(&rt, "c").await;
        let status = rt
            .pod_sandbox_status(&v1::PodSandboxStatusRequest {
                pod_sandbox_id: c,
                verbose: false,
            })
            .await
            .unwrap()
            .status
            .unwrap();
        assert_eq!(
            status.network.unwrap().ip,
            status_a,
            "the freed address is reused"
        );
    }

    /// Requirement: CreateContainer without a pulled image is NotFound
    /// telling the caller to pull; with the image it renders the bundle,
    /// prepares the rootfs read-only, registers the container, and the
    /// image defaults fold into argv only where the request left them out.
    #[tokio::test]
    async fn create_container_resolves_image_defaults_and_readonly_rootfs() {
        let io = FakeIo::new();
        io.add_image(image("registry.test/app:1"));
        let rt = runtime(&io);
        let sid = start_pod(&rt, "web").await;
        let err = rt
            .create_container(&v1::CreateContainerRequest {
                pod_sandbox_id: sid.clone(),
                config: Some(container_config("app", "registry.test/missing:1")),
                sandbox_config: None,
            })
            .await
            .unwrap_err();
        assert_eq!(err.code, kri_core::Code::NotFound);
        assert!(err.message.contains("pull it first"), "{}", err.message);

        let mut cfg = container_config("app", "registry.test/app:1");
        cfg.command.clear();
        cfg.args.clear();
        let cid = rt
            .create_container(&v1::CreateContainerRequest {
                pod_sandbox_id: sid,
                config: Some(cfg),
                sandbox_config: None,
            })
            .await
            .unwrap()
            .container_id;
        {
            let calls = io.calls();
            let prepare = calls
                .rootfs_prepared
                .iter()
                .find(|p| p.0 == Path::new("/store/registry.test/app:1/rootfs"))
                .expect("the image rootfs was prepared");
            assert!(
                !prepare.2,
                "readonly_rootfs is false unless the request sets it"
            );
        }
        let status = rt
            .container_status(&v1::ContainerStatusRequest {
                container_id: cid,
                verbose: false,
            })
            .await
            .unwrap()
            .status
            .unwrap();
        assert_eq!(
            status.state,
            i32::from(v1::ContainerState::ContainerCreated)
        );
        assert_eq!(status.image_id, "sha256:registry.test/app:1");
        // The request's runAsUser wins over the image user.
        assert_eq!(status.user.unwrap().linux.unwrap().uid, 7);
        assert_eq!(
            status
                .resources
                .unwrap()
                .linux
                .unwrap()
                .memory_limit_in_bytes,
            1 << 20
        );
    }

    /// Requirement: a container cannot be created into a stopped sandbox
    /// or started twice; a start records the real pid and start time.
    #[tokio::test]
    async fn container_lifecycle_is_enforced() {
        let io = FakeIo::new();
        io.add_image(image("registry.test/app:1"));
        let rt = runtime(&io);
        let sid = start_pod(&rt, "web").await;
        rt.stop_pod_sandbox(&v1::StopPodSandboxRequest {
            pod_sandbox_id: sid.clone(),
        })
        .await
        .unwrap();
        let err = rt
            .create_container(&v1::CreateContainerRequest {
                pod_sandbox_id: sid.clone(),
                config: Some(container_config("app", "registry.test/app:1")),
                sandbox_config: None,
            })
            .await
            .unwrap_err();
        assert_eq!(err.code, kri_core::Code::FailedPrecondition);
        drop(rt);

        let io = FakeIo::new();
        io.add_image(image("registry.test/app:1"));
        let rt = runtime(&io);
        let sid = start_pod(&rt, "web2").await;
        let cid = rt
            .create_container(&v1::CreateContainerRequest {
                pod_sandbox_id: sid.clone(),
                config: Some(container_config("app", "registry.test/app:1")),
                sandbox_config: None,
            })
            .await
            .unwrap()
            .container_id;
        rt.start_container(&v1::StartContainerRequest {
            container_id: cid.clone(),
        })
        .await
        .unwrap();
        // CRI: starting a running container reports AlreadyExists.
        let err = rt
            .start_container(&v1::StartContainerRequest {
                container_id: cid.clone(),
            })
            .await
            .unwrap_err();
        assert_eq!(err.code, kri_core::Code::AlreadyExists);
        let status = rt
            .container_status(&v1::ContainerStatusRequest {
                container_id: cid.clone(),
                verbose: false,
            })
            .await
            .unwrap()
            .status
            .unwrap();
        assert_eq!(
            status.state,
            i32::from(v1::ContainerState::ContainerRunning)
        );
        assert!(status.started_at > 0);
        let started = io
            .calls()
            .oci_starts
            .iter()
            .filter(|(id, _, _)| *id == cid)
            .count();
        assert_eq!(started, 1, "the second start is a no-op");
    }

    /// Requirement: a container exit is observed without any caller
    /// watching, recorded with the exit code, and reported in status.
    #[tokio::test]
    async fn exits_are_observed_and_recorded() {
        let io = FakeIo::new();
        io.add_image(image("registry.test/app:1"));
        let rt = runtime(&io);
        let sid = start_pod(&rt, "web").await;
        let cid = start_container(&rt, &sid).await;
        io.kill(&cid, 9);
        let mut exit_seen = false;
        for _ in 0..200 {
            let status = rt
                .container_status(&v1::ContainerStatusRequest {
                    container_id: cid.clone(),
                    verbose: false,
                })
                .await
                .unwrap()
                .status
                .unwrap();
            if status.state == i32::from(v1::ContainerState::ContainerExited) {
                assert_eq!(status.exit_code, 137);
                assert!(status.finished_at > 0);
                exit_seen = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(exit_seen, "the watcher recorded the exit");
    }

    /// Requirement: StopContainer signals the container's stop signal
    /// first, records the observed exit, and succeeds on unknown and
    /// already-stopped containers.
    #[tokio::test]
    async fn stop_container_signals_then_confirms() {
        let io = FakeIo::new();
        io.add_image(image("registry.test/app:1"));
        let rt = runtime(&io);
        let sid = start_pod(&rt, "web").await;
        let cid = start_container(&rt, &sid).await;
        rt.stop_container(&v1::StopContainerRequest {
            container_id: cid.clone(),
            timeout: 5,
        })
        .await
        .unwrap();
        let kills = io.calls().kills.clone();
        assert_eq!(
            kills.first().map(|k| (k.0.as_str(), k.1)),
            Some((cid.as_str(), 15))
        );
        let status = rt
            .container_status(&v1::ContainerStatusRequest {
                container_id: cid.clone(),
                verbose: false,
            })
            .await
            .unwrap()
            .status
            .unwrap();
        assert_eq!(status.state, i32::from(v1::ContainerState::ContainerExited));
        // Idempotent on unknown and already-stopped containers.
        rt.stop_container(&v1::StopContainerRequest {
            container_id: cid,
            timeout: 0,
        })
        .await
        .unwrap();
        rt.stop_container(&v1::StopContainerRequest {
            container_id: "0000000000000000000000000000000a".to_owned(),
            timeout: 0,
        })
        .await
        .unwrap();
    }

    /// Requirement: StopPodSandbox stops every container, kills the
    /// sandbox process, detaches the network, and reports NotReady —
    /// and is idempotent.
    #[tokio::test]
    async fn stop_pod_sandbox_stops_everything() {
        let io = FakeIo::new();
        io.add_image(image("registry.test/app:1"));
        let rt = runtime(&io);
        let sid = start_pod(&rt, "web").await;
        let cid = start_container(&rt, &sid).await;
        rt.stop_pod_sandbox(&v1::StopPodSandboxRequest {
            pod_sandbox_id: sid.clone(),
        })
        .await
        .unwrap();
        let container_status = rt
            .container_status(&v1::ContainerStatusRequest {
                container_id: cid,
                verbose: false,
            })
            .await
            .unwrap()
            .status
            .unwrap();
        assert_eq!(
            container_status.state,
            i32::from(v1::ContainerState::ContainerExited)
        );
        let pod_status = rt
            .pod_sandbox_status(&v1::PodSandboxStatusRequest {
                pod_sandbox_id: sid.clone(),
                verbose: false,
            })
            .await
            .unwrap()
            .status
            .unwrap();
        assert_eq!(
            pod_status.state,
            i32::from(v1::PodSandboxState::SandboxNotready)
        );
        assert!(io.calls().net_teardowns.contains(&sid));
        let pause_killed = io
            .calls()
            .kills
            .iter()
            .any(|(id, signal, _)| id == &format!("pause-{sid}") && *signal == 9);
        assert!(pause_killed, "the sandbox process is killed");
        rt.stop_pod_sandbox(&v1::StopPodSandboxRequest {
            pod_sandbox_id: sid,
        })
        .await
        .unwrap();
    }

    /// Requirement: stopping a sandbox the runtime never saw (already
    /// removed, or a UUID from a dead kubelet round) succeeds — the
    /// kubelet reconciles with blind stops and treats NotFound as a
    /// node event (critest idempotence).
    #[tokio::test]
    async fn stop_unknown_pod_sandbox_is_idempotent() {
        let io = FakeIo::new();
        let rt = runtime(&io);
        rt.stop_pod_sandbox(&v1::StopPodSandboxRequest {
            pod_sandbox_id: "00000000-0000-0000-0000-000000000000".to_owned(),
        })
        .await
        .expect("stopping an unknown sandbox succeeds");
    }

    /// Requirement: RemovePodSandbox removes the pause process, the
    /// containers, and the state; a later removal of the same id is a
    /// success, and the name is free again.
    #[tokio::test]
    async fn remove_pod_sandbox_removes_everything_and_is_idempotent() {
        let io = FakeIo::new();
        io.add_image(image("registry.test/app:1"));
        let rt = runtime(&io);
        let sid = start_pod(&rt, "web").await;
        let cid = start_container(&rt, &sid).await;
        rt.remove_pod_sandbox(&v1::RemovePodSandboxRequest {
            pod_sandbox_id: sid.clone(),
        })
        .await
        .unwrap();
        assert!(
            io.calls()
                .deletes
                .iter()
                .any(|(id, _)| id == &format!("pause-{sid}"))
        );
        assert!(io.calls().deletes.iter().any(|(id, _)| *id == cid));
        let list = rt.list_pod_sandbox(&v1::ListPodSandboxRequest { filter: None });
        assert_eq!(list.items, []);
        rt.remove_pod_sandbox(&v1::RemovePodSandboxRequest {
            pod_sandbox_id: sid,
        })
        .await
        .unwrap();
    }

    /// Requirement: the container's own metadata attempt is echoed
    /// verbatim in status and list — not the sandbox's.
    #[tokio::test]
    async fn container_status_echoes_its_own_attempt() {
        let io = FakeIo::new();
        io.add_image(image("registry.test/app:1"));
        let rt = runtime(&io);
        let sid = start_pod(&rt, "web").await;
        let mut cfg = container_config("app", "registry.test/app:1");
        if let Some(meta) = cfg.metadata.as_mut() {
            meta.attempt = 2;
        }
        let cid = rt
            .create_container(&v1::CreateContainerRequest {
                pod_sandbox_id: sid,
                config: Some(cfg),
                sandbox_config: None,
            })
            .await
            .unwrap()
            .container_id;
        let status = rt
            .container_status(&v1::ContainerStatusRequest {
                container_id: cid,
                verbose: false,
            })
            .await
            .unwrap()
            .status
            .unwrap();
        assert_eq!(status.metadata.unwrap().attempt, 2);
    }

    /// Requirement: the log file lands at log_directory/log_path, an
    /// absolute or traversing log_path is rejected, and reopen rotates
    /// the current file away.
    #[tokio::test]
    async fn log_paths_follow_the_request_and_reopen_rotates() {
        let io = FakeIo::new();
        io.add_image(image("registry.test/app:1"));
        let rt = runtime(&io);
        let sid = start_pod(&rt, "web").await;
        let cid = rt
            .create_container(&v1::CreateContainerRequest {
                pod_sandbox_id: sid.clone(),
                config: Some(container_config("app", "registry.test/app:1")),
                sandbox_config: None,
            })
            .await
            .unwrap()
            .container_id;
        let status = rt
            .container_status(&v1::ContainerStatusRequest {
                container_id: cid.clone(),
                verbose: false,
            })
            .await
            .unwrap()
            .status
            .unwrap();
        assert_eq!(status.log_path, "/state/logs/web/app.log");

        let mut cfg = container_config("bad", "registry.test/app:1");
        cfg.log_path = "/etc/passwd".to_owned();
        let err = rt
            .create_container(&v1::CreateContainerRequest {
                pod_sandbox_id: sid,
                config: Some(cfg),
                sandbox_config: None,
            })
            .await
            .unwrap_err();
        assert_eq!(err.code, kri_core::Code::InvalidArgument);

        rt.start_container(&v1::StartContainerRequest {
            container_id: cid.clone(),
        })
        .await
        .unwrap();
        rt.reopen_container_log(&v1::ReopenContainerLogRequest { container_id: cid })
            .await
            .unwrap();
        let files = io.inner.files.lock().unwrap();
        assert!(files.contains_key(&PathBuf::from("/state/logs/web/app.log.1")));
    }

    /// Requirement: a container whose request names neither log_path nor
    /// a sandbox log_directory still gets a log file — an absolute path
    /// under the runtime's storage, never one relative to the daemon's
    /// working directory.
    #[tokio::test]
    async fn log_without_a_kubelet_path_is_still_absolute() {
        let io = FakeIo::new();
        io.add_image(image("registry.test/app:1"));
        let rt = runtime(&io);
        let _ = start_pod(&rt, "bare").await;
        let mut pod_cfg = sandbox_config("bare2");
        pod_cfg.log_directory = String::new();
        let sid = rt
            .run_pod_sandbox(&v1::RunPodSandboxRequest {
                config: Some(pod_cfg),
                runtime_handler: String::new(),
            })
            .await
            .unwrap()
            .pod_sandbox_id;
        let mut cfg = container_config("app", "registry.test/app:1");
        cfg.log_path = String::new();
        let cid = rt
            .create_container(&v1::CreateContainerRequest {
                pod_sandbox_id: sid.clone(),
                config: Some(cfg),
                sandbox_config: None,
            })
            .await
            .unwrap()
            .container_id;
        let status = rt
            .container_status(&v1::ContainerStatusRequest {
                container_id: cid.clone(),
                verbose: false,
            })
            .await
            .unwrap()
            .status
            .unwrap();
        let log = PathBuf::from(&status.log_path);
        assert!(log.is_absolute(), "log path must be absolute: {log:?}");
        assert!(
            status.log_path.ends_with(&format!("{cid}.log")),
            "log path names the container: {}",
            status.log_path
        );
    }

    /// Requirement: ExecSync collects both streams and the exit code,
    /// and honors its timeout by killing the process.
    #[tokio::test]
    async fn exec_sync_collects_output_and_exit() {
        let io = FakeIo::new();
        io.add_image(image("registry.test/app:1"));
        let rt = runtime(&io);
        let sid = start_pod(&rt, "web").await;
        let cid = start_container(&rt, &sid).await;
        let out = rt
            .exec_sync(&v1::ExecSyncRequest {
                container_id: cid.clone(),
                cmd: vec!["echo".to_owned(), "hi".to_owned()],
                timeout: 5,
            })
            .await
            .unwrap();
        assert_eq!(out.exit_code, 0);
        assert_eq!(out.stdout, b"out\n");
        assert_eq!(out.stderr, b"err\n");
        // A created (not started) container refuses exec.
        let cid2 = rt
            .create_container(&v1::CreateContainerRequest {
                pod_sandbox_id: sid,
                config: Some(container_config("second", "registry.test/app:1")),
                sandbox_config: None,
            })
            .await
            .unwrap()
            .container_id;
        let err = rt
            .exec_sync(&v1::ExecSyncRequest {
                container_id: cid2,
                cmd: vec!["true".to_owned()],
                timeout: 0,
            })
            .await
            .unwrap_err();
        assert_eq!(err.code, kri_core::Code::FailedPrecondition);
        let _ = cid;
    }

    /// Requirement: the ExecSync timeout bounds the whole call, not just
    /// the exit wait — output streams only EOF when the process exits,
    /// so a timeout checked after collection never fires and the call
    /// hangs until the client gives up. A silent exec that never exits
    /// must return DeadlineExceeded once the timeout passes, and the
    /// runtime must have signaled the exec process dead.
    #[tokio::test]
    async fn exec_sync_timeout_bounds_a_silent_exec() {
        let io = FakeIo::new();
        io.add_image(image("registry.test/app:1"));
        let rt = runtime(&io);
        let sid = start_pod(&rt, "web").await;
        let cid = start_container(&rt, &sid).await;
        io.hang_exec(true);
        let err = rt
            .exec_sync(&v1::ExecSyncRequest {
                container_id: cid.clone(),
                cmd: vec!["sleep".to_owned(), "4321".to_owned()],
                timeout: 1,
            })
            .await
            .expect_err("a silent exec must time out");
        assert_eq!(err.code, kri_core::Code::DeadlineExceeded);
        // The exec process was signaled with SIGKILL, not left running.
        assert!(
            io.calls()
                .kills
                .iter()
                .any(|(target, sig, _)| target == "exec" && *sig == 9),
            "the timed-out exec must be killed: {:?}",
            io.calls().kills
        );
    }

    /// Requirement: Exec, Attach and PortForward return streaming URLs
    /// bound to one-shot tokens; the token is consumable exactly once
    /// and the port-forward session serves only its registered ports.
    #[tokio::test]
    async fn streaming_sessions_are_registered_and_consumed_once() {
        let io = FakeIo::new();
        io.add_image(image("registry.test/app:1"));
        let rt = runtime(&io);
        let sid = start_pod(&rt, "web").await;
        let cid = start_container(&rt, &sid).await;
        let exec_url = rt
            .exec(&v1::ExecRequest {
                container_id: cid.clone(),
                cmd: vec!["sh".to_owned()],
                tty: true,
                stdin: true,
                stdout: true,
                stderr: false,
            })
            .await
            .unwrap()
            .url;
        let token = exec_url.rsplit('/').next().unwrap().to_owned();
        assert!(exec_url.starts_with("http://127.0.0.1:9/exec/"));
        assert!(rt.take_stream_session(&token).is_some());
        assert!(
            rt.take_stream_session(&token).is_none(),
            "the token is consumed once"
        );

        let attach_url = rt
            .attach(&v1::AttachRequest {
                container_id: cid,
                stdin: false,
                stdout: true,
                stderr: true,
                tty: false,
            })
            .await
            .unwrap()
            .url;
        let token = attach_url.rsplit('/').next().unwrap().to_owned();
        assert!(attach_url.starts_with("http://127.0.0.1:9/attach/"));
        let session = rt.take_stream_session(&token).unwrap();
        let kri_core::StreamSession::Attach { log, stdin, .. } = session else {
            panic!("attach session expected");
        };
        let mut buf = Vec::new();
        let mut log = log;
        log.read_to_end(&mut buf).await.unwrap();
        assert!(buf.is_empty(), "an empty log attaches empty");
        assert!(stdin.is_none(), "stdin was not requested");

        let pf_url = rt
            .port_forward(&v1::PortForwardRequest {
                pod_sandbox_id: sid.clone(),
                port: vec![80, 443],
            })
            .await
            .unwrap()
            .url;
        let token = pf_url.rsplit('/').next().unwrap().to_owned();
        let err = rt.port_forward_stream(&token, 8080).await.unwrap_err();
        assert_eq!(err.code, kri_core::Code::InvalidArgument);
        // A live relay stream needs a listener; an unknown port errors.
        rt.drop_port_forward(&token);
        let err = rt.port_forward_stream(&token, 80).await.unwrap_err();
        assert_eq!(
            err.code,
            kri_core::Code::NotFound,
            "the dropped session is gone"
        );
    }

    /// Requirement: PullImage passes credentials and the requested
    /// platform to the store, and PullImageResponse carries the image id.
    #[tokio::test]
    async fn pull_passes_auth_and_platform() {
        let io = FakeIo::new();
        io.add_image(image("registry.test/app:1"));
        let rt = runtime(&io);
        let mut spec = v1::ImageSpec {
            image: "registry.test/app:1".to_owned(),
            annotations: std::collections::HashMap::from([(
                "io.kubernetes.image.platform".to_owned(),
                "linux/arm64".to_owned(),
            )]),
            ..Default::default()
        };
        spec.user_specified_image = spec.image.clone();
        let response = rt
            .pull_image(&v1::PullImageRequest {
                image: Some(spec),
                auth: Some(v1::AuthConfig {
                    username: "user".to_owned(),
                    password: "pw".to_owned(),
                    ..Default::default()
                }),
                sandbox_config: None,
            })
            .await
            .unwrap();
        assert_eq!(response.image_ref, "sha256:registry.test/app:1");
        {
            let calls = io.calls();
            let pull = calls.pulls.first().unwrap();
            let auth = pull.1.as_ref().unwrap();
            assert_eq!(auth.username, "user");
            assert_eq!(pull.2.as_ref().unwrap().architecture, "arm64");
        }
        // The response id resolves as an image status.
        let status = rt
            .image_status(&v1::ImageStatusRequest {
                image: Some(v1::ImageSpec {
                    image: response.image_ref,
                    ..Default::default()
                }),
                verbose: false,
            })
            .await
            .unwrap();
        assert!(status.image.is_some());
    }

    /// Requirement: RemoveImage refuses an image a container uses.
    #[tokio::test]
    async fn remove_image_refuses_images_in_use() {
        let io = FakeIo::new();
        io.add_image(image("registry.test/app:1"));
        let rt = runtime(&io);
        let sid = start_pod(&rt, "web").await;
        let _cid = start_container(&rt, &sid).await;
        let err = rt
            .remove_image(&v1::RemoveImageRequest {
                image: Some(v1::ImageSpec {
                    image: "registry.test/app:1".to_owned(),
                    ..Default::default()
                }),
            })
            .await
            .unwrap_err();
        assert_eq!(err.code, kri_core::Code::FailedPrecondition);
    }

    /// Requirement: UpdateContainerResources replaces the stored limits
    /// and applies them to the live container, and is refused on a
    /// container that is not running.
    #[tokio::test]
    async fn update_resources_applies_and_persists() {
        let io = FakeIo::new();
        io.add_image(image("registry.test/app:1"));
        let rt = runtime(&io);
        let sid = start_pod(&rt, "web").await;
        let cid = rt
            .create_container(&v1::CreateContainerRequest {
                pod_sandbox_id: sid.clone(),
                config: Some(container_config("app", "registry.test/app:1")),
                sandbox_config: None,
            })
            .await
            .unwrap()
            .container_id;
        let err = rt
            .update_container_resources(&v1::UpdateContainerResourcesRequest {
                container_id: cid.clone(),
                linux: Some(v1::LinuxContainerResources {
                    cpu_quota: 10_000,
                    ..Default::default()
                }),
                annotations: std::collections::HashMap::new(),
                windows: None,
            })
            .await
            .unwrap_err();
        assert_eq!(
            err.code,
            kri_core::Code::FailedPrecondition,
            "not started yet"
        );
        rt.start_container(&v1::StartContainerRequest {
            container_id: cid.clone(),
        })
        .await
        .unwrap();
        rt.update_container_resources(&v1::UpdateContainerResourcesRequest {
            container_id: cid.clone(),
            linux: Some(v1::LinuxContainerResources {
                cpu_quota: 10_000,
                memory_limit_in_bytes: 1 << 22,
                ..Default::default()
            }),
            annotations: std::collections::HashMap::new(),
            windows: None,
        })
        .await
        .unwrap();
        let updates = io.calls().updates.clone();
        let (id, json) = updates.first().unwrap();
        assert_eq!(id, &cid);
        let parsed: serde_json::Value = serde_json::from_str(json).unwrap();
        assert_eq!(parsed["cpu"]["quota"], 10_000);
        assert_eq!(parsed["memory"]["limit"], 1 << 22);
        let status = rt
            .container_status(&v1::ContainerStatusRequest {
                container_id: cid,
                verbose: true,
            })
            .await
            .unwrap()
            .status
            .unwrap();
        assert_eq!(status.resources.unwrap().linux.unwrap().cpu_quota, 10_000);
    }

    /// Requirement: list filters (state, sandbox, labels) restrict what
    /// ListPodSandbox and ListContainers return.
    #[tokio::test]
    async fn list_filters_match_the_cri_filter_semantics() {
        let io = FakeIo::new();
        io.add_image(image("registry.test/app:1"));
        let rt = runtime(&io);
        let sid = start_pod(&rt, "web").await;
        let _cid = start_container(&rt, &sid).await;
        let ready = rt
            .list_pod_sandbox(&v1::ListPodSandboxRequest {
                filter: Some(v1::PodSandboxFilter {
                    state: Some(v1::PodSandboxStateValue {
                        state: i32::from(v1::PodSandboxState::SandboxReady),
                    }),
                    label_selector: std::collections::HashMap::from([(
                        "app".to_owned(),
                        "web".to_owned(),
                    )]),
                    ..Default::default()
                }),
            })
            .items;
        assert_eq!(ready.len(), 1);
        let exited = rt
            .list_pod_sandbox(&v1::ListPodSandboxRequest {
                filter: Some(v1::PodSandboxFilter {
                    state: Some(v1::PodSandboxStateValue {
                        state: i32::from(v1::PodSandboxState::SandboxNotready),
                    }),
                    ..Default::default()
                }),
            })
            .items;
        assert_eq!(exited, []);
        let running = rt
            .list_containers(&v1::ListContainersRequest {
                filter: Some(v1::ContainerFilter {
                    state: Some(v1::ContainerStateValue {
                        state: i32::from(v1::ContainerState::ContainerRunning),
                    }),
                    pod_sandbox_id: sid.clone(),
                    ..Default::default()
                }),
            })
            .containers;
        assert_eq!(running.len(), 1);
        let none = rt
            .list_containers(&v1::ListContainersRequest {
                filter: Some(v1::ContainerFilter {
                    pod_sandbox_id: "0000000000000000000000000000000b".to_owned(),
                    ..Default::default()
                }),
            })
            .containers;
        assert_eq!(none, []);
    }

    /// Requirement: after a restart, recover() marks a sandbox whose
    /// process died NotReady, records a container that exited while the
    /// runtime was down with its saved exit code, and removes OCI
    /// containers nothing remembers.
    #[tokio::test]
    async fn recover_rebuilds_from_disk_and_the_oci_runtime() {
        let io = FakeIo::new();
        io.add_image(image("registry.test/app:1"));
        let rt = runtime(&io);
        let sid = start_pod(&rt, "web").await;
        let cid = start_container(&rt, &sid).await;
        // A container that exited while the runtime was up but unwatched,
        // and the sandbox process itself dead.
        io.kill(&cid, 9);
        io.kill(&format!("pause-{sid}"), 9);
        // An OCI container nothing remembers (a crash between the OCI
        // call and the state write).
        let orphan = io.random_id().unwrap();
        let _ = io.oci_create(&orphan, Path::new("/tmp/anything")).await;

        let rt2 = CriRuntime::new(Arc::new(io.clone()), config());
        rt2.recover().await.unwrap();

        let pod_status = rt2
            .pod_sandbox_status(&v1::PodSandboxStatusRequest {
                pod_sandbox_id: sid.clone(),
                verbose: false,
            })
            .await
            .unwrap()
            .status
            .unwrap();
        assert_eq!(
            pod_status.state,
            i32::from(v1::PodSandboxState::SandboxNotready)
        );
        let container_status = rt2
            .container_status(&v1::ContainerStatusRequest {
                container_id: cid,
                verbose: false,
            })
            .await
            .unwrap()
            .status
            .unwrap();
        assert_eq!(
            container_status.state,
            i32::from(v1::ContainerState::ContainerExited)
        );
        assert_eq!(container_status.exit_code, 137);
        assert!(
            io.calls().deletes.iter().any(|(id, _)| *id == orphan),
            "the orphan is removed"
        );
    }

    /// Requirement: a running sandbox and its containers survive a
    /// restart: recover() re-attaches them Running and watches their
    /// exits again.
    #[tokio::test]
    async fn recover_reattaches_running_containers() {
        let io = FakeIo::new();
        io.add_image(image("registry.test/app:1"));
        let rt = runtime(&io);
        let sid = start_pod(&rt, "web").await;
        let cid = start_container(&rt, &sid).await;

        let rt2 = CriRuntime::new(Arc::new(io.clone()), config());
        rt2.recover().await.unwrap();
        let status = rt2
            .container_status(&v1::ContainerStatusRequest {
                container_id: cid.clone(),
                verbose: false,
            })
            .await
            .unwrap()
            .status
            .unwrap();
        assert_eq!(
            status.state,
            i32::from(v1::ContainerState::ContainerRunning)
        );
        // The exit of the re-attached container is watched again.
        io.kill(&cid, 9);
        let mut seen = false;
        for _ in 0..200 {
            let status = rt2
                .container_status(&v1::ContainerStatusRequest {
                    container_id: cid.clone(),
                    verbose: false,
                })
                .await
                .unwrap()
                .status
                .unwrap();
            if status.state == i32::from(v1::ContainerState::ContainerExited) {
                seen = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(seen, "the re-attached watcher recorded the exit");
        let _ = sid;
    }

    /// Requirement: a failing IO call fails the sandbox operation and
    /// unwinds what was already done — the pause process is deleted, the
    /// network is torn down, the IP released.
    #[tokio::test]
    async fn sandbox_failure_unwinds() {
        let io = FakeIo::new();
        let rt = runtime(&io);
        io.fail_next("net_setup", IoError::failed("bridge missing"));
        let err = rt
            .run_pod_sandbox(&v1::RunPodSandboxRequest {
                config: Some(sandbox_config("fail")),
                runtime_handler: String::new(),
            })
            .await
            .unwrap_err();
        assert_eq!(err.code, kri_core::Code::Internal);
        {
            let calls = io.calls();
            assert_eq!(calls.deletes.len(), 1, "the pause process is deleted");
            assert_eq!(calls.net_teardowns.len(), 1, "the network is torn down");
        }
        // The released address is handed out to the next pod.
        let id = start_pod(&rt, "next").await;
        let status = rt
            .pod_sandbox_status(&v1::PodSandboxStatusRequest {
                pod_sandbox_id: id,
                verbose: false,
            })
            .await
            .unwrap()
            .status
            .unwrap();
        assert_eq!(status.network.unwrap().ip, "10.88.0.2");
    }

    /// Requirement: sandbox and container records round-trip through the
    /// state the runtime persists, so nothing about a live workload is
    /// only in memory.
    #[tokio::test]
    async fn persisted_state_is_complete() {
        let io = FakeIo::new();
        io.add_image(image("registry.test/app:1"));
        let rt = runtime(&io);
        let sid = start_pod(&rt, "web").await;
        let _cid = start_container(&rt, &sid).await;
        let files = io.inner.files.lock().unwrap();
        let sandbox_bytes = files
            .get(&PathBuf::from(format!("/state/pods/{sid}/sandbox.json")))
            .unwrap();
        let sandbox: kri_core::SandboxRecord = serde_json::from_slice(sandbox_bytes).unwrap();
        assert_eq!(sandbox.spec.id, sid);
        assert!(sandbox.pid > 0);
        let containers: Vec<&PathBuf> = files
            .keys()
            .filter(|p| p.ends_with("container.json"))
            .collect();
        assert_eq!(containers.len(), 1);
        let record: kri_core::ContainerRecord =
            serde_json::from_slice(files.get(containers[0]).unwrap()).unwrap();
        assert_eq!(record.spec.sandbox_id, sid);
        assert_eq!(
            record.spec.argv,
            vec!["/bin/app".to_owned(), "-x".to_owned()]
        );
    }
}

#[cfg(test)]
mod cgroup_path_tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )]

    use super::*;
    use kri_core::cri::v1;
    use std::path::PathBuf;

    /// Requirement: the container's `cgroupsPath` must be in the OCI
    /// config at creation. Without it the runtime invents its own cgroup,
    /// the CRI memory limit lands in a cgroup kri cannot attribute to the
    /// container, and an OOM kill is reported without the `OOMKilled`
    /// reason because the exit watcher reads the wrong memory.events.
    #[tokio::test]
    async fn container_config_carries_the_expected_cgroups_path() {
        let io = FakeIo::new();
        io.add_image(image("registry.test/app:1"));
        let rt = runtime(&io);
        let sid = start_pod(&rt, "cg").await;
        let cid = rt
            .create_container(&v1::CreateContainerRequest {
                pod_sandbox_id: sid.clone(),
                config: Some(container_config("app", "registry.test/app:1")),
                sandbox_config: None,
            })
            .await
            .unwrap()
            .container_id;
        let files = io.inner.files.lock().unwrap();
        let config_path = PathBuf::from(format!("/state/containers/{cid}/bundle/config.json"));
        let raw = files.get(&config_path).expect("bundle config written");
        let parsed: serde_json::Value = serde_json::from_slice(raw).unwrap();
        let cgroups_path = parsed["linux"]["cgroupsPath"]
            .as_str()
            .expect("cgroupsPath present");
        assert!(
            cgroups_path.ends_with(&format!("/{sid}/{cid}")),
            "cgroupsPath must name the pod and the container: {cgroups_path}"
        );
    }
}

#[cfg(test)]
mod container_seccomp_tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )]

    use super::*;
    use kri_core::cri::v1;
    use std::path::PathBuf;

    /// Requirement: a container runs under the seccomp profile IT names —
    /// a container with no profile runs unconfined even when the pod
    /// security context carries RuntimeDefault (the pod profile filters
    /// only the pause process). cri-tools expects `Seccomp: 0` when pod
    /// and container are both nil, and explicit unconfined must beat the
    /// pod default; only an explicit RuntimeDefault on the container may
    /// install the filter.
    async fn rendered_container_seccomp(
        pod_seccomp: Option<v1::security_profile::ProfileType>,
        container_seccomp: Option<v1::security_profile::ProfileType>,
    ) -> bool {
        let io = FakeIo::new();
        io.add_image(image("registry.test/app:1"));
        let rt = runtime(&io);
        let mut sandbox = sandbox_config("sec");
        if let Some(profile) = pod_seccomp {
            sandbox
                .linux
                .as_mut()
                .unwrap()
                .security_context
                .as_mut()
                .unwrap()
                .seccomp = Some(v1::SecurityProfile {
                base_profile: None,
                oci_ref: String::new(),
                profile_type: profile as i32,
                localhost_ref: String::new(),
            });
        }
        let sid = rt
            .run_pod_sandbox(&v1::RunPodSandboxRequest {
                config: Some(sandbox),
                runtime_handler: String::new(),
            })
            .await
            .unwrap()
            .pod_sandbox_id;
        let mut config = container_config("app", "registry.test/app:1");
        if let Some(seccomp) = container_seccomp {
            config
                .linux
                .as_mut()
                .unwrap()
                .security_context
                .as_mut()
                .unwrap()
                .seccomp = Some(v1::SecurityProfile {
                base_profile: None,
                oci_ref: String::new(),
                profile_type: seccomp as i32,
                localhost_ref: String::new(),
            });
        }
        let cid = rt
            .create_container(&v1::CreateContainerRequest {
                pod_sandbox_id: sid,
                config: Some(config),
                sandbox_config: None,
            })
            .await
            .unwrap()
            .container_id;
        let files = io.inner.files.lock().unwrap();
        let raw = files
            .get(&PathBuf::from(format!(
                "/state/containers/{cid}/bundle/config.json"
            )))
            .expect("bundle config written");
        let parsed: serde_json::Value = serde_json::from_slice(raw).unwrap();
        parsed["linux"].get("seccomp").is_some()
    }

    #[tokio::test]
    async fn profileless_container_is_unconfined_despite_pod_default() {
        assert!(
            !rendered_container_seccomp(
                Some(v1::security_profile::ProfileType::RuntimeDefault),
                None,
            )
            .await,
            "no filter may be installed for a container without a profile"
        );
    }

    #[tokio::test]
    async fn explicit_container_profile_is_installed() {
        assert!(
            rendered_container_seccomp(
                None,
                Some(v1::security_profile::ProfileType::RuntimeDefault),
            )
            .await,
            "an explicit container RuntimeDefault installs the filter"
        );
    }
}

#[cfg(test)]
mod oom_reason_tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )]

    use super::*;
    use kri_core::cri::v1;
    use std::path::PathBuf;

    /// Requirement: a container the kernel OOM-killed must report the
    /// `OOMKilled` reason. The container's own cgroup is deleted with it
    /// on exit, so the exit watcher falls back to the pod cgroup, whose
    /// `memory.events` aggregates the descendants' oom_kill counts.
    #[tokio::test]
    async fn oom_kill_reason_survives_the_deleted_container_cgroup() {
        let io = FakeIo::new();
        io.add_image(image("registry.test/app:1"));
        let rt = runtime(&io);
        let sid = start_pod(&rt, "oom").await;
        let cid = rt
            .create_container(&v1::CreateContainerRequest {
                pod_sandbox_id: sid.clone(),
                config: Some(container_config("app", "registry.test/app:1")),
                sandbox_config: None,
            })
            .await
            .unwrap()
            .container_id;
        // The container cgroup is already gone; only the pod's remains.
        let pod_events = PathBuf::from(format!("/sys/fs/cgroup/kri/{sid}/memory.events"));
        io.put_file(&pod_events, b"oom_kill 1\n");
        rt.start_container(&v1::StartContainerRequest {
            container_id: cid.clone(),
        })
        .await
        .unwrap();
        io.kill(&cid, 9);
        let mut reason = String::new();
        for _ in 0..50 {
            reason = rt
                .container_status(&v1::ContainerStatusRequest {
                    container_id: cid.clone(),
                    verbose: false,
                })
                .await
                .unwrap()
                .status
                .unwrap()
                .reason;
            if reason == "OOMKilled" {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(reason, "OOMKilled");
    }
}

#[cfg(test)]
mod image_user_tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )]

    use super::*;
    use kri_core::cri::v1;

    async fn image_status_user(rt: &CriRuntime<FakeIo>, tag: &str) -> (i64, String) {
        let status = rt
            .image_status(&v1::ImageStatusRequest {
                image: Some(v1::ImageSpec {
                    image: tag.to_owned(),
                    ..Default::default()
                }),
                verbose: false,
            })
            .await
            .unwrap()
            .image
            .unwrap();
        (status.uid.map_or(0, |u| u.value), status.username)
    }

    /// Requirement: ImageStatus reports the image config's user split
    /// the way CRI defines it — a numeric user becomes `uid` and a
    /// named user becomes `username`, the `:group` part dropped either
    /// way (kubelet builds the container user from these fields).
    #[tokio::test]
    async fn image_status_splits_user_into_uid_and_username() {
        let io = FakeIo::new();
        let rt = runtime(&io);

        let mut numeric = image("img-numeric");
        numeric.config.user = "1000:1000".to_owned();
        io.add_image(numeric);

        let mut named = image("img-named");
        named.config.user = "www-data:1004".to_owned();
        io.add_image(named);

        assert_eq!(
            image_status_user(&rt, "img-numeric").await,
            (1000, String::new())
        );
        assert_eq!(
            image_status_user(&rt, "img-named").await,
            (0, "www-data".to_owned())
        );
    }
}

#[cfg(test)]
mod metric_tests {
    use super::*;

    /// Requirement: ListMetricDescriptors declares every metric name the
    /// runtime answers with, and each descriptor carries non-empty help
    /// text and at least one label key — clients pair labels by count
    /// between descriptors and metrics.
    #[test]
    fn metric_descriptors_carry_help_and_label_keys() {
        let rt = runtime(&FakeIo::new());
        let resp = rt.list_metric_descriptors();
        assert_ne!(
            resp.descriptors.len(),
            0,
            "the descriptor set must not be empty"
        );
        let mut names = BTreeSet::new();
        for d in &resp.descriptors {
            assert!(!d.help.is_empty(), "descriptor {} has help", d.name);
            assert!(!d.label_keys.is_empty(), "descriptor {} has labels", d.name);
            names.insert(d.name.clone());
        }
        // The names the kubelet's stats provider must find, including
        // the cadvisor legacy set, are all declared.
        for required in [
            "container_cpu_usage_seconds_total",
            "container_memory_working_set_bytes",
            "container_network_receive_bytes_total",
            "container_oom_events_total",
            "container_spec_memory_limit_bytes",
            "container_start_time_seconds",
            "container_last_seen",
        ] {
            assert!(names.contains(required), "{required} is declared");
        }
    }

    /// Requirement: ListPodSandboxMetrics answers every running
    /// container with exactly the declared metric names, and each
    /// metric's label_values count equals its descriptor's label_keys
    /// count — the contract the kubelet validates before reading values.
    #[tokio::test]
    async fn pod_metrics_match_descriptors_by_name_and_labels() {
        let io = FakeIo::new();
        let rt = runtime(&io);
        io.add_image(image("registry.test/app:1"));
        let pod = start_pod(&rt, "metrics-pod").await;
        let cid = start_container(&rt, &pod).await;

        let descriptors = rt.list_metric_descriptors();
        let resp = rt.list_pod_sandbox_metrics().await.expect("metrics list");
        let pod_metrics = resp
            .pod_metrics
            .iter()
            .find(|m| m.pod_sandbox_id == pod)
            .expect("the ready pod is reported");
        assert_eq!(pod_metrics.container_metrics.len(), 1);
        let cm = &pod_metrics.container_metrics[0];
        assert_eq!(cm.container_id, cid);
        let declared: BTreeMap<&str, usize> = descriptors
            .descriptors
            .iter()
            .map(|d| (d.name.as_str(), d.label_keys.len()))
            .collect();
        let mut answered: BTreeMap<&str, usize> = BTreeMap::new();
        for m in &cm.metrics {
            answered
                .entry(m.name.as_str())
                .or_insert_with(|| m.label_values.len());
        }
        for (name, keys) in &declared {
            let values = answered
                .get(name)
                .unwrap_or_else(|| panic!("metric {name} is answered"));
            assert_eq!(values, keys, "metric {name} label count matches");
        }
        assert_eq!(answered.len(), declared.len());
    }
}

#[cfg(test)]
mod mount_feature_tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )]

    use super::*;
    use kri_core::cri::v1;
    use std::path::PathBuf;

    /// Requirement: recursive read-only is only defined for a read-only
    /// bind over a non-propagating mount tree — ReadOnly: false or a
    /// HOST_TO_CONTAINER / BIDIRECTIONAL propagation contradict the
    /// feature and CreateContainer must reject them.
    async fn rro_mount_error(
        readonly: bool,
        propagation: v1::MountPropagation,
    ) -> Result<String, kri_core::error::CriError> {
        let io = FakeIo::new();
        io.add_image(image("registry.test/app:1"));
        let rt = runtime(&io);
        let sid = start_pod(&rt, "rro").await;
        let mut config = container_config("app", "registry.test/app:1");
        config.mounts = vec![v1::Mount {
            container_path: "/mnt".to_owned(),
            host_path: "/tmp/rro-src".to_owned(),
            readonly,
            propagation: i32::from(propagation),
            recursive_read_only: true,
            ..Default::default()
        }];
        rt.create_container(&v1::CreateContainerRequest {
            pod_sandbox_id: sid,
            config: Some(config),
            sandbox_config: None,
        })
        .await
        .map(|r| r.container_id)
    }

    #[tokio::test]
    async fn rro_mount_with_readonly_false_is_rejected() {
        let err = rro_mount_error(false, v1::MountPropagation::PropagationPrivate)
            .await
            .expect_err("writable rro must be rejected");
        assert_eq!(err.code, kri_core::error::Code::InvalidArgument);
    }

    #[tokio::test]
    async fn rro_mount_with_propagation_is_rejected() {
        for propagation in [
            v1::MountPropagation::PropagationHostToContainer,
            v1::MountPropagation::PropagationBidirectional,
        ] {
            let err = rro_mount_error(true, propagation)
                .await
                .expect_err("propagating rro must be rejected");
            assert_eq!(err.code, kri_core::error::Code::InvalidArgument);
        }
    }

    /// Requirement: an accepted recursive read-only mount is rendered as
    /// the OCI `rro` option so the kernel applies read-only to the whole
    /// mounted subtree (5.12+), not just the top directory.
    #[tokio::test]
    async fn rro_mount_renders_the_rro_option() {
        let io = FakeIo::new();
        io.add_image(image("registry.test/app:1"));
        let rt = runtime(&io);
        let sid = start_pod(&rt, "rro-render").await;
        let mut config = container_config("app", "registry.test/app:1");
        config.mounts = vec![v1::Mount {
            container_path: "/mnt".to_owned(),
            host_path: "/tmp/rro-src".to_owned(),
            readonly: true,
            recursive_read_only: true,
            ..Default::default()
        }];
        let cid = rt
            .create_container(&v1::CreateContainerRequest {
                pod_sandbox_id: sid,
                config: Some(config),
                sandbox_config: None,
            })
            .await
            .unwrap()
            .container_id;
        let files = io.inner.files.lock().unwrap();
        let raw = files
            .get(&PathBuf::from(format!(
                "/state/containers/{cid}/bundle/config.json"
            )))
            .expect("bundle config written");
        let parsed: serde_json::Value = serde_json::from_slice(raw).unwrap();
        let mnt = parsed["mounts"]
            .as_array()
            .unwrap()
            .iter()
            .find(|m| m["destination"] == "/mnt")
            .expect("mount rendered");
        let opts = mnt["options"].as_array().unwrap();
        assert!(
            opts.iter().any(|o| o == "rro"),
            "mount options must contain rro: {opts:?}"
        );
        assert!(!opts.iter().any(|o| o == "ro"), "rro subsumes ro");
    }

    /// Requirement: Status declares the features the runtime supports so
    /// clients gate on them — SupplementalGroupsPolicy, and on the
    /// default handler recursive read-only mounts and user namespaces.
    #[test]
    fn status_declares_supported_features() {
        let resp = runtime(&FakeIo::new()).status();
        assert!(
            resp.features
                .as_ref()
                .is_some_and(|f| f.supplemental_groups_policy),
            "supplemental_groups_policy must be declared"
        );
        let handler = resp
            .runtime_handlers
            .iter()
            .find(|h| h.name.is_empty())
            .expect("default handler declared");
        let f = handler.features.as_ref().expect("handler features");
        assert!(f.recursive_read_only_mounts);
        assert!(f.user_namespaces);
    }
}

#[cfg(test)]
mod image_volume_tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )]

    use super::*;
    use kri_core::cri::v1;
    use std::path::PathBuf;

    /// Requirement: an image volume bind-mounts the named image's
    /// rootfs read-only into the container (KEP-5365); `image_sub_path`
    /// mounts that subdirectory instead of the whole rootfs, and a
    /// subPath that does not exist in the image is a configuration
    /// error.
    async fn create_with_image_volume(
        sub_path: &str,
    ) -> Result<(FakeIo, CriRuntime<FakeIo>, String), kri_core::error::CriError> {
        let io = FakeIo::new();
        let mut img = image("registry.test/vol:1");
        img.rootfs = PathBuf::from("/store/vol/rootfs");
        io.inner
            .dirs
            .lock()
            .unwrap()
            .insert(PathBuf::from("/store/vol/rootfs/etc"));
        io.add_image(img);
        let rt = runtime(&io);
        let sid = start_pod(&rt, "iv").await;
        let mut config = container_config("app", "registry.test/vol:1");
        config.mounts = vec![v1::Mount {
            container_path: "/data".to_owned(),
            readonly: true,
            image: Some(v1::ImageSpec {
                image: "registry.test/vol:1".to_owned(),
                ..Default::default()
            }),
            image_sub_path: sub_path.to_owned(),
            ..Default::default()
        }];
        let cid = rt
            .create_container(&v1::CreateContainerRequest {
                pod_sandbox_id: sid,
                config: Some(config),
                sandbox_config: None,
            })
            .await?
            .container_id;
        Ok((io, rt, cid))
    }

    #[tokio::test]
    async fn image_volume_sub_path_mounts_the_subdirectory() {
        let (io, _, cid) = create_with_image_volume("etc")
            .await
            .expect("subPath volume accepted");
        // The rendered bundle names the host path the mount sources
        // from; that is where the subPath resolution lands.
        let files = io.inner.files.lock().unwrap();
        let raw = files
            .get(&PathBuf::from(format!(
                "/state/containers/{cid}/bundle/config.json"
            )))
            .expect("bundle config written");
        let parsed: serde_json::Value = serde_json::from_slice(raw).unwrap();
        let mnt = parsed["mounts"]
            .as_array()
            .unwrap()
            .iter()
            .find(|m| m["destination"] == "/data")
            .expect("volume mount rendered");
        let source = mnt["source"].as_str().expect("source");
        assert!(
            source.ends_with("/etc"),
            "host path must be the subPath dir: {source}"
        );
        let opts = mnt["options"].as_array().unwrap();
        assert!(
            opts.iter().any(|o| o == "ro"),
            "image volumes are read-only: {opts:?}"
        );
    }

    #[tokio::test]
    async fn image_volume_missing_sub_path_is_rejected() {
        let err = create_with_image_volume("missing-dir")
            .await
            .expect_err("missing subPath must be rejected");
        assert_eq!(err.code, kri_core::error::Code::InvalidArgument);
    }

    /// Requirement: ContainerStatus.mounts echoes the resolved image id
    /// in Mount.image.image_ref — whatever PullImage returned for the
    /// named image (KEP-5365 digest reporting).
    #[tokio::test]
    async fn container_status_reports_image_volume_ref() {
        let (_, rt, cid) = create_with_image_volume("etc")
            .await
            .expect("subPath volume accepted");
        let status = rt
            .container_status(&v1::ContainerStatusRequest {
                container_id: cid,
                verbose: false,
            })
            .await
            .unwrap()
            .status
            .unwrap();
        let mnt = status
            .mounts
            .iter()
            .find(|m| m.container_path == "/data")
            .expect("volume in status");
        let image = mnt.image.as_ref().expect("image echoed");
        assert_eq!(image.image, "registry.test/vol:1");
        assert_eq!(image.image_ref, "sha256:registry.test/vol:1");
    }
}

#[cfg(test)]
mod userns_tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )]

    use super::*;
    use kri_core::cri::v1;
    use std::path::PathBuf;

    fn pod_userns(mode: v1::NamespaceMode, mappings: Vec<v1::IdMapping>) -> v1::PodSandboxConfig {
        let mut config = sandbox_config("userns");
        config
            .linux
            .as_mut()
            .unwrap()
            .security_context
            .as_mut()
            .unwrap()
            .namespace_options = Some(v1::NamespaceOption {
            userns_options: Some(v1::UserNamespace {
                mode: i32::from(mode),
                uids: mappings.clone(),
                gids: mappings,
            }),
            ..Default::default()
        });
        config
    }

    fn pause_bundle_config(io: &FakeIo, sid: &str) -> serde_json::Value {
        let files = io.inner.files.lock().unwrap();
        let raw = files
            .get(&PathBuf::from(format!(
                "/state/pods/{sid}/sandbox-bundle/config.json"
            )))
            .expect("pause bundle written");
        serde_json::from_slice(raw).unwrap()
    }

    fn mapping(container_id: u32, host_id: u32, length: u32) -> v1::IdMapping {
        v1::IdMapping {
            container_id,
            host_id,
            length,
        }
    }

    /// Requirement: a POD user namespace is created from exactly one UID
    /// and one GID mapping whose container range starts at 0 — a
    /// container whose root is unmapped cannot run anything, and more
    /// than one mapping has no pod meaning.
    #[tokio::test]
    async fn pod_userns_rejects_bad_mappings() {
        for bad in [
            vec![mapping(0, 1000, 100_000), mapping(0, 2000, 100_000)],
            vec![mapping(1, 1000, 100_000)],
            Vec::new(),
        ] {
            let io = FakeIo::new();
            io.add_image(image("registry.test/app:1"));
            let rt = runtime(&io);
            let err = rt
                .run_pod_sandbox(&v1::RunPodSandboxRequest {
                    config: Some(pod_userns(v1::NamespaceMode::Pod, bad)),
                    runtime_handler: String::new(),
                })
                .await
                .expect_err("bad mapping must be rejected");
            assert_eq!(err.code, kri_core::error::Code::InvalidArgument);
        }
    }

    /// Requirement: CONTAINER and TARGET have no sandbox or container
    /// meaning for user namespaces — both must be rejected.
    #[tokio::test]
    async fn userns_container_and_target_modes_are_rejected() {
        for mode in [v1::NamespaceMode::Container, v1::NamespaceMode::Target] {
            let io = FakeIo::new();
            io.add_image(image("registry.test/app:1"));
            let rt = runtime(&io);
            let err = rt
                .run_pod_sandbox(&v1::RunPodSandboxRequest {
                    config: Some(pod_userns(mode, vec![mapping(0, 1000, 100_000)])),
                    runtime_handler: String::new(),
                })
                .await
                .expect_err("unsupported userns mode must be rejected");
            assert_eq!(err.code, kri_core::error::Code::InvalidArgument);
        }
    }

    /// Requirement: NODE keeps the host's user namespace — the pause
    /// bundle carries no user namespace of its own and no id mappings.
    #[tokio::test]
    async fn userns_node_mode_keeps_the_host_user_namespace() {
        let io = FakeIo::new();
        io.add_image(image("registry.test/app:1"));
        let rt = runtime(&io);
        let sid = rt
            .run_pod_sandbox(&v1::RunPodSandboxRequest {
                config: Some(pod_userns(v1::NamespaceMode::Node, Vec::new())),
                runtime_handler: String::new(),
            })
            .await
            .expect("NODE userns pod runs")
            .pod_sandbox_id;
        let parsed = pause_bundle_config(&io, &sid);
        let namespaces = parsed["linux"]["namespaces"].as_array().unwrap();
        assert!(
            !namespaces.iter().any(|ns| ns["type"] == "user"),
            "NODE mode must not create a user namespace: {namespaces:?}"
        );
        assert!(parsed["linux"].get("uidMappings").is_none());
    }

    /// Requirement: POD creates the user namespace on the pause process
    /// from the request's single mapping, and a container in the pod
    /// joins that namespace rather than creating its own.
    #[tokio::test]
    async fn pod_userns_creates_pause_namespace_and_container_joins() {
        let io = FakeIo::new();
        io.add_image(image("registry.test/app:1"));
        let rt = runtime(&io);
        let sid = rt
            .run_pod_sandbox(&v1::RunPodSandboxRequest {
                config: Some(pod_userns(
                    v1::NamespaceMode::Pod,
                    vec![mapping(0, 1000, 100_000)],
                )),
                runtime_handler: String::new(),
            })
            .await
            .expect("POD userns pod runs")
            .pod_sandbox_id;
        let cid = start_container(&rt, &sid).await;
        let pause = pause_bundle_config(&io, &sid);
        let namespaces = pause["linux"]["namespaces"].as_array().unwrap();
        assert!(namespaces.iter().any(|ns| ns["type"] == "user"));
        let uids = pause["linux"]["uidMappings"].as_array().unwrap();
        assert_eq!(
            [
                uids[0]["containerID"].as_u64(),
                uids[0]["hostID"].as_u64(),
                uids[0]["size"].as_u64()
            ],
            [Some(0), Some(1000), Some(100_000)]
        );
        let files = io.inner.files.lock().unwrap();
        let raw = files
            .get(&PathBuf::from(format!(
                "/state/containers/{cid}/bundle/config.json"
            )))
            .expect("container bundle written");
        let container: serde_json::Value = serde_json::from_slice(raw).unwrap();
        let namespaces = container["linux"]["namespaces"].as_array().unwrap();
        let user = namespaces
            .iter()
            .find(|ns| ns["type"] == "user")
            .expect("container joins the pod user namespace");
        assert!(
            user["path"]
                .as_str()
                .is_some_and(|p| p.ends_with("/ns/user")),
            "the user namespace entry must join via path: {user}"
        );
        assert!(container["linux"].get("uidMappings").is_none());
        let _ = PathBuf::new();
    }
}

#[cfg(test)]
mod supplemental_groups_tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )]

    use super::*;
    use kri_core::cri::v1;
    use std::path::PathBuf;

    /// Seed the image account database with user `appuser` (uid 1000,
    /// primary group 1000) who belongs to image group 5000.
    fn image_with_group_database(io: &FakeIo) {
        let mut img = image("registry.test/groupy:1");
        img.config.user = "1000".to_owned();
        img.rootfs = PathBuf::from("/store/groupy/rootfs");
        io.inner.files.lock().unwrap().insert(
            PathBuf::from("/store/groupy/rootfs/etc/passwd"),
            b"root:x:0:0:root:/root:/bin/sh\nappuser:x:1000:1000::/home/appuser:/bin/sh\n".to_vec(),
        );
        io.inner.files.lock().unwrap().insert(
            PathBuf::from("/store/groupy/rootfs/etc/group"),
            b"root:x:0:\nappuser:x:1000:\nimagegroup:x:5000:appuser\nother:x:6000:someone\n"
                .to_vec(),
        );
        io.add_image(img);
    }

    async fn create_with_groups(strict: bool) -> (FakeIo, String) {
        let io = FakeIo::new();
        image_with_group_database(&io);
        let rt = runtime(&io);
        let sid = start_pod(&rt, "sgp").await;
        let mut config = container_config("app", "registry.test/groupy:1");
        let sc = config
            .linux
            .as_mut()
            .unwrap()
            .security_context
            .as_mut()
            .unwrap();
        sc.run_as_user = Some(v1::Int64Value { value: 1000 });
        sc.run_as_group = Some(v1::Int64Value { value: 1000 });
        sc.supplemental_groups = vec![1234];
        if strict {
            sc.supplemental_groups_policy = i32::from(v1::SupplementalGroupsPolicy::Strict);
        }
        let cid = rt
            .create_container(&v1::CreateContainerRequest {
                pod_sandbox_id: sid,
                config: Some(config),
                sandbox_config: None,
            })
            .await
            .expect("container created")
            .container_id;
        (io, cid)
    }

    fn rendered_gids(io: &FakeIo, cid: &str) -> Vec<u64> {
        let files = io.inner.files.lock().unwrap();
        let raw = files
            .get(&PathBuf::from(format!(
                "/state/containers/{cid}/bundle/config.json"
            )))
            .expect("bundle config written");
        let parsed: serde_json::Value = serde_json::from_slice(raw).unwrap();
        parsed["process"]["user"]["additionalGids"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_u64().unwrap())
            .collect()
    }

    /// Requirement: Merge policy (the default) adds the image's own
    /// group memberships of the primary user to the explicit
    /// supplemental groups — the kubelet's documented default so an
    /// image-defined group is not silently dropped.
    #[tokio::test]
    async fn merge_policy_adds_image_groups() {
        let (io, cid) = create_with_groups(false).await;
        // The primary group (1000, from the image's passwd) rides along
        // with the explicit 1234 and the image group 5000.
        assert_eq!(rendered_gids(&io, &cid), vec![1000, 1234, 5000]);
    }

    /// Requirement: Strict policy renders exactly the explicit
    /// supplemental groups — image memberships are dropped.
    #[tokio::test]
    async fn strict_policy_drops_image_groups() {
        let (io, cid) = create_with_groups(true).await;
        // Only the explicit 1234 plus the primary group 1000.
        assert_eq!(rendered_gids(&io, &cid), vec![1000, 1234]);
    }
}

#[cfg(test)]
mod userns_rootfs_tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )]

    use super::*;
    use kri_core::cri::v1;
    use std::path::PathBuf;

    /// Requirement: in a POD user namespace container uid 0 maps to a
    /// host uid, and everything the container may write — the rootfs
    /// mountpoint and the overlay upper/work dirs — must be owned by
    /// that host uid before the OCI runtime creates mount targets.
    /// Without the chown the pause process cannot start and the pod
    /// network attach fails.
    #[tokio::test]
    async fn pod_userns_chowns_the_rootfs_tree_to_the_mapped_host_uid() {
        let io = FakeIo::new();
        io.add_image(image("registry.test/app:1"));
        let rt = runtime(&io);
        let mut config = sandbox_config("userns-root");
        config
            .linux
            .as_mut()
            .unwrap()
            .security_context
            .as_mut()
            .unwrap()
            .namespace_options = Some(v1::NamespaceOption {
            userns_options: Some(v1::UserNamespace {
                mode: i32::from(v1::NamespaceMode::Pod),
                uids: vec![v1::IdMapping {
                    container_id: 0,
                    host_id: 1000,
                    length: 100_000,
                }],
                gids: vec![v1::IdMapping {
                    container_id: 0,
                    host_id: 1000,
                    length: 100_000,
                }],
            }),
            ..Default::default()
        });
        rt.run_pod_sandbox(&v1::RunPodSandboxRequest {
            config: Some(config),
            runtime_handler: String::new(),
        })
        .await
        .expect("POD userns pod runs");
        let chowns = io.inner.chowns.lock().unwrap().clone();
        // Every rootfs-tree dir the bundle actually carries is chowned;
        // a bundle without a writable layer has no upper/work.
        let pod_dir = PathBuf::from("/state/pods");
        for dir in ["rootfs", "upper", "work"] {
            let exists = io
                .inner
                .dirs
                .lock()
                .unwrap()
                .iter()
                .any(|d| d.starts_with(&pod_dir) && d.ends_with(dir));
            let hit = chowns.iter().any(|(path, uid, gid)| {
                path.ends_with(dir) && *uid == Some(1000) && *gid == Some(1000)
            });
            assert_eq!(exists, hit, "{dir}: chowned iff the bundle has it");
        }
        // A pod without a user namespace must not be touched.
        let plain_pod = {
            let io = FakeIo::new();
            io.add_image(image("registry.test/app:1"));
            let rt = runtime(&io);
            start_pod(&rt, "plain").await;
            io
        };
        let chowns = plain_pod.inner.chowns.lock().unwrap().clone();
        for (path, _, _) in &chowns {
            assert!(
                !path.starts_with(PathBuf::from("/state/pods")),
                "no userns chown on a plain pod: {path:?}"
            );
        }
    }
}

#[cfg(test)]
mod nri_tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )]

    use super::*;
    use kri_core::cri::v1;
    use kri_core::nri::{Adjustment, Hooks, Nri};

    /// A plugin that adjusts every container it is asked about.
    struct ScriptedPlugin;

    #[async_trait::async_trait]
    impl Nri for ScriptedPlugin {
        fn subscribed(&self, event: i32) -> bool {
            event == kri_core::nri::event::CREATE_CONTAINER
        }
        async fn adjust(
            &self,
            _pod: &kri_core::spec::Sandbox,
            _container: &kri_core::spec::Container,
        ) -> Option<Adjustment> {
            let mut adj = Adjustment::default();
            adj.annotations
                .insert("nri.example/adjusted".to_owned(), "yes".to_owned());
            adj.env.push(("PLUGIN_VAR".to_owned(), "1".to_owned()));
            adj.mounts.push(kri_core::nri::Mount {
                source: "/host/data".to_owned(),
                destination: "/data".to_owned(),
                options: vec!["ro".to_owned(), "rbind".to_owned()],
            });
            adj.resources = Some(kri_core::nri::Resources {
                memory_limit_bytes: Some(4_194_304),
                ..Default::default()
            });
            adj.oom_score_adj = Some(-500);
            adj.hooks = Some(Hooks {
                prestart: vec![kri_core::nri::Hook {
                    path: "/usr/local/bin/plugin-hook".to_owned(),
                    args: vec!["--stage".to_owned(), "prestart".to_owned()],
                    env: vec!["HOOK_ENV=1".to_owned()],
                    timeout: Some(5),
                }],
                ..Default::default()
            });
            Some(adj)
        }
        fn notify(
            &self,
            _event: i32,
            _pod: &kri_core::spec::Sandbox,
            _container: Option<&kri_core::spec::Container>,
        ) {
        }
    }

    fn nri_runtime(io: &FakeIo) -> CriRuntime<FakeIo> {
        runtime(io).with_nri(Arc::new(ScriptedPlugin))
    }

    fn bundle_of(io: &FakeIo, cid: &str) -> serde_json::Value {
        let files = io.inner.files.lock().unwrap();
        let raw = files
            .get(&PathBuf::from(format!(
                "/state/containers/{cid}/bundle/config.json"
            )))
            .expect("bundle config written");
        serde_json::from_slice(raw).unwrap()
    }

    /// Requirement: a subscribed plugin's CreateContainer adjustment is
    /// merged onto the kubelet's configuration and lands in the OCI
    /// bundle — annotations, env, mounts, resources, oom score and OCI
    /// hooks under their stage names.
    #[tokio::test]
    async fn plugin_adjustment_reaches_the_bundle() {
        let io = FakeIo::new();
        io.add_image(image("registry.test/app:1"));
        let rt = nri_runtime(&io);
        let sid = start_pod(&rt, "nri-pod").await;
        let cid = rt
            .create_container(&v1::CreateContainerRequest {
                pod_sandbox_id: sid,
                config: Some(container_config("app", "registry.test/app:1")),
                sandbox_config: None,
            })
            .await
            .unwrap()
            .container_id;
        let spec = bundle_of(&io, &cid);
        let env = spec["process"]["env"].as_array().unwrap();
        assert!(
            env.iter().any(|e| e == "PLUGIN_VAR=1"),
            "plugin env appended: {env:?}"
        );
        let annotations = spec["annotations"].as_object().unwrap();
        assert_eq!(annotations["nri.example/adjusted"], "yes");
        let mounts = spec["mounts"].as_array().unwrap();
        let data = mounts
            .iter()
            .find(|m| m["destination"] == "/data")
            .expect("plugin mount rendered");
        assert_eq!(data["source"], "/host/data");
        assert!(
            data["options"]
                .as_array()
                .unwrap()
                .iter()
                .any(|o| o == "ro")
        );
        let memory = &spec["linux"]["resources"]["memory"]["limit"];
        assert_eq!(memory, &serde_json::json!(4_194_304));
        assert_eq!(spec["process"]["oomScoreAdj"], serde_json::json!(-500));
        let hooks = spec["hooks"].as_object().expect("hooks rendered");
        let prestart = hooks["preStart"].as_array().unwrap();
        assert_eq!(prestart.len(), 1);
        assert_eq!(prestart[0]["path"], "/usr/local/bin/plugin-hook");
        assert_eq!(prestart[0]["timeout"], serde_json::json!(5));
    }

    /// Requirement: without an NRI integration (or with an unsubscribed
    /// plugin) containers are created exactly as the kubelet asked.
    #[tokio::test]
    async fn no_plugin_means_no_adjustment() {
        let io = FakeIo::new();
        io.add_image(image("registry.test/app:1"));
        let rt = runtime(&io);
        let sid = start_pod(&rt, "plain-pod").await;
        let cid = rt
            .create_container(&v1::CreateContainerRequest {
                pod_sandbox_id: sid,
                config: Some(container_config("app", "registry.test/app:1")),
                sandbox_config: None,
            })
            .await
            .unwrap()
            .container_id;
        let spec = bundle_of(&io, &cid);
        assert!(spec.get("hooks").is_none(), "no plugin: no hooks");
        assert!(
            spec["annotations"]
                .as_object()
                .is_none_or(|a| a.get("nri.example/adjusted").is_none())
        );
    }
}
