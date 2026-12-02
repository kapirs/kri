//! The IO seam.
//!
//! The state machine makes every decision — which CRI call is legal in
//! which phase, which OCI bundle a request becomes, which address a pod
//! gets, which signal is sent when. Everything that touches the outside
//! world is one of the operations on [`RuntimeIo`], and nothing else.
//!
//! That split is what makes the runtime testable: the production
//! implementation drives crun, `ip`, overlayfs and cgroups, while a test
//! supplies scripted answers and failures for each operation and asserts
//! on the exact sequence of calls. An operation is deliberately coarse
//! ("run this container", "attach this pod to the network") so the
//! machine's logic stays about CRI semantics and never about tool argv.
//!
//! # Contract
//!
//! - Operations are idempotent where CRI requires it (`oci_delete`,
//!   `net_teardown`, `fs_remove`, `cgroup_release` succeed on absent
//!   targets).
//! - An operation fails with [`IoError::NotFound`] when its subject does
//!   not exist and with [`IoError::InvalidState`] when it exists but is
//!   in the wrong phase. The machine maps these onto CRI error classes.
//! - `oci_run` returns once the container's init process exists; its exit
//!   is observed separately through [`RuntimeIo::oci_wait`].

use std::fmt::{Debug, Display};
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::Mutex;
use std::task::{Context, Poll};

use async_trait::async_trait;
use kri_store::{Auth, ImageRecord, Platform};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;

/// A failed IO operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IoError {
    /// The subject of the operation does not exist.
    NotFound(String),
    /// The request is malformed at the IO layer (empty argv, bad path).
    InvalidArgument(String),
    /// The subject exists but is not in a phase this operation allows.
    InvalidState(String),
    /// Any other failure; the message says what was attempted.
    Failed(String),
}

impl IoError {
    #[must_use]
    pub fn failed(message: impl Display) -> Self {
        Self::Failed(message.to_string())
    }
}

impl Display for IoError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotFound(m) => write!(f, "not found: {m}"),
            Self::InvalidArgument(m) => write!(f, "invalid argument: {m}"),
            Self::InvalidState(m) => write!(f, "invalid state: {m}"),
            Self::Failed(m) => write!(f, "{m}"),
        }
    }
}

impl std::error::Error for IoError {}

/// The write half of a container's or an exec process's stdin.
///
/// Clonable: every clone writes into the same pipe. The payload sees
/// EOF only when the writer is [`StdinWriter::close`]d — dropping a
/// clone is not enough, because the registry keeps its own clone for
/// the lifetime of the container.
#[derive(Clone)]
pub struct StdinWriter(Arc<Mutex<Option<Box<dyn AsyncWrite + Send + Unpin>>>>);

impl StdinWriter {
    #[must_use]
    pub fn new(writer: Box<dyn AsyncWrite + Send + Unpin>) -> Self {
        Self(Arc::new(Mutex::new(Some(writer))))
    }

    /// Close the underlying pipe: the payload reads EOF and later
    /// writes fail. Dropping a clone must NOT do this.
    pub fn close(&self) {
        // Taking the writer out drops the only remaining handle — the
        // fd closes even though other clones of this StdinWriter live
        // on holding `None`.
        let mut guard = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *guard = None;
    }

    fn closed() -> std::io::Error {
        std::io::Error::new(std::io::ErrorKind::BrokenPipe, "stdin closed")
    }
}

impl AsyncWrite for StdinWriter {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let mut guard = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match guard.as_mut() {
            Some(writer) => Pin::new(writer).poll_write(cx, buf),
            None => Poll::Ready(Err(Self::closed())),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let mut guard = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match guard.as_mut() {
            Some(writer) => Pin::new(writer).poll_flush(cx),
            None => Poll::Ready(Ok(())),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let mut guard = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match guard.as_mut() {
            Some(writer) => Pin::new(writer).poll_shutdown(cx),
            None => Poll::Ready(Ok(())),
        }
    }
}

/// Lifecycle phase of a container as the OCI runtime reports it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OciStatus {
    Creating,
    Created,
    Running,
    Stopped,
}

/// The OCI runtime's view of one container.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OciState {
    pub id: String,
    pub status: OciStatus,
    /// PID of the container's init process; 0 when it has none.
    pub pid: u32,
    pub exit_code: Option<i32>,
}

/// A handle on a container that has been started through the OCI
/// runtime.
pub struct RunHandle {
    /// PID of the container's init process in the runtime's PID namespace.
    pub pid: u32,
    /// A writer to the container's stdin when the container asked for
    /// one. Dropping the last clone closes it, delivering EOF.
    pub stdin: Option<StdinWriter>,
}

impl Debug for RunHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RunHandle")
            .field("pid", &self.pid)
            .field("stdin", &self.stdin.is_some())
            .finish()
    }
}

/// A process to run inside an existing container (`crun exec`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecProcess {
    pub argv: Vec<String>,
    /// Additional `KEY=VALUE` environment entries, applied on top of the
    /// container's own environment.
    pub env: Vec<String>,
    pub cwd: Option<String>,
    /// `uid:gid` to run as; the container's user when `None`.
    pub user: Option<(u32, u32)>,
    pub tty: bool,
    /// Wire a stdin stream to the process.
    pub stdin: bool,
}

/// A stream that can be read to its end and closed early.
pub type ByteStream = Pin<Box<dyn AsyncRead + Send + Unpin>>;

/// Sends a signal to one exec process.
pub type Signal = Arc<dyn Fn(i32) -> Result<(), IoError> + Send + Sync>;

/// Resolves with a process's exit code once it has exited.
pub type ExitFuture = Pin<Box<dyn Future<Output = Result<i32, IoError>> + Send>>;

/// Resizes a terminal of an exec process.
pub type Resize = Arc<dyn Fn(u16, u16) -> Result<(), IoError> + Send + Sync>;

/// A started exec process with its live streams.
pub struct ExecHandle {
    pub pid: u32,
    pub stdin: Option<StdinWriter>,
    pub stdout: ByteStream,
    /// Empty when `tty` is set: a terminal merges stderr into stdout.
    pub stderr: ByteStream,
    /// Signals the exec process, without touching the container.
    pub signal: Signal,
    /// Resizes the process's terminal.
    pub resize: Resize,
    pub exit: ExitFuture,
}

/// A host port mapped into a pod.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortMap {
    /// Host address to bind; `0.0.0.0` when the request left it empty.
    pub host_ip: Ipv4Addr,
    pub host_port: u16,
    pub container_port: u16,
    /// `true` for SCTP; TCP and UDP are the only other protocols.
    pub udp: bool,
}

/// Everything the network layer needs to attach one pod.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PodNet {
    pub sandbox_id: String,
    /// PID of the process that holds the pod's network namespace.
    pub netns_pid: u32,
    pub ip: Ipv4Addr,
    pub prefix: u8,
    pub gateway: Ipv4Addr,
    pub ports: Vec<PortMap>,
}

/// Resource usage of one cgroup.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CgroupMetrics {
    /// Nanoseconds since the epoch at which the values were read.
    pub timestamp: i64,
    /// Cumulative CPU time in nanoseconds.
    pub cpu_usage_nano: u64,
    /// CPU quota in nanoseconds per period; 0 when unlimited.
    pub cpu_quota_nano: i64,
    pub cpu_period_nano: i64,
    /// Memory in use that cannot be reclaimed, in bytes.
    pub memory_working_set_bytes: u64,
    /// Memory limit in bytes; `i64::MAX` when unlimited.
    pub memory_limit_bytes: i64,
    /// Bytes received and sent on the pod's interface.
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub rx_errors: u64,
    pub tx_errors: u64,
}

/// A reader over a container log that follows the file as it grows.
pub type LogTail = Pin<Box<dyn AsyncRead + Send + Unpin>>;

/// A connected TCP stream from inside a pod's network namespace.
pub type RelayStream = TcpStream;

/// Every external effect the state machine can request.
#[async_trait]
pub trait RuntimeIo: Debug + Send + Sync + 'static {
    /// The platform images are pulled for when a request names none.
    fn platform(&self) -> Platform;

    /// A fresh opaque id: 32 lowercase hex characters. Ids are never
    /// derived from pod or container names, so a deleted object's name
    /// can be reused at once.
    fn random_id(&self) -> Result<String, IoError>;

    // ---- OCI runtime -----------------------------------------------------

    /// Register the bundle at `bundle/config.json` under the OCI id
    /// `id` without starting it: the CRI Created phase. The bundle
    /// directory must already hold `config.json` and a usable `rootfs`.
    async fn oci_create(&self, id: &str, bundle: &Path) -> Result<(), IoError>;

    /// Start a created container. Returns once the init process exists.
    /// `stdin` wires a pipe to its stdin; `tty` gives it a terminal and
    /// merges stderr into stdout; `log` receives the container's stdout
    /// and stderr, appended.
    async fn oci_start(
        &self,
        id: &str,
        log: Option<&Path>,
        stdin: bool,
        tty: bool,
    ) -> Result<RunHandle, IoError>;

    /// The runtime's view of one container.
    async fn oci_state(&self, id: &str) -> Result<OciState, IoError>;

    /// Every container the OCI runtime knows, in any phase.
    async fn oci_list(&self) -> Result<Vec<OciState>, IoError>;

    /// Deliver `signal` to the container's init process, or to every
    /// process in the container when `all` is set. Succeeds on a
    /// container that has already exited.
    async fn oci_kill(&self, id: &str, signal: i32, all: bool) -> Result<(), IoError>;

    /// Remove the container from the OCI runtime, killing it first when
    /// `force` is set. Succeeds on an unknown container.
    async fn oci_delete(&self, id: &str, force: bool) -> Result<(), IoError>;

    /// Resolve with the container's exit code once its init process has
    /// exited, including when the exit was already observed.
    async fn oci_wait(&self, id: &str) -> Result<i32, IoError>;

    /// Start a process inside a running container.
    async fn oci_exec(&self, id: &str, process: &ExecProcess) -> Result<ExecHandle, IoError>;

    /// Resize the terminal of a container started with `tty`.
    async fn oci_resize(&self, id: &str, cols: u16, rows: u16) -> Result<(), IoError>;

    /// Apply OCI `linux.resources` JSON to a container's cgroup.
    async fn oci_update(&self, id: &str, resources_json: &str) -> Result<(), IoError>;

    // ---- network ---------------------------------------------------------

    /// Attach a pod to the container network: its address, default
    /// route, and any host port mappings.
    async fn net_setup(&self, pod: &PodNet) -> Result<(), IoError>;

    /// Detach the pod: release its host-side interfaces and port
    /// mappings. Succeeds on a pod that was never attached.
    async fn net_teardown(&self, sandbox_id: &str) -> Result<(), IoError>;

    /// Open a TCP connection to `port` on `ip` from inside the pod's
    /// network namespace, so services bound to the pod's loopback are
    /// reachable.
    async fn port_connect(
        &self,
        pod: &PodNetLite<'_>,
        ip: Ipv4Addr,
        port: u16,
    ) -> Result<RelayStream, IoError>;

    // ---- filesystem ------------------------------------------------------

    /// Write a file, creating missing parents, with the given mode bits.
    async fn fs_write(&self, path: &Path, contents: &[u8], mode: u32) -> Result<(), IoError>;

    /// Create a directory and missing parents. Succeeds when it exists.
    async fn fs_mkdir(&self, path: &Path) -> Result<(), IoError>;

    /// Read a whole file.
    async fn fs_read(&self, path: &Path) -> Result<Vec<u8>, IoError>;

    /// Entry names of a directory; empty when the directory is absent.
    async fn fs_list(&self, dir: &Path) -> Result<Vec<String>, IoError>;

    /// Remove a file or directory tree. Succeeds when absent.
    async fn fs_remove(&self, path: &Path) -> Result<(), IoError>;

    /// Whether the path exists — file, directory, or symlink. Existence
    /// checks must not create or follow to content; callers only need
    /// the boolean.
    async fn fs_exists(&self, path: &Path) -> Result<bool, IoError>;

    /// Make `container_dir/rootfs` usable as a container root: the image
    /// itself when `readonly`, otherwise a writable layer over it.
    async fn rootfs_prepare(
        &self,
        image_rootfs: &Path,
        container_dir: &Path,
        readonly: bool,
    ) -> Result<(), IoError>;

    /// Change the owner of a path (files only, no recursion). A user
    /// namespace maps container root to a host uid, and everything the
    /// container may write — rootfs mountpoint, overlay upper and work
    /// dirs — must be owned by that host uid before creation.
    async fn fs_chown(
        &self,
        path: &Path,
        uid: Option<u32>,
        gid: Option<u32>,
    ) -> Result<(), IoError>;

    /// Undo [`RuntimeIo::rootfs_prepare`]. Succeeds when never prepared.
    async fn rootfs_release(&self, container_dir: &Path) -> Result<(), IoError>;

    /// Path of the runtime's static pause binary on the host, written
    /// on first use. The sandbox process is this binary.
    async fn pause_binary(&self) -> Result<PathBuf, IoError>;

    // ---- cgroups ---------------------------------------------------------

    /// Create (idempotently) the cgroup for one container under
    /// `parent`, returning its absolute path from the cgroup root.
    async fn cgroup_create(&self, parent: &str, id: &str) -> Result<String, IoError>;

    /// Remove a container cgroup. Succeeds when absent.
    async fn cgroup_release(&self, path: &str) -> Result<(), IoError>;

    /// Read current usage of a cgroup.
    async fn cgroup_stats(&self, path: &str) -> Result<CgroupMetrics, IoError>;

    // ---- images ----------------------------------------------------------

    /// Pull an image, or return the stored copy when it is already present.
    async fn image_pull(
        &self,
        reference: &str,
        auth: Option<&Auth>,
        platform: Option<&Platform>,
    ) -> Result<ImageRecord, IoError>;

    /// Every stored image.
    async fn image_list(&self) -> Result<Vec<ImageRecord>, IoError>;

    /// Look an image up by tag, digest reference or id.
    async fn image_status(&self, reference_or_id: &str) -> Result<Option<ImageRecord>, IoError>;

    /// Remove an image. Image ids in `in_use` are refused.
    async fn image_remove(
        &self,
        reference_or_id: &str,
        in_use: &[String],
    ) -> Result<Option<String>, IoError>;

    /// Bytes consumed by the image store.
    async fn image_usage(&self) -> Result<u64, IoError>;

    // ---- logs ------------------------------------------------------------

    /// Create or truncate a container log file.
    async fn log_open(&self, path: &Path) -> Result<(), IoError>;

    /// Read a log from `offset`, following growth until the container
    /// exits. A missing file reads as empty.
    async fn log_tail(
        &self,
        container_id: &str,
        path: &Path,
        offset: u64,
    ) -> Result<LogTail, IoError>;

    /// Rotate a running container's log: move the current file aside so
    /// later output goes to a fresh file at `path`. Returns the path of
    /// the archived log.
    async fn log_reopen(&self, container_id: &str, path: &Path) -> Result<String, IoError>;
}

/// The identity and namespace-holder of a pod, for connections into it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PodNetLite<'a> {
    pub sandbox_id: &'a str,
    pub netns_pid: u32,
}
