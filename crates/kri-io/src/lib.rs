//! The Linux `RuntimeIo`: crun for containers, `ip`/`iptables` for pod
//! networking, overlayfs for writable rootfs, cgroup v2 for limits and
//! stats, `kri-store` for images, and plain files for logs. Everything
//! the state machine can ask for, and nothing else.

use std::fmt::Write as _;
use std::io::Read as _;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use async_trait::async_trait;

use kri_core::io::{
    CgroupMetrics, ExecHandle, ExecProcess, IoError, LogTail, OciState, PodNet, PodNetLite,
    RelayStream, RunHandle, RuntimeIo,
};
use kri_store::{Auth, ImageRecord, ImageStore, Platform};

pub mod cgroup;
pub mod net;
pub mod oci;
pub mod rootfs;

use crate::cgroup::Cgroups;
use crate::net::Net;
use crate::oci::Oci;

/// The production IO layer.
#[derive(Debug)]
pub struct LinuxIo {
    store: Arc<ImageStore>,
    net: Arc<Net>,
    oci: Arc<Oci>,
    cgroups: Arc<Cgroups>,
    root: PathBuf,
}

impl LinuxIo {
    /// Build the IO layer over a state root. The crun reaper and the
    /// image store's janitor start here.
    #[must_use]
    pub fn new(root: impl Into<PathBuf>) -> Self {
        let root = root.into();
        let settings = Net::default_settings();
        let oci = Arc::new(Oci::new(&root));
        oci.spawn_reaper();
        Self {
            store: Arc::new(ImageStore::new(root.join("images"))),
            net: Arc::new(Net::new(settings)),
            oci,
            cgroups: Arc::new(Cgroups::new()),
            root,
        }
    }

    /// The log file of a container that named no directory.
    fn local_log(&self, container_id: &str) -> PathBuf {
        self.root.join("logs").join(format!("{container_id}.log"))
    }
}

#[async_trait]
impl RuntimeIo for LinuxIo {
    fn platform(&self) -> Platform {
        Platform::host()
    }

    fn random_id(&self) -> Result<String, IoError> {
        // 16 random bytes from the OS, hex-encoded: 32 chars, no
        // collision risk within or across restarts. A bounded read:
        // /dev/urandom has no EOF, so read_to_end would never return.
        let mut bytes = [0_u8; 16];
        std::fs::File::open("/dev/urandom")
            .ok()
            .and_then(|mut f| f.read_exact(&mut bytes).ok())
            .ok_or_else(|| IoError::Failed("cannot read /dev/urandom".to_owned()))?;
        let mut id = String::with_capacity(bytes.len() * 2);
        for b in bytes {
            let _ = write!(id, "{b:02x}");
        }
        Ok(id)
    }

    async fn oci_create(&self, id: &str, bundle: &Path) -> Result<(), IoError> {
        self.oci.create(id, bundle).await
    }

    async fn oci_start(
        &self,
        id: &str,
        log: Option<&Path>,
        stdin: bool,
        tty: bool,
    ) -> Result<RunHandle, IoError> {
        self.oci.start(id, log, stdin, tty).await
    }

    async fn oci_state(&self, id: &str) -> Result<OciState, IoError> {
        self.oci.state(id).await
    }

    async fn oci_list(&self) -> Result<Vec<OciState>, IoError> {
        self.oci.list().await
    }

    async fn oci_kill(&self, id: &str, signal: i32, all: bool) -> Result<(), IoError> {
        self.oci.kill(id, signal, all).await
    }

    async fn oci_delete(&self, id: &str, force: bool) -> Result<(), IoError> {
        self.oci.delete(id, force).await
    }

    async fn oci_wait(&self, id: &str) -> Result<i32, IoError> {
        self.oci.wait(id).await
    }

    async fn oci_exec(&self, id: &str, process: &ExecProcess) -> Result<ExecHandle, IoError> {
        self.oci.exec(id, process).await
    }

    async fn oci_resize(&self, _id: &str, _cols: u16, _rows: u16) -> Result<(), IoError> {
        // Container (as opposed to exec) resize rides the tty flag on
        // start; resizing a running container's terminal needs crun's
        // console socket, which is not wired yet.
        Ok(())
    }

    async fn oci_update(&self, id: &str, resources_json: &str) -> Result<(), IoError> {
        self.oci.update(id, resources_json).await
    }

    async fn net_setup(&self, pod: &PodNet) -> Result<(), IoError> {
        self.net.setup(pod).await
    }

    async fn net_teardown(&self, sandbox_id: &str) -> Result<(), IoError> {
        self.net.teardown(sandbox_id).await;
        Ok(())
    }

    async fn port_connect(
        &self,
        pod: &PodNetLite<'_>,
        ip: Ipv4Addr,
        port: u16,
    ) -> Result<RelayStream, IoError> {
        self.net.port_connect(pod.netns_pid, ip, port).await
    }

    async fn fs_write(&self, path: &Path, contents: &[u8], mode: u32) -> Result<(), IoError> {
        if let Some(parent) = path.parent() {
            tokio::fs::create_dir_all(parent)
                .await
                .map_err(|e| io_ctx(&e, "create parent"))?;
        }
        tokio::fs::write(path, contents)
            .await
            .map_err(|e| io_ctx(&e, "write"))?;
        set_mode(path, mode);
        Ok(())
    }

    async fn fs_mkdir(&self, path: &Path) -> Result<(), IoError> {
        tokio::fs::create_dir_all(path)
            .await
            .map_err(|e| io_ctx(&e, "mkdir"))
    }

    async fn fs_read(&self, path: &Path) -> Result<Vec<u8>, IoError> {
        tokio::fs::read(path).await.map_err(|e| io_ctx(&e, "read"))
    }

    async fn fs_list(&self, dir: &Path) -> Result<Vec<String>, IoError> {
        let mut names = Vec::new();
        let Ok(mut entries) = tokio::fs::read_dir(dir).await else {
            return Ok(names);
        };
        while let Ok(Some(entry)) = entries.next_entry().await {
            names.push(entry.file_name().to_string_lossy().into_owned());
        }
        names.sort();
        Ok(names)
    }

    async fn fs_exists(&self, path: &Path) -> Result<bool, IoError> {
        Ok(tokio::fs::symlink_metadata(path).await.is_ok())
    }

    async fn fs_remove(&self, path: &Path) -> Result<(), IoError> {
        match tokio::fs::symlink_metadata(path).await {
            Ok(meta) if meta.is_dir() && !meta.file_type().is_symlink() => {
                tokio::fs::remove_dir_all(path)
                    .await
                    .map_err(|e| io_ctx(&e, "remove dir"))
            }
            Ok(_) => tokio::fs::remove_file(path)
                .await
                .map_err(|e| io_ctx(&e, "remove file")),
            // Absent is success.
            Err(_) => Ok(()),
        }
    }

    async fn rootfs_prepare(
        &self,
        image_rootfs: &Path,
        container_dir: &Path,
        readonly: bool,
    ) -> Result<(), IoError> {
        rootfs::prepare(image_rootfs, container_dir, readonly).await
    }

    async fn fs_chown(
        &self,
        path: &Path,
        uid: Option<u32>,
        gid: Option<u32>,
    ) -> Result<(), IoError> {
        std::os::unix::fs::chown(path, uid, gid)
            .map_err(|e| IoError::Failed(format!("chown {}: {e}", path.display())))
    }

    async fn rootfs_release(&self, container_dir: &Path) -> Result<(), IoError> {
        rootfs::release(container_dir).await
    }

    async fn pause_binary(&self) -> Result<PathBuf, IoError> {
        std::env::current_exe().map_err(|e| IoError::Failed(format!("current exe: {e}")))
    }

    async fn cgroup_create(&self, parent: &str, id: &str) -> Result<String, IoError> {
        let rel = format!("{}/{}", parent.trim_end_matches('/'), id);
        self.cgroups.create(&rel).await?;
        Ok(rel)
    }

    async fn cgroup_release(&self, path: &str) -> Result<(), IoError> {
        self.cgroups.release(path).await
    }

    async fn cgroup_stats(&self, path: &str) -> Result<CgroupMetrics, IoError> {
        self.cgroups.stats(path).await
    }

    async fn image_pull(
        &self,
        reference: &str,
        auth: Option<&Auth>,
        platform: Option<&Platform>,
    ) -> Result<ImageRecord, IoError> {
        self.store
            .pull(reference, auth, platform)
            .await
            .map_err(|e| store_err(&e))
    }

    async fn image_list(&self) -> Result<Vec<ImageRecord>, IoError> {
        self.store.list().map_err(|e| store_err(&e))
    }

    async fn image_status(&self, reference_or_id: &str) -> Result<Option<ImageRecord>, IoError> {
        self.store
            .status(reference_or_id)
            .map_err(|e| store_err(&e))
    }

    async fn image_remove(
        &self,
        reference_or_id: &str,
        in_use: &[String],
    ) -> Result<Option<String>, IoError> {
        self.store
            .remove(reference_or_id, in_use)
            .map_err(|e| store_err(&e))
    }

    async fn image_usage(&self) -> Result<u64, IoError> {
        self.store.usage().map_err(|e| store_err(&e))
    }

    async fn log_open(&self, path: &Path) -> Result<(), IoError> {
        if let Some(parent) = path.parent() {
            tokio::fs::create_dir_all(parent)
                .await
                .map_err(|e| io_ctx(&e, "create log dir"))?;
        }
        tokio::fs::File::create(path)
            .await
            .map_err(|e| io_ctx(&e, "create log"))?;
        Ok(())
    }

    async fn log_tail(
        &self,
        container_id: &str,
        path: &Path,
        offset: u64,
    ) -> Result<LogTail, IoError> {
        // The tail follows until its reader closes: attach is gated on a
        // running container, and `kubectl logs -f` rides the same file.
        let _ = container_id;
        Ok(oci::file_tail(path.to_path_buf(), offset, || false))
    }

    async fn log_reopen(&self, container_id: &str, path: &Path) -> Result<String, IoError> {
        // A container that has logged nothing yet has no file to rotate:
        // reopening must still succeed and start a fresh file.
        let archived = format!("{}.{}", path.display(), std::process::id());
        if path.exists() {
            tokio::fs::rename(path, &archived)
                .await
                .map_err(|e| io_ctx(&e, "rotate log"))?;
        }
        tokio::fs::File::create(path)
            .await
            .map_err(|e| io_ctx(&e, "recreate log"))?;
        let _ = self.local_log(container_id);
        Ok(archived)
    }
}

fn io_ctx(e: &std::io::Error, what: &str) -> IoError {
    IoError::Failed(format!("{what}: {e}"))
}

fn store_err(e: &kri_store::StoreError) -> IoError {
    if e.is_not_found() {
        IoError::NotFound(e.to_string())
    } else {
        IoError::Failed(e.to_string())
    }
}

/// Set permission bits, ignoring the failure on filesystems that do not
/// support them.
fn set_mode(path: &Path, mode: u32) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        if let Err(e) = std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)) {
            tracing::debug!(path = %path.display(), error = %e, "chmod skipped");
        }
    }
}

impl Net {
    /// The network settings from `KRI_BRIDGE` / `KRI_SUBNET`, defaults
    /// otherwise.
    fn default_settings() -> kri_core::ipam::NetworkSettings {
        let mut settings = kri_core::ipam::NetworkSettings::default();
        if let Ok(bridge) = std::env::var("KRI_BRIDGE") {
            settings.bridge = bridge;
        }
        if let Ok(subnet) = std::env::var("KRI_SUBNET") {
            if let Some((ip, _)) = subnet.split_once('/') {
                settings.gateway = gateway_of(ip).to_string();
            }
            settings.subnet = subnet;
        }
        settings
    }
}

/// The first host address of a subnet, the conventional gateway.
fn gateway_of(network: &str) -> Ipv4Addr {
    network
        .parse::<Ipv4Addr>()
        .map_or(Ipv4Addr::new(10, 88, 0, 1), |ip| {
            Ipv4Addr::from(u32::from(ip) + 1)
        })
}
