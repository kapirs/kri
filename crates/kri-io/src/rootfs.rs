//! Rootfs preparation: the image's extracted rootfs is shared, so a
//! container either uses it read-only (a symlink) or gets an overlayfs
//! mount over it (writable layer). Nothing mutates the store.

use std::path::Path;
use std::process::Stdio;

use tokio::process::Command;

use kri_core::io::IoError;

fn context(e: &std::io::Error, what: &str) -> IoError {
    IoError::Failed(format!("{what}: {e}"))
}

/// Marker that `bundle/rootfs` is a live overlay mount; `rootfs_release`
/// unmounts anything carrying it.
const OVERLAY_MOUNTED: &str = ".kri-overlay";

/// Prepare `container_dir/rootfs`.
///
/// - An empty `image_rootfs` (the sandbox process) becomes an empty
///   directory: the bundle mounts a tmpfs on `/` anyway.
/// - A read-only container gets a symlink to the shared image rootfs.
/// - A writable container gets an overlayfs mount with upper and work
///   directories private to the container.
pub async fn prepare(
    image_rootfs: &Path,
    container_dir: &Path,
    #[allow(unused_variables)] readonly: bool,
) -> Result<(), IoError> {
    let rootfs = container_dir.join("rootfs");
    // Replace whatever a previous lifecycle left there.
    match tokio::fs::symlink_metadata(&rootfs).await {
        Ok(meta) if meta.is_dir() && !meta.file_type().is_symlink() => {
            release(container_dir).await?;
            let _ = tokio::fs::remove_dir_all(&rootfs).await;
        }
        Ok(_) => {
            let _ = tokio::fs::remove_file(&rootfs).await;
        }
        Err(_) => {}
    }
    if image_rootfs.as_os_str().is_empty() {
        tokio::fs::create_dir_all(&rootfs)
            .await
            .map_err(|e| context(&e, "create empty rootfs"))?;
        return Ok(());
    }
    // Overlay even for a read-only root: the read-only rule is carried
    // by the spec's `root.readonly`, and the overlay keeps the image
    // rootfs pristine while still allowing mount targets to be
    // created before crun remounts the root.
    let upper = container_dir.join("upper");
    let work = container_dir.join("work");
    tokio::fs::create_dir_all(&upper)
        .await
        .map_err(|e| context(&e, "create overlay upper"))?;
    tokio::fs::create_dir_all(&work)
        .await
        .map_err(|e| context(&e, "create overlay work"))?;
    tokio::fs::create_dir_all(&rootfs)
        .await
        .map_err(|e| context(&e, "create overlay mountpoint"))?;
    let options = format!(
        "lowerdir={},upperdir={},workdir={}",
        image_rootfs.display(),
        upper.display(),
        work.display()
    );
    let out = Command::new("mount")
        .args([
            "-t",
            "overlay",
            "-o",
            &options,
            "overlay",
            rootfs.to_str().unwrap_or_default(),
        ])
        .stdin(Stdio::null())
        .output()
        .await
        .map_err(|e| context(&e, "mount overlay"))?;
    if !out.status.success() {
        return Err(IoError::Failed(format!(
            "overlay mount failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    std::fs::write(rootfs.join(OVERLAY_MOUNTED), b"").map_err(|e| context(&e, "mark overlay"))?;
    ensure_etc_targets(&rootfs);
    Ok(())
}

/// The generated `/etc` bind mounts (hostname, hosts, resolv.conf) need
/// existing target files: crun does not create missing targets, and a
/// read-only root cannot grow them at mount time.
fn ensure_etc_targets(rootfs: &Path) {
    let etc = rootfs.join("etc");
    if !etc.is_dir() {
        return;
    }
    for name in ["hostname", "hosts", "resolv.conf"] {
        let target = etc.join(name);
        if !target.exists() {
            let _ = std::fs::write(&target, b"");
        }
    }
}

/// Undo `prepare`: unmount a live overlay, drop a symlink. Succeeds when
/// nothing was prepared.
pub async fn release(container_dir: &Path) -> Result<(), IoError> {
    let rootfs = container_dir.join("rootfs");
    if rootfs.join(OVERLAY_MOUNTED).exists() {
        let _ = Command::new("umount")
            .arg("-l")
            .arg(rootfs.to_str().unwrap_or_default())
            .stdin(Stdio::null())
            .output()
            .await;
        let _ = tokio::fs::remove_file(rootfs.join(OVERLAY_MOUNTED)).await;
    }
    Ok(())
}

/// The bundle-relative root path is always `rootfs`.
#[must_use]
pub const fn root_path() -> &'static str {
    "rootfs"
}

/// The upper dir name, for debugging.
#[must_use]
pub const fn upper_name() -> &'static str {
    "upper"
}
