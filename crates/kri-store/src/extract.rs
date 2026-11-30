//! Layer extraction: streamed decompression, digest accounting, whiteouts
//! and path-traversal rejection into one rootfs directory.

use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use sha2::{Digest, Sha256};

use crate::StoreError;

/// Running hash and byte count of a stream, shared so the digest survives
/// the reader being moved into a decompressor. Only final after EOF.
#[derive(Clone, Debug, Default)]
#[allow(clippy::len_without_is_empty)]
pub struct DigestSink(Arc<Mutex<(Sha256, u64)>>);

impl DigestSink {
    /// `sha256:<hex>` of the bytes read so far.
    #[must_use]
    pub fn digest(&self) -> String {
        format!(
            "sha256:{:x}",
            self.0.lock().map_or_default(|s| s.0.clone().finalize())
        )
    }

    /// Bytes read so far.
    #[must_use]
    pub fn len(&self) -> u64 {
        self.0.lock().map_or(0, |s| s.1)
    }
}

/// A byte stream that feeds a [`DigestSink`].
pub struct Hashing<R> {
    inner: R,
    sink: DigestSink,
}

impl<R: Read> Hashing<R> {
    pub fn new(inner: R) -> Self {
        Self {
            inner,
            sink: DigestSink::default(),
        }
    }

    /// The sink this stream feeds.
    pub fn sink(&self) -> DigestSink {
        self.sink.clone()
    }
}

impl<R: Read> Read for Hashing<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.inner.read(buf)?;
        if let Ok(mut state) = self.sink.0.lock() {
            state.0.update(buf.get(..n).unwrap_or_default());
            state.1 += n as u64;
        }
        Ok(n)
    }
}

/// gzip layers, decompressed with flate2.
pub const MEDIA_TYPE_GZIP: &[&str] = &[
    "application/vnd.oci.image.layer.v1.tar+gzip",
    "application/vnd.docker.image.rootfs.diff.tar.gzip",
];
/// Uncompressed tar layers are passed through unchanged.
pub const MEDIA_TYPE_TAR: &[&str] = &[
    "application/vnd.oci.image.layer.v1.tar",
    "application/vnd.docker.image.rootfs.diff.tar",
];
const MEDIA_TYPE_ZSTD: &[&str] = &[
    "application/vnd.oci.image.layer.v1.tar+zstd",
    "application/vnd.docker.image.rootfs.diff.tar.zstd",
];

/// Wraps a layer body in the decompressor its media type requires.
///
/// # Errors
///
/// [`StoreError::Unsupported`] for zstd, lz4 or any other media type: the
/// store does not link a zstd decoder.
pub fn layer_reader<'a>(
    media_type: &str,
    body: impl Read + Send + 'a,
) -> Result<Box<dyn Read + Send + 'a>, StoreError> {
    if MEDIA_TYPE_GZIP.contains(&media_type) {
        Ok(Box::new(flate2::read::MultiGzDecoder::new(body)))
    } else if MEDIA_TYPE_TAR.contains(&media_type) {
        Ok(Box::new(body))
    } else if MEDIA_TYPE_ZSTD.contains(&media_type) {
        Err(StoreError::Unsupported(
            "zstd-compressed layers are not supported".into(),
        ))
    } else {
        Err(StoreError::Unsupported(format!(
            "layer media type {media_type}"
        )))
    }
}

/// Extracts one tar layer over `dest`, applying OCI whiteouts.
///
/// Entries are applied in archive order. `.wh.<name>` removes `<name>` from
/// the same directory and `.wh..wh..opq` empties the directory; neither is
/// written to disk. Every entry path is relative and free of `..`, and no
/// entry is written through a symlink left by an earlier entry. The stream
/// is read to EOF after the last entry so the caller's digest covers the
/// whole layer.
///
/// # Errors
///
/// [`StoreError::Unsupported`] for a traversal entry, [`StoreError::Io`] for
/// a malformed archive or a failed filesystem operation. Ownership is
/// applied only when running as root; a failed `chown` is ignored.
pub fn extract_layer(mut reader: impl Read, dest: &Path) -> Result<(), StoreError> {
    let mut archive = tar::Archive::new(&mut reader);
    archive.set_preserve_permissions(true);
    archive.set_overwrite(true);
    let root = running_as_root();
    for entry in archive.entries()? {
        let mut entry = entry?;
        let path = entry.path()?.into_owned();
        let relative = safe_relative(&path)?;
        let name = relative
            .file_name()
            .map_or_else(String::new, |n| n.to_string_lossy().into_owned());
        let parent = relative.parent().unwrap_or_else(|| Path::new(""));
        if name == ".wh..wh..opq" {
            empty_dir(&dest.join(parent))?;
            continue;
        }
        if let Some(victim) = name.strip_prefix(".wh.") {
            remove_any(&dest.join(parent).join(victim))?;
            continue;
        }
        reject_symlink_ancestors(dest, parent)?;
        entry.unpack_in(dest)?;
        if root {
            let uid = entry.header().uid().unwrap_or(0);
            let gid = entry.header().gid().unwrap_or(0);
            let _ = std::os::unix::fs::lchown(
                dest.join(&relative),
                u32::try_from(uid).ok(),
                u32::try_from(gid).ok(),
            );
        }
    }
    std::io::copy(&mut reader, &mut std::io::sink())?;
    Ok(())
}

/// The effective uid is 0: ownership from the layer can be applied.
fn running_as_root() -> bool {
    // SAFETY: geteuid has no preconditions and cannot fail.
    unsafe { geteuid() == 0 }
}

unsafe extern "C" {
    fn geteuid() -> u32;
}

/// Rejects absolute paths and `..`; `.` components are dropped.
fn safe_relative(path: &Path) -> Result<PathBuf, StoreError> {
    let mut out = PathBuf::new();
    if path.is_absolute() {
        return Err(traversal(path));
    }
    for component in path.components() {
        match component {
            std::path::Component::Normal(part) => out.push(part),
            std::path::Component::CurDir => {}
            _ => return Err(traversal(path)),
        }
    }
    if out.as_os_str().is_empty() {
        return Err(traversal(path));
    }
    Ok(out)
}

fn traversal(path: &Path) -> StoreError {
    StoreError::Unsupported(format!(
        "layer entry {:?} escapes the rootfs",
        path.display()
    ))
}

/// No component between `dest` and `dest/parent` may be a symlink: an
/// earlier entry that turned a directory into a link must not redirect
/// later writes outside the rootfs.
fn reject_symlink_ancestors(dest: &Path, parent: &Path) -> Result<(), StoreError> {
    let mut current = dest.to_path_buf();
    for component in parent.components() {
        current.push(component);
        match std::fs::symlink_metadata(&current) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(StoreError::Unsupported(format!(
                    "{} is a symlink; refusing to write through it",
                    current.display()
                )));
            }
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e.into()),
        }
    }
    Ok(())
}

/// Removes a file, symlink or directory tree; a missing path is fine.
fn remove_any(path: &Path) -> std::io::Result<()> {
    let meta = std::fs::symlink_metadata(path);
    match meta {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
        Ok(meta) if meta.is_dir() => std::fs::remove_dir_all(path),
        Ok(_) => std::fs::remove_file(path),
    }
}

/// Deletes every entry of `dir`, keeping `dir` itself.
fn empty_dir(dir: &Path) -> std::io::Result<()> {
    let entries = std::fs::read_dir(dir);
    match entries {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
        Ok(entries) => {
            for entry in entries {
                remove_any(&entry?.path())?;
            }
            Ok(())
        }
    }
}
