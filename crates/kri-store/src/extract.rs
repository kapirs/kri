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
        let relative = match safe_relative(&path) {
            Ok(relative) => relative,
            // The rootfs entry itself ("./"): nothing to unpack.
            Err(_) if normalizes_to_root(&path) => continue,
            Err(e) => return Err(e),
        };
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
            let target = dest.join(&relative);
            let _ = std::os::unix::fs::lchown(
                &target,
                u32::try_from(uid).ok(),
                u32::try_from(gid).ok(),
            );
            // A chown that changes the owner clears the setuid/setgid
            // bits (POSIX), so the header mode must be re-applied after
            // ownership — image payloads rely on setuid escalation.
            // Symlinks are skipped: chmod through one would retarget the
            // link's destination.
            if !entry.header().entry_type().is_symlink()
                && let Ok(mode) = entry.header().mode()
            {
                let _ = std::fs::set_permissions(
                    &target,
                    std::os::unix::fs::PermissionsExt::from_mode(mode),
                );
            }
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

/// Whether a path is only dot components (".", "./", "././"): it names
/// the rootfs itself, which layers legitimately carry as their first
/// entry.
fn normalizes_to_root(path: &Path) -> bool {
    path.components()
        .all(|c| matches!(c, std::path::Component::CurDir))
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

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )]

    use super::*;

    /// One raw ustar header (512 bytes) with `name` and no body: the
    /// tar crate refuses to build hostile paths for us.
    fn raw_entry(name: &str) -> Vec<u8> {
        let mut block = [0_u8; 512];
        let name_bytes = name.as_bytes();
        block[..name_bytes.len()].copy_from_slice(name_bytes);
        block[100..108].copy_from_slice(b"00000644"); // mode
        block[108..116].copy_from_slice(b"00000000"); // uid
        block[116..124].copy_from_slice(b"00000000"); // gid
        block[124..136].copy_from_slice(b"000000000000"); // size
        block[136..148].copy_from_slice(b"000000000000"); // mtime
        block[156] = b'0'; // regular file
        block[148..156].fill(b' '); // the checksum sums with itself spaced
        let sum: u32 = block.iter().map(|b| u32::from(*b)).sum();
        block[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
        block.to_vec()
    }

    /// A setuid file must keep its setuid bit after extraction. As root,
    /// the ownership application (chown) clears the bit — POSIX says a
    /// chown that changes the owner drops setuid/setgid — so the header
    /// mode has to be re-applied afterwards; image payloads depend on
    /// setuid escalation (cri-tools NoNewPrivs "allow escalation when
    /// false" spec).
    #[test]
    fn setuid_entry_keeps_its_bit() {
        let tmp = std::env::temp_dir().join("kri-extract-suid");
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();
        let mut tarball = tar::Builder::new(Vec::new());
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(tar::EntryType::Regular);
        header.set_size(1);
        header.set_mode(0o4755);
        tarball
            .append_data(&mut header, "./usr/local/bin/prog", &b"x"[..])
            .unwrap();
        let data = tarball.into_inner().unwrap();
        extract_layer(&data[..], &tmp).unwrap();
        let mode = std::os::unix::fs::PermissionsExt::mode(
            &std::fs::metadata(tmp.join("usr/local/bin/prog"))
                .unwrap()
                .permissions(),
        );
        assert_eq!(mode & 0o7777, 0o4755);
    }

    /// Layers legitimately lead with "./" (the rootfs itself); it must
    /// be skipped, not rejected, and later entries still land.
    #[test]
    fn root_dot_entry_is_skipped_not_rejected() {
        let mut tarball = tar::Builder::new(Vec::new());
        let mut dir = tar::Header::new_gnu();
        dir.set_entry_type(tar::EntryType::Directory);
        dir.set_size(0);
        tarball
            .append_data(&mut dir, "./", std::io::empty())
            .unwrap();
        let mut file = tar::Header::new_gnu();
        file.set_entry_type(tar::EntryType::Regular);
        file.set_size(2);
        file.set_mode(0o644);
        tarball
            .append_data(&mut file, "./etc/motd", &b"hi"[..])
            .unwrap();
        let bytes = tarball.into_inner().unwrap();
        let dest =
            std::env::temp_dir().join(format!("kri-extract-{}-{}", std::process::id(), line!()));
        let _ = std::fs::remove_dir_all(&dest);
        std::fs::create_dir_all(&dest).unwrap();
        extract_layer(&bytes[..], &dest).unwrap();
        assert_eq!(
            std::fs::read_to_string(dest.join("etc/motd")).unwrap(),
            "hi"
        );
        let _ = std::fs::remove_dir_all(&dest);
    }

    /// A real traversal attempt must still be rejected.
    #[test]
    fn parent_traversal_is_rejected() {
        let mut bytes = raw_entry("../escape");
        bytes.extend([0_u8; 1024]);
        let dest =
            std::env::temp_dir().join(format!("kri-extract-{}-{}", std::process::id(), line!()));
        std::fs::create_dir_all(&dest).unwrap();
        assert!(extract_layer(&bytes[..], &dest).is_err());
        let _ = std::fs::remove_dir_all(&dest);
    }
}
