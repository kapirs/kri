//! The OCI image store: a registry client, platform-aware manifests, the
//! image config, and content-addressed rootfs snapshots.
//!
//! Layout under the store root. Every image describes itself; there is no
//! index file:
//!
//! ```text
//! blobs/sha256/<hex>              raw manifest and config blobs
//! images/<config-hex>/image.json  the record without `rootfs`
//! images/<config-hex>/rootfs/     the extracted rootfs, never rewritten
//! images/.tmp-<pid>-<nanos>/      a pull in progress; removed at start
//! ```
//!
//! An image directory appears by one atomic rename, so a failed or crashed
//! pull leaves nothing visible. Tags whose manifests share a config digest
//! share one directory; a tag that moves to a new config gets a new one.

#![cfg_attr(
    test,
    allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )
)]

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};

use serde::{Deserialize, Serialize};

use crate::extract::{Hashing, extract_layer, layer_reader};
use crate::manifest::{ResolvedManifest, parse_config, resolve_manifest};
pub use crate::reference::Reference;
use crate::registry::{Registry, http_client};

pub mod reference;
pub mod registry;

mod extract;
mod manifest;

/// Registry credentials for one pull.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Auth {
    pub username: String,
    pub password: String,
    /// Sent as Basic `<token>:` before any challenge.
    pub identity_token: String,
    /// Sent as a ready Bearer before any challenge.
    pub registry_token: String,
}

/// An `os/arch[/variant]` platform in the CRI image spec annotation form.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Platform {
    pub os: String,
    pub architecture: String,
    pub variant: Option<String>,
}

impl Platform {
    /// The platform containers run on: always the `linux` kernel, the host
    /// architecture, no variant.
    #[must_use]
    pub fn host() -> Self {
        let architecture = match std::env::consts::ARCH {
            "aarch64" => "arm64",
            "x86_64" => "amd64",
            "powerpc64le" => "ppc64le",
            other => other,
        };
        Self {
            os: "linux".into(),
            architecture: architecture.into(),
            variant: None,
        }
    }

    /// Parses `os/arch` or `os/arch/variant`.
    ///
    /// # Errors
    ///
    /// [`StoreError::InvalidReference`] for any other shape or an empty part.
    pub fn parse(s: &str) -> Result<Self, StoreError> {
        let err = || {
            StoreError::InvalidReference(format!(
                "platform {s:?} must be os/arch or os/arch/variant"
            ))
        };
        let parts: Vec<&str> = s.split('/').collect();
        if parts.iter().any(|part| part.is_empty()) || !(2..=3).contains(&parts.len()) {
            return Err(err());
        }
        let [os, architecture, variant @ ..] = parts.as_slice() else {
            return Err(err());
        };
        Ok(Self {
            os: (*os).to_owned(),
            architecture: (*architecture).to_owned(),
            variant: variant.first().map(|v| (*v).to_owned()),
        })
    }
}

impl std::fmt::Display for Platform {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.os, self.architecture)?;
        if let Some(variant) = &self.variant {
            write!(f, "/{variant}")?;
        }
        Ok(())
    }
}

/// The fields of the OCI image config the runtime needs.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImageConfig {
    pub entrypoint: Vec<String>,
    pub cmd: Vec<String>,
    pub env: Vec<String>,
    pub user: String,
    pub working_dir: String,
    /// Sorted, deduplicated volume keys.
    pub volumes: Vec<String>,
    pub labels: BTreeMap<String, String>,
}

/// One image on disk. `id` is the config digest and the CRI image id.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImageRecord {
    pub id: String,
    /// Digest of the manifest the pull resolved; empty when unknown.
    pub digest: String,
    /// Sorted normalised tag references, `docker.io/library/alpine:3.20`.
    pub repo_tags: Vec<String>,
    /// Sorted `<repo>@<manifest digest>` references.
    pub repo_digests: Vec<String>,
    /// Compressed layer bytes plus config bytes.
    pub size: u64,
    pub platform: Platform,
    pub config: ImageConfig,
    /// Absolute path of the extracted snapshot; never rewritten once published.
    pub rootfs: PathBuf,
}

/// Every failure of the store. [`StoreError::is_not_found`] and
/// [`StoreError::transient`] drive the caller's retry and error mapping.
#[derive(Debug)]
pub enum StoreError {
    /// The reference or platform string is malformed, or an id prefix is ambiguous.
    InvalidReference(String),
    /// The registry has no such manifest or blob.
    NotFound(String),
    /// Authentication failed or the challenge was unusable.
    Unauthorized(String),
    /// No connection after all retries: DNS, connect, timeout, reset.
    Transport(String),
    /// A registry status that is neither 401 nor 404.
    Http {
        status: u16,
        registry: String,
    },
    /// A media type, digest algorithm or digest spelling, or a layer entry
    /// that escapes the rootfs.
    Unsupported(String),
    DigestMismatch {
        expected: String,
        actual: String,
    },
    PlatformNotFound {
        requested: Platform,
        available: Vec<Platform>,
    },
    /// The image has live containers.
    InUse {
        id: String,
    },
    /// On-disk state does not parse.
    Corrupt(String),
    Io(std::io::Error),
    Json(serde_json::Error),
}

impl StoreError {
    /// True for a 404 from the registry.
    #[must_use]
    pub fn is_not_found(&self) -> bool {
        matches!(self, Self::NotFound(_))
    }

    /// True when the same request may succeed later: transport failures
    /// and HTTP 502/503/504/429.
    #[must_use]
    pub fn transient(&self) -> bool {
        match self {
            Self::Transport(_) => true,
            Self::Http { status, .. } => matches!(status, 429 | 502 | 503 | 504),
            _ => false,
        }
    }
}

impl std::fmt::Display for StoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidReference(s) => write!(f, "invalid reference: {s}"),
            Self::NotFound(s) => write!(f, "not found: {s}"),
            Self::Unauthorized(s) => write!(f, "unauthorized: {s}"),
            Self::Transport(s) => write!(f, "registry unreachable: {s}"),
            Self::Http { status, registry } => {
                write!(f, "registry {registry} answered HTTP {status}")
            }
            Self::Unsupported(s) => write!(f, "unsupported: {s}"),
            Self::DigestMismatch { expected, actual } => {
                write!(f, "digest mismatch: expected {expected}, got {actual}")
            }
            Self::PlatformNotFound {
                requested,
                available,
            } => {
                write!(f, "no manifest for {requested}; the index lists ")?;
                if available.is_empty() {
                    write!(f, "no platform descriptors")
                } else {
                    write!(
                        f,
                        "{}",
                        available
                            .iter()
                            .map(ToString::to_string)
                            .collect::<Vec<_>>()
                            .join(", ")
                    )
                }
            }
            Self::InUse { id } => write!(f, "image {id} is in use by a container"),
            Self::Corrupt(s) => write!(f, "corrupt store state: {s}"),
            Self::Io(e) => write!(f, "io: {e}"),
            Self::Json(e) => write!(f, "json: {e}"),
        }
    }
}

impl std::error::Error for StoreError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(e) => Some(e),
            Self::Json(e) => Some(e),
            _ => None,
        }
    }
}

impl From<std::io::Error> for StoreError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

impl From<serde_json::Error> for StoreError {
    fn from(e: serde_json::Error) -> Self {
        Self::Json(e)
    }
}

/// The hex part of a `sha256:<64 hex>` digest.
///
/// # Errors
///
/// [`StoreError::Unsupported`] for any other algorithm or spelling.
pub(crate) fn digest_hex(digest: &str) -> Result<&str, StoreError> {
    digest
        .strip_prefix("sha256:")
        .filter(|hex| hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit()))
        .ok_or_else(|| StoreError::Unsupported(format!("digest {digest:?} is not sha256:<64 hex>")))
}

/// What `image.json` holds: the record without `rootfs`, which the directory
/// name implies.
#[derive(Serialize, Deserialize)]
struct StoredImage {
    id: String,
    digest: String,
    repo_tags: Vec<String>,
    repo_digests: Vec<String>,
    size: u64,
    platform: Platform,
    config: ImageConfig,
}

#[derive(Debug)]
struct Inner {
    root: PathBuf,
    client: OnceLock<Result<reqwest::Client, String>>,
    /// One lock per normalised reference: pulls of the same reference run
    /// one after the other, different references in parallel.
    pulls: tokio::sync::Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
    /// Serialises every `image.json` write and every image removal.
    meta: Mutex<()>,
}

/// The image store. Clones share one root and one set of pull locks.
#[derive(Debug, Clone)]
pub struct ImageStore {
    inner: Arc<Inner>,
}

impl ImageStore {
    /// Opens the store at `root`, creating it and removing the staging
    /// directories left by pulls that failed or crashed. The root is made
    /// absolute against the current directory.
    pub fn new(root: impl Into<PathBuf>) -> Self {
        let root = root.into();
        let root = std::path::absolute(&root).unwrap_or(root);
        if std::fs::create_dir_all(&root).is_ok() {
            let _ = clear_staging(&root);
        }
        Self {
            inner: Arc::new(Inner {
                root,
                client: OnceLock::new(),
                pulls: tokio::sync::Mutex::new(HashMap::new()),
                meta: Mutex::new(()),
            }),
        }
    }

    /// The absolute store root.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.inner.root
    }

    /// Pulls `reference` for `platform` (the host platform when `None`).
    ///
    /// The manifest is resolved at the registry on every pull, so a tag that
    /// moved to a new config yields a new snapshot and the old image loses
    /// the tag. An image whose config is already on disk gains only the
    /// reference; its layers are not downloaded again. Layers stream to a
    /// staging directory and are digest-checked as they are read; the image
    /// becomes visible with one rename, so concurrent pulls of one reference
    /// publish one snapshot.
    ///
    /// # Errors
    ///
    /// [`StoreError::InvalidReference`] for a malformed reference.
    /// [`StoreError::NotFound`], [`StoreError::Unauthorized`],
    /// [`StoreError::Http`] and [`StoreError::Transport`] from the registry;
    /// the last two only after the retries, see [`StoreError::transient`].
    /// [`StoreError::PlatformNotFound`] when an index has no manifest for
    /// the platform. [`StoreError::Unsupported`] for zstd or unknown layer
    /// media types, or a layer entry that escapes the rootfs.
    /// [`StoreError::DigestMismatch`] when the manifest, config or a layer
    /// does not hash to its digest; nothing is published then.
    /// [`StoreError::Io`] and [`StoreError::Json`] for disk and manifest
    /// failures.
    pub async fn pull(
        &self,
        reference: &str,
        auth: Option<&Auth>,
        platform: Option<&Platform>,
    ) -> Result<ImageRecord, StoreError> {
        let reference = Reference::parse(reference)?;
        let platform = platform.cloned().unwrap_or_else(Platform::host);
        let _serial = self.pull_lock(&reference).await;
        let registry = Registry::new(self.client()?, &reference, auth)?;
        let resolved = resolve_manifest(&registry, &reference, &platform).await?;
        let config = parse_config(&resolved.config)?;
        let id = resolved.config_digest.clone();
        let tags = reference.tag_keys();
        let digests = sorted([format!(
            "{}@{}",
            reference.repository_name(),
            resolved.digest
        )]);
        {
            let _meta = self.lock_meta()?;
            if let Some(existing) = self.load(&id)? {
                return self.record_refs(existing, &tags, &digests);
            }
        }

        let staging = self.staging_dir()?;
        let size = match self.stage_image(&staging, &resolved, &registry).await {
            Ok(size) => size,
            Err(error) => {
                let _ = std::fs::remove_dir_all(&staging);
                return Err(error);
            }
        };
        let stored = StoredImage {
            id: id.clone(),
            digest: resolved.digest.clone(),
            repo_tags: tags.clone(),
            repo_digests: digests.clone(),
            size,
            platform: resolved.platform.clone(),
            config: config.clone(),
        };
        std::fs::write(
            staging.join("image.json"),
            serde_json::to_vec_pretty(&stored)?,
        )?;

        let _meta = self.lock_meta()?;
        let hex = digest_hex(&id)?;
        let published = match std::fs::rename(&staging, self.image_dir(hex)) {
            Ok(()) => true,
            Err(e) if is_exists(&e) => false,
            Err(e) => return Err(e.into()),
        };
        let _ = std::fs::remove_dir_all(&staging);
        if !published {
            // A pull of another tag published this config first: keep its
            // snapshot and add this pull's references.
            let existing = self.load(&id)?.ok_or_else(|| {
                StoreError::Corrupt(format!("image {id} missing after a refused rename"))
            })?;
            return self.record_refs(existing, &tags, &digests);
        }
        self.write_blob(hex, &resolved.config)?;
        self.write_blob(digest_hex(&resolved.digest)?, &resolved.manifest_bytes)?;
        self.take_tags_from_others(&id, &tags)?;
        self.load(&id)?
            .ok_or_else(|| StoreError::Corrupt(format!("image {id} missing after publish")))
    }

    /// Adds `tags` and `digests` to `existing`, takes the tags away from
    /// every other image that carried them, and saves. The caller holds the
    /// metadata lock.
    fn record_refs(
        &self,
        mut existing: ImageRecord,
        tags: &[String],
        digests: &[String],
    ) -> Result<ImageRecord, StoreError> {
        existing.repo_tags = sorted(existing.repo_tags.iter().chain(tags).cloned());
        existing.repo_digests = sorted(existing.repo_digests.iter().chain(digests).cloned());
        self.take_tags_from_others(&existing.id, tags)?;
        self.write_image(
            digest_hex(&existing.id)?,
            &StoredImage::from_record(&existing),
        )?;
        Ok(existing)
    }

    /// A tag names one image: when a pull moved it, the image that held it
    /// drops it. The caller holds the metadata lock.
    fn take_tags_from_others(&self, id: &str, tags: &[String]) -> Result<(), StoreError> {
        for mut other in self.list()? {
            if other.id != id && other.repo_tags.iter().any(|tag| tags.contains(tag)) {
                other.repo_tags.retain(|tag| !tags.contains(tag));
                self.write_image(digest_hex(&other.id)?, &StoredImage::from_record(&other))?;
            }
        }
        Ok(())
    }

    async fn pull_lock(&self, reference: &Reference) -> tokio::sync::OwnedMutexGuard<()> {
        let lock = {
            let mut pulls = self.inner.pulls.lock().await;
            Arc::clone(pulls.entry(reference.normalised()).or_default())
        };
        lock.lock_owned().await
    }

    /// Extracts every layer into `<staging>/rootfs`; returns the compressed
    /// layer bytes plus config bytes.
    async fn stage_image(
        &self,
        staging: &Path,
        resolved: &ResolvedManifest,
        registry: &Registry,
    ) -> Result<u64, StoreError> {
        let rootfs = staging.join("rootfs");
        std::fs::create_dir_all(&rootfs)?;
        let mut size = resolved.config.len() as u64;
        for layer in &resolved.layers {
            let response = registry.open_layer(&layer.digest).await?;
            let media_type = layer.media_type.clone();
            let reader = BodyReader::start(response.0);
            let transport_failure = reader.failure.clone();
            let (outcome, sink) = {
                let rootfs = rootfs.clone();
                tokio::task::spawn_blocking(move || {
                    let hashing = Hashing::new(reader);
                    let sink = hashing.sink();
                    let outcome = layer_reader(&media_type, hashing)
                        .and_then(|reader| extract_layer(reader, &rootfs));
                    (outcome, sink)
                })
                .await
                .map_err(|e| StoreError::Corrupt(format!("layer extraction task failed: {e}")))?
            };
            let actual = sink.digest();
            if let Err(error) = outcome {
                // A body that fails mid-stream reaches extraction as an io
                // error; it is a transport failure, which is retryable.
                return Err(
                    match (error, transport_failure.lock().ok().and_then(|f| f.clone())) {
                        (StoreError::Io(_), Some(cause)) => StoreError::Transport(cause),
                        (error, _) => error,
                    },
                );
            }
            if actual != layer.digest {
                return Err(StoreError::DigestMismatch {
                    expected: layer.digest.clone(),
                    actual,
                });
            }
            size += sink.len();
        }
        Ok(size)
    }

    /// Every image on disk, sorted by id.
    ///
    /// # Errors
    ///
    /// [`StoreError::Io`] when the store cannot be read; [`StoreError::Corrupt`]
    /// or [`StoreError::Json`] when an image directory has no readable
    /// `image.json`.
    pub fn list(&self) -> Result<Vec<ImageRecord>, StoreError> {
        let mut records = Vec::new();
        for entry in optional_read_dir(&self.inner.root.join("images"))?
            .into_iter()
            .flatten()
        {
            let entry = entry?;
            let name = entry.file_name();
            if entry.file_type()?.is_dir() && !is_staging(name.as_encoded_bytes()) {
                let name = name.to_string_lossy().into_owned();
                let stored = self.read_image(&name)?.ok_or_else(|| {
                    StoreError::Corrupt(format!("images/{name} has no image.json"))
                })?;
                records.push(ImageRecord::from_stored(stored, &self.image_dir(&name)));
            }
        }
        records.sort_by(|a, b| a.id.cmp(&b.id));
        Ok(records)
    }

    /// Resolves a tag reference, a `<repo>@sha256:...` digest reference, a
    /// full or prefixed image id, or any reference spelling carried by a CRI
    /// image annotation. `None` when no image matches.
    ///
    /// # Errors
    ///
    /// As [`ImageStore::list`].
    pub fn status(&self, reference_or_id: &str) -> Result<Option<ImageRecord>, StoreError> {
        if let Ok(reference) = Reference::parse(reference_or_id)
            && let Some(record) = self.find_reference(&reference)?
        {
            return Ok(Some(record));
        }
        self.find_by_id(reference_or_id)
            .map(|records| records.into_iter().next())
    }

    /// Loads an image by exact id, `sha256:<64 hex>` or bare hex. `None`
    /// when absent or the argument is not an id.
    ///
    /// # Errors
    ///
    /// As [`ImageStore::list`].
    pub fn load(&self, id: &str) -> Result<Option<ImageRecord>, StoreError> {
        let hex = id.strip_prefix("sha256:").unwrap_or(id);
        if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Ok(None);
        }
        Ok(self
            .read_image(hex)?
            .map(|stored| ImageRecord::from_stored(stored, &self.image_dir(hex))))
    }

    /// Removes a reference or an image. When other tags or digests still
    /// name the image only the reference is dropped and `Ok(None)` is
    /// returned. The image directory is deleted, returning `Ok(Some(id))`,
    /// when that was the last reference or the argument is an image id. An
    /// unknown argument is `Ok(None)`. An image whose id is in `in_use` is
    /// never changed.
    ///
    /// # Errors
    ///
    /// [`StoreError::InUse`] when the image has live containers;
    /// [`StoreError::InvalidReference`] when an id prefix matches several
    /// images; otherwise as [`ImageStore::list`].
    pub fn remove(
        &self,
        reference_or_id: &str,
        in_use: &[String],
    ) -> Result<Option<String>, StoreError> {
        let _meta = self.lock_meta()?;
        let reference = Reference::parse(reference_or_id).ok();
        let found = match &reference {
            Some(reference) => self
                .find_reference(reference)?
                .map(|record| (record, reference.keys())),
            None => None,
        };
        let found = match found {
            Some(found) => Some(found),
            None => self.find_unique_id(reference_or_id)?,
        };
        let Some((record, keys)) = found else {
            return Ok(None);
        };
        if in_use.contains(&record.id) {
            return Err(StoreError::InUse {
                id: record.id.clone(),
            });
        }
        let hex = digest_hex(&record.id)?;
        let mut untagged = record.clone();
        untagged.repo_tags.retain(|r| !keys.contains(r));
        untagged.repo_digests.retain(|r| !keys.contains(r));
        let last = untagged.repo_tags.is_empty() && untagged.repo_digests.is_empty();
        if !keys.is_empty() && !last {
            self.write_image(hex, &StoredImage::from_record(&untagged))?;
            return Ok(None);
        }
        std::fs::remove_dir_all(self.image_dir(hex))?;
        // The manifest and config blobs belong to this image alone.
        for digest in [&record.id, &record.digest] {
            let _ = std::fs::remove_file(
                self.inner
                    .root
                    .join("blobs")
                    .join("sha256")
                    .join(digest_hex(digest)?),
            );
        }
        Ok(Some(record.id))
    }

    /// Bytes on disk: image directories and blobs, one walk.
    ///
    /// # Errors
    ///
    /// [`StoreError::Io`] when a directory cannot be read.
    pub fn usage(&self) -> Result<u64, StoreError> {
        let mut total = 0u64;
        for dir in ["images", "blobs"] {
            // An absent directory simply holds nothing — the store may
            // not have pulled anything yet.
            match std::fs::metadata(self.inner.root.join(dir)) {
                Ok(_) => walk(&self.inner.root.join(dir), &mut |bytes| total += bytes)?,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(e.into()),
            }
        }
        Ok(total)
    }

    fn read_image(&self, hex: &str) -> Result<Option<StoredImage>, StoreError> {
        let path = self.image_dir(hex).join("image.json");
        let bytes = match std::fs::read(&path) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        let stored: StoredImage = serde_json::from_slice(&bytes)
            .map_err(|e| StoreError::Corrupt(format!("{}: {e}", path.display())))?;
        if stored.id != format!("sha256:{hex}") {
            return Err(StoreError::Corrupt(format!(
                "{} records id {}",
                path.display(),
                stored.id
            )));
        }
        Ok(Some(stored))
    }

    fn write_image(&self, hex: &str, stored: &StoredImage) -> Result<(), StoreError> {
        let path = self.image_dir(hex).join("image.json");
        let tmp = path.with_extension("json.tmp");
        std::fs::write(&tmp, serde_json::to_vec_pretty(stored)?)?;
        std::fs::rename(&tmp, &path)?;
        Ok(())
    }

    fn write_blob(&self, hex: &str, bytes: &[u8]) -> Result<(), StoreError> {
        let dir = self.inner.root.join("blobs").join("sha256");
        std::fs::create_dir_all(&dir)?;
        let path = dir.join(hex);
        if path.exists() {
            return Ok(());
        }
        let tmp = dir.join(format!("{hex}.tmp-{}", std::process::id()));
        std::fs::write(&tmp, bytes)?;
        std::fs::rename(&tmp, &path)?;
        Ok(())
    }

    fn find_reference(&self, reference: &Reference) -> Result<Option<ImageRecord>, StoreError> {
        let keys = reference.keys();
        Ok(self.list()?.into_iter().find(|record| {
            record
                .repo_tags
                .iter()
                .chain(&record.repo_digests)
                .any(|r| keys.contains(r))
        }))
    }

    fn find_by_id(&self, id: &str) -> Result<Vec<ImageRecord>, StoreError> {
        let hex = id.strip_prefix("sha256:").unwrap_or(id);
        if hex.is_empty() || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Ok(Vec::new());
        }
        Ok(self
            .list()?
            .into_iter()
            .filter(|record| record.id.trim_start_matches("sha256:").starts_with(hex))
            .collect())
    }

    fn find_unique_id(&self, id: &str) -> Result<Option<(ImageRecord, Vec<String>)>, StoreError> {
        match self.find_by_id(id)?.as_slice() {
            [] => Ok(None),
            [record] => Ok(Some((record.clone(), Vec::new()))),
            _ => Err(StoreError::InvalidReference(format!(
                "id prefix {id:?} matches several images"
            ))),
        }
    }

    fn image_dir(&self, hex: &str) -> PathBuf {
        self.inner.root.join("images").join(hex)
    }

    fn staging_dir(&self) -> Result<PathBuf, StoreError> {
        std::fs::create_dir_all(self.inner.root.join("images"))?;
        let unique = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        Ok(self
            .inner
            .root
            .join("images")
            .join(format!(".tmp-{}-{unique}", std::process::id())))
    }

    fn lock_meta(&self) -> Result<MutexGuard<'_, ()>, StoreError> {
        self.inner
            .meta
            .lock()
            .map_err(|_| StoreError::Corrupt("store metadata lock poisoned".into()))
    }

    fn client(&self) -> Result<reqwest::Client, StoreError> {
        match self
            .inner
            .client
            .get_or_init(|| http_client().map_err(|e| e.to_string()))
        {
            Ok(client) => Ok(client.clone()),
            Err(message) => Err(StoreError::Transport(message.clone())),
        }
    }
}

impl ImageRecord {
    /// The record with `rootfs` pointing at its published snapshot.
    fn from_stored(stored: StoredImage, dir: &Path) -> Self {
        Self {
            id: stored.id,
            digest: stored.digest,
            repo_tags: stored.repo_tags,
            repo_digests: stored.repo_digests,
            size: stored.size,
            platform: stored.platform,
            config: stored.config,
            rootfs: dir.join("rootfs"),
        }
    }
}

impl StoredImage {
    fn from_record(record: &ImageRecord) -> Self {
        Self {
            id: record.id.clone(),
            digest: record.digest.clone(),
            repo_tags: record.repo_tags.clone(),
            repo_digests: record.repo_digests.clone(),
            size: record.size,
            platform: record.platform.clone(),
            config: record.config.clone(),
        }
    }
}

/// Sorted and deduplicated.
/// The layer body as a blocking `Read` for the extraction thread. An async
/// task pumps response chunks through a bounded channel, so no more than a
/// few chunks are ever held in memory and nothing is buffered whole.
struct BodyReader {
    chunks: tokio::sync::mpsc::Receiver<std::io::Result<Vec<u8>>>,
    /// Set when the body stream failed, with the transport error's text.
    failure: Arc<Mutex<Option<String>>>,
    pending: Vec<u8>,
}

impl BodyReader {
    fn start(response: reqwest::Response) -> Self {
        let (sender, chunks) = tokio::sync::mpsc::channel(4);
        let failure = Arc::new(Mutex::new(None));
        let reported = Arc::clone(&failure);
        tokio::spawn(async move {
            let mut response = response;
            loop {
                let chunk = match response.chunk().await {
                    Ok(Some(chunk)) => Ok(chunk.to_vec()),
                    Ok(None) => break,
                    Err(error) => {
                        if let Ok(mut failure) = reported.lock() {
                            *failure = Some(error.to_string());
                        }
                        Err(std::io::Error::other("registry connection failed mid-body"))
                    }
                };
                // Err means the extraction stopped reading; drop the body.
                if sender.send(chunk).await.is_err() {
                    break;
                }
            }
        });
        Self {
            chunks,
            failure,
            pending: Vec::new(),
        }
    }
}

impl std::io::Read for BodyReader {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        while self.pending.is_empty() {
            // The pump task has ended: EOF, or a failure already reported.
            let Some(chunk) = self.chunks.blocking_recv() else {
                return Ok(0);
            };
            self.pending = chunk?;
        }
        let n = self.pending.len().min(buf.len());
        let tail = self.pending.split_off(n);
        let head = std::mem::replace(&mut self.pending, tail);
        buf.get_mut(..n)
            .unwrap_or_default()
            .copy_from_slice(head.get(..n).unwrap_or_default());
        Ok(n)
    }
}

/// Sums the size of every file below `dir`; a missing `dir` is empty.
/// Symlinks count by their own size, never by their target's.
fn walk(dir: &Path, add: &mut dyn FnMut(u64)) -> std::io::Result<()> {
    for entry in optional_read_dir(dir)?.into_iter().flatten() {
        let entry = entry?;
        let meta = std::fs::symlink_metadata(entry.path())?;
        if meta.is_dir() {
            walk(&entry.path(), add)?;
        } else {
            add(meta.len());
        }
    }
    Ok(())
}

fn sorted(values: impl IntoIterator<Item = String>) -> Vec<String> {
    let mut values: Vec<String> = values.into_iter().collect();
    values.sort();
    values.dedup();
    values
}

fn is_staging(name: &[u8]) -> bool {
    name.starts_with(b".tmp-")
}

fn is_exists(error: &std::io::Error) -> bool {
    matches!(
        error.kind(),
        std::io::ErrorKind::AlreadyExists | std::io::ErrorKind::DirectoryNotEmpty
    )
}

fn clear_staging(root: &Path) -> std::io::Result<()> {
    for entry in optional_read_dir(&root.join("images"))?
        .into_iter()
        .flatten()
    {
        let entry = entry?;
        if is_staging(entry.file_name().as_encoded_bytes()) {
            std::fs::remove_dir_all(entry.path())?;
        }
    }
    Ok(())
}

/// `Ok(None)` when `dir` does not exist: a store with nothing in it yet.
fn optional_read_dir(dir: &Path) -> std::io::Result<Option<std::fs::ReadDir>> {
    match std::fs::read_dir(dir) {
        Ok(entries) => Ok(Some(entries)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

#[cfg(test)]
mod tests {
    use super::{Platform, StoreError};

    /// Requirement: a platform parses from the `os/arch` and `os/arch/variant`
    /// annotation forms and nothing else.
    #[test]
    fn platform_parses_the_cri_annotation_forms() {
        let plain = Platform::parse("linux/amd64").unwrap();
        assert_eq!(plain.to_string(), "linux/amd64");
        assert_eq!(plain.variant, None);
        let v7 = Platform::parse("linux/arm/v7").unwrap();
        assert_eq!(v7.architecture, "arm");
        assert_eq!(v7.variant.as_deref(), Some("v7"));
        for bad in ["", "linux", "linux/", "/amd64", "linux//v7", "a/b/c/d"] {
            assert!(Platform::parse(bad).is_err(), "{bad:?}");
        }
    }

    /// Requirement: the host platform is the linux kernel on the host
    /// architecture, without a variant.
    #[test]
    fn host_platform_is_linux_on_the_host_architecture() {
        let host = Platform::host();
        assert_eq!(host.os, "linux");
        assert_ne!(host.architecture, "");
        assert_eq!(host.variant, None);
    }

    /// Requirement: only transport failures and HTTP 429/502/503/504 are
    /// transient; a 404 is reported as not found.
    #[test]
    fn error_classification_marks_transient_and_not_found() {
        assert!(StoreError::Transport("x".into()).transient());
        for status in [429, 502, 503, 504] {
            let error = StoreError::Http {
                status,
                registry: "r".into(),
            };
            assert!(error.transient(), "{status}");
            assert!(!error.is_not_found());
        }
        for status in [400, 401, 403, 404, 500, 501, 505] {
            assert!(
                !StoreError::Http {
                    status,
                    registry: "r".into()
                }
                .transient(),
                "{status}"
            );
        }
        assert!(StoreError::NotFound("x".into()).is_not_found());
        assert!(!StoreError::NotFound("x".into()).transient());
        assert!(!StoreError::Unauthorized("x".into()).transient());
        assert!(!StoreError::Io(std::io::ErrorKind::Other.into()).transient());
    }
}
