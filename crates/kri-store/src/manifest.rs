//! Manifest and index decoding with platform selection.

use std::collections::BTreeMap;

use serde::Deserialize;

use crate::reference::Reference;
use crate::registry::{Registry, sha256_digest};
use crate::{ImageConfig, Platform, StoreError};

/// An OCI content descriptor.
#[derive(Debug, Clone, Deserialize)]
pub struct Descriptor {
    #[serde(rename = "mediaType")]
    pub media_type: String,
    pub digest: String,
    #[serde(default)]
    pub platform: Option<PlatformInfo>,
}

/// The `platform` object of a descriptor or manifest. An empty `os` means
/// the registry declared no platform.
#[derive(Debug, Clone, Default, Deserialize, PartialEq, Eq)]
pub struct PlatformInfo {
    #[serde(default)]
    pub os: String,
    #[serde(default)]
    pub architecture: String,
    #[serde(default)]
    pub variant: Option<String>,
}

impl PlatformInfo {
    fn matches(&self, requested: &Platform) -> bool {
        if self.os.is_empty() {
            return true;
        }
        self.os == requested.os
            && self.architecture == requested.architecture
            && match &requested.variant {
                None => true,
                Some(variant) => {
                    self.variant.as_deref() == Some(variant.as_str()) || self.variant.is_none()
                }
            }
    }

    fn platform(&self) -> Option<Platform> {
        Some(Platform {
            os: self.os.clone(),
            architecture: self.architecture.clone(),
            variant: self.variant.clone(),
        })
        .filter(|p| !p.os.is_empty())
    }
}

/// Both an index and a manifest decode into this; exactly one of `config`
/// or `manifests` is present for a well-formed document.
#[derive(Deserialize)]
struct Document {
    #[serde(default)]
    config: Option<Descriptor>,
    #[serde(default)]
    layers: Vec<Descriptor>,
    #[serde(default)]
    manifests: Vec<Descriptor>,
    #[serde(default)]
    platform: Option<PlatformInfo>,
}

/// The image manifest a pull resolved to, with its config fetched and
/// verified.
pub struct ResolvedManifest {
    /// Digest of the image manifest, from the index descriptor or computed.
    pub digest: String,
    pub manifest_bytes: Vec<u8>,
    pub config_digest: String,
    pub config: Vec<u8>,
    pub layers: Vec<Descriptor>,
    pub platform: Platform,
}

enum Kind {
    Index,
    Manifest,
}

/// Fetches the reference and, for an index, the one manifest that fits
/// `platform`, then fetches and verifies the config.
///
/// # Errors
///
/// [`StoreError::DigestMismatch`] when bytes do not hash to a digest the
/// pull was pinned to or an index declared. [`StoreError::PlatformNotFound`]
/// when the index has no manifest for the platform, or a single manifest
/// declares a contradicting platform. [`StoreError::Unsupported`] for a
/// document that is neither an index nor a manifest, or a non-sha256 digest.
/// Registry failures pass through from [`Registry::get_manifest`].
pub async fn resolve_manifest(
    registry: &Registry,
    reference: &Reference,
    platform: &Platform,
) -> Result<ResolvedManifest, StoreError> {
    let first = registry
        .get_manifest(reference.manifest_reference())
        .await?;
    let first_digest = sha256_digest(&first.body);
    if let Some(expected) = &reference.digest
        && expected != &first_digest
    {
        return Err(StoreError::DigestMismatch {
            expected: expected.clone(),
            actual: first_digest,
        });
    }
    let (digest, body) = match kind(&first.media_type, &first.body)? {
        Kind::Index => {
            let index: Document = serde_json::from_slice(&first.body)
                .map_err(|e| StoreError::Unsupported(format!("index: {e}")))?;
            let chosen = select(&index.manifests, platform)?;
            let child = registry.get_manifest(&chosen.digest).await?;
            let actual = sha256_digest(&child.body);
            if actual != chosen.digest {
                return Err(StoreError::DigestMismatch {
                    expected: chosen.digest.clone(),
                    actual,
                });
            }
            (chosen.digest.clone(), child.body)
        }
        Kind::Manifest => (first_digest, first.body),
    };
    let document: Document = serde_json::from_slice(&body)
        .map_err(|e| StoreError::Unsupported(format!("manifest: {e}")))?;
    let config = document
        .config
        .ok_or_else(|| StoreError::Unsupported("manifest without a config descriptor".into()))?;
    if let Some(declared) = &document.platform
        && !declared.matches(platform)
    {
        return Err(StoreError::PlatformNotFound {
            requested: platform.clone(),
            available: declared.platform().into_iter().collect(),
        });
    }
    crate::digest_hex(&config.digest)?;
    for layer in &document.layers {
        crate::digest_hex(&layer.digest)?;
    }
    let config_bytes = registry.get_config(&config.digest).await?;
    Ok(ResolvedManifest {
        digest,
        manifest_bytes: body,
        config_digest: config.digest,
        config: config_bytes,
        layers: document.layers,
        platform: platform.clone(),
    })
}

fn kind(media_type: &str, body: &[u8]) -> Result<Kind, StoreError> {
    if media_type.contains("index") || media_type.contains("manifest.list") {
        return Ok(Kind::Index);
    }
    if media_type.contains("manifest") {
        return Ok(Kind::Manifest);
    }
    // Registries that answer with a generic content type: look at the body.
    let value: serde_json::Value = serde_json::from_slice(body)
        .map_err(|e| StoreError::Unsupported(format!("manifest is not JSON ({e})")))?;
    if value
        .get("manifests")
        .is_some_and(serde_json::Value::is_array)
    {
        Ok(Kind::Index)
    } else if value.get("config").is_some() {
        Ok(Kind::Manifest)
    } else {
        Err(StoreError::Unsupported(format!(
            "content type {media_type:?} is not an image manifest or index"
        )))
    }
}

/// Picks the descriptor for `platform`. A descriptor without a platform
/// object matches anything and loses to one that matches explicitly; an
/// exact variant match beats a variant-less descriptor.
fn select<'a>(
    descriptors: &'a [Descriptor],
    platform: &Platform,
) -> Result<&'a Descriptor, StoreError> {
    let rank = |descriptor: &Descriptor| match &descriptor.platform {
        None => 0,
        Some(info) if !info.matches(platform) => -1,
        Some(info) if info.variant == platform.variant => 2,
        Some(_) => 1,
    };
    descriptors
        .iter()
        .filter(|descriptor| rank(descriptor) >= 0)
        .max_by_key(|descriptor| rank(descriptor))
        .ok_or_else(|| StoreError::PlatformNotFound {
            requested: platform.clone(),
            available: descriptors
                .iter()
                .filter_map(|d| d.platform.as_ref().and_then(PlatformInfo::platform))
                .collect(),
        })
}

/// Fills an [`ImageConfig`] from the OCI image config JSON. Missing fields
/// are empty; `Volumes` keys are sorted and deduplicated.
///
/// # Errors
///
/// [`StoreError::Json`] when the blob is not a JSON object.
pub fn parse_config(bytes: &[u8]) -> Result<ImageConfig, StoreError> {
    // The runtime settings sit under `config`; the outer object carries
    // architecture, os and rootfs.
    #[derive(Deserialize, Default)]
    #[serde(default)]
    #[allow(non_snake_case)]
    struct Settings {
        Entrypoint: Option<Vec<String>>,
        Cmd: Option<Vec<String>>,
        Env: Option<Vec<String>>,
        User: Option<String>,
        WorkingDir: Option<String>,
        Volumes: Option<BTreeMap<String, serde_json::Value>>,
        Labels: Option<BTreeMap<String, String>>,
    }
    #[derive(Deserialize, Default)]
    #[serde(default)]
    struct Oci {
        // A null `config` is legal in the wild: every field of the
        // settings struct is optional, so the section is simply absent.
        config: Option<Settings>,
    }
    let oci: Oci = serde_json::from_slice(bytes)?;
    let Settings {
        Entrypoint,
        Cmd,
        Env,
        User,
        WorkingDir,
        Volumes,
        Labels,
    } = oci.config.unwrap_or_default();
    Ok(ImageConfig {
        entrypoint: Entrypoint.unwrap_or_default(),
        cmd: Cmd.unwrap_or_default(),
        env: Env.unwrap_or_default(),
        user: User.unwrap_or_default(),
        working_dir: WorkingDir.unwrap_or_default(),
        volumes: Volumes.unwrap_or_default().into_keys().collect(),
        labels: Labels.unwrap_or_default(),
    })
}
