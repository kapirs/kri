//! Disk-backed OCI image cache with stale-while-revalidate.
use crate::reference::Reference;
use anyhow::{Context, Result, bail};
use fs2::FileExt;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Mutex;

const ACCEPT: &str = "application/vnd.oci.image.index.v1+json, application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.list.v2+json, application/vnd.docker.distribution.manifest.v2+json";
const SENTINEL: &str = ".wisolate-extracted";

#[derive(Debug, Clone, Default)]
pub struct Credentials {
    pub username: String,
    pub password: String,
    pub bearer: Option<String>,
}

#[derive(Debug, Clone)]
pub struct CacheEntry {
    pub path: PathBuf,
    pub digest: String,
    pub stale: bool,
}

pub struct Cache {
    root: PathBuf,
    client: reqwest::Client,
    ttl: Duration,
    locks: Arc<Mutex<BTreeMap<PathBuf, Arc<tokio::sync::Mutex<()>>>>>,
}

impl Cache {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self {
            root: root.into(),
            client: reqwest::Client::new(),
            ttl: Duration::from_secs(300),
            locks: Arc::new(Mutex::new(BTreeMap::new())),
        }
    }
    pub fn with_ttl(mut self, ttl: Duration) -> Self {
        self.ttl = ttl;
        self
    }
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// SWR timestamp check: true when a cached extraction is older than
    /// the TTL (caller refreshes in the background).
    pub fn is_stale(&self, reference: &str) -> Result<bool> {
        let dest = self.path(reference)?;
        if !dest.join(SENTINEL).exists() {
            return Ok(false);
        }
        let age = std::fs::metadata(dest.join(SENTINEL))
            .and_then(|m| m.modified())
            .ok()
            .and_then(|t| t.elapsed().ok())
            .unwrap_or(Duration::MAX);
        Ok(age > self.ttl)
    }

    pub fn path(&self, reference: &str) -> Result<PathBuf> {
        Ok(self.root.join(Reference::parse(reference)?.cache_path()))
    }

    pub async fn pull(&self, reference: &str, creds: &Credentials) -> Result<CacheEntry> {
        let dest = self.path(reference)?;
        if let Some(entry) = Self::read_cached(&dest) {
            let age = std::fs::metadata(dest.join(SENTINEL))
                .and_then(|m| m.modified())
                .ok()
                .and_then(|t| t.elapsed().ok())
                .unwrap_or(Duration::MAX);
            if age > self.ttl {
                let refresh = self.clone_entry();
                let reference = reference.to_owned();
                let creds = creds.clone();
                tokio::spawn(async move {
                    if let Err(e) = refresh.fetch(&reference, &creds).await {
                        eprintln!("qreta-oci: background refresh of {reference} failed: {e:#}");
                    }
                });
                return Ok(CacheEntry {
                    path: entry.path,
                    digest: entry.digest,
                    stale: true,
                });
            }
            return Ok(entry);
        }
        self.fetch(reference, creds).await
    }

    fn clone_entry(&self) -> Self {
        Self {
            root: self.root.clone(),
            client: self.client.clone(),
            ttl: self.ttl,
            locks: self.locks.clone(),
        }
    }

    fn read_cached(dest: &Path) -> Option<CacheEntry> {
        if !dest.join(SENTINEL).exists() {
            return None;
        }
        let digest = std::fs::read_to_string(dest.join(".hash"))
            .ok()?
            .trim()
            .to_owned();
        Some(CacheEntry {
            path: dest.to_owned(),
            digest,
            stale: false,
        })
    }

    async fn fetch(&self, reference: &str, creds: &Credentials) -> Result<CacheEntry> {
        let dest = self.path(reference)?;
        let lock_path = self
            .root
            .join(format!("{}.lock", dest.strip_prefix(&self.root)?.display()));
        std::fs::create_dir_all(lock_path.parent().unwrap()).ok();
        let lock_file = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(&lock_path)?;
        let task_lock = {
            let mut map = self.locks.lock().await;
            map.entry(lock_path.clone())
                .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(())))
                .clone()
        };
        let _guard = task_lock.lock().await;
        lock_file.lock_exclusive()?;

        let r = Reference::parse(reference)?;
        let (manifest_bytes, digest) = self.manifest(&r, creds).await?;
        if let Some(cached) = Self::read_cached(&dest)
            && cached.digest == digest
        {
            let _ = std::fs::write(dest.join(SENTINEL), b"");
            return Ok(cached);
        }

        let tmp = dest.with_extension(format!("tmp-{}", std::process::id()));
        if tmp.exists() {
            std::fs::remove_dir_all(&tmp).ok();
        }
        std::fs::create_dir_all(&tmp)?;
        self.extract(&manifest_bytes, &r, &tmp, creds).await?;
        std::fs::write(tmp.join(".hash"), digest.as_bytes())?;
        std::fs::write(tmp.join(SENTINEL), b"")?;
        if dest.exists() {
            std::fs::remove_dir_all(&dest).ok();
        }
        std::fs::rename(&tmp, &dest).context("publish extracted image")?;
        Ok(CacheEntry {
            path: dest,
            digest,
            stale: false,
        })
    }

    async fn manifest(&self, r: &Reference, creds: &Credentials) -> Result<(Vec<u8>, String)> {
        let url = format!(
            "{}/v2/{}/manifests/{}",
            r.api_base(),
            r.repository,
            r.reference
        );
        let bytes = self.get(&url, ACCEPT, creds).await?;
        let digest = format!("sha256:{:x}", Sha256::digest(&bytes));
        Ok((bytes, digest))
    }

    async fn get(&self, url: &str, accept: &str, creds: &Credentials) -> Result<Vec<u8>> {
        let mut req = self.client.get(url).header("Accept", accept);
        if let Some(t) = &creds.bearer {
            req = req.bearer_auth(t);
        } else if !creds.username.is_empty() {
            req = req.basic_auth(&creds.username, Some(&creds.password));
        }
        let resp = req.timeout(Duration::from_secs(60)).send().await?;
        if resp.status() == 401 {
            let challenge = resp
                .headers()
                .get(reqwest::header::WWW_AUTHENTICATE)
                .and_then(|v| v.to_str().ok())
                .unwrap_or_default()
                .to_owned();
            if let Some(token) = Self::mint_bearer(&self.client, &challenge, creds).await {
                let resp = self
                    .client
                    .get(url)
                    .header("Accept", accept)
                    .bearer_auth(token)
                    .timeout(Duration::from_secs(60))
                    .send()
                    .await?;
                return Ok(resp.error_for_status()?.bytes().await?.to_vec());
            }
        }
        Ok(resp.error_for_status()?.bytes().await?.to_vec())
    }

    async fn mint_bearer(
        client: &reqwest::Client,
        challenge: &str,
        creds: &Credentials,
    ) -> Option<String> {
        let bearer = challenge.strip_prefix("Bearer ")?;
        let field = |key: &str| -> Option<String> {
            let marker = format!("{key}=\"");
            let at = bearer.find(&marker)? + marker.len();
            let rest = &bearer[at..];
            Some(rest[..rest.find('"')?].to_owned())
        };
        let realm = field("realm")?;
        let service = field("service").unwrap_or_default();
        let scope = field("scope").unwrap_or_default();
        let mut req = client.get(&realm).query(&[("scope", scope)]);
        if !service.is_empty() {
            req = req.query(&[("service", service)]);
        }
        if !creds.username.is_empty() {
            req = req.basic_auth(&creds.username, Some(&creds.password));
        }
        let v: Value = req
            .send()
            .await
            .ok()?
            .error_for_status()
            .ok()?
            .json()
            .await
            .ok()?;
        v.get("token").and_then(Value::as_str).map(str::to_owned)
    }

    async fn extract(
        &self,
        manifest: &[u8],
        r: &Reference,
        dest: &Path,
        creds: &Credentials,
    ) -> Result<()> {
        let index: Value = serde_json::from_slice(manifest).context("image manifest")?;
        let descriptors: Vec<&Value> = if index.get("manifests").is_some() {
            index["manifests"]
                .as_array()
                .map(|a| a.iter().collect())
                .unwrap_or_default()
        } else {
            vec![&index]
        };
        for d in descriptors {
            let media = d
                .get("mediaType")
                .and_then(Value::as_str)
                .unwrap_or_default();
            if !media.contains("manifest") && !media.contains("image") {
                continue;
            }
            let digest = d.get("digest").and_then(Value::as_str).unwrap_or_default();
            let expected = format!("sha256:{:x}", Sha256::digest(manifest));
            let layer_manifest = if digest == expected {
                manifest.to_vec()
            } else {
                let url = format!("{}/v2/{}/manifests/{}", r.api_base(), r.repository, digest);
                self.get(&url, ACCEPT, creds).await?
            };
            let lm: Value = serde_json::from_slice(&layer_manifest)?;
            for layer in lm
                .get("layers")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                let ld = layer
                    .get("digest")
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                let url = format!("{}/v2/{}/blobs/{}", r.api_base(), r.repository, ld);
                let bytes = self.get(&url, "application/octet-stream", creds).await?;
                let mut child = std::process::Command::new("tar")
                    .args(["-xzf", "-", "-C", dest.to_str().unwrap()])
                    .stdin(std::process::Stdio::piped())
                    .spawn()?;
                use std::io::Write as _;
                child.stdin.take().unwrap().write_all(&bytes)?;
                if !child.wait()?.success() {
                    bail!("tar extract failed");
                }
            }
        }
        Ok(())
    }
}
