#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]
//! Requirement-derived tests for the store against a mock registry bound to
//! 127.0.0.1. No network access.

use std::collections::HashMap;
use std::fmt::Write as _;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::{Arc, Mutex};

use kri_store::{Auth, ImageConfig, ImageStore, Platform, StoreError};
use sha2::{Digest, Sha256};
use tar::{Builder, EntryType, Header};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const GZIP: &str = "application/vnd.oci.image.layer.v1.tar+gzip";
const ZSTD: &str = "application/vnd.oci.image.layer.v1.tar+zstd";
const MANIFEST: &str = "application/vnd.oci.image.manifest.v1+json";
const INDEX: &str = "application/vnd.oci.image.index.v1+json";
const TOKEN_PATH: &str = "/token";

/// One request the mock registry received.
#[derive(Debug, Clone)]
struct Request {
    path: String,
    query: String,
    headers: HashMap<String, String>,
}

impl Request {
    fn authorization(&self) -> Option<&String> {
        self.headers.get("authorization")
    }
}

/// What the mock serves and how it misbehaves on request.
#[derive(Default)]
struct Route {
    manifests: HashMap<String, (String, Vec<u8>)>,
    blobs: HashMap<String, Vec<u8>>,
    /// 401 with this challenge unless the request carries this Authorization.
    auth: Option<(String, String)>,
    /// The token endpoint requires this Authorization and returns `token`.
    token: Option<(String, String)>,
    /// Paths that answer 503 this many more times.
    flaky: HashMap<String, usize>,
    hits: HashMap<String, usize>,
    /// The port the mock listens on, for challenges that name it.
    port: u16,
}

type Response = (u16, Vec<(String, String)>, Vec<u8>);

impl Route {
    fn handle(&mut self, request: &Request) -> Response {
        *self.hits.entry(request.path.clone()).or_insert(0) += 1;
        if request.path == TOKEN_PATH {
            if let Some((required, token)) = &self.token
                && request.authorization() == Some(required)
            {
                return (
                    200,
                    Vec::new(),
                    format!("{{\"token\":\"{token}\"}}").into_bytes(),
                );
            }
            return (401, Vec::new(), Vec::new());
        }
        if let Some((challenge, required)) = &self.auth
            && request.authorization() != Some(required)
        {
            return (
                401,
                vec![(
                    "WWW-Authenticate".into(),
                    challenge.replace("{port}", &self.port.to_string()),
                )],
                Vec::new(),
            );
        }
        if let Some(left) = self.flaky.get_mut(&request.path)
            && *left > 0
        {
            *left -= 1;
            return (503, Vec::new(), Vec::new());
        }
        let Some(rest) = request.path.strip_prefix("/v2/library/tiny/") else {
            return (404, Vec::new(), Vec::new());
        };
        if let Some(reference) = rest.strip_prefix("manifests/")
            && let Some((media_type, body)) = self.manifests.get(reference)
        {
            return (
                200,
                vec![("Content-Type".into(), media_type.clone())],
                body.clone(),
            );
        }
        if let Some(digest) = rest.strip_prefix("blobs/")
            && let Some(body) = self.blobs.get(digest)
        {
            return (
                200,
                vec![("Content-Type".into(), "application/octet-stream".into())],
                body.clone(),
            );
        }
        (404, Vec::new(), b"not found".to_vec())
    }
}

/// A tiny HTTP/1.1 server: every request is answered by the shared route
/// table, the connection is closed, and every request is recorded.
struct MockRegistry {
    port: u16,
    state: Arc<Mutex<Route>>,
    requests: Arc<Mutex<Vec<Request>>>,
}

impl MockRegistry {
    async fn start(route: Route) -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let mut route = route;
        route.port = port;
        let state = Arc::new(Mutex::new(route));
        let requests = Arc::new(Mutex::new(Vec::new()));
        let server = Arc::clone(&state);
        let log = Arc::clone(&requests);
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let Some(request) = read_request(&mut stream).await else {
                    continue;
                };
                let response = { server.lock().unwrap().handle(&request) };

                log.lock().unwrap().push(request);
                write_response(&mut stream, response).await;
            }
        });
        Self {
            port,
            state,
            requests,
        }
    }

    fn host(&self) -> String {
        format!("127.0.0.1:{}", self.port)
    }

    fn add(&self, image: &Image, references: &[&str]) {
        let (media_type, manifest) = image.manifest();
        let mut route = self.state.lock().unwrap();
        route.blobs.insert(
            sha256(image.config.as_bytes()),
            image.config.clone().into_bytes(),
        );
        for (_, bytes) in &image.layers {
            route.blobs.insert(sha256(bytes), bytes.clone());
        }
        route
            .manifests
            .insert(sha256(&manifest), (media_type, manifest.clone()));
        for reference in references {
            route.manifests.insert(
                (*reference).to_owned(),
                (MANIFEST.to_owned(), manifest.clone()),
            );
        }
    }

    fn set_index(&self, reference: &str, descriptors: &[serde_json::Value]) -> Vec<u8> {
        let body = serde_json::to_vec(&serde_json::json!({
            "schemaVersion": 2,
            "manifests": descriptors,
        }))
        .unwrap();
        self.state
            .lock()
            .unwrap()
            .manifests
            .insert(reference.to_owned(), (INDEX.to_owned(), body.clone()));
        body
    }

    fn fail_next(&self, path: &str, times: usize) {
        self.state
            .lock()
            .unwrap()
            .flaky
            .insert(path.to_owned(), times);
    }

    fn hits(&self, path: &str) -> usize {
        self.requests
            .lock()
            .unwrap()
            .iter()
            .filter(|r| r.path == path)
            .count()
    }

    fn find(&self, path: &str) -> Option<Request> {
        self.requests
            .lock()
            .unwrap()
            .iter()
            .find(|r| r.path == path)
            .cloned()
    }
}

/// Reads one request head.
async fn read_request(stream: &mut tokio::net::TcpStream) -> Option<Request> {
    let mut raw = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        let n = stream.read(&mut buf).await.ok()?;
        if n == 0 || raw.len() > 64 * 1024 {
            return None;
        }
        raw.extend_from_slice(&buf[..n]);
        if raw.windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
    }
    let text = String::from_utf8_lossy(&raw);
    let mut lines = text.split("\r\n");
    let target = lines.next()?.split(' ').nth(1)?;
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    let headers = lines
        .take_while(|line| !line.is_empty())
        .filter_map(|line| line.split_once(':'))
        .map(|(key, value)| (key.trim().to_ascii_lowercase(), value.trim().to_owned()))
        .collect();
    Some(Request {
        path: path.to_owned(),
        query: query.to_owned(),
        headers,
    })
}

async fn write_response(stream: &mut tokio::net::TcpStream, (status, headers, body): Response) {
    let mut response = format!(
        "HTTP/1.1 {status} X\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    for (key, value) in headers {
        let _ = write!(response, "{key}: {value}\r\n");
    }
    response.push_str("\r\n");
    let _ = stream.write_all(response.as_bytes()).await;
    let _ = stream.write_all(&body).await;
    let _ = stream.shutdown().await;
}

fn sha256(bytes: &[u8]) -> String {
    format!("sha256:{:x}", Sha256::digest(bytes))
}

/// Standard base64, enough for the ASCII credentials used here.
fn base64(input: &str) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let bytes = input.as_bytes();
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        out.push(char::from(ALPHABET[(n >> 18 & 63) as usize]));
        out.push(char::from(ALPHABET[(n >> 12 & 63) as usize]));
        out.push(if chunk.len() > 1 {
            char::from(ALPHABET[(n >> 6 & 63) as usize])
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            char::from(ALPHABET[(n & 63) as usize])
        } else {
            '='
        });
    }
    out
}

fn gzip(bytes: &[u8]) -> Vec<u8> {
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    encoder.write_all(bytes).unwrap();
    encoder.finish().unwrap()
}

enum Entry {
    Dir(&'static str),
    File(&'static str, &'static [u8]),
    /// A regular file with the given mode bits.
    FileMode(&'static str, u32),
    Symlink(&'static str, &'static str),
    Hardlink(&'static str, &'static str),
}

fn tar(entries: &[Entry]) -> Vec<u8> {
    let mut builder = Builder::new(Vec::new());
    for entry in entries {
        let (path, kind, data, mode, link): (&str, EntryType, &[u8], u32, Option<&str>) =
            match *entry {
                Entry::Dir(path) => (path, EntryType::Directory, &[], 0o755, None),
                Entry::File(path, data) => (path, EntryType::Regular, data, 0o644, None),
                Entry::FileMode(path, mode) => (path, EntryType::Regular, &[], mode, None),
                Entry::Symlink(path, target) => {
                    (path, EntryType::Symlink, &[], 0o777, Some(target))
                }
                Entry::Hardlink(path, target) => (path, EntryType::Link, &[], 0o644, Some(target)),
            };
        let mut header = Header::new_gnu();
        header.set_entry_type(kind);
        header.set_size(data.len() as u64);
        header.set_mode(mode);
        if let Some(link) = link {
            header.set_link_name(link).unwrap();
        }
        // The builder refuses hostile paths, so a traversal entry gets its
        // name written into the raw GNU header field.
        let hostile = path.starts_with('/') || path.split('/').any(|part| part == "..");
        if hostile {
            let name = &mut header.as_gnu_mut().unwrap().name;
            for (slot, byte) in name.iter_mut().zip(path.bytes()) {
                *slot = byte;
            }
            header.set_cksum();
            builder.append(&header, data).unwrap();
        } else {
            header.set_cksum();
            builder.append_data(&mut header, path, data).unwrap();
        }
    }
    // Writes the 1024-byte end-of-archive marker.
    builder.finish().unwrap();
    builder.into_inner().unwrap()
}

fn gzip_layer(entries: &[Entry]) -> (String, Vec<u8>) {
    (GZIP.to_owned(), gzip(&tar(entries)))
}

fn descriptor(media_type: &str, bytes: &[u8], platform: Option<&str>) -> serde_json::Value {
    let platform = platform.map(|p| {
        let parts: Vec<&str> = p.split('/').collect();
        serde_json::json!({ "os": parts[0], "architecture": parts[1], "variant": parts.get(2) })
    });
    serde_json::json!({ "mediaType": media_type, "digest": sha256(bytes), "size": bytes.len(), "platform": platform })
}

/// An image the mock serves.
struct Image {
    layers: Vec<(String, Vec<u8>)>,
    config: String,
}

impl Image {
    fn new(layers: Vec<(String, Vec<u8>)>, config: &serde_json::Value) -> Self {
        Self {
            layers,
            config: serde_json::to_string(&config).unwrap(),
        }
    }

    fn manifest(&self) -> (String, Vec<u8>) {
        let body = serde_json::to_vec(&serde_json::json!({
            "schemaVersion": 2,
            "config": descriptor("application/vnd.oci.image.config.v1+json", self.config.as_bytes(), None),
            "layers": self.layers.iter().map(|(media, bytes)| descriptor(media, bytes, None)).collect::<Vec<_>>(),
        }))
        .unwrap();
        (MANIFEST.to_owned(), body)
    }
}

fn config_for(os: &str, arch: &str) -> serde_json::Value {
    serde_json::json!({
        "architecture": arch, "os": os,
        "config": {
            "Entrypoint": ["/bin/sh", "-c"], "Cmd": ["echo hi"],
            "Env": ["PATH=/usr/bin", "HOME=/root"],
            "User": "1000:1000", "WorkingDir": "/work",
            "Volumes": {"/data": {}, "/logs": {}},
            "Labels": {"org.opencontainers.image.title": "tiny"}
        }
    })
}

fn expected_config() -> ImageConfig {
    ImageConfig {
        entrypoint: vec!["/bin/sh".into(), "-c".into()],
        cmd: vec!["echo hi".into()],
        env: vec!["PATH=/usr/bin".into(), "HOME=/root".into()],
        user: "1000:1000".into(),
        working_dir: "/work".into(),
        volumes: vec!["/data".into(), "/logs".into()],
        labels: [(
            "org.opencontainers.image.title".to_owned(),
            "tiny".to_owned(),
        )]
        .into_iter()
        .collect(),
    }
}

fn store() -> (tempfile::TempDir, ImageStore) {
    let dir = tempfile::tempdir().unwrap();
    let store = ImageStore::new(dir.path());
    (dir, store)
}

fn exists(path: &Path) -> bool {
    path.symlink_metadata().is_ok()
}

/// Sum of entry sizes below `dir`; a symlink counts by its own size.
fn tree_bytes(dir: &Path) -> u64 {
    std::fs::read_dir(dir).map_or_default(|entries| {
        entries
            .map(|e| {
                let path = e.unwrap().path();
                let meta = std::fs::symlink_metadata(&path).unwrap();
                if meta.is_dir() {
                    tree_bytes(&path)
                } else {
                    meta.len()
                }
            })
            .sum()
    })
}

fn image_dirs(store: &ImageStore) -> Vec<String> {
    let mut names: Vec<String> =
        std::fs::read_dir(store.root().join("images")).map_or_default(|entries| {
            entries
                .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
                .collect()
        });
    names.sort();
    names
}

/// Requirement: a pull streams the layers in order, applies whiteouts, and
/// records the config, size and normalised reference of the image.
#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn pull_extracts_layers_applies_whiteouts_and_records_the_config() {
    let registry = MockRegistry::start(Route::default()).await;
    let layer1 = gzip_layer(&[
        Entry::Dir("etc"),
        Entry::File("etc/old", b"keep"),
        Entry::File("etc/gone", b"delete me"),
        Entry::Dir("usr"),
        Entry::Dir("usr/bin"),
        Entry::FileMode("usr/bin/suid", 0o4755),
        Entry::File("usr/bin/tool", b"#!/bin/sh\n"),
        Entry::Symlink("usr/bin/alt", "tool"),
        Entry::Hardlink("usr/bin/tool2", "usr/bin/tool"),
        Entry::Dir("var"),
        Entry::Dir("var/cache"),
        Entry::File("var/cache/a", b"a"),
        Entry::File("var/cache/b", b"b"),
        Entry::File("var/keep", b"keep"),
    ]);
    let layer2 = gzip_layer(&[
        Entry::File("etc/.wh.gone", b""),
        Entry::File("var/cache/.wh..wh..opq", b""),
        Entry::File("var/cache/new", b"new"),
        Entry::File("etc/added", b"added"),
    ]);
    let image = Image::new(
        vec![layer1.clone(), layer2.clone()],
        &config_for("linux", "arm64"),
    );
    registry.add(&image, &["latest"]);
    let (_dir, store) = store();
    let reference = format!("{}/library/tiny:latest", registry.host());

    let record = store
        .pull(
            &reference,
            None,
            Some(&Platform::parse("linux/arm64").unwrap()),
        )
        .await
        .unwrap();

    let (.., manifest) = image.manifest();
    assert_eq!(record.id, sha256(image.config.as_bytes()));
    assert_eq!(record.digest, sha256(&manifest));
    assert_eq!(
        record.size,
        layer1.1.len() as u64 + layer2.1.len() as u64 + image.config.len() as u64
    );
    assert_eq!(record.repo_tags, [reference.as_str()]);
    assert_eq!(
        record.repo_digests,
        [format!(
            "{}/library/tiny@{}",
            registry.host(),
            record.digest
        )]
    );
    assert_eq!(record.platform, Platform::parse("linux/arm64").unwrap());
    assert_eq!(record.config, expected_config());

    let rootfs = &record.rootfs;
    assert!(rootfs.is_absolute());
    assert!(exists(&rootfs.join("etc/old")));
    assert!(
        !exists(&rootfs.join("etc/gone")),
        "the whiteout deletes etc/gone"
    );
    assert!(
        !exists(&rootfs.join("etc/.wh.gone")),
        "whiteout markers are not materialised"
    );
    assert!(exists(&rootfs.join("etc/added")));
    assert!(exists(&rootfs.join("var/keep")));
    assert!(
        !exists(&rootfs.join("var/cache/a")) && !exists(&rootfs.join("var/cache/b")),
        "the opaque whiteout empties var/cache"
    );
    assert!(exists(&rootfs.join("var/cache/new")));
    assert_eq!(
        std::fs::read(rootfs.join("usr/bin/tool")).unwrap(),
        b"#!/bin/sh\n"
    );
    assert_eq!(
        std::fs::read_link(rootfs.join("usr/bin/alt")).unwrap(),
        Path::new("tool")
    );
    assert_eq!(
        std::fs::read(rootfs.join("usr/bin/tool2")).unwrap(),
        b"#!/bin/sh\n"
    );
    let mode = std::fs::metadata(rootfs.join("usr/bin/suid"))
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o7777, 0o4755, "setuid bits survive extraction");

    let accept = registry
        .find("/v2/library/tiny/manifests/latest")
        .unwrap()
        .headers["accept"]
        .clone();
    for media in [
        INDEX,
        MANIFEST,
        "application/vnd.docker.distribution.manifest.list.v2+json",
        "application/vnd.docker.distribution.manifest.v2+json",
    ] {
        assert!(
            accept.contains(media),
            "Accept must offer {media}: {accept}"
        );
    }
    let blobs = manifest.len() as u64 + image.config.len() as u64;
    assert_eq!(
        store.usage().unwrap(),
        tree_bytes(rootfs)
            + blobs
            + std::fs::metadata(record.rootfs.parent().unwrap().join("image.json"))
                .unwrap()
                .len(),
        "usage counts the rootfs, the record and the stored blobs"
    );
    assert_eq!(
        record.size as u64,
        layer1.1.len() as u64 + layer2.1.len() as u64 + image.config.len() as u64,
        "size is compressed layer bytes plus config bytes"
    );
}

/// Requirement: an index resolves to the one manifest for the requested
/// platform; a variant-less request takes any variant, a requested variant
/// matches exactly or falls back to the variant-less descriptor, and no
/// match is an error naming the platforms the index lists.
#[tokio::test]
async fn index_platform_selection_follows_the_variant_rules() {
    let registry = MockRegistry::start(Route::default()).await;
    let amd64 = Image::new(vec![], &config_for("linux", "amd64"));
    let arm_v7 = Image::new(vec![], &config_for("linux", "arm"));
    let arm_bare = Image::new(vec![], &config_for("linux", "arm"));
    registry.add(&amd64, &[]);
    registry.add(&arm_v7, &[]);
    registry.add(&arm_bare, &[]);
    let digests: Vec<String> = [&amd64, &arm_v7, &arm_bare]
        .iter()
        .map(|i| sha256(&i.manifest().1))
        .collect();
    registry.set_index(
        "multi",
        &[
            descriptor(MANIFEST, &amd64.manifest().1, Some("linux/amd64")),
            descriptor(MANIFEST, &arm_v7.manifest().1, Some("linux/arm/v7")),
            descriptor(MANIFEST, &arm_bare.manifest().1, Some("linux/arm")),
        ],
    );
    let (_dir, store) = store();
    let reference = format!("{}/library/tiny:multi", registry.host());

    assert_eq!(
        pull_platform(&store, &reference, "linux/arm/v7")
            .await
            .unwrap()
            .digest,
        digests[1],
        "an exact variant match wins"
    );
    assert_eq!(
        pull_platform(&store, &reference, "linux/arm")
            .await
            .unwrap()
            .digest,
        digests[1],
        "a variant-less request prefers the explicit descriptor"
    );
    assert_eq!(
        pull_platform(&store, &reference, "linux/arm/v6")
            .await
            .unwrap()
            .digest,
        digests[2],
        "an unknown variant falls back to the variant-less descriptor"
    );
    assert_eq!(
        pull_platform(&store, &reference, "linux/amd64")
            .await
            .unwrap()
            .digest,
        digests[0]
    );

    let error = pull_platform(&store, &reference, "linux/s390x")
        .await
        .unwrap_err();
    match error {
        StoreError::PlatformNotFound {
            requested,
            available,
        } => {
            assert_eq!(requested, Platform::parse("linux/s390x").unwrap());
            let listed: Vec<String> = available.iter().map(ToString::to_string).collect();
            assert_eq!(listed, ["linux/amd64", "linux/arm/v7", "linux/arm"]);
        }
        other => panic!("expected PlatformNotFound, got {other:?}"),
    }
    assert_eq!(
        store.list().unwrap().len(),
        2,
        "the amd64 and the arm/v7 images are stored; the failed pull is not"
    );
}

/// Requirement: a layer that does not hash to its descriptor digest aborts
/// the pull, and nothing is published.
#[tokio::test]
async fn layer_digest_mismatch_publishes_nothing() {
    let registry = MockRegistry::start(Route::default()).await;
    let (media, layer) = gzip_layer(&[Entry::File("ok", b"fine")]);
    let image = Image::new(vec![(media, layer)], &config_for("linux", "arm64"));
    registry.add(&image, &["latest"]);
    let declared = sha256(&image.layers[0].1);
    registry
        .state
        .lock()
        .unwrap()
        .blobs
        .insert(declared, gzip(&tar(&[Entry::File("tampered", b"evil")])));
    let (_dir, store) = store();

    let error = store
        .pull(
            &format!("{}/library/tiny:latest", registry.host()),
            None,
            None,
        )
        .await
        .unwrap_err();
    assert!(
        matches!(error, StoreError::DigestMismatch { .. }),
        "got {error:?}"
    );
    assert_eq!(store.list().unwrap(), [] as [kri_store::ImageRecord; 0]);
    assert!(
        image_dirs(&store).is_empty(),
        "no staging or image directory survives"
    );
}

/// Requirement: a manifest fetched by digest must hash to that digest.
#[tokio::test]
async fn manifest_digest_mismatch_is_an_error() {
    let registry = MockRegistry::start(Route::default()).await;
    let image = Image::new(vec![], &config_for("linux", "arm64"));
    registry.add(&image, &["latest"]);
    // The registry answers the wrong manifest for this digest.
    let (_, manifest) = image.manifest();
    registry.state.lock().unwrap().manifests.insert(
        format!("sha256:{}", "0".repeat(64)),
        (MANIFEST.to_owned(), manifest),
    );
    let (_dir, store) = store();

    let reference = format!("{}/library/tiny@sha256:{}", registry.host(), "0".repeat(64));
    let error = store.pull(&reference, None, None).await.unwrap_err();
    assert!(
        matches!(error, StoreError::DigestMismatch { .. }),
        "got {error:?}"
    );
    assert_eq!(image_dirs(&store), Vec::<String>::new());
}

/// Requirement: a layer entry with `..` or an absolute path is rejected and
/// nothing is written outside the staging directory.
#[tokio::test]
async fn path_traversal_layer_is_rejected() {
    let registry = MockRegistry::start(Route::default()).await;
    let image = Image::new(
        vec![gzip_layer(&[Entry::File("../escape", b"owned")])],
        &config_for("linux", "arm64"),
    );
    registry.add(&image, &["latest"]);
    let dir = tempfile::tempdir().unwrap();
    let store = ImageStore::new(dir.path());

    let error = store
        .pull(
            &format!("{}/library/tiny:latest", registry.host()),
            None,
            None,
        )
        .await
        .unwrap_err();
    assert!(matches!(error, StoreError::Unsupported(_)), "got {error:?}");
    assert!(!exists(&dir.path().join("escape")));
    assert_eq!(store.list().unwrap(), [] as [kri_store::ImageRecord; 0]);

    let image = Image::new(
        vec![gzip_layer(&[Entry::File(
            "/tmp/kri-store-absolute-escape",
            b"owned",
        )])],
        &config_for("linux", "arm64"),
    );
    registry.add(&image, &["latest"]);
    let error = store
        .pull(
            &format!("{}/library/tiny:latest", registry.host()),
            None,
            None,
        )
        .await
        .unwrap_err();
    assert!(matches!(error, StoreError::Unsupported(_)), "got {error:?}");
    assert!(!exists(Path::new("/tmp/kri-store-absolute-escape")));
}

/// Requirement: an entry written through a symlink planted by an earlier
/// entry cannot escape the staging directory.
#[tokio::test]
async fn symlink_planted_by_a_layer_cannot_redirect_later_entries() {
    let registry = MockRegistry::start(Route::default()).await;
    let image = Image::new(
        vec![gzip_layer(&[
            Entry::Dir("out"),
            Entry::Symlink("dir", "../out"),
            Entry::File("dir/escaped", b"owned"),
        ])],
        &config_for("linux", "arm64"),
    );
    registry.add(&image, &["latest"]);
    let (_dir, store) = store();

    let error = store
        .pull(
            &format!("{}/library/tiny:latest", registry.host()),
            None,
            None,
        )
        .await
        .unwrap_err();
    assert!(matches!(error, StoreError::Unsupported(_)), "got {error:?}");
    assert_eq!(store.list().unwrap(), [] as [kri_store::ImageRecord; 0]);
}

/// Requirement: a zstd layer is refused with a clear error and nothing is
/// published.
#[tokio::test]
async fn zstd_layer_is_refused() {
    let registry = MockRegistry::start(Route::default()).await;
    let image = Image::new(
        vec![(ZSTD.to_owned(), b"\x28\xb5\x2f\xfd".to_vec())],
        &config_for("linux", "arm64"),
    );
    registry.add(&image, &["latest"]);
    let (_dir, store) = store();

    let error = store
        .pull(
            &format!("{}/library/tiny:latest", registry.host()),
            None,
            None,
        )
        .await
        .unwrap_err();
    match error {
        StoreError::Unsupported(message) => assert!(message.contains("zstd"), "{message}"),
        other => panic!("expected Unsupported, got {other:?}"),
    }
    assert_eq!(store.list().unwrap(), [] as [kri_store::ImageRecord; 0]);
}

/// Requirement: untagging keeps the image while other references remain; the
/// last reference or an image id deletes it; an image with a live container
/// is refused untouched; an unknown argument reports `None`.
#[tokio::test]
async fn remove_untags_then_deletes_and_refuses_images_in_use() {
    let registry = MockRegistry::start(Route::default()).await;
    let (media, layer) = gzip_layer(&[Entry::File("f", b"x")]);
    let image = Image::new(vec![(media, layer)], &config_for("linux", "arm64"));
    registry.add(&image, &["latest", "v1"]);
    let (_dir, store) = store();
    let repo = format!("{}/library/tiny", registry.host());
    let latest = store
        .pull(&format!("{repo}:latest"), None, None)
        .await
        .unwrap();
    let v1 = store.pull(&format!("{repo}:v1"), None, None).await.unwrap();
    assert_eq!(latest.id, v1.id);
    assert_eq!(
        v1.repo_tags,
        [format!("{repo}:latest"), format!("{repo}:v1")]
    );
    assert_eq!(
        image_dirs(&store).len(),
        1,
        "two tags of one image share one snapshot"
    );

    let digest_ref = format!("{repo}@{}", latest.digest);
    for query in [
        format!("{repo}:latest"),
        digest_ref.clone(),
        latest.id.clone(),
        latest.id[7..27].to_owned(),
        format!("sha256:{}", &latest.id[7..19]),
    ] {
        assert_eq!(
            store.status(&query).unwrap(),
            Some(v1.clone()),
            "status must resolve {query}"
        );
    }
    assert_eq!(store.status("docker.io/library/nope:latest").unwrap(), None);
    assert_eq!(store.load(&latest.id).unwrap(), Some(v1.clone()));
    assert_eq!(store.load("nonsense").unwrap(), None);
    assert_eq!(store.list().unwrap(), vec![v1.clone()]);

    assert_eq!(
        store.remove(&format!("{repo}:latest"), &[]).unwrap(),
        None,
        "untagging is not a delete"
    );
    let left = store.list().unwrap();
    assert_eq!(left[0].repo_tags, [format!("{repo}:v1")]);
    assert_eq!(
        left[0].repo_digests,
        [digest_ref.as_str()],
        "digest references are untouched by an untag"
    );
    assert!(left[0].rootfs.is_dir());
    assert_eq!(store.status(&format!("{repo}:latest")).unwrap(), None);

    let error = store
        .remove(&format!("{repo}:v1"), std::slice::from_ref(&latest.id))
        .unwrap_err();
    assert!(matches!(error, StoreError::InUse { .. }), "got {error:?}");
    assert!(left[0].rootfs.is_dir(), "an image in use is untouched");
    assert!(left[0].repo_tags.contains(&format!("{repo}:v1")));

    assert_eq!(
        store.remove(&digest_ref, &[]).unwrap(),
        None,
        "a digest reference untags like a tag"
    );
    assert_eq!(
        store.list().unwrap()[0].repo_digests,
        Vec::<String>::new(),
        "the digest reference is dropped, the tag remains"
    );
    assert_eq!(store.list().unwrap()[0].repo_tags, [format!("{repo}:v1")]);
    assert_eq!(
        store.remove(&latest.id, &[]).unwrap(),
        Some(latest.id.clone())
    );
    assert!(!left[0].rootfs.exists());
    assert_eq!(store.list().unwrap(), [] as [kri_store::ImageRecord; 0]);
    assert_eq!(
        store.usage().unwrap(),
        0,
        "deleting the image removes its rootfs, record and blobs"
    );
    assert_eq!(
        store.remove(&latest.id, &[]).unwrap(),
        None,
        "an unknown id is None"
    );
    assert_eq!(store.remove("does-not-parse!", &[]).unwrap(), None);
}

/// Requirement: a config blob that does not hash to its descriptor digest
/// aborts the pull with nothing published.
#[tokio::test]
async fn config_digest_mismatch_publishes_nothing() {
    let registry = MockRegistry::start(Route::default()).await;
    let image = Image::new(vec![], &config_for("linux", "arm64"));
    registry.add(&image, &["latest"]);
    let declared = sha256(image.config.as_bytes());
    let mut other = config_for("linux", "arm64");
    other["config"]["Cmd"] = serde_json::json!(["tampered"]);
    registry
        .state
        .lock()
        .unwrap()
        .blobs
        .insert(declared, serde_json::to_vec(&other).unwrap());
    let (_dir, store) = store();

    let error = store
        .pull(
            &format!("{}/library/tiny:latest", registry.host()),
            None,
            None,
        )
        .await
        .unwrap_err();
    assert!(
        matches!(error, StoreError::DigestMismatch { .. }),
        "got {error:?}"
    );
    assert_eq!(image_dirs(&store), Vec::<String>::new());
}

/// Requirement: a tag that moves to a new config gets a new snapshot and
/// leaves the old image and its rootfs untouched.
#[tokio::test]
async fn a_moved_tag_yields_a_new_snapshot_and_leaves_the_old_one() {
    let registry = MockRegistry::start(Route::default()).await;
    let first = Image::new(
        vec![gzip_layer(&[Entry::File("v1", b"1")])],
        &config_for("linux", "arm64"),
    );
    registry.add(&first, &["latest", "stable"]);
    let (_dir, store) = store();
    let reference = format!("{}/library/tiny:latest", registry.host());
    let old = store.pull(&reference, None, None).await.unwrap();
    let stable = store
        .pull(
            &format!("{}/library/tiny:stable", registry.host()),
            None,
            None,
        )
        .await
        .unwrap();
    assert_eq!(old.id, stable.id);

    let mut v2_config = config_for("linux", "arm64");
    v2_config["config"]["Cmd"] = serde_json::json!(["echo", "v2"]);
    let second = Image::new(
        vec![gzip_layer(&[
            Entry::File("v2", b"2"),
            Entry::File("v1/.wh..wh..opq", b""),
        ])],
        &v2_config,
    );
    registry.add(&second, &["latest"]);
    let new = store.pull(&reference, None, None).await.unwrap();

    assert_ne!(new.id, old.id);
    assert_eq!(new.repo_tags, [reference.as_str()]);
    assert!(!exists(&new.rootfs.join("v1")) && exists(&new.rootfs.join("v2")));
    let old = store.load(&old.id).unwrap().unwrap();
    assert_eq!(
        old.repo_tags,
        [format!("{}/library/tiny:stable", registry.host())],
        "the old image drops the moved tag"
    );
    assert_eq!(
        std::fs::read(old.rootfs.join("v1")).unwrap(),
        b"1",
        "the old snapshot is unchanged"
    );
    assert_eq!(
        store.status(&reference).unwrap().map(|r| r.id),
        Some(new.id.clone())
    );
    assert_eq!(image_dirs(&store).len(), 2);
}

/// Requirement: concurrent pulls of one reference all succeed, publish one
/// snapshot, and download each layer once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_pulls_of_one_reference_publish_once() {
    let registry = MockRegistry::start(Route::default()).await;
    let (media, layer) = gzip_layer(&[Entry::File("hello", b"hi")]);
    let image = Image::new(vec![(media, layer)], &config_for("linux", "arm64"));
    registry.add(&image, &["latest"]);
    let (_dir, store) = store();
    let reference = format!("{}/library/tiny:latest", registry.host());
    let blob_path = format!("/v2/library/tiny/blobs/{}", sha256(&image.layers[0].1));

    let mut pulls = Vec::new();
    for _ in 0..8 {
        let store = store.clone();
        let reference = reference.clone();
        pulls.push(tokio::spawn(async move {
            store.pull(&reference, None, None).await
        }));
    }
    let mut ids = Vec::new();
    for pull in pulls {
        ids.push(pull.await.unwrap().unwrap().id);
    }
    assert!(ids.iter().all(|id| *id == ids[0]));
    assert_eq!(
        image_dirs(&store),
        [ids[0][7..].to_owned()],
        "exactly one image directory"
    );
    assert_eq!(registry.hits(&blob_path), 1, "the layer is downloaded once");
    assert_eq!(store.list().unwrap().len(), 1);
}

/// Requirement: 503 answers are retried with backoff and a response that
/// succeeds on a later attempt completes the pull.
#[tokio::test]
async fn transient_503_is_retried_until_success() {
    let registry = MockRegistry::start(Route::default()).await;
    let image = Image::new(vec![], &config_for("linux", "arm64"));
    registry.add(&image, &["latest"]);
    let manifest_path = "/v2/library/tiny/manifests/latest".to_owned();
    registry.fail_next(&manifest_path, 2);
    let (_dir, store) = store();

    let record = store
        .pull(
            &format!("{}/library/tiny:latest", registry.host()),
            None,
            None,
        )
        .await
        .unwrap();
    assert_eq!(record.id, sha256(image.config.as_bytes()));
    assert_eq!(
        registry.hits(&manifest_path),
        3,
        "two 503s, then the manifest"
    );
}

/// Requirement: a transient status that never recovers is an error marked
/// transient after five retries, and a 404 is neither retried nor transient.
#[tokio::test]
async fn exhausted_retries_are_transient_and_404_is_not() {
    let registry = MockRegistry::start(Route::default()).await;
    let image = Image::new(vec![], &config_for("linux", "arm64"));
    registry.add(&image, &["latest"]);
    let (_dir, store) = store();

    let manifest_path = "/v2/library/tiny/manifests/latest".to_owned();
    registry.fail_next(&manifest_path, usize::MAX);
    let started = std::time::Instant::now();
    let error = store
        .pull(
            &format!("{}/library/tiny:latest", registry.host()),
            None,
            None,
        )
        .await
        .unwrap_err();
    assert!(
        matches!(error, StoreError::Http { status: 503, .. }),
        "got {error:?}"
    );
    assert!(error.transient(), "{error}");
    assert_eq!(
        registry.hits(&manifest_path),
        6,
        "one attempt plus five retries"
    );
    assert!(
        started.elapsed() >= std::time::Duration::from_millis(250 + 500 + 1000 + 2000 + 4000),
        "backoff is 250 ms doubling to a 5 s cap"
    );

    let error = store
        .pull(
            &format!("{}/library/tiny:missing", registry.host()),
            None,
            None,
        )
        .await
        .unwrap_err();
    assert!(error.is_not_found(), "got {error:?}");
    assert!(!error.transient());
    assert_eq!(
        registry.hits("/v2/library/tiny/manifests/missing"),
        1,
        "a 404 is not retried"
    );
    assert_eq!(image_dirs(&store), Vec::<String>::new());
}

/// Requirement: a 401 Bearer challenge is answered by a token request to
/// its realm with its service and scope, authenticated with the configured
/// username and password; the returned token is sent as Bearer.
#[tokio::test]
async fn bearer_challenge_exchanges_credentials_for_a_token() {
    let basic = format!("Basic {}", base64("user:pass"));
    let route = Route {
        auth: Some((
            "Bearer realm=\"http://127.0.0.1:{port}/token\",service=\"registry.example\",scope=\"repository:library/tiny:pull\"".into(),
            "Bearer a-token".into(),
        )),
        token: Some((basic.clone(), "a-token".into())),
        ..Route::default()
    };
    let registry = MockRegistry::start(route).await;
    let image = Image::new(vec![], &config_for("linux", "arm64"));
    registry.add(&image, &["latest"]);
    let (_dir, store) = store();

    let record = store
        .pull(
            &format!("{}/library/tiny:latest", registry.host()),
            Some(&Auth {
                username: "user".into(),
                password: "pass".into(),
                ..Auth::default()
            }),
            None,
        )
        .await
        .unwrap();
    assert_eq!(record.id, sha256(image.config.as_bytes()));

    let token_request = registry.find(TOKEN_PATH).unwrap();
    assert_eq!(
        token_request.authorization(),
        Some(&basic),
        "credentials go to the token endpoint only"
    );
    assert_eq!(
        token_request.query, "service=registry.example&scope=repository%3Alibrary%2Ftiny%3Apull",
        "the challenge's scope is used verbatim"
    );
    assert_eq!(
        registry.hits(TOKEN_PATH),
        1,
        "one token serves the manifest and every blob"
    );
    let manifest = registry.find("/v2/library/tiny/manifests/latest").unwrap();
    assert!(manifest.headers["accept"].contains("application/vnd.oci.image.index.v1+json"));
    let registry_requests: Vec<Request> = registry
        .requests
        .lock()
        .unwrap()
        .iter()
        .filter(|r| r.path.starts_with("/v2/"))
        .cloned()
        .collect();
    let authorized: Vec<&String> = registry_requests
        .iter()
        .filter_map(Request::authorization)
        .collect();
    assert_eq!(
        authorized.len(),
        2,
        "the manifest and the config blob each carry the token"
    );
    assert!(
        authorized.iter().all(|value| *value == "Bearer a-token"),
        "no registry request ever carries the username and password"
    );
}

/// Requirement: `registry_token` is sent as a ready Bearer and
/// `identity_token` as Basic `<token>:` with no token exchange.
#[tokio::test]
async fn ready_tokens_are_sent_without_a_token_exchange() {
    let registry = MockRegistry::start(Route {
        auth: Some((
            "Bearer realm=\"http://127.0.0.1:{port}/token\"".into(),
            "Bearer ready".into(),
        )),
        ..Route::default()
    })
    .await;
    let image = Image::new(vec![], &config_for("linux", "arm64"));
    registry.add(&image, &["latest"]);
    let (_dir, store) = store();
    let reference = format!("{}/library/tiny:latest", registry.host());

    let auth = Auth {
        registry_token: "ready".into(),
        ..Auth::default()
    };
    store.pull(&reference, Some(&auth), None).await.unwrap();
    assert_eq!(
        registry
            .find("/v2/library/tiny/manifests/latest")
            .unwrap()
            .authorization(),
        Some(&"Bearer ready".to_owned())
    );

    let registry = MockRegistry::start(Route {
        auth: Some((
            "Basic realm=\"x\"".into(),
            format!("Basic {}", base64("idtok:")),
        )),
        ..Route::default()
    })
    .await;
    registry.add(&image, &["latest"]);
    let reference = format!("{}/library/tiny:latest", registry.host());
    let auth = Auth {
        identity_token: "idtok".into(),
        ..Auth::default()
    };
    store.pull(&reference, Some(&auth), None).await.unwrap();
    assert_eq!(registry.hits(TOKEN_PATH), 0);
    assert_eq!(
        registry
            .find("/v2/library/tiny/manifests/latest")
            .unwrap()
            .authorization(),
        Some(&format!("Basic {}", base64("idtok:")))
    );
}

/// Requirement: an unusable challenge or a rejected credential is an
/// `Unauthorized` error that is not retried.
#[tokio::test]
async fn rejected_credentials_are_unauthorized() {
    let route = Route {
        auth: Some(("Basic realm=\"registry\"".into(), "Bearer never".into())),
        ..Route::default()
    };
    let registry = MockRegistry::start(route).await;
    let image = Image::new(vec![], &config_for("linux", "arm64"));
    registry.add(&image, &["latest"]);
    let (_dir, store) = store();

    let error = store
        .pull(
            &format!("{}/library/tiny:latest", registry.host()),
            None,
            None,
        )
        .await
        .unwrap_err();
    assert!(
        matches!(error, StoreError::Unauthorized(_)),
        "got {error:?}"
    );
    assert!(!error.transient());
    assert_eq!(registry.hits("/v2/library/tiny/manifests/latest"), 1);
}

/// Requirement: staging directories left by a crashed pull are removed when
/// the store opens, and an unknown directory is never listed as an image.
#[tokio::test]
async fn stale_staging_directories_are_removed_on_open() {
    let dir = tempfile::tempdir().unwrap();
    let store = ImageStore::new(dir.path());
    let stale = store.root().join("images").join(".tmp-4242-7");
    std::fs::create_dir_all(stale.join("rootfs")).unwrap();
    std::fs::write(stale.join("image.json"), b"{}").unwrap();

    let store = ImageStore::new(dir.path());
    assert!(!stale.exists());
    assert_eq!(store.list().unwrap(), [] as [kri_store::ImageRecord; 0]);
    assert_eq!(store.usage().unwrap(), 0, "usage of an empty store is zero");
}

/// Requirement: the store root is absolute, and only loopback registries
/// are spoken to over plain HTTP.
#[tokio::test]
async fn root_is_absolute_and_only_loopback_uses_http() {
    let client = reqwest_client();
    for (reference, base) in [
        ("ghcr.io/owner/img:tag", "https://ghcr.io/"),
        (
            "docker.io/library/alpine:latest",
            "https://registry-1.docker.io/",
        ),
        ("registry.k8s.io/pause:3.10", "https://registry.k8s.io/"),
        ("localhost:5000/x", "http://localhost:5000/"),
        ("127.0.0.1:5000/x", "http://127.0.0.1:5000/"),
    ] {
        let parsed = kri_store::reference::Reference::parse(reference).unwrap();
        let registry = kri_store::registry::Registry::new(client.clone(), &parsed, None).unwrap();
        assert_eq!(registry.base_url().as_str(), base, "{reference}");
    }
    let (_dir, store) = store();
    assert!(store.root().is_absolute());
    assert_eq!(
        ImageStore::new("relative-root").root(),
        &std::path::absolute("relative-root").unwrap()
    );
    let _ = std::fs::remove_dir_all(std::path::absolute("relative-root").unwrap());
}

fn reqwest_client() -> reqwest::Client {
    kri_store::registry::http_client().unwrap()
}

/// Pulls `reference` for one platform string.
async fn pull_platform(
    store: &ImageStore,
    reference: &str,
    platform: &str,
) -> Result<kri_store::ImageRecord, StoreError> {
    store
        .pull(reference, None, Some(&Platform::parse(platform).unwrap()))
        .await
}
