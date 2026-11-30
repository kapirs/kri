//! OCI Distribution API v2 client: manifest and blob fetches, bearer-token
//! auth from a `WWW-Authenticate` challenge, and transient-failure retry.

use std::sync::Mutex;
use std::time::Duration;

use reqwest::{Client, RequestBuilder, Response, StatusCode, Url, header};
use serde::Deserialize;
use sha2::{Digest, Sha256};

use crate::{Auth, StoreError, reference::Reference};

/// Sent for every manifest request so registries answer with an index or an
/// OCI or Docker manifest.
const MANIFEST_ACCEPT: &str = "application/vnd.oci.image.index.v1+json, application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.list.v2+json, application/vnd.docker.distribution.manifest.v2+json";
/// Retries after the first attempt; node resolvers fail with "Try again"
/// often enough that a single attempt is not enough.
const MAX_RETRIES: u32 = 5;
const FIRST_BACKOFF: Duration = Duration::from_millis(250);
const MAX_BACKOFF: Duration = Duration::from_secs(5);
/// Upper bound on the bytes held in memory for a manifest, an index, the
/// image config or a token response.
const MAX_METADATA_BYTES: usize = 4 * 1024 * 1024;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const READ_TIMEOUT: Duration = Duration::from_secs(60);

/// A client for one registry and repository, holding the credentials and the
/// bearer token learned during a pull.
pub struct Registry {
    client: Client,
    base: Url,
    repository: String,
    auth: Auth,
    token: Mutex<Option<String>>,
}

impl std::fmt::Debug for Registry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Registry")
            .field("base", &self.base)
            .field("repository", &self.repository)
            .finish_non_exhaustive()
    }
}

/// A parsed `WWW-Authenticate: Bearer ...` challenge.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BearerChallenge {
    pub realm: String,
    pub service: Option<String>,
    pub scope: Option<String>,
}

/// Parses a Bearer challenge. The scope is taken verbatim: registries scope
/// repository names as they see them.
///
/// # Errors
///
/// [`StoreError::Unauthorized`] when the header is absent, is not Bearer, or
/// has no realm.
pub fn parse_bearer_challenge(
    value: Option<&header::HeaderValue>,
) -> Result<BearerChallenge, StoreError> {
    let raw = value.map_or("", |v| v.to_str().unwrap_or_default());
    let rest = raw
        .strip_prefix("Bearer ")
        .or_else(|| raw.strip_prefix("bearer "))
        .ok_or_else(|| {
            StoreError::Unauthorized(format!("unsupported WWW-Authenticate challenge {raw:?}"))
        })?;
    let mut challenge = BearerChallenge {
        realm: String::new(),
        service: None,
        scope: None,
    };
    for part in rest.split(',') {
        let Some((key, value)) = part.trim().split_once('=') else {
            continue;
        };
        let value = value.trim().trim_matches('"');
        match key.trim() {
            "realm" => value.clone_into(&mut challenge.realm),
            "service" => challenge.service = Some(value.to_owned()),
            "scope" => challenge.scope = Some(value.to_owned()),
            _ => {}
        }
    }
    if challenge.realm.is_empty() {
        return Err(StoreError::Unauthorized(
            "Bearer challenge without realm".into(),
        ));
    }
    Ok(challenge)
}

/// A successful token-endpoint response; registries use either field name.
#[derive(Deserialize)]
struct TokenResponse {
    token: Option<String>,
    access_token: Option<String>,
}

impl Registry {
    /// Builds a client that speaks plain HTTP only to loopback hosts; every
    /// other registry is HTTPS.
    ///
    /// # Errors
    ///
    /// [`StoreError::InvalidReference`] when the registry host cannot form a URL.
    pub fn new(
        client: Client,
        reference: &Reference,
        auth: Option<&Auth>,
    ) -> Result<Self, StoreError> {
        let host = reference.api_host();
        // Loopback with or without a port: `localhost`, `127.0.0.1:5000`, `[::1]`.
        let host_name = host.split(':').next().unwrap_or_default();
        let loopback =
            host_name == "localhost" || host_name == "127.0.0.1" || host.starts_with("[::1]");
        let scheme = if loopback { "http" } else { "https" };
        let base = Url::parse(&format!("{scheme}://{host}"))
            .map_err(|e| StoreError::InvalidReference(format!("{}: {e}", reference.api_host())))?;
        Ok(Self {
            client,
            base,
            repository: reference.repository.clone(),
            auth: auth.cloned().unwrap_or_default(),
            token: Mutex::new(None),
        })
    }

    /// Fetches a manifest or index by tag or digest.
    ///
    /// # Errors
    ///
    /// [`StoreError::NotFound`] for 404, [`StoreError::Unauthorized`] when
    /// authentication fails, [`StoreError::Transport`] when every attempt to
    /// connect fails, [`StoreError::Http`] for other statuses and for a
    /// transient status that persisted through all retries,
    /// [`StoreError::Unsupported`] when the body exceeds the metadata limit.
    pub async fn get_manifest(&self, reference: &str) -> Result<ManifestResponse, StoreError> {
        let url = self.url(&["manifests", reference])?;
        let response = self.send_with_auth(&url, Some(MANIFEST_ACCEPT)).await?;
        let media_type = response
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
            .to_owned();
        let body = read_capped(response, MAX_METADATA_BYTES, &self.authority()).await?;
        Ok(ManifestResponse { body, media_type })
    }

    /// Fetches the image config blob and checks it against `digest`.
    ///
    /// # Errors
    ///
    /// As [`Registry::get_manifest`], plus [`StoreError::DigestMismatch`] when
    /// the bytes do not hash to `digest` and [`StoreError::Unsupported`] when
    /// the body exceeds the metadata limit.
    pub async fn get_config(&self, digest: &str) -> Result<Vec<u8>, StoreError> {
        let url = self.url(&["blobs", digest])?;
        let response = self.send_with_auth(&url, None).await?;
        let registry = self.authority();
        let body = read_capped(response, MAX_METADATA_BYTES, &registry).await?;
        let actual = sha256_digest(&body);
        if actual != digest {
            return Err(StoreError::DigestMismatch {
                expected: digest.to_owned(),
                actual,
            });
        }
        Ok(body)
    }

    /// Opens a layer blob for streaming; the body is not read until the
    /// caller consumes it.
    ///
    /// # Errors
    ///
    /// As [`Registry::get_manifest`].
    pub async fn open_layer(&self, digest: &str) -> Result<LayerStream, StoreError> {
        let url = self.url(&["blobs", digest])?;
        let response = self.send_with_auth(&url, None).await?;
        let status = response.status();
        if !status.is_success() {
            let detail = response.text().await.unwrap_or_default();
            return Err(status_error(status, detail.trim(), &self.authority()));
        }
        Ok(LayerStream(response))
    }

    /// A GET with the credential. Username and password never go to the
    /// registry itself: they are exchanged at the token endpoint named by
    /// the challenge. Before that exchange only a ready registry token or an
    /// identity token is sent; an identity token is Basic with the token as
    /// user name and an empty password, as Docker sends it.
    fn get(&self, url: &Url, token: Option<&str>) -> RequestBuilder {
        let auth = &self.auth;
        let request = self
            .client
            .get(url.clone())
            .header(header::USER_AGENT, "kri-store");
        match token {
            Some(token) => request.bearer_auth(token),
            None if !auth.registry_token.is_empty() => request.bearer_auth(&auth.registry_token),
            None if !auth.identity_token.is_empty() => {
                request.basic_auth(&auth.identity_token, Some(""))
            }
            None => request,
        }
    }

    /// The scheme and authority every request goes to. Plain `http` only
    /// for loopback hosts; every other registry is `https`.
    #[must_use]
    pub fn base_url(&self) -> &Url {
        &self.base
    }

    /// `/v2/<repository>/<segments>` on the base. The reference grammar
    /// already limits every character, so nothing is percent-encoded;
    /// registries expect the `:` of a digest verbatim.
    fn url(&self, segments: &[&str]) -> Result<Url, StoreError> {
        let path = std::iter::once("v2")
            .chain(self.repository.split('/'))
            .chain(segments.iter().copied())
            .collect::<Vec<_>>()
            .join("/");
        self.base
            .join(&path)
            .map_err(|e| StoreError::InvalidReference(format!("{}: {e}", self.base)))
    }

    async fn send_with_auth(
        &self,
        url: &Url,
        accept: Option<&str>,
    ) -> Result<Response, StoreError> {
        let build = |token: Option<&str>| match accept {
            Some(value) => self.get(url, token).header(header::ACCEPT, value),
            None => self.get(url, token),
        };
        let anonymous = build(None);
        let response = self.send(anonymous).await?;
        if response.status() != StatusCode::UNAUTHORIZED {
            return Ok(response);
        }
        let challenge = parse_bearer_challenge(response.headers().get(header::WWW_AUTHENTICATE))?;
        let token = match self.cached_token() {
            Some(token) => token,
            None => self.fetch_token(&challenge).await?,
        };
        let response = self.send(build(Some(&token))).await?;
        if response.status() == StatusCode::UNAUTHORIZED {
            return Err(StoreError::Unauthorized(format!(
                "{} rejected the bearer token",
                self.authority()
            )));
        }
        Ok(response)
    }

    fn cached_token(&self) -> Option<String> {
        self.token.lock().ok().and_then(|token| token.clone())
    }

    async fn fetch_token(&self, challenge: &BearerChallenge) -> Result<String, StoreError> {
        let mut url = Url::parse(&challenge.realm).map_err(|e| {
            StoreError::Unauthorized(format!("token realm {}: {e}", challenge.realm))
        })?;
        url.query_pairs_mut().clear();
        for (key, value) in [("service", &challenge.service), ("scope", &challenge.scope)] {
            if let Some(value) = value {
                url.query_pairs_mut().append_pair(key, value);
            }
        }
        let mut request = self.client.get(url).header(header::USER_AGENT, "kri-store");
        if !self.auth.username.is_empty() {
            request = request.basic_auth(&self.auth.username, Some(&self.auth.password));
        }
        let response = self.send(request).await?;
        let status = response.status();
        let registry = self.authority();
        let body = read_capped(response, MAX_METADATA_BYTES, &registry).await?;
        let token = serde_json::from_slice::<TokenResponse>(&body)
            .ok()
            .and_then(|t| t.token.or(t.access_token))
            .filter(|t| !t.is_empty())
            .ok_or_else(|| {
                StoreError::Unauthorized(format!(
                    "token endpoint {registry} returned no token (HTTP {})",
                    status.as_u16()
                ))
            })?;
        if let Ok(mut cached) = self.token.lock() {
            *cached = Some(token.clone());
        }
        Ok(token)
    }

    /// Retries transient failures: connection errors, timeouts, resets, and
    /// HTTP 502/503/504/429. Any other status is returned to the caller at
    /// once, including the transient status that outlived the retries.
    async fn send(&self, request: RequestBuilder) -> Result<Response, StoreError> {
        let mut backoff = FIRST_BACKOFF;
        let template = request;
        let mut last = StoreError::Transport("no attempt made".into());
        for attempt in 0..=MAX_RETRIES {
            let request = template
                .try_clone()
                .ok_or_else(|| StoreError::Transport("request body is not replayable".into()))?
                .build()
                .map_err(|e| StoreError::Transport(format!("request: {e}")))?;
            last = match self.client.execute(request).await {
                Ok(response) if !is_transient_status(response.status()) => return Ok(response),
                Ok(response) => {
                    tracing::debug!(status = %response.status(), attempt, "transient registry status");
                    StoreError::Http {
                        status: response.status().as_u16(),
                        registry: self.authority(),
                    }
                }
                Err(error) => {
                    tracing::debug!(%error, attempt, "registry request failed");
                    StoreError::Transport(format!("{}: {error}", self.authority()))
                }
            };
            if attempt < MAX_RETRIES {
                tokio::time::sleep(backoff).await;
                backoff = (backoff * 2).min(MAX_BACKOFF);
            }
        }
        Err(last)
    }

    fn authority(&self) -> String {
        self.base.authority().to_owned()
    }
}

/// The HTTP client shared by every pull.
pub fn http_client() -> Result<Client, StoreError> {
    Client::builder()
        .connect_timeout(CONNECT_TIMEOUT)
        .read_timeout(READ_TIMEOUT)
        .build()
        .map_err(|e| StoreError::Transport(format!("http client: {e}")))
}

/// An authenticated manifest response body with its media type.
/// A manifest or index body with the media type the registry declared.
pub struct ManifestResponse {
    pub body: Vec<u8>,
    pub media_type: String,
}

/// An open layer response; the body is streamed and never buffered whole.
/// An open layer response; the body is streamed, never buffered whole.
pub struct LayerStream(pub Response);

fn is_transient_status(status: StatusCode) -> bool {
    matches!(
        status,
        StatusCode::BAD_GATEWAY
            | StatusCode::SERVICE_UNAVAILABLE
            | StatusCode::GATEWAY_TIMEOUT
            | StatusCode::TOO_MANY_REQUESTS
    )
}

/// The error a non-success status maps to: 404 is not found, 401 is
/// unauthorized, anything else carries its code.
fn status_error(status: StatusCode, detail: &str, registry: &str) -> StoreError {
    match status {
        StatusCode::NOT_FOUND => StoreError::NotFound(format!("{registry}: {detail}")),
        StatusCode::UNAUTHORIZED => StoreError::Unauthorized(format!("{registry}: {detail}")),
        _ => StoreError::Http {
            status: status.as_u16(),
            registry: registry.to_owned(),
        },
    }
}

async fn read_capped(
    mut response: Response,
    cap: usize,
    registry: &str,
) -> Result<Vec<u8>, StoreError> {
    let status = response.status();
    if !status.is_success() {
        let detail = response.text().await.unwrap_or_default();
        return Err(status_error(status, detail.trim(), registry));
    }
    let mut body = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|e| StoreError::Transport(format!("{registry}: {e}")))?
    {
        if body.len() + chunk.len() > cap {
            return Err(StoreError::Unsupported(format!(
                "{registry} response exceeds {cap} bytes"
            )));
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

/// `sha256:<hex>` of the bytes.
#[must_use]
pub fn sha256_digest(bytes: &[u8]) -> String {
    format!("sha256:{:x}", Sha256::digest(bytes))
}
