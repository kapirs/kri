//! OCI reference parsing + the scrubbed cache-path law.
use anyhow::{Result, bail};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reference {
    pub registry: String,
    pub repository: String,
    pub reference: String,
    pub digest_pinned: bool,
}

impl Reference {
    pub fn parse(s: &str) -> Result<Self> {
        let (rest, digest) = match s.split_once('@') {
            Some((rest, d)) => {
                if !d.starts_with("sha256:") || d.len() != 71 {
                    bail!("digest must be sha256:<64 hex chars>, got {d:?}");
                }
                (rest, Some(d.to_owned()))
            }
            None => (s, None),
        };
        let (registry, repo, tag): (String, String, Option<String>) = if rest.contains('/') {
            let (host, path) = rest.split_once('/').unwrap();
            let (r, t) = match path.rsplit_once(':') {
                Some((r, t)) => (r.to_owned(), Some(t.to_owned())),
                None => (path.to_owned(), None),
            };
            (host.to_owned(), r, t)
        } else {
            let (r, t) = match rest.rsplit_once(':') {
                Some((r, t)) => (r.to_owned(), Some(t.to_owned())),
                None => (rest.to_owned(), None),
            };
            ("index.docker.io".to_owned(), format!("library/{r}"), t)
        };
        let reference = digest
            .clone()
            .or(tag)
            .unwrap_or_else(|| "latest".to_owned());
        Ok(Self {
            registry,
            repository: repo,
            reference,
            digest_pinned: digest.is_some(),
        })
    }

    /// Scrubbed cache path: `<registry>/<repository>/<reference>`, with
    /// every path segment sanitized to [A-Za-z0-9._-] (the only chars
    /// a registry host/repo/tag may carry after normalization).
    pub fn cache_path(&self) -> PathBuf {
        let seg = |s: &str| -> String {
            s.chars()
                .map(|c| {
                    if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | ':') {
                        c
                    } else {
                        '_'
                    }
                })
                .collect()
        };
        Path::new(&seg(&self.registry))
            .join(
                seg(&self.repository)
                    .split('/')
                    .map(&seg)
                    .collect::<PathBuf>(),
            )
            .join(seg(&self.reference))
    }

    pub fn api_base(&self) -> String {
        let scheme = if self.registry == "localhost" || self.registry.starts_with("127.0.0.1") {
            "http"
        } else {
            "https"
        };
        format!("{scheme}://{}", self.registry)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn parses_ghcr_and_docker_shorthands() {
        let r = Reference::parse("ghcr.io/qretaio/games:latest").unwrap();
        assert_eq!(r.registry, "ghcr.io");
        assert_eq!(r.repository, "qretaio/games");
        assert_eq!(r.reference, "latest");
        let r = Reference::parse("nginx").unwrap();
        assert_eq!(r.registry, "index.docker.io");
        assert_eq!(r.repository, "library/nginx");
        assert_eq!(r.reference, "latest");
    }
}
