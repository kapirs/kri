//! Image reference parsing and Docker-style normalisation.
//!
//! A reference is `<registry>/<repository>[:<tag>][@<digest>]` once normalised.
//! The normalised form is the only spelling the store records, so two
//! spellings of the same image (`alpine`, `docker.io/library/alpine:latest`)
//! share one record.

use crate::StoreError;

/// A parsed image reference.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reference {
    /// Registry host, `docker.io` for Docker Hub.
    pub registry: String,
    /// Repository path below the registry, `library/<name>` on Docker Hub.
    pub repository: String,
    /// Tag, absent for a digest-only reference.
    pub tag: Option<String>,
    /// `sha256:<64 hex>` when the reference is digest-pinned.
    pub digest: Option<String>,
}

impl Reference {
    /// Parses and normalises a tag or digest reference.
    ///
    /// # Errors
    ///
    /// [`StoreError::InvalidReference`] when the string is empty, has a bad
    /// digest, or falls outside the grammar: repository components are
    /// lowercase and start alphanumeric, tags are `[A-Za-z0-9._-]`, hosts
    /// are `[A-Za-z0-9.:-[]]`. A reference therefore can never alter the
    /// request path.
    pub fn parse(input: &str) -> Result<Self, StoreError> {
        let invalid = |what: &str| StoreError::InvalidReference(format!("{input:?}: {what}"));
        let input = input.trim();
        let (path, digest) = match input.split_once('@') {
            Some((path, digest)) => {
                if !valid_digest(digest) {
                    return Err(invalid("digest must be sha256:<64 hex chars>"));
                }
                (path, Some(digest.to_owned()))
            }
            None => (input, None),
        };
        let (registry, path) = match path.split_once('/') {
            Some((first, rest)) if !rest.is_empty() && is_registry(first) => (first, rest),
            _ => ("docker.io", path),
        };
        let (repository, tag) =
            split_tag(path).map_err(|()| invalid("malformed repository or tag"))?;
        // A reference with neither tag nor digest names the `latest` tag.
        let tag = tag.or_else(|| digest.is_none().then(|| "latest".to_owned()));
        // `index.docker.io` is Docker Hub's other name; one spelling keeps
        // `index.docker.io/library/alpine` equal to `alpine`.
        let registry = if registry == "index.docker.io" {
            "docker.io"
        } else {
            registry
        };
        let repository = if registry == "docker.io" && !repository.contains('/') {
            format!("library/{repository}")
        } else {
            repository
        };
        Ok(Self {
            registry: registry.to_owned(),
            repository,
            tag,
            digest,
        })
    }

    /// The canonical spelling: `<registry>/<repository>` followed by `:<tag>`,
    /// or by `@<digest>` when pinned. This is what `repo_tags` and
    /// `repo_digests` carry.
    #[must_use]
    pub fn normalised(&self) -> String {
        format!("{self}")
    }

    /// `<registry>/<repository>` without tag or digest.
    #[must_use]
    pub fn repository_name(&self) -> String {
        format!("{}/{}", self.registry, self.repository)
    }

    /// The host to send registry requests to; Docker Hub serves its API from
    /// `registry-1.docker.io`.
    #[must_use]
    pub fn api_host(&self) -> &str {
        if self.registry == "docker.io" {
            "registry-1.docker.io"
        } else {
            &self.registry
        }
    }

    /// What follows `/manifests/` in the registry request.
    #[must_use]
    pub fn manifest_reference(&self) -> &str {
        self.digest
            .as_deref()
            .unwrap_or(self.tag.as_deref().unwrap_or("latest"))
    }
}

impl Reference {
    /// The tag forms of this reference; empty for a digest-only reference.
    #[must_use]
    pub fn tag_keys(&self) -> Vec<String> {
        self.tag
            .iter()
            .map(|tag| format!("{}/{}:{tag}", self.registry, self.repository))
            .collect()
    }

    /// The digest forms of this reference.
    #[must_use]
    pub fn digest_keys(&self) -> Vec<String> {
        self.digest
            .iter()
            .map(|digest| format!("{}@{digest}", self.repository_name()))
            .collect()
    }

    /// Every recorded form: tags, then digests.
    #[must_use]
    pub fn keys(&self) -> Vec<String> {
        let mut keys = self.tag_keys();
        keys.extend(self.digest_keys());
        keys
    }
}

impl std::fmt::Display for Reference {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.registry, self.repository)?;
        if let Some(tag) = &self.tag {
            write!(f, ":{tag}")?;
        }
        if let Some(digest) = &self.digest {
            write!(f, "@{digest}")?;
        }
        Ok(())
    }
}

fn is_registry(first: &str) -> bool {
    let host_ok = first
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':' | '[' | ']'));
    host_ok
        && (first == "localhost"
            || first.starts_with("127.0.0.1")
            || first.starts_with('[')
            || first.contains('.')
            || first.contains(':'))
}

fn split_tag(path: &str) -> Result<(String, Option<String>), ()> {
    let (repo, tag) = match path.rsplit_once(':') {
        Some((repo, tag)) if !tag.contains('/') => (repo, Some(tag)),
        _ => (path, None),
    };
    let repo_ok = repo.split('/').all(|part| {
        !part.is_empty()
            && part
                .chars()
                .next()
                .is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
            && part.chars().all(|c| {
                c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '_' | '-')
            })
    });
    let tag_ok = tag.as_ref().is_none_or(|t| {
        !t.is_empty()
            && t.chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
    });
    if repo_ok && tag_ok {
        Ok((repo.to_owned(), tag.map(ToOwned::to_owned)))
    } else {
        Err(())
    }
}

fn valid_digest(digest: &str) -> bool {
    digest
        .strip_prefix("sha256:")
        .is_some_and(|hex| hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn normalised(input: &str) -> String {
        Reference::parse(input).map(|r| r.normalised()).unwrap()
    }

    /// Requirement: a bare name is Docker Hub's `library/<name>:latest`.
    #[test]
    fn bare_name_is_docker_hub_library_latest() {
        assert_eq!(normalised("alpine"), "docker.io/library/alpine:latest");
        assert_eq!(normalised("alpine:3.20"), "docker.io/library/alpine:3.20");
    }

    /// Requirement: `ns/name` is a Docker Hub namespaced repository.
    #[test]
    fn namespaced_name_is_docker_hub() {
        assert_eq!(normalised("bitnami/redis:7"), "docker.io/bitnami/redis:7");
    }

    /// Requirement: a first component with a dot, a port or `localhost` is a registry.
    #[test]
    fn dotted_or_local_first_component_is_registry() {
        assert_eq!(normalised("ghcr.io/owner/img:tag"), "ghcr.io/owner/img:tag");
        assert_eq!(
            normalised("registry.k8s.io/pause:3.10"),
            "registry.k8s.io/pause:3.10"
        );
        assert_eq!(normalised("localhost:5000/x"), "localhost:5000/x:latest");
        assert_eq!(normalised("localhost/img"), "localhost/img:latest");
        assert_eq!(
            normalised("127.0.0.1:5000/ns/img:v"),
            "127.0.0.1:5000/ns/img:v"
        );
        assert_eq!(
            normalised("index.docker.io/library/alpine"),
            "docker.io/library/alpine:latest"
        );
    }

    /// Requirement: a digest reference is kept as-is and adds no tag.
    #[test]
    fn digest_reference_is_kept() {
        let d = format!("docker.io/library/alpine@sha256:{}", "a".repeat(64));
        assert_eq!(normalised(&format!("alpine@sha256:{}", "a".repeat(64))), d);
        let r = Reference::parse(&d).unwrap();
        assert_eq!(r.tag, None);
        assert_eq!(r.repository_name(), "docker.io/library/alpine");
        assert_eq!(r.api_host(), "registry-1.docker.io");
    }

    /// Requirement: references outside the grammar are rejected, not mangled.
    #[test]
    fn invalid_references_are_rejected() {
        for bad in [
            "",
            "alpine@sha256:zz",
            "ALPINE",
            "a//b",
            "x:",
            "ghcr.io/owner/img@md5:00",
            "-x",
        ] {
            assert!(Reference::parse(bad).is_err(), "{bad}");
        }
    }
}
