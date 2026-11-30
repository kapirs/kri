//! A small Rust CRI client over a unix socket.
//!
//! The client speaks the standard CRI v1 gRPC protocol, so it can talk to
//! any CRI runtime (kri, CRI-O, containerd) whose socket is reachable.
//! Gated behind the client feature so servers need no client transport.

use std::path::{Path, PathBuf};

use hyper_util::rt::TokioIo;
use k8s_cri::v1 as cri;
use k8s_cri::v1::image_service_client::ImageServiceClient;
use k8s_cri::v1::runtime_service_client::RuntimeServiceClient;
use tonic::transport::{Channel, Endpoint};
use tower::service_fn;

/// A connected CRI client.
#[derive(Debug, Clone)]
pub struct CriClient {
    runtime: RuntimeServiceClient<Channel>,
    image: ImageServiceClient<Channel>,
}

impl CriClient {
    /// Connect to a CRI socket. Accepts a plain path or a unix:// URI.
    pub async fn connect(socket: &str) -> anyhow::Result<Self> {
        let path = Self::socket_path(socket)?;
        let channel = connect_channel(&path).await?;
        Ok(Self {
            runtime: RuntimeServiceClient::new(channel.clone()),
            image: ImageServiceClient::new(channel),
        })
    }

    /// Extract the filesystem path from a CRI socket endpoint.
    pub fn socket_path(endpoint: &str) -> anyhow::Result<PathBuf> {
        let path = endpoint.strip_prefix("unix://").unwrap_or(endpoint);
        if path.is_empty() {
            anyhow::bail!("empty CRI socket path");
        }
        Ok(PathBuf::from(path))
    }

    /// Runtime version information.
    pub async fn version(&mut self) -> anyhow::Result<cri::VersionResponse> {
        Ok(self
            .runtime
            .version(cri::VersionRequest::default())
            .await?
            .into_inner())
    }

    /// Runtime readiness conditions.
    pub async fn status(&mut self) -> anyhow::Result<cri::RuntimeStatus> {
        let response = self
            .runtime
            .status(cri::StatusRequest::default())
            .await?
            .into_inner();
        response
            .status
            .ok_or_else(|| anyhow::anyhow!("CRI StatusResponse has no status"))
    }

    /// List containers, optionally filtered by ID or sandbox.
    pub async fn list_containers(
        &mut self,
        filter: cri::ContainerFilter,
    ) -> anyhow::Result<Vec<cri::Container>> {
        Ok(self
            .runtime
            .list_containers(cri::ListContainersRequest {
                filter: Some(filter),
            })
            .await?
            .into_inner()
            .containers)
    }

    /// List images known to the runtime.
    pub async fn list_images(
        &mut self,
        filter: cri::ImageFilter,
    ) -> anyhow::Result<Vec<cri::Image>> {
        Ok(self
            .image
            .list_images(cri::ListImagesRequest {
                filter: Some(filter),
            })
            .await?
            .into_inner()
            .images)
    }

    /// Pull an image by reference.
    pub async fn pull_image(&mut self, reference: &str) -> anyhow::Result<String> {
        Ok(self
            .image
            .pull_image(cri::PullImageRequest {
                image: Some(cri::ImageSpec {
                    image: reference.to_owned(),
                    ..Default::default()
                }),
                ..Default::default()
            })
            .await?
            .into_inner()
            .image_ref)
    }
}

/// Build a tonic channel that dials a unix socket with hyper's TokioIo.
async fn connect_channel(path: &Path) -> anyhow::Result<Channel> {
    let path = path.to_owned();
    let connector = service_fn(move |_| {
        let path = path.clone();
        async move {
            let stream = tokio::net::UnixStream::connect(path).await?;
            Ok::<_, std::io::Error>(TokioIo::new(stream))
        }
    });
    let endpoint = Endpoint::from_static("http://unix");
    Ok(endpoint.connect_with_connector(connector).await?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn socket_path_accepts_plain_path_and_unix_uri() {
        let plain = CriClient::socket_path("/run/kri/kri.sock").unwrap();
        assert_eq!(plain, PathBuf::from("/run/kri/kri.sock"));
        let uri = CriClient::socket_path("unix:///run/containerd/containerd.sock").unwrap();
        assert_eq!(uri, PathBuf::from("/run/containerd/containerd.sock"));
    }

    #[test]
    fn socket_path_rejects_empty_endpoint() {
        assert!(CriClient::socket_path("").is_err());
        assert!(CriClient::socket_path("unix://").is_err());
    }
}
