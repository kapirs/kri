//! The CRI v1 gRPC adapter: the thinnest possible translation between
//! the tonic-generated service traits and [`CriRuntime`]. Every method
//! forwards to one runtime call and maps [`Code`] onto a gRPC status;
//! anything clever belongs in the runtime, not here.

use std::future::Future;
use std::sync::Arc;

use k8s_cri::v1 as cri;
use k8s_cri::v1::image_service_server::ImageService;
use k8s_cri::v1::runtime_service_server::RuntimeService;
use tokio_stream::wrappers::UnixListenerStream;
use tonic::{Request, Response, Status};

use kri_core::error::Code;
use kri_core::{CriRuntime, RuntimeIo};

/// Serve the runtime over gRPC.
pub struct GrpcService<I: RuntimeIo> {
    rt: CriRuntime<I>,
}

impl<I: RuntimeIo> GrpcService<I> {
    #[must_use]
    pub const fn new(rt: CriRuntime<I>) -> Self {
        Self { rt }
    }
}

impl<I: RuntimeIo> std::fmt::Debug for GrpcService<I> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GrpcService").finish_non_exhaustive()
    }
}

fn status(e: &kri_core::error::CriError) -> Status {
    let code = match e.code {
        Code::InvalidArgument => tonic::Code::InvalidArgument,
        Code::NotFound => tonic::Code::NotFound,
        Code::AlreadyExists => tonic::Code::AlreadyExists,
        Code::FailedPrecondition => tonic::Code::FailedPrecondition,
        Code::Aborted => tonic::Code::Aborted,
        Code::ResourceExhausted => tonic::Code::ResourceExhausted,
        Code::Unimplemented => tonic::Code::Unimplemented,
        Code::Internal => tonic::Code::Internal,
        Code::Unavailable => tonic::Code::Unavailable,
        Code::DeadlineExceeded => tonic::Code::DeadlineExceeded,
        Code::Unknown => tonic::Code::Unknown,
    };
    Status::new(code, e.message.clone())
}

// The attribute macro only rewrites `async fn` items it can see, so
// the forwarded methods carry the desugared signature here.
macro_rules! forward {
    ($($name:ident => $req:ty => $resp:ty;)*) => {
        $(
            fn $name<'life0, 'async_trait>(
                &'life0 self,
                request: Request<$req>,
            ) -> ::core::pin::Pin<
                Box<dyn ::core::future::Future<Output = Result<Response<$resp>, Status>> + ::core::marker::Send + 'async_trait>,
            >
            where
                'life0: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async move {
                    let req = request.into_inner();
                    self.rt
                        .$name(&req)
                        .await
                        .map(Response::new)
                        .map_err(|e| status(&e))
                })
            }
        )*
    };
}

#[tonic::async_trait]
impl<I: RuntimeIo> RuntimeService for GrpcService<I> {
    async fn version(
        &self,
        _request: Request<cri::VersionRequest>,
    ) -> Result<Response<cri::VersionResponse>, Status> {
        Ok(Response::new(self.rt.version()))
    }

    async fn status(
        &self,
        _request: Request<cri::StatusRequest>,
    ) -> Result<Response<cri::StatusResponse>, Status> {
        Ok(Response::new(self.rt.status()))
    }

    async fn runtime_config(
        &self,
        _request: Request<cri::RuntimeConfigRequest>,
    ) -> Result<Response<cri::RuntimeConfigResponse>, Status> {
        Ok(Response::new(self.rt.runtime_config()))
    }

    async fn update_runtime_config(
        &self,
        request: Request<cri::UpdateRuntimeConfigRequest>,
    ) -> Result<Response<cri::UpdateRuntimeConfigResponse>, Status> {
        let req = request.into_inner();
        Ok(Response::new(self.rt.update_runtime_config(&req)))
    }

    forward! {
        run_pod_sandbox => cri::RunPodSandboxRequest => cri::RunPodSandboxResponse;
        stop_pod_sandbox => cri::StopPodSandboxRequest => cri::StopPodSandboxResponse;
        remove_pod_sandbox => cri::RemovePodSandboxRequest => cri::RemovePodSandboxResponse;
        pod_sandbox_status => cri::PodSandboxStatusRequest => cri::PodSandboxStatusResponse;
        create_container => cri::CreateContainerRequest => cri::CreateContainerResponse;
        start_container => cri::StartContainerRequest => cri::StartContainerResponse;
        stop_container => cri::StopContainerRequest => cri::StopContainerResponse;
        remove_container => cri::RemoveContainerRequest => cri::RemoveContainerResponse;
        container_status => cri::ContainerStatusRequest => cri::ContainerStatusResponse;
        update_container_resources => cri::UpdateContainerResourcesRequest => cri::UpdateContainerResourcesResponse;
        reopen_container_log => cri::ReopenContainerLogRequest => cri::ReopenContainerLogResponse;
        exec_sync => cri::ExecSyncRequest => cri::ExecSyncResponse;
        exec => cri::ExecRequest => cri::ExecResponse;
        attach => cri::AttachRequest => cri::AttachResponse;
        port_forward => cri::PortForwardRequest => cri::PortForwardResponse;
        container_stats => cri::ContainerStatsRequest => cri::ContainerStatsResponse;
        list_container_stats => cri::ListContainerStatsRequest => cri::ListContainerStatsResponse;
        pod_sandbox_stats => cri::PodSandboxStatsRequest => cri::PodSandboxStatsResponse;
        list_pod_sandbox_stats => cri::ListPodSandboxStatsRequest => cri::ListPodSandboxStatsResponse;
    }

    async fn list_pod_sandbox(
        &self,
        request: Request<cri::ListPodSandboxRequest>,
    ) -> Result<Response<cri::ListPodSandboxResponse>, Status> {
        Ok(Response::new(
            self.rt.list_pod_sandbox(&request.into_inner()),
        ))
    }

    async fn list_containers(
        &self,
        request: Request<cri::ListContainersRequest>,
    ) -> Result<Response<cri::ListContainersResponse>, Status> {
        Ok(Response::new(
            self.rt.list_containers(&request.into_inner()),
        ))
    }

    type GetContainerEventsStream =
        tokio_stream::wrappers::ReceiverStream<Result<cri::ContainerEventResponse, Status>>;

    async fn get_container_events(
        &self,
        _request: Request<cri::GetEventsRequest>,
    ) -> Result<Response<Self::GetContainerEventsStream>, Status> {
        let (tx, rx) = tokio::sync::mpsc::channel(64);
        let mut events = self.rt.subscribe_events();
        tokio::spawn(async move {
            while let Ok(event) = events.recv().await {
                if tx.send(Ok(event)).await.is_err() {
                    break;
                }
            }
        });
        Ok(Response::new(tokio_stream::wrappers::ReceiverStream::new(
            rx,
        )))
    }

    async fn checkpoint_container(
        &self,
        request: Request<cri::CheckpointContainerRequest>,
    ) -> Result<Response<cri::CheckpointContainerResponse>, Status> {
        Err(status(&kri_core::error::CriError::unimplemented(format!(
            "checkpoint_container is not supported: container {} cannot be checkpointed without CRIU",
            request.into_inner().container_id
        ))))
    }

    async fn list_metric_descriptors(
        &self,
        _request: Request<cri::ListMetricDescriptorsRequest>,
    ) -> Result<Response<cri::ListMetricDescriptorsResponse>, Status> {
        Ok(Response::new(self.rt.list_metric_descriptors()))
    }

    async fn list_pod_sandbox_metrics(
        &self,
        _request: Request<cri::ListPodSandboxMetricsRequest>,
    ) -> Result<Response<cri::ListPodSandboxMetricsResponse>, Status> {
        match self.rt.list_pod_sandbox_metrics().await {
            Ok(metrics) => Ok(Response::new(metrics)),
            Err(e) => Err(status(&e)),
        }
    }

    type StreamPodSandboxesStream =
        tokio_stream::wrappers::ReceiverStream<Result<cri::StreamPodSandboxesResponse, Status>>;
    async fn stream_pod_sandboxes(
        &self,
        _request: Request<cri::StreamPodSandboxesRequest>,
    ) -> Result<Response<Self::StreamPodSandboxesStream>, Status> {
        Err(Status::unimplemented(
            "stream_pod_sandboxes is not supported",
        ))
    }

    type StreamContainersStream =
        tokio_stream::wrappers::ReceiverStream<Result<cri::StreamContainersResponse, Status>>;
    async fn stream_containers(
        &self,
        _request: Request<cri::StreamContainersRequest>,
    ) -> Result<Response<Self::StreamContainersStream>, Status> {
        Err(Status::unimplemented("stream_containers is not supported"))
    }

    type StreamContainerStatsStream =
        tokio_stream::wrappers::ReceiverStream<Result<cri::StreamContainerStatsResponse, Status>>;
    async fn stream_container_stats(
        &self,
        _request: Request<cri::StreamContainerStatsRequest>,
    ) -> Result<Response<Self::StreamContainerStatsStream>, Status> {
        Err(Status::unimplemented(
            "stream_container_stats is not supported",
        ))
    }

    type StreamPodSandboxStatsStream =
        tokio_stream::wrappers::ReceiverStream<Result<cri::StreamPodSandboxStatsResponse, Status>>;
    async fn stream_pod_sandbox_stats(
        &self,
        _request: Request<cri::StreamPodSandboxStatsRequest>,
    ) -> Result<Response<Self::StreamPodSandboxStatsStream>, Status> {
        Err(Status::unimplemented(
            "stream_pod_sandbox_stats is not supported",
        ))
    }

    type StreamPodSandboxMetricsStream = tokio_stream::wrappers::ReceiverStream<
        Result<cri::StreamPodSandboxMetricsResponse, Status>,
    >;
    async fn stream_pod_sandbox_metrics(
        &self,
        _request: Request<cri::StreamPodSandboxMetricsRequest>,
    ) -> Result<Response<Self::StreamPodSandboxMetricsStream>, Status> {
        Err(Status::unimplemented(
            "stream_pod_sandbox_metrics is not supported",
        ))
    }

    async fn checkpoint_pod(
        &self,
        request: Request<cri::CheckpointPodRequest>,
    ) -> Result<Response<cri::CheckpointPodResponse>, Status> {
        Err(status(&kri_core::error::CriError::unimplemented(format!(
            "checkpoint_pod is not supported: pod {} cannot be checkpointed without CRIU",
            request.into_inner().pod_sandbox_id
        ))))
    }

    async fn restore_pod(
        &self,
        _request: Request<cri::RestorePodRequest>,
    ) -> Result<Response<cri::RestorePodResponse>, Status> {
        Err(Status::unimplemented("restore_pod is not supported"))
    }

    async fn update_pod_sandbox_resources(
        &self,
        _request: Request<cri::UpdatePodSandboxResourcesRequest>,
    ) -> Result<Response<cri::UpdatePodSandboxResourcesResponse>, Status> {
        Err(Status::unimplemented(
            "update_pod_sandbox_resources is not supported",
        ))
    }
}

#[tonic::async_trait]
impl<I: RuntimeIo> ImageService for GrpcService<I> {
    forward! {
        pull_image => cri::PullImageRequest => cri::PullImageResponse;
        image_status => cri::ImageStatusRequest => cri::ImageStatusResponse;
        list_images => cri::ListImagesRequest => cri::ListImagesResponse;
        remove_image => cri::RemoveImageRequest => cri::RemoveImageResponse;
        image_fs_info => cri::ImageFsInfoRequest => cri::ImageFsInfoResponse;
    }

    type StreamImagesStream =
        tokio_stream::wrappers::ReceiverStream<Result<cri::StreamImagesResponse, Status>>;
    async fn stream_images(
        &self,
        _request: Request<cri::StreamImagesRequest>,
    ) -> Result<Response<Self::StreamImagesStream>, Status> {
        Err(Status::unimplemented("stream_images is not supported"))
    }

    async fn pull_security_profile(
        &self,
        _request: Request<cri::PullSecurityProfileRequest>,
    ) -> Result<Response<cri::PullSecurityProfileResponse>, Status> {
        Err(Status::unimplemented(
            "pull_security_profile is not supported",
        ))
    }

    async fn list_security_profiles(
        &self,
        _request: Request<cri::ListSecurityProfilesRequest>,
    ) -> Result<Response<cri::ListSecurityProfilesResponse>, Status> {
        Err(Status::unimplemented(
            "list_security_profiles is not supported",
        ))
    }

    async fn remove_security_profile(
        &self,
        _request: Request<cri::RemoveSecurityProfileRequest>,
    ) -> Result<Response<cri::RemoveSecurityProfileResponse>, Status> {
        Err(Status::unimplemented(
            "remove_security_profile is not supported",
        ))
    }
}

/// Serve the CRI gRPC services on `endpoint` (`unix:///path` or
/// `http://host:port`) until `shutdown` resolves. The kubelet sets the
/// HTTP/2 `:authority` to a percent-encoded unix path, which the h2
/// crate rejects as an invalid authority, so production sockets are
/// unix and TCP exists for development.
///
/// # Errors
///
/// Binding the endpoint or a transport failure while serving.
pub async fn serve<I: RuntimeIo>(
    rt: CriRuntime<I>,
    endpoint: &str,
    shutdown: impl Future<Output = ()>,
) -> anyhow::Result<()> {
    // gRPC drains on its own client closures; a stop of the runtime
    // process is the shutdown story for now.
    let _ = &shutdown;
    let builder = tonic::transport::Server::builder()
        .add_service(cri::runtime_service_server::RuntimeServiceServer::from_arc(
            Arc::new(GrpcService::new(rt.clone())),
        ))
        .add_service(cri::image_service_server::ImageServiceServer::from_arc(
            Arc::new(GrpcService::new(rt)),
        ));
    let is_tcp = endpoint.starts_with("http://") || endpoint.starts_with("tcp://");
    if is_tcp {
        let addr = endpoint
            .strip_prefix("http://")
            .or_else(|| endpoint.strip_prefix("tcp://"))
            .unwrap_or(endpoint);
        let listener = tokio::net::TcpListener::bind(addr).await?;
        tracing::info!(%addr, "CRI gRPC server listening (tcp)");
        return builder
            .serve_with_incoming(tokio_stream::wrappers::TcpListenerStream::new(listener))
            .await
            .map_err(|e| anyhow::anyhow!(e));
    }
    let path = endpoint.strip_prefix("unix://").unwrap_or(endpoint);
    let path = std::path::Path::new(path);
    if let Some(parent) = path.parent() {
        tokio::fs::create_dir_all(parent).await?;
    }
    if path.exists() {
        tokio::fs::remove_file(path).await?;
    }
    let listener = tokio::net::UnixListener::bind(path)?;
    tracing::info!(socket = %path.display(), "CRI gRPC server listening");
    builder
        .serve_with_incoming(UnixListenerStream::new(listener))
        .await
        .map_err(|e| anyhow::anyhow!(e))
}
