//! The plugin manager: serves the runtime's NRI socket, registers
//! self-dialing plugins, and implements the [`kri_core::nri::Nri`]
//! seam on top of them. Failure policy is upstream's default: a timed
//! out or disconnected plugin is dropped and the runtime request
//! proceeds without it.

use std::future::Future;
use std::path::Path;
use std::sync::{Arc, Mutex};

use prost::Message;
use tokio::net::UnixListener;
use tokio::sync::mpsc;

use crate::conn::{ConnError, Connection, PluginCall, registration_timeout, request_timeout};
use crate::convert::{self, type_names};
use crate::nri as pb;
use crate::wire;

/// A registered plugin.
struct Plugin {
    /// The `Configure` subscription bitmask over the `Event` enum.
    events: i32,
    conn: Arc<Connection>,
}

/// The NRI integration: owns the plugin registry and the socket.
#[derive(Default)]
pub struct Manager {
    registry: Arc<Mutex<Vec<Plugin>>>,
}

impl Manager {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Serve the NRI socket until `shutdown` resolves, accepting
    /// plugin connections. Plugins register themselves by calling
    /// `Runtime/RegisterPlugin` as their first request.
    ///
    /// # Errors
    ///
    /// Binding the socket failed.
    pub async fn serve(
        &self,
        socket: &Path,
        shutdown: impl Future<Output = ()>,
    ) -> anyhow::Result<()> {
        if let Some(parent) = socket.parent() {
            tokio::fs::create_dir_all(parent).await?;
        }
        if socket.exists() {
            tokio::fs::remove_file(socket).await?;
        }
        let listener = UnixListener::bind(socket)?;
        tracing::info!(socket = %socket.display(), "NRI server listening");
        tokio::select! {
            () = shutdown => Ok(()),
            () = async {
                loop {
                    match listener.accept().await {
                        Ok((stream, _addr)) => self.accept(stream),
                        Err(e) => tracing::warn!(%e, "nri: accept failed"),
                    }
                }
            } => Ok(()),
        }
    }

    fn accept(&self, stream: tokio::net::UnixStream) {
        let (tx, mut rx) = mpsc::channel::<PluginCall>(32);
        let conn = Connection::spawn(stream, tx);
        let registry = Arc::clone(&self.registry);
        tokio::spawn(async move {
            // The plugin must register before anything else happens.
            let first = tokio::time::timeout(registration_timeout(), rx.recv()).await;
            let Some(call) = first.ok().flatten() else {
                return; // never registered: nothing to reply to
            };
            let PluginCall {
                method,
                payload,
                reply,
            } = call;
            if method != wire::method::RUNTIME_REGISTER_PLUGIN {
                let _ = reply
                    .send(error_envelope("plugin must register first"))
                    .await;
                return;
            }
            let req = match pb::RegisterPluginRequest::decode(payload.as_slice()) {
                Ok(req) => req,
                Err(e) => {
                    let _ = reply
                        .send(error_envelope(&format!("bad RegisterPluginRequest: {e}")))
                        .await;
                    return;
                }
            };
            // Acknowledge registration, then configure the plugin.
            let _ = reply.send(ok_envelope()).await;
            let configure = pb::ConfigureRequest {
                config: String::new(),
                runtime_name: convert::RUNTIME_NAME.to_owned(),
                runtime_version: env!("CARGO_PKG_VERSION").to_owned(),
                registration_timeout: i64::try_from(registration_timeout().as_millis())
                    .unwrap_or(5_000),
                request_timeout: i64::try_from(request_timeout().as_millis()).unwrap_or(2_000),
                nri_version: String::new(),
            };
            let configured: Result<pb::ConfigureResponse, ConnError> = conn
                .call(
                    wire::method::PLUGIN_CONFIGURE,
                    &configure,
                    type_names::CONFIGURE_REQUEST,
                    request_timeout(),
                )
                .await
                .and_then(|bytes| {
                    pb::ConfigureResponse::decode(bytes.as_slice())
                        .map_err(|e| ConnError::Protocol(format!("bad ConfigureResponse: {e}")))
                });
            match configured {
                Ok(resp) => {
                    tracing::info!(plugin = %req.plugin_name, events = resp.events, "nri plugin registered");
                    if let Ok(mut plugins) = registry.lock() {
                        plugins.push(Plugin {
                            events: resp.events,
                            conn: Arc::clone(&conn),
                        });
                    }
                }
                Err(e) => tracing::warn!(%e, "nri: plugin failed configuration; disconnecting"),
            }
            // Continue serving the plugin's runtime-side calls until the
            // socket dies.
            while let Some(call) = rx.recv().await {
                handle_runtime_call(call);
            }
            // Socket dead: unregister.
            if let Ok(mut plugins) = registry.lock() {
                plugins.retain(|p| !Arc::ptr_eq(&p.conn, &conn));
            }
        });
    }

    /// Synchronize every registered plugin with the pods and
    /// containers the runtime currently knows; called by the embedding
    /// host after state recovery.
    pub async fn synchronize(
        &self,
        pods: &[kri_core::spec::Sandbox],
        containers: &[kri_core::spec::Container],
    ) {
        let request = pb::SynchronizeRequest {
            pods: pods.iter().map(convert::pod).collect(),
            containers: containers.iter().map(convert::container).collect(),
            more: false,
        };
        let conns: Vec<Arc<Connection>> = {
            let Ok(plugins) = self.registry.lock() else {
                return;
            };
            plugins.iter().map(|p| p.conn.clone()).collect()
        };
        for conn in conns {
            let result = conn
                .call(
                    wire::method::PLUGIN_SYNCHRONIZE,
                    &request,
                    type_names::SYNCHRONIZE_REQUEST,
                    request_timeout(),
                )
                .await;
            if let Err(e) = result {
                tracing::warn!(%e, "nri: synchronize failed; dropping plugin");
            }
        }
    }

    fn subscribers(&self, event: i32) -> Vec<Arc<Connection>> {
        self.registry.lock().map_or_else(
            |_| Vec::new(),
            |plugins| {
                plugins
                    .iter()
                    .filter(|p| p.events & event != 0)
                    .map(|p| p.conn.clone())
                    .collect()
            },
        )
    }
}

#[async_trait::async_trait]
impl kri_core::nri::Nri for Manager {
    fn subscribed(&self, event: i32) -> bool {
        !self.subscribers(event).is_empty()
    }

    fn notify(
        &self,
        event: i32,
        pod: &kri_core::spec::Sandbox,
        container: Option<&kri_core::spec::Container>,
    ) {
        use kri_core::nri::event as ev;
        let payload = match container {
            None => match event {
                ev::RUN_POD_SANDBOX => envelope(
                    type_names::RUN_POD_SANDBOX_REQUEST,
                    &pb::RunPodSandboxRequest {
                        pod: Some(convert::pod(pod)),
                    },
                ),
                ev::STOP_POD_SANDBOX => envelope(
                    type_names::STOP_POD_SANDBOX_REQUEST,
                    &pb::StopPodSandboxRequest {
                        pod: Some(convert::pod(pod)),
                    },
                ),
                ev::REMOVE_POD_SANDBOX => envelope(
                    type_names::REMOVE_POD_SANDBOX_REQUEST,
                    &pb::RemovePodSandboxRequest {
                        pod: Some(convert::pod(pod)),
                    },
                ),
                _ => return,
            },
            Some(container) => {
                let container = convert::container(container);
                match event {
                    ev::START_CONTAINER => envelope(
                        type_names::START_CONTAINER_REQUEST,
                        &pb::StartContainerRequest {
                            pod: Some(convert::pod(pod)),
                            container: Some(container),
                        },
                    ),
                    ev::STOP_CONTAINER => envelope(
                        type_names::STOP_CONTAINER_REQUEST,
                        &pb::StopContainerRequest {
                            pod: Some(convert::pod(pod)),
                            container: Some(container),
                        },
                    ),
                    ev::REMOVE_CONTAINER => envelope(
                        type_names::REMOVE_CONTAINER_REQUEST,
                        &pb::RemoveContainerRequest {
                            pod: Some(convert::pod(pod)),
                            container: Some(container),
                        },
                    ),
                    _ => return,
                }
            }
        };
        let method = match event {
            ev::RUN_POD_SANDBOX | ev::STOP_POD_SANDBOX | ev::REMOVE_POD_SANDBOX => {
                pod_method(event)
            }
            _ => container_method(event),
        };
        let Some(method) = method else { return };
        for conn in self.subscribers(event) {
            let payload = payload.clone();
            let method = method.to_owned();
            tokio::spawn(async move {
                if let Err(e) = conn.call_raw(&method, payload, request_timeout()).await {
                    tracing::warn!(%e, "nri: event notification failed");
                }
            });
        }
    }

    async fn adjust(
        &self,
        pod: &kri_core::spec::Sandbox,
        container: &kri_core::spec::Container,
    ) -> Option<kri_core::nri::Adjustment> {
        use kri_core::nri::event as ev;
        let conns = self.subscribers(ev::CREATE_CONTAINER);
        if conns.is_empty() {
            return None;
        }
        let request = pb::CreateContainerRequest {
            pod: Some(convert::pod(pod)),
            container: Some(convert::container(container)),
        };
        let mut merged = kri_core::nri::Adjustment::default();
        let mut adjusted = false;
        for conn in conns {
            let result = conn
                .call(
                    wire::method::PLUGIN_CREATE_CONTAINER,
                    &request,
                    type_names::CREATE_CONTAINER_REQUEST,
                    request_timeout(),
                )
                .await;
            match result {
                Ok(bytes) => {
                    let Ok(response) = pb::CreateContainerResponse::decode(bytes.as_slice()) else {
                        tracing::warn!("nri: plugin sent an unparseable CreateContainerResponse");
                        continue;
                    };
                    if let Some(adj) = &response.adjust {
                        let adj = convert::adjustment(pod, container, adj);
                        merged.annotations.extend(adj.annotations);
                        merged.sysctl.extend(adj.sysctl);
                        merged.env.extend(adj.env);
                        merged.mounts.extend(adj.mounts);
                        merged.devices.extend(adj.devices);
                        merged.rlimits.extend(adj.rlimits);
                        merged.args.extend(adj.args);
                        // Simple fields: the last subscribed plugin wins.
                        if adj.resources.is_some() {
                            merged.resources = adj.resources;
                        }
                        if adj.oom_score_adj.is_some() {
                            merged.oom_score_adj = adj.oom_score_adj;
                        }
                        if adj.hooks.is_some() {
                            merged.hooks = adj.hooks;
                        }
                        adjusted = true;
                    }
                }
                Err(ConnError::Timeout(_) | ConnError::Lost(_)) => {
                    tracing::warn!(container = %container.id, "nri: plugin failed; dropping it");
                }
                Err(ConnError::Plugin(_) | ConnError::Protocol(_)) => {
                    tracing::warn!(container = %container.id, "nri: plugin errored; proceeding without it");
                }
            }
        }
        adjusted.then_some(merged)
    }
}

fn pod_method(event: i32) -> Option<&'static str> {
    use kri_core::nri::event as ev;
    match event {
        ev::RUN_POD_SANDBOX => Some(wire::method::PLUGIN_RUN_POD_SANDBOX),
        ev::STOP_POD_SANDBOX => Some(wire::method::PLUGIN_STOP_POD_SANDBOX),
        ev::REMOVE_POD_SANDBOX => Some(wire::method::PLUGIN_REMOVE_POD_SANDBOX),
        _ => None,
    }
}

fn container_method(event: i32) -> Option<&'static str> {
    use kri_core::nri::event as ev;
    match event {
        ev::START_CONTAINER => Some(wire::method::PLUGIN_START_CONTAINER),
        ev::STOP_CONTAINER => Some(wire::method::PLUGIN_STOP_CONTAINER),
        ev::REMOVE_CONTAINER => Some(wire::method::PLUGIN_REMOVE_CONTAINER),
        _ => None,
    }
}

/// Encode a request message as the inner `Any` payload of a unary call.
fn envelope<M: Message>(type_name: &str, msg: &M) -> Vec<u8> {
    wire::any_payload(type_name, msg)
}

fn ok_envelope() -> Vec<u8> {
    wire::TtrpcResponse {
        status: Vec::new(),
        payload: Vec::new(),
    }
    .encode_to_vec()
}

fn error_envelope(message: &str) -> Vec<u8> {
    wire::TtrpcResponse {
        status: wire::error_status(message),
        payload: Vec::new(),
    }
    .encode_to_vec()
}

fn handle_runtime_call(call: PluginCall) {
    let PluginCall {
        method,
        payload,
        reply,
    } = call;
    // UpdateContainers: acknowledge listing the containers the runtime
    // failed to apply (none: the update path here always applies).
    let envelope = if method == wire::method::RUNTIME_UPDATE_CONTAINERS {
        match pb::UpdateContainersRequest::decode(payload.as_slice()) {
            Ok(req) => wire::TtrpcResponse {
                status: Vec::new(),
                payload: envelope(
                    type_names::UPDATE_CONTAINERS_REQUEST,
                    &pb::UpdateContainersResponse { failed: req.update },
                ),
            }
            .encode_to_vec(),
            Err(e) => error_envelope(&format!("bad UpdateContainersRequest: {e}")),
        }
    } else {
        error_envelope("unsupported runtime method")
    };
    tokio::spawn(async move {
        let _ = reply.send(envelope).await;
    });
}
