//! The standalone server: the CRI gRPC endpoint plus the WebSocket
//! streaming endpoints (exec, attach, port-forward) on one host.

use std::future::Future;
use std::net::SocketAddr;
use std::sync::Arc;

use kri_core::{Config, CriRuntime};
use kri_io::LinuxIo;

pub mod grpc;
pub mod stream;

pub use grpc::serve;

/// Everything the standalone process runs: the runtime over the Linux
/// IO layer, plus the address the streaming endpoints listen on.
#[derive(Clone, Debug)]
pub struct CriServer {
    pub rt: Arc<CriRuntime<LinuxIo>>,
    pub streaming_addr: SocketAddr,
}

impl CriServer {
    /// Build the runtime and recover persisted state. When
    /// `nri_socket` is set, NRI plugins can register against it; the
    /// feature is off without it.
    ///
    /// # Errors
    ///
    /// A failed recovery or an unusable streaming address.
    pub async fn new(cfg: Config, nri_socket: Option<std::path::PathBuf>) -> anyhow::Result<Self> {
        let streaming_addr: SocketAddr = cfg
            .streaming_addr
            .as_deref()
            .unwrap_or("127.0.0.1:0")
            .parse()?;
        let io = Arc::new(LinuxIo::new(cfg.root.clone()));
        let nri: Option<Arc<dyn kri_core::nri::Nri>> = match nri_socket {
            None => None,
            Some(socket) => {
                let manager = Arc::new(kri_nri::Manager::new());
                let listen_socket = socket.clone();
                // Bind failures must fail startup; serving runs forever.
                tokio::spawn({
                    let manager = Arc::clone(&manager);
                    async move {
                        if let Err(e) = manager
                            .serve(&listen_socket, std::future::pending::<()>())
                            .await
                        {
                            tracing::error!(%e, "nri server failed");
                        }
                    }
                });
                Some(manager as Arc<dyn kri_core::nri::Nri>)
            }
        };
        let rt = CriRuntime::new(io as Arc<_>, cfg);
        let rt = match nri {
            Some(nri) => rt.with_nri(nri),
            None => rt,
        };
        rt.recover()
            .await
            .map_err(|e| anyhow::anyhow!("recovering runtime state: {e}"))?;
        Ok(Self {
            rt: Arc::new(rt),
            streaming_addr,
        })
    }

    /// Serve CRI gRPC on `endpoint` (`unix:///path` or `http://host:port`)
    /// and the streaming endpoints on the configured address, until
    /// `shutdown` resolves.
    ///
    /// # Errors
    ///
    /// Any transport failure.
    pub async fn run(
        &self,
        endpoint: &str,
        shutdown: impl Future<Output = ()> + Send + 'static,
    ) -> anyhow::Result<()> {
        let notify = Arc::new(tokio::sync::Notify::new());
        let relay = Arc::clone(&notify);
        tokio::spawn(async move {
            shutdown.await;
            relay.notify_waiters();
        });
        let rt = Arc::clone(&self.rt);
        let addr = self.streaming_addr;
        let waiter = Arc::clone(&notify);
        let streaming = tokio::spawn(stream::serve(rt, addr, async move {
            waiter.notified().await;
        }));
        let grpc_waiter = Arc::clone(&notify);
        let result = serve(self.rt.as_ref().clone(), endpoint, async move {
            grpc_waiter.notified().await;
        })
        .await;
        streaming.abort();
        result
    }
}
