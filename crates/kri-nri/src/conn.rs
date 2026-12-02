//! One plugin connection: ttrpc frames demultiplexed between the two
//! directions. The plugin is the client of the runtime's `Runtime`
//! service (registration, unsolicited updates); the runtime is the
//! client of the plugin's `Plugin` service on the same socket.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use prost::Message;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;
use tokio::net::unix::SocketAddr;

/// Upstream default: a plugin has this long to register after dialing.
#[must_use]
pub const fn registration_timeout() -> Duration {
    Duration::from_secs(5)
}
use tokio::sync::{mpsc, oneshot};

use crate::wire::{self, TYPE_REQUEST, TYPE_RESPONSE};

/// Upstream default: a plugin has this long to answer one request.
#[must_use]
pub const fn request_timeout() -> Duration {
    Duration::from_secs(2)
}

/// Errors a connection can surface.
#[derive(Debug, thiserror::Error)]
pub enum ConnError {
    /// The socket died (plugin exited or closed the connection).
    #[error("plugin connection lost: {0}")]
    Lost(String),
    /// The plugin failed to answer inside the request timeout.
    #[error("plugin request timed out: {0}")]
    Timeout(String),
    /// The plugin answered with a gRPC error status.
    #[error("plugin error: {0}")]
    Plugin(String),
    /// The wire itself broke (bad frame, bad envelope).
    #[error("protocol error: {0}")]
    Protocol(String),
}

/// Handle to a live plugin connection.
pub struct Connection {
    /// Enqueues outbound frames (requests to the plugin and responses
    /// to the plugin's requests).
    outbound: mpsc::Sender<Vec<u8>>,
    /// Our next request id. Odd ids are the ttrpc convention for
    /// client requests; the base is high so a plugin's own sequential
    /// ids (1, 3, …) can never collide with ours on the shared id space.
    next_id: AtomicU32,
    pending: Arc<Mutex<HashMap<u32, oneshot::Sender<Vec<u8>>>>>,
    /// The plugin's socket address, for logging.
    pub peer: Option<SocketAddr>,
}

/// A message from the plugin: one of its `Runtime`-service requests.
pub struct PluginCall {
    pub method: String,
    pub payload: Vec<u8>,
    /// Reply by sending these envelope bytes as a RESPONSE frame.
    pub reply: mpsc::Sender<Vec<u8>>,
}

impl Connection {
    /// Drive a freshly accepted socket. `runtime_calls` receives the
    /// plugin's unary requests; the task ends when the socket dies.
    pub fn spawn(stream: UnixStream, runtime_calls: mpsc::Sender<PluginCall>) -> Arc<Self> {
        let peer = stream.peer_addr().ok();
        let (outbound, outbound_rx) = mpsc::channel::<Vec<u8>>(64);
        let conn = Arc::new(Self {
            outbound,
            // Ids are odd; starting at a high odd base avoids colliding
            // with the plugin's own request ids on the shared id space.
            next_id: AtomicU32::new(0x4000_0001),
            pending: Arc::new(Mutex::new(HashMap::new())),
            peer,
        });
        let (r, w) = stream.into_split();
        // Writer.
        tokio::spawn(async move {
            let mut w = w;
            let mut rx = outbound_rx;
            while let Some(frame) = rx.recv().await {
                if w.write_all(&frame).await.is_err() {
                    break;
                }
            }
        });
        // Reader/demuxer.
        let demux = Arc::clone(&conn);
        tokio::spawn(async move {
            let mut r = r;
            let mut buf = Vec::with_capacity(8192);
            let mut chunk = [0u8; 8192];
            loop {
                match wire::unframe(&mut buf) {
                    Err(e) => {
                        tracing::warn!(%e, "nri protocol error; closing plugin connection");
                        break;
                    }
                    Ok(None) => {}
                    Ok(Some((frame_type, id, payload))) => match frame_type {
                        TYPE_RESPONSE => {
                            if let Some(waiter) =
                                demux.pending.lock().ok().and_then(|mut p| p.remove(&id))
                            {
                                let _ = waiter.send(payload);
                            }
                        }
                        TYPE_REQUEST => {
                            demux
                                .dispatch_plugin_request(&runtime_calls, id, payload)
                                .await;
                        }
                        _ => {
                            tracing::debug!(frame_type, "nri: ignoring frame type");
                        }
                    },
                }
                match r.read(&mut chunk).await {
                    Ok(0) => break,
                    Ok(n) => buf.extend_from_slice(chunk.get(..n).unwrap_or(&chunk)),
                    Err(e) => {
                        tracing::debug!(%e, "nri plugin read failed; closing connection");
                        break;
                    }
                }
            }
            // Fail every pending client call so callers don't hang.
            if let Ok(mut pending) = demux.pending.lock() {
                pending.clear();
            }
        });
        conn
    }

    async fn dispatch_plugin_request(
        &self,
        calls: &mpsc::Sender<PluginCall>,
        id: u32,
        payload: Vec<u8>,
    ) {
        let Ok(incoming) = wire::parse_request(&payload) else {
            let resp = wire::TtrpcResponse {
                status: wire::error_status("unparseable ttrpc request"),
                payload: Vec::new(),
            };
            let _ = self
                .outbound
                .send(wire::frame(TYPE_RESPONSE, id, &resp.encode_to_vec()))
                .await;
            return;
        };
        let (tx, mut rx) = mpsc::channel(1);
        let sent = calls
            .send(PluginCall {
                method: incoming.method,
                payload: incoming.payload,
                reply: tx,
            })
            .await;
        let envelope = match sent {
            Ok(()) => rx.recv().await.unwrap_or_default(),
            Err(_) => Vec::new(), // handler gone: answer with empty error status
        };
        let resp = wire::TtrpcResponse {
            status: Vec::new(),
            payload: envelope,
        };
        let _ = self
            .outbound
            .send(wire::frame(TYPE_RESPONSE, id, &resp.encode_to_vec()))
            .await;
    }

    /// Like [`Connection::call`], but with the `Any` envelope bytes
    /// already built (fire-and-forget event relays use this).
    ///
    /// # Errors
    ///
    /// Connection loss, timeout, plugin error status, protocol errors.
    pub async fn call_raw(
        &self,
        method: &str,
        any_payload: Vec<u8>,
        timeout: Duration,
    ) -> Result<Vec<u8>, ConnError> {
        let id = self.next_id.fetch_add(2, Ordering::Relaxed);
        let envelope = wire::request_envelope_bytes(method, any_payload);
        let (tx, rx) = oneshot::channel();
        self.pending
            .lock()
            .map_err(|_| ConnError::Lost("pending map poisoned".to_owned()))?
            .insert(id, tx);
        let queued = self
            .outbound
            .send(wire::frame(TYPE_REQUEST, id, &envelope))
            .await;
        if queued.is_err() {
            if let Ok(mut pending) = self.pending.lock() {
                pending.remove(&id);
            }
            return Err(ConnError::Lost("writer task ended".to_owned()));
        }
        let payload = match tokio::time::timeout(timeout, rx).await {
            Ok(Ok(bytes)) => bytes,
            Ok(Err(_)) => return Err(ConnError::Lost("demuxer ended".to_owned())),
            Err(_) => {
                if let Ok(mut pending) = self.pending.lock() {
                    pending.remove(&id);
                }
                return Err(ConnError::Timeout(method.to_owned()));
            }
        };
        let resp = wire::TtrpcResponse::decode(payload.as_slice())
            .map_err(|e| ConnError::Protocol(format!("bad ttrpc response: {e}")))?;
        if !resp.status.is_empty() {
            return Err(ConnError::Plugin(plugin_status_message(&resp.status)));
        }
        wire::parse_response_payload(&resp.payload).map_err(ConnError::Protocol)
    }

    /// Call one plugin method; resolves with the inner response bytes
    /// (`Any.value`), or an error after the request timeout.
    ///
    /// # Errors
    ///
    /// Connection loss, timeout, plugin error status, protocol errors.
    pub async fn call(
        &self,
        method: &str,
        request: &impl Message,
        type_name: &str,
        timeout: Duration,
    ) -> Result<Vec<u8>, ConnError> {
        let id = self.next_id.fetch_add(2, Ordering::Relaxed);
        let envelope = wire::request_bytes(method, request, type_name);
        let (tx, rx) = oneshot::channel();
        self.pending
            .lock()
            .map_err(|_| ConnError::Lost("pending map poisoned".to_owned()))?
            .insert(id, tx);
        let queued = self
            .outbound
            .send(wire::frame(TYPE_REQUEST, id, &envelope))
            .await;
        if queued.is_err() {
            if let Ok(mut pending) = self.pending.lock() {
                pending.remove(&id);
            }
            return Err(ConnError::Lost("writer task ended".to_owned()));
        }
        let payload = match tokio::time::timeout(timeout, rx).await {
            Ok(Ok(bytes)) => bytes,
            Ok(Err(_)) => {
                return Err(ConnError::Lost("demuxer ended".to_owned()));
            }
            Err(_) => {
                if let Ok(mut pending) = self.pending.lock() {
                    pending.remove(&id);
                }
                return Err(ConnError::Timeout(method.to_owned()));
            }
        };
        let resp = wire::TtrpcResponse::decode(payload.as_slice())
            .map_err(|e| ConnError::Protocol(format!("bad ttrpc response: {e}")))?;
        if !resp.status.is_empty() {
            return Err(ConnError::Plugin(plugin_status_message(&resp.status)));
        }
        wire::parse_response_payload(&resp.payload).map_err(ConnError::Protocol)
    }
}

/// Pull the message out of a response `Any` envelope.
fn plugin_status_message(status: &[u8]) -> String {
    // google.rpc.Status { code = 1, message = 2 }; extract field 2.
    let mut rest = status;
    while let Some((key, len)) = read_key_len(&mut rest) {
        if rest.len() < len {
            break;
        }
        let (chunk, remainder) = rest.split_at(len);
        rest = remainder;
        if (key >> 3) == 2 {
            return String::from_utf8_lossy(chunk).into_owned();
        }
    }
    "plugin returned an error status".to_owned()
}

#[allow(clippy::cast_possible_truncation)] // wire varints are bounded by the 4 MiB frame cap
fn read_key_len(buf: &mut &[u8]) -> Option<(u32, usize)> {
    let key = prost::encoding::decode_varint(buf).ok()? as u32;
    let len = prost::encoding::decode_varint(buf).ok()? as usize;
    Some((key, len))
}
