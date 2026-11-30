//! The WebSocket streaming endpoints: exec, attach and port-forward,
//! speaking the Kubernetes `v1`–`v5.channel.k8s.io` protocols the
//! kubelet and cri-tools use.
//!
//! Every binary frame is prefixed with one stream byte: 0 stdin, 1
//! stdout, 2 stderr, 3 terminal resize (JSON `{"Width":..,"Height":..}`),
//! 255 close-stream. Port-forward frames prefix the port index: stream
//! `2i` carries the data of the i-th registered port, stream `2i+1` that
//! port's error text. A client that offers no Kubernetes subprotocol
//! gets unframed single-stream data.

use std::collections::BTreeMap;
use std::collections::btree_map::Entry;
use std::future::Future;
use std::sync::{Arc, Mutex};

use futures_util::{SinkExt as _, StreamExt as _};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWriteExt as _};
use tokio_tungstenite::tungstenite::handshake::server::Request;
use tokio_tungstenite::tungstenite::protocol::Message;

use kri_core::io::{ExecHandle, RuntimeIo};
use kri_core::{CriRuntime, StreamSession};

/// The Kubernetes streaming protocols, highest preference first.
const PROTOCOLS: [&str; 5] = [
    "v5.channel.k8s.io",
    "v4.channel.k8s.io",
    "v3.channel.k8s.io",
    "v2.channel.k8s.io",
    "v1.channel.k8s.io",
];

const STREAM_STDIN: u8 = 0;
const STREAM_STDOUT: u8 = 1;
const STREAM_STDERR: u8 = 2;
const STREAM_RESIZE: u8 = 3;
const STREAM_CLOSE: u8 = 255;

/// The subprotocol chosen in the handshake: `None` for a client that
/// offered none, which means unframed data.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Chosen(Option<&'static str>);

impl Chosen {
    fn framed(self) -> bool {
        self.0.is_some()
    }
}

type HandshakeResponse = tokio_tungstenite::tungstenite::handshake::server::Response;
type HandshakeError = tokio_tungstenite::tungstenite::handshake::server::ErrorResponse;

fn negotiate(request: &Request, mut response: HandshakeResponse) -> HandshakeResponse {
    let offered = request
        .headers()
        .get("Sec-WebSocket-Protocol")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    if let Some(chosen) = PROTOCOLS
        .iter()
        .find(|p| offered.split(',').any(|o| o.trim() == **p))
        && let Ok(value) = chosen.parse()
    {
        response
            .headers_mut()
            .append("Sec-WebSocket-Protocol", value);
    }
    response
}

fn frame(id: u8, data: &[u8], framed: bool) -> Message {
    if framed {
        let mut out = Vec::with_capacity(data.len() + 1);
        out.push(id);
        out.extend_from_slice(data);
        Message::Binary(out)
    } else {
        Message::Binary(data.to_vec())
    }
}

fn unframe(bytes: &[u8], framed: bool) -> Option<(u8, &[u8])> {
    if !framed {
        return Some((STREAM_STDIN, bytes));
    }
    let (id, rest) = bytes.split_first()?;
    Some((*id, rest))
}

/// Serve exec, attach and port-forward on `addr` until `shutdown`
/// resolves.
///
/// # Errors
///
/// Binding the address; per-connection failures are logged, not fatal.
pub async fn serve<I: RuntimeIo>(
    rt: Arc<CriRuntime<I>>,
    addr: std::net::SocketAddr,
    shutdown: impl Future<Output = ()>,
) -> anyhow::Result<()> {
    let listener = tokio::net::TcpListener::bind(addr).await?;
    tracing::info!(%addr, "streaming server listening");
    let server = Arc::new(StreamServer { rt });
    let mut shutdown = std::pin::pin!(shutdown);
    loop {
        let (tcp, peer) = tokio::select! {
            accepted = listener.accept() => accepted?,
            () = &mut shutdown => return Ok(()),
        };
        let server = Arc::clone(&server);
        tokio::spawn(async move {
            tracing::debug!(%peer, "streaming connection");
            if let Err(e) = server.handle(tcp).await {
                tracing::warn!("streaming connection ended: {e}");
            }
        });
    }
}

struct StreamServer<I: RuntimeIo> {
    rt: Arc<CriRuntime<I>>,
}

impl<I: RuntimeIo> StreamServer<I> {
    async fn handle(&self, tcp: tokio::net::TcpStream) -> anyhow::Result<()> {
        let captured = Arc::new(Mutex::new((Chosen(None), String::new())));
        #[allow(clippy::result_large_err)] // tungstenite's Callback trait fixes ErrorResponse
        let callback = {
            let captured = Arc::clone(&captured);
            move |request: &Request,
                  response: HandshakeResponse|
                  -> Result<HandshakeResponse, HandshakeError> {
                let offered = request
                    .headers()
                    .get("Sec-WebSocket-Protocol")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or_default();
                let mut guard = captured
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if let Some(part) = request.uri().path_and_query() {
                    part.as_str().clone_into(&mut guard.1);
                }
                guard.0 = Chosen(
                    PROTOCOLS
                        .iter()
                        .find(|p| offered.split(',').any(|o| o.trim() == **p))
                        .copied(),
                );
                drop(guard);
                Ok(negotiate(request, response))
            }
        };
        let ws = tokio_tungstenite::accept_hdr_async(tcp, callback)
            .await
            .map_err(|e| anyhow::anyhow!("websocket handshake: {e}"))?;
        let (chosen, path) = std::mem::take(
            &mut *captured
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        );
        let token = path.rsplit('/').next().unwrap_or_default().to_owned();
        let _ = &token;
        if let Some(kind) = path.strip_prefix("/exec/") {
            self.exec(ws, kind, chosen).await
        } else if let Some(kind) = path.strip_prefix("/attach/") {
            self.attach(ws, kind, chosen).await
        } else if let Some(kind) = path.strip_prefix("/portforward/") {
            self.port_forward(ws, kind, chosen).await
        } else {
            tracing::warn!(%path, "unknown streaming path");
            Ok(())
        }
    }

    async fn exec<S>(
        &self,
        mut ws: tokio_tungstenite::WebSocketStream<S>,
        token: &str,
        chosen: Chosen,
    ) -> anyhow::Result<()>
    where
        S: AsyncRead + tokio::io::AsyncWrite + Unpin,
    {
        let Some(StreamSession::Exec { handle, tty }) = self.rt.take_stream_session(token) else {
            tracing::warn!(%token, "exec token unknown or consumed");
            return Ok(());
        };
        let framed = chosen.framed();
        let ExecHandle {
            pid: _,
            stdin,
            stdout,
            stderr,
            signal,
            resize,
            exit: _,
        } = handle;
        let (in_tx, mut in_rx) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
        let writer_task = tokio::spawn(async move {
            if let Some(mut stdin) = stdin {
                while let Some(chunk) = in_rx.recv().await {
                    if stdin.write_all(&chunk).await.is_err() {
                        break;
                    }
                }
            }
        });
        let (out_tx, mut out_rx) = tokio::sync::mpsc::unbounded_channel::<(u8, Vec<u8>)>();
        let pump = |stream: std::pin::Pin<Box<dyn AsyncRead + Send + Unpin>>,
                    id: u8,
                    tx: tokio::sync::mpsc::UnboundedSender<(u8, Vec<u8>)>| {
            tokio::spawn(async move {
                let mut stream = stream;
                let mut buf = vec![0_u8; 8192];
                loop {
                    match stream.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            let Some(chunk) = buf.get(..n) else {
                                break;
                            };
                            if tx.send((id, chunk.to_vec())).is_err() {
                                break;
                            }
                        }
                    }
                }
            })
        };
        let stdout_task = pump(stdout, STREAM_STDOUT, out_tx.clone());
        let stderr_task = (!tty).then(|| pump(stderr, STREAM_STDERR, out_tx.clone()));
        drop(out_tx);
        loop {
            let msg = tokio::select! {
                out = out_rx.recv() => match out {
                    Some((id, data)) => {
                        if ws.send(frame(id, &data, framed)).await.is_err() {
                            break;
                        }
                        continue;
                    }
                    None => break,
                },
                frame = ws.next() => match frame {
                    Some(Ok(Message::Binary(bytes))) => bytes,
                    Some(Ok(Message::Close(_)) | Err(_)) | None => break,
                    Some(Ok(_)) => continue,
                },
            };
            match unframe(&msg, framed) {
                Some((STREAM_STDIN, payload)) => {
                    let _ = in_tx.send(payload.to_vec());
                }
                Some((STREAM_RESIZE, payload)) => {
                    if let Some((cols, rows)) = terminal_size(payload) {
                        let _ = resize(cols, rows);
                    }
                }
                _ => {}
            }
        }
        // The exec process dies with its client: nothing can read its
        // streams once the WebSocket is gone.
        let _ = signal(9);
        writer_task.abort();
        stdout_task.abort();
        if let Some(task) = stderr_task {
            task.abort();
        }
        Ok(())
    }

    async fn attach<S>(
        &self,
        mut ws: tokio_tungstenite::WebSocketStream<S>,
        token: &str,
        chosen: Chosen,
    ) -> anyhow::Result<()>
    where
        S: AsyncRead + tokio::io::AsyncWrite + Unpin,
    {
        let Some(StreamSession::Attach { log, stdin }) = self.rt.take_stream_session(token) else {
            tracing::warn!(%token, "attach token unknown or consumed");
            return Ok(());
        };
        let framed = chosen.framed();
        let mut reader = log;
        let mut pending: Vec<u8> = Vec::new();
        let mut buf = vec![0_u8; 8192];
        // The container log is CRI-formatted; each complete entry goes to
        // the WS channel of its stream.
        let stream_id = |stream: kri_core::logs::Stream| match stream {
            kri_core::logs::Stream::Stdout => STREAM_STDOUT,
            kri_core::logs::Stream::Stderr => STREAM_STDERR,
        };
        'read: loop {
            let (n, msg) = tokio::select! {
                read = reader.read(&mut buf) => match read {
                    Ok(0) | Err(_) => break 'read,
                    Ok(n) => (Ok::<usize, std::io::Error>(n), None),
                },
                frame = ws.next() => match frame {
                    None | Some(Ok(Message::Close(_)) | Err(_)) => break 'read,
                    Some(Ok(Message::Binary(bytes))) => (Err(std::io::ErrorKind::WouldBlock.into()), Some(bytes)),
                    Some(Ok(_)) => continue,
                },
            };
            if let Some(bytes) = msg
                && let Some(writer) = stdin.clone()
                && let Some((_id, payload)) = unframe(&bytes, framed)
            {
                let mut writer = writer;
                let _ = writer.write_all(payload).await;
                continue;
            }
            let Ok(n) = n else {
                continue;
            };
            if let Some(chunk) = buf.get(..n) {
                pending.extend_from_slice(chunk);
            }
            let (entries, used) = kri_core::logs::parse(&pending);
            pending.drain(..used);
            for entry in entries {
                let id = stream_id(entry.stream);
                if ws.send(frame(id, &entry.message, framed)).await.is_err() {
                    break 'read;
                }
            }
        }
        Ok(())
    }

    async fn port_forward<S>(
        &self,
        mut ws: tokio_tungstenite::WebSocketStream<S>,
        token: &str,
        chosen: Chosen,
    ) -> anyhow::Result<()>
    where
        S: AsyncRead + tokio::io::AsyncWrite + Unpin,
    {
        let framed = chosen.framed();
        let ports = self.rt.port_forward_ports(token).unwrap_or_default();
        let (relay_tx, mut relay_rx) = tokio::sync::mpsc::unbounded_channel::<(u8, Vec<u8>)>();
        let mut writers: BTreeMap<u8, tokio::net::tcp::OwnedWriteHalf> = BTreeMap::new();
        loop {
            let msg = tokio::select! {
                out = relay_rx.recv() => match out {
                    Some((id, data)) => {
                        if ws.send(frame(id, &data, framed)).await.is_err() {
                            break;
                        }
                        continue;
                    }
                    None => break,
                },
                frame = ws.next() => match frame {
                    Some(Ok(Message::Binary(bytes))) => bytes,
                    Some(Ok(Message::Close(_)) | Err(_)) | None => break,
                    Some(Ok(_)) => continue,
                },
            };
            let Some((id, payload)) = unframe(&msg, framed) else {
                continue;
            };
            if id == STREAM_CLOSE {
                if let Some(&stream) = payload.first() {
                    writers.remove(&stream);
                }
                continue;
            }
            if payload.is_empty() {
                continue;
            }
            if let Entry::Vacant(slot) = writers.entry(id) {
                // Stream 2i serves the i-th registered port.
                let Some(port) = ports.get(usize::from(id / 2)).copied() else {
                    let err = format!("unknown stream {id}");
                    let _ = ws
                        .send(frame(id.wrapping_add(1), err.as_bytes(), framed))
                        .await;
                    continue;
                };
                let Ok(conn) = self.rt.port_forward_stream(token, port).await else {
                    let err = format!("cannot connect to port {port}");
                    let _ = ws
                        .send(frame(id.wrapping_add(1), err.as_bytes(), framed))
                        .await;
                    continue;
                };
                let (mut read_half, write_half) = conn.into_split();
                slot.insert(write_half);
                let tx = relay_tx.clone();
                tokio::spawn(async move {
                    let mut buf = vec![0_u8; 8192];
                    loop {
                        match read_half.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                let Some(chunk) = buf.get(..n) else {
                                    break;
                                };
                                if tx.send((id, chunk.to_vec())).is_err() {
                                    break;
                                }
                            }
                        }
                    }
                });
            }
            if let Some(writer) = writers.get_mut(&id)
                && writer.write_all(payload).await.is_err()
            {
                writers.remove(&id);
            }
        }
        self.rt.drop_port_forward(token);
        Ok(())
    }
}

/// The terminal size a resize frame carries: JSON `{"Width":..,"Height":..}`.
fn terminal_size(payload: &[u8]) -> Option<(u16, u16)> {
    if payload.len() > 1024 {
        return None;
    }
    let value: serde_json::Value = serde_json::from_slice(payload).ok()?;
    let width = value
        .get("Width")
        .or_else(|| value.get("width"))?
        .as_u64()?;
    let height = value
        .get("Height")
        .or_else(|| value.get("height"))?
        .as_u64()?;
    if width == 0 || height == 0 {
        return None;
    }
    Some((u16::try_from(width).ok()?, u16::try_from(height).ok()?))
}
