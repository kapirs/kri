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
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use tokio_tungstenite::tungstenite::handshake::server::Request;
use tokio_tungstenite::tungstenite::protocol::Message;

use kri_core::io::{ExecHandle, RuntimeIo};
use kri_core::{CriRuntime, StreamSession};

/// The Kubernetes streaming protocols, highest preference first. The
/// port-forward names share the channel framing: each binary message
/// carries the stream id as its first byte.
const PROTOCOLS: [&str; 7] = [
    "v5.channel.k8s.io",
    "v4.channel.k8s.io",
    "v3.channel.k8s.io",
    "v2.channel.k8s.io",
    "v1.channel.k8s.io",
    "v2.portforward.k8s.io",
    "portforward.k8s.io",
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

/// The RFC 6455 magic GUID folded into the Sec-WebSocket-Accept value.
const WS_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
const WS_VERSION: &str = "13";
/// Max bytes of an upgrade request head; a real request is ~200.
const MAX_HEAD: usize = 16 * 1024;

/// `Sec-WebSocket-Accept` for a handshake key: base64(sha1(key + GUID)).
fn accept_key(key: &str) -> String {
    use base64::Engine as _;
    use sha1::Digest as _;
    let mut hasher = sha1::Sha1::new();
    hasher.update(key.as_bytes());
    hasher.update(WS_GUID.as_bytes());
    base64::engine::general_purpose::STANDARD.encode(hasher.finalize())
}

/// Read an HTTP request head (everything up to the blank line).
async fn read_head(tcp: &mut (impl AsyncRead + Unpin)) -> anyhow::Result<Vec<u8>> {
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0_u8; 1024];
    loop {
        if buf.len() > MAX_HEAD {
            anyhow::bail!("streaming request head exceeds {MAX_HEAD} bytes");
        }
        let n = tcp.read(&mut chunk).await?;
        if n == 0 {
            anyhow::bail!("connection closed mid upgrade request");
        }
        buf.extend_from_slice(chunk.get(..n).unwrap_or_default());
        if buf.windows(4).any(|w| w == b"\r\n\r\n") {
            return Ok(buf);
        }
    }
}

/// Complete a WebSocket upgrade handshake by hand: tungstenite's
/// `accept_hdr_async` hard-rejects non-GET requests, but the CRI
/// websocket port-forward client upgrades with POST (exec and attach
/// use GET), so any other method is our own rejection.
async fn accept_upgrade<S>(
    mut tcp: S,
    callback: impl FnOnce(&Request, HandshakeResponse) -> Result<HandshakeResponse, HandshakeError>,
) -> anyhow::Result<tokio_tungstenite::WebSocketStream<S>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let head = read_head(&mut tcp).await?;
    let mut headers = [httparse::EMPTY_HEADER; 32];
    let mut request = httparse::Request::new(&mut headers);
    request
        .parse(&head)
        .map_err(|e| anyhow::anyhow!("malformed streaming request: {e}"))?;
    let Some(method) = request.method else {
        anyhow::bail!("malformed streaming request: no method");
    };
    if method != "GET" && method != "POST" {
        let _ = tcp
            .write_all(b"HTTP/1.1 405 Method Not Allowed\r\nConnection: close\r\n\r\n")
            .await;
        anyhow::bail!("streaming upgrade requires GET or POST, got {method}");
    }
    let mut key: Option<&[u8]> = None;
    let mut version_ok = false;
    let mut upgrade_ok = false;
    let mut offered_protocols: Vec<&str> = Vec::new();
    for header in request.headers {
        match header.name.to_ascii_lowercase().as_str() {
            "sec-websocket-key" => key = Some(header.value),
            "sec-websocket-version" => version_ok = header.value == WS_VERSION.as_bytes(),
            "upgrade" => upgrade_ok = header.value.eq_ignore_ascii_case(b"websocket"),
            "sec-websocket-protocol" => {
                offered_protocols.extend(header.value.split(|b| *b == b',').map(|p| {
                    // Header bytes are ASCII in practice; trim spaces.
                    let mut slice = p;
                    while let Some((first, rest)) = slice.split_first()
                        && first.is_ascii_whitespace()
                    {
                        slice = rest;
                    }
                    while let Some((last, rest)) = slice.split_last()
                        && last.is_ascii_whitespace()
                    {
                        slice = rest;
                    }
                    std::str::from_utf8(slice).unwrap_or_default()
                }));
            }
            _ => {}
        }
    }
    let reject =
        |reason: &str| -> anyhow::Error { anyhow::anyhow!("streaming upgrade rejected: {reason}") };
    let key = key.ok_or_else(|| reject("missing Sec-WebSocket-Key"))?;
    let key = std::str::from_utf8(key).map_err(|_| reject("Sec-WebSocket-Key is not UTF-8"))?;
    if !version_ok {
        return Err(reject("unsupported Sec-WebSocket-Version"));
    }
    if !upgrade_ok {
        return Err(reject("Upgrade is not websocket"));
    }
    let path = request.path.unwrap_or_default();
    // The rebuilt request is what the negotiation callback sees: carry
    // the offered subprotocols through, or the response never echoes
    // one and the client rejects the upgrade.
    let mut builder = Request::builder().method(method).uri(path);
    for offered in &offered_protocols {
        builder = builder.header("sec-websocket-protocol", *offered);
    }
    let request = builder
        .body(())
        .map_err(|e| anyhow::anyhow!("streaming request: {e}"))?;
    let response = HandshakeResponse::builder()
        .status(http::StatusCode::SWITCHING_PROTOCOLS)
        .header("Upgrade", "websocket")
        .header("Connection", "Upgrade")
        .header("Sec-WebSocket-Accept", accept_key(key))
        .body(())
        .map_err(|e| anyhow::anyhow!("streaming response: {e}"))?;
    let response = callback(&request, response)
        .map_err(|e| anyhow::anyhow!("streaming handshake rejected: {e:?}"))?;
    let (parts, ()) = response.into_parts();
    let reason = parts.status.canonical_reason().unwrap_or_default();
    let mut wire = format!("HTTP/1.1 {} {reason}\r\n", parts.status.as_u16());
    for (name, value) in &parts.headers {
        wire.push_str(name.as_str());
        wire.push_str(": ");
        wire.push_str(&String::from_utf8_lossy(value.as_bytes()));
        wire.push_str("\r\n");
    }
    wire.push_str("\r\n");
    tcp.write_all(wire.as_bytes()).await?;
    tcp.flush().await?;
    Ok(tokio_tungstenite::WebSocketStream::from_raw_socket(
        tcp,
        tokio_tungstenite::tungstenite::protocol::Role::Server,
        None,
    )
    .await)
}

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

/// Answer the client's liveness probe: the k8s websocket streamer sends
/// pings on a timer and drops the connection if a pong never comes, and
/// tungstenite only queues the pong — without an explicit send it never
/// leaves while the stream is idle.
async fn reply_ping(
    ws: &mut tokio_tungstenite::WebSocketStream<impl AsyncRead + AsyncWrite + Unpin>,
    payload: &[u8],
) {
    let _ = ws.send(Message::Pong(payload.to_vec())).await;
}

/// End the stream with a proper close frame. The code MUST be 1000
/// explicitly: a status-less close frame is reported by the client as
/// 1005, and the Kubernetes streamer only maps 1000 (normal closure) to
/// end-of-stream — anything else, including 1005, is treated as an
/// aborted connection and the collected output is discarded.
async fn close_clean(
    ws: &mut tokio_tungstenite::WebSocketStream<impl AsyncRead + AsyncWrite + Unpin>,
) {
    let close = tokio_tungstenite::tungstenite::protocol::CloseFrame {
        code: tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode::Normal,
        reason: std::borrow::Cow::Borrowed(""),
    };
    if let Err(e) = ws.send(Message::Close(Some(close))).await {
        tracing::debug!(error = %e, "streaming close frame failed to send");
    }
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
        let ws = accept_upgrade(tcp, callback).await?;
        tracing::debug!("handshake complete");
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
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let Some(StreamSession::Exec { handle, tty }) = self.rt.take_stream_session(token) else {
            tracing::warn!(%token, "exec token unknown or consumed");
            return Ok(());
        };
        tracing::debug!(%token, "exec session taken");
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
        tracing::debug!(%token, "exec pumps running");
        let mut why = "out closed";
        loop {
            let msg = tokio::select! {
                out = out_rx.recv() => match out {
                    Some((id, data)) => {
                        if ws.send(frame(id, &data, framed)).await.is_err() {
                            why = "send failed";
                            break;
                        }
                        continue;
                    }
                    None => break,
                },
                frame = ws.next() => match frame {
                    Some(Ok(Message::Binary(bytes))) => bytes,
                    Some(Ok(Message::Close(_)) | Err(_)) | None => {
                        why = "client closed";
                        break;
                    }
                    Some(Ok(Message::Ping(payload))) => {
                        reply_ping(&mut ws, &payload).await;
                        continue;
                    }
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
        close_clean(&mut ws).await;
        tracing::debug!(why, token, "exec stream ended");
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
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let Some(StreamSession::Attach {
            log,
            stdin,
            container_id,
        }) = self.rt.take_stream_session(token)
        else {
            tracing::warn!(%token, "attach token unknown or consumed");
            return Ok(());
        };
        let framed = chosen.framed();
        tracing::debug!(framed, "attach session streaming");
        let mut reader = log;
        let mut stdin = stdin;
        // The session ends when the container exits — most often because
        // the client closed stdin and the payload hit EOF.
        let mut exit = std::pin::pin!(self.rt.wait_container_exit(&container_id));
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
                    Some(Ok(Message::Ping(payload))) => {
                        reply_ping(&mut ws, &payload).await;
                        continue;
                    }
                    Some(Ok(_)) => continue,
                },
                code = &mut exit => {
                    tracing::debug!(code, "attach container exited");
                    break 'read;
                }
            };
            if let Some(bytes) = msg {
                let Some((id, payload)) = unframe(&bytes, framed) else {
                    continue;
                };
                if id == STREAM_CLOSE {
                    // The client is done writing: closing the pipe
                    // gives the payload EOF, which ends the container
                    // and with it this session. Dropping the clone is
                    // not enough — the registry holds another.
                    if let Some(writer) = stdin.take() {
                        writer.close();
                    }
                    continue;
                }
                if let Some(writer) = stdin.as_mut() {
                    tracing::debug!(len = payload.len(), "attach stdin frame");
                    if let Err(e) = writer.write_all(payload).await {
                        tracing::debug!(error = %e, "attach stdin write failed");
                    }
                }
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
            tracing::debug!(
                entries = entries.len(),
                raw = ?buf.get(..n).map(String::from_utf8_lossy),
                "attach log chunk"
            );
            for entry in entries {
                let id = stream_id(entry.stream);
                if ws.send(frame(id, &entry.message, framed)).await.is_err() {
                    break 'read;
                }
            }
        }
        close_clean(&mut ws).await;
        Ok(())
    }

    async fn port_forward<S>(
        &self,
        mut ws: tokio_tungstenite::WebSocketStream<S>,
        token: &str,
        chosen: Chosen,
    ) -> anyhow::Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin,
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
                    Some(Ok(Message::Ping(payload))) => {
                        reply_ping(&mut ws, &payload).await;
                        continue;
                    }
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
        close_clean(&mut ws).await;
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

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )]

    use super::*;

    const KEY: &str = "dGhlIHNhbXBsZSBub25jZQ==";

    fn head(method: &str, extra: &str) -> String {
        format!(
            "{method} /portforward/tok HTTP/1.1\r\n\
             Host: localhost\r\n\
             Upgrade: websocket\r\n\
             Connection: Upgrade\r\n\
             Sec-WebSocket-Version: 13\r\n\
             Sec-WebSocket-Key: {KEY}\r\n{extra}\r\n"
        )
    }

    /// One upgrade attempt over a duplex socket: returns the raw 101
    /// (or error) response the server wrote.
    #[allow(clippy::result_large_err)] // the handshake error type is tungstenite's
    async fn upgrade(head: &str) -> anyhow::Result<Vec<u8>> {
        let (client, server) = tokio::io::duplex(4096);
        let task = tokio::spawn(async move {
            accept_upgrade(server, |req, resp| Ok(negotiate(req, resp)))
                .await
                .map(|ws: tokio_tungstenite::WebSocketStream<_>| ws)
        });
        let mut client = client;
        client.write_all(head.as_bytes()).await.unwrap();
        let mut out = Vec::new();
        let mut buf = [0_u8; 512];
        loop {
            let read =
                tokio::time::timeout(std::time::Duration::from_secs(2), client.read(&mut buf));
            let n = read.await.unwrap().unwrap();
            if n == 0 {
                break;
            }
            out.extend_from_slice(&buf[..n]);
            if out.windows(4).any(|w| w == b"\r\n\r\n") {
                break;
            }
        }
        task.await.unwrap()?;
        Ok(out)
    }

    /// RFC 6455 §4.2.2's worked example fixes the accept value for a
    /// known key.
    #[test]
    fn accept_key_matches_rfc6455_example() {
        assert_eq!(accept_key(KEY), "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=");
    }

    /// CRI websocket port-forward upgrades with POST: it must complete
    /// exactly like a GET, echoing the RFC accept value.
    #[tokio::test]
    async fn post_upgrade_completes() -> anyhow::Result<()> {
        let response = upgrade(&head("POST", "")).await?;
        let response = String::from_utf8(response)?;
        assert!(response.starts_with("HTTP/1.1 101 "), "{response}");
        assert!(
            response
                .to_lowercase()
                .contains("sec-websocket-accept: s3pplmbitxaq9kygzzhzrbk+xoo=")
        );
        Ok(())
    }

    #[tokio::test]
    async fn get_upgrade_completes() -> anyhow::Result<()> {
        let response = upgrade(&head("GET", "")).await?;
        assert!(String::from_utf8(response)?.starts_with("HTTP/1.1 101 "));
        Ok(())
    }

    /// Methods outside the CRI set (exec/attach use GET, port-forward
    /// POST) are rejected before the socket is upgraded.
    #[tokio::test]
    async fn put_upgrade_is_rejected() {
        assert!(upgrade(&head("PUT", "")).await.is_err());
    }

    /// A request without Sec-WebSocket-Key is not a websocket upgrade.
    #[tokio::test]
    async fn missing_key_is_rejected() {
        let head = "GET /exec/tok HTTP/1.1\r\nUpgrade: websocket\r\n\r\n";
        assert!(upgrade(head).await.is_err());
    }
}
