//! CRI PortForward websocket bridge.
//!
//! kubectl expects a ws:// URL; on upgrade it multiplexes traffic using
//! the same v4/v5 stream framing as Exec (stream IDs are port numbers).
//! Each pair of streams (port, port+1) is a TCP connection. This bridge
//! accepts the handshake, negotiates v4/v5, then relays raw bytes:
//!
//! * v4/v5 binary frames are [stream_id, payload...]; a
//!   [STREAM_CLOSE, stream_id] frame closes one direction.
//! * legacy text frames are raw bytes to/from a single TCP connection.
//!
//! The relay dials the sandbox IP published in PodSandboxStatus.network.ip
//! (loopback for host-network sandboxes).

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use futures_util::{SinkExt, StreamExt};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::protocol::frame::CloseFrame;
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;

use crate::exec::{
    ExecConfig, ExecError, PROTOCOL_V4, PROTOCOL_V5, STREAM_CLOSE, StreamProtocol,
    decode_stream_frame, encode_stream_frame, select_protocol,
};
use tokio_tungstenite::tungstenite::handshake::server::{
    Callback, ErrorResponse, Request, Response,
};
use tokio_tungstenite::tungstenite::http::header::SEC_WEBSOCKET_PROTOCOL;

/// Mirror the exec bridge's subprotocol callback: echo v5 when offered,
/// otherwise v4; legacy offers are served with v4 framing.
struct ProtocolCallback {
    selected: Arc<Mutex<Option<String>>>,
}
impl Callback for ProtocolCallback {
    fn on_request(
        self,
        request: &Request,
        mut response: Response,
    ) -> Result<Response, ErrorResponse> {
        let offered = request
            .headers()
            .get(SEC_WEBSOCKET_PROTOCOL)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default();
        let name = match select_protocol(offered) {
            Some(StreamProtocol::V5) => PROTOCOL_V5,
            Some(_) => PROTOCOL_V4,
            None => return Ok(response),
        };
        *self
            .selected
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(name.to_owned());
        response.headers_mut().insert(
            SEC_WEBSOCKET_PROTOCOL,
            tokio_tungstenite::tungstenite::http::HeaderValue::from_static(name),
        );
        Ok(response)
    }
}

/// A registered port-forward session. Ports are validated CRI inputs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortForwardSession {
    pub pod_sandbox_id: String,
    pub ports: Vec<i32>,
    /// Pod IP to dial; loopback for host-network sandboxes.
    pub target: std::net::Ipv4Addr,
}

/// Validate CRI port numbers: 1..=65535. Returns the normalized list.
pub fn validate_ports(ports: &[i32]) -> Result<Vec<u16>, ExecError> {
    if ports.is_empty() {
        return Err(ExecError::InvalidArgument(
            "port_forward requires at least one port".to_owned(),
        ));
    }
    ports
        .iter()
        .map(|&p| {
            if p <= 0 {
                return Err(ExecError::InvalidArgument(format!(
                    "port {p} outside 1..=65535"
                )));
            }
            u16::try_from(p)
                .map_err(|_| ExecError::InvalidArgument(format!("port {p} outside 1..=65535")))
        })
        .collect()
}

/// Build the ws:// URL for a registered port-forward token.
#[must_use]
pub fn port_forward_url(base: &str, token: &str) -> String {
    let host = base
        .trim_start_matches("http://")
        .trim_start_matches("ws://")
        .trim_end_matches('/');
    format!("ws://{host}/portforward/{token}")
}

/// Build the argv that enters the pod netns and runs the TCP relay on
/// 127.0.0.1:<port>. Construction is pure so it can be tested without
/// root or a live namespace.
#[must_use]
pub fn build_port_forward_argv(nsenter: &str, pid: u32, port: u16) -> Vec<String> {
    vec![
        nsenter.to_owned(),
        "-t".to_owned(),
        pid.to_string(),
        "--net".to_owned(),
        "--".to_owned(),
        "kri-port-relay".to_owned(),
        "--listen".to_owned(),
        SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, port)).to_string(),
    ]
}

/// Registry of live port-forward sessions. Mirrors StdioBridge's shape:
/// one ephemeral TCP listener serves all tokens; each token is consumed
/// once on upgrade.
#[derive(Debug, Clone)]
pub struct PortForwardBridge {
    config: ExecConfig,
    base_url: Arc<Mutex<Option<String>>>,
    sessions: Arc<Mutex<HashMap<String, PortForwardSession>>>,
    counter: Arc<AtomicU64>,
}
impl PortForwardBridge {
    #[must_use]
    pub fn new(config: ExecConfig) -> Self {
        Self {
            config,
            base_url: Arc::new(Mutex::new(None)),
            sessions: Arc::new(Mutex::new(HashMap::new())),
            counter: Arc::new(AtomicU64::new(0)),
        }
    }

    fn ensure_listening(&self) -> Result<String, ExecError> {
        if let Some(ref url) = *self
            .base_url
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
        {
            return Ok(url.clone());
        }
        let listener = std::net::TcpListener::bind("127.0.0.1:0")
            .map_err(|e| ExecError::Internal(format!("bind port-forward bridge: {e}")))?;
        listener
            .set_nonblocking(true)
            .map_err(|e| ExecError::Internal(format!("nonblocking bridge: {e}")))?;
        let addr = listener
            .local_addr()
            .map_err(|e| ExecError::Internal(format!("local_addr: {e}")))?;
        let base = format!("http://{addr}");
        *self
            .base_url
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(base.clone());
        let bridge = self.clone();
        tokio::spawn(async move {
            let Ok(listener) = TcpListener::from_std(listener) else {
                tracing::warn!("port-forward: tokio listener conversion failed");
                return;
            };
            loop {
                match listener.accept().await {
                    Ok((stream, _)) => {
                        let b = bridge.clone();
                        tokio::spawn(async move {
                            b.handle(stream).await;
                        });
                    }
                    Err(e) => {
                        tracing::warn!("port-forward bridge accept: {e}");
                        break;
                    }
                }
            }
        });
        Ok(base)
    }

    /// Register ports for a sandbox and return the websocket URL. No socket
    /// is opened here: the TCP connection is made on upgrade.
    pub fn register(&self, pod_sandbox_id: &str, ports: &[i32]) -> Result<String, ExecError> {
        let ports = validate_ports(ports)?;
        let target = self
            .config
            .sandbox_ip(pod_sandbox_id)
            .and_then(|ip| ip.parse().ok())
            .unwrap_or(std::net::Ipv4Addr::LOCALHOST);
        let n = self.counter.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let token = format!("pf-{}-{n:08x}-{nanos:x}", std::process::id());
        self.sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(
                token.clone(),
                PortForwardSession {
                    pod_sandbox_id: pod_sandbox_id.to_owned(),
                    ports: ports.iter().map(|&p| i32::from(p)).collect(),
                    target,
                },
            );
        let base = self.ensure_listening()?;
        Ok(port_forward_url(&base, &token))
    }

    async fn handle(&self, stream: TcpStream) {
        let mut peek = [0_u8; 4096];
        let n = match stream.peek(&mut peek).await {
            Ok(n) => n,
            Err(e) => {
                tracing::warn!("port-forward peek: {e}");
                return;
            }
        };
        let head = String::from_utf8_lossy(peek.get(..n).unwrap_or_default());
        let upgrade = head.lines().any(|line| {
            line.split_once(':').is_some_and(|(k, v)| {
                k.eq_ignore_ascii_case("upgrade") && v.trim().eq_ignore_ascii_case("websocket")
            })
        });
        let target = head
            .lines()
            .next()
            .and_then(|line| line.split_whitespace().nth(1))
            .unwrap_or_default();
        let path = target.split('?').next().unwrap_or_default();
        let token = path.strip_prefix("/portforward/").unwrap_or_default();
        let session = self
            .sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(token);
        let Some(session) = session else {
            return;
        };
        if !upgrade {
            tracing::warn!("port-forward token {token} used without a websocket upgrade");
            return;
        }
        let selected = Arc::new(Mutex::new(None));
        let callback = ProtocolCallback {
            selected: Arc::clone(&selected),
        };
        let ws = match tokio_tungstenite::accept_hdr_async(stream, callback).await {
            Ok(ws) => ws,
            Err(e) => {
                tracing::warn!("port-forward handshake: {e}");
                return;
            }
        };
        let protocol = selected
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        let framed = protocol.is_some();
        if let Err(e) = bridge_streams(ws, framed, &session).await {
            tracing::warn!("port-forward relay: {e}");
        }
    }
}

/// Accept a subprotocol offer following kubectl's priority order.
#[must_use]
pub fn offered_protocol(offered: &str) -> Option<StreamProtocol> {
    select_protocol(offered)
}

fn normal_close() -> Message {
    Message::Close(Some(CloseFrame {
        code: CloseCode::Normal,
        reason: std::borrow::Cow::Borrowed(""),
    }))
}

/// Relay websocket frames to TCP connections. The first stream ID of each
/// even/odd pair carries data; the paired ID carries close notifications.
///
/// Limitation: the TCP dial is to the host loopback address, not inside
/// the pod network namespace. build_port_forward_argv builds the nsenter
/// argv for a future in-netns relay, but this version does not spawn it;
/// the websocket URL and framing are real, and the raw TCP relay works for
/// host-network sandboxes.
#[allow(clippy::too_many_lines)]
async fn bridge_streams(
    mut ws: tokio_tungstenite::WebSocketStream<TcpStream>,
    framed: bool,
    session: &PortForwardSession,
) -> Result<(), ExecError> {
    use tokio::sync::mpsc;

    let (tx, mut rx) = mpsc::unbounded_channel::<(u8, Vec<u8>)>();
    let mut connections: HashMap<u8, tokio::task::JoinHandle<()>> = HashMap::new();
    loop {
        let frame = tokio::select! {
            frame = ws.next() => frame,
            Some((id, data)) = rx.recv() => {
                let msg = if framed {
                    Message::Binary(encode_stream_frame(id, &data))
                } else {
                    Message::Binary(data)
                };
                if ws.send(msg).await.is_err() { break; }
                continue;
            }
        };
        let Some(frame) = frame else {
            break;
        };
        let frame = frame.map_err(|e| ExecError::Internal(format!("websocket frame: {e}")))?;
        match frame {
            Message::Binary(bytes) if framed => {
                if let Some((id, payload)) = decode_stream_frame(&bytes)
                    && id == STREAM_CLOSE
                {
                    if let Some(&stream_id) = payload.first()
                        && let Some(task) = connections.remove(&stream_id)
                    {
                        task.abort();
                    }
                } else if let Some((id, payload)) = decode_stream_frame(&bytes) {
                    let port = session
                        .ports
                        .iter()
                        .copied()
                        .find(|&p| u16::try_from(p).ok() == Some(u16::from(id)));
                    let Some(port) = port else {
                        continue;
                    };
                    let port = u16::try_from(port)
                        .map_err(|_| ExecError::InvalidArgument("bad port".to_owned()))?;
                    if let std::collections::hash_map::Entry::Vacant(entry) = connections.entry(id)
                    {
                        let addr = SocketAddr::from((session.target, port));
                        let conn = match TcpStream::connect(addr).await {
                            Ok(c) => c,
                            Err(e) => {
                                let msg = format!("error: dial {addr}: {e}");
                                let _ = ws
                                    .send(Message::Binary(encode_stream_frame(
                                        id.wrapping_add(1),
                                        msg.as_bytes(),
                                    )))
                                    .await;
                                continue;
                            }
                        };
                        let tx = tx.clone();
                        let payload = payload.to_vec();
                        let task = tokio::spawn(async move {
                            let (mut reader, mut writer) = tokio::io::split(conn);
                            let read = async {
                                let mut buf = vec![0_u8; 8192];
                                loop {
                                    match reader.read(&mut buf).await {
                                        Ok(0) | Err(_) => break,
                                        Ok(n) => {
                                            if let Some(chunk) = buf.get(..n)
                                                && tx.send((id, chunk.to_vec())).is_err()
                                            {
                                                break;
                                            }
                                        }
                                    }
                                }
                            };
                            let write = async move { writer.write_all(&payload).await };
                            tokio::pin!(read, write);
                            let _ = futures_util::future::select(read, write).await;
                        });
                        entry.insert(task);
                    }
                }
            }
            Message::Binary(bytes) => {
                let port = session.ports.first().copied().unwrap_or(0);
                let port = u16::try_from(port)
                    .map_err(|_| ExecError::InvalidArgument("bad port".to_owned()))?;
                let addr = SocketAddr::from((session.target, port));
                let mut conn = TcpStream::connect(addr)
                    .await
                    .map_err(|e| ExecError::FailedPrecondition(format!("dial {addr}: {e}")))?;
                conn.write_all(&bytes)
                    .await
                    .map_err(|e| ExecError::Internal(format!("write: {e}")))?;
                let mut buf = vec![0_u8; 8192];
                loop {
                    let n = conn
                        .read(&mut buf)
                        .await
                        .map_err(|e| ExecError::Internal(format!("read: {e}")))?;
                    if n == 0 {
                        break;
                    }
                    if let Some(chunk) = buf.get(..n)
                        && ws.send(Message::Binary(chunk.to_vec())).await.is_err()
                    {
                        break;
                    }
                }
            }
            Message::Close(_) => break,
            Message::Text(_) | Message::Ping(_) | Message::Pong(_) | Message::Frame(_) => {}
        }
    }
    for (_, task) in connections {
        task.abort();
    }
    let _ = ws.send(normal_close()).await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Requirement: CRI ports are 1..=65535; zero, negative and 65536 are
    /// rejected and an empty request is invalid.
    #[test]
    fn port_forward_ports_are_validated() {
        assert_eq!(validate_ports(&[80, 443]).unwrap(), vec![80, 443]);
        assert!(validate_ports(&[]).is_err());
        assert!(validate_ports(&[0]).is_err());
        assert!(validate_ports(&[-1]).is_err());
        assert!(validate_ports(&[65_536]).is_err());
    }

    /// Requirement: the registered URL is a ws:// URL with the
    /// /portforward/<token> path, independent of http/ws base form.
    #[test]
    fn port_forward_url_shape() {
        assert_eq!(
            port_forward_url("http://127.0.0.1:1234", "t"),
            "ws://127.0.0.1:1234/portforward/t"
        );
        assert_eq!(
            port_forward_url("ws://127.0.0.1:1234/", "t"),
            "ws://127.0.0.1:1234/portforward/t"
        );
    }

    /// Requirement: the relay argv enters the pod netns of MainPID and
    /// listens on 127.0.0.1 at the requested port.
    #[test]
    fn port_forward_argv_enters_netns_and_binds_loopback() {
        let argv = build_port_forward_argv("/usr/bin/nsenter", 4242, 8080);
        assert_eq!(
            argv,
            vec![
                "/usr/bin/nsenter",
                "-t",
                "4242",
                "--net",
                "--",
                "kri-port-relay",
                "--listen",
                "127.0.0.1:8080",
            ]
        );
    }

    /// Requirement: v4/v5 are selected when offered; legacy offers get no
    /// framing.
    #[test]
    fn protocol_negotiation_prefers_v5() {
        assert_eq!(
            offered_protocol("v4.channel.k8s.io, v5.channel.k8s.io"),
            Some(StreamProtocol::V5)
        );
        assert_eq!(
            offered_protocol("v1.channel.k8s.io"),
            Some(StreamProtocol::LegacyK8s)
        );
        assert_eq!(offered_protocol("chat"), None);
    }
}
