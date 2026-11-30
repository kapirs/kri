//! Exec / attach support for the hybrid backend.
//!
//! Each container is an OCI bundle executed by crun. crun owns exec: it
//! enters the container's namespaces and applies the OCI identity and
//! seccomp from config.json. No nsenter/setpriv fallback is used.
//!
//! Attach streams the container's real stdout/stderr log file on the CRI
//! stdout stream.
//!
//! # Interactive WebSocket bridge
//!
//! CRI `Exec`/`Attach` normally hand back a URL speaking the Kubernetes
//! streaming protocol. Since Kubernetes 1.36 (KEP-4006) kubectl uses
//! WebSockets instead of SPDY. This module exposes a *WebSocket bridge*
//! implementing that protocol so kubectl (or any WebSocket client) can
//! connect for a fully interactive shell, while browsers still get a
//! dependency-free HTML terminal:
//!
//! * `ws://127.0.0.1:<port>/exec/<token>` — on upgrade, the registered
//!   nsenter'd command is spawned with stdio piped. When the client offers
//!   the `v5.channel.k8s.io` / `v4.channel.k8s.io` (or older) WebSocket
//!   subprotocol, binary frames are prefixed with a stream ID byte
//!   (0=stdin, 1=stdout, 2=stderr, 3=resize, 4=error) exactly as kubectl's
//!   `client-go/tools/remotecommand` expects; v5 additionally understands
//!   the `StreamClose` signal. The error stream carries a JSON
//!   `metav1.Status` on exit. Clients that offer no subprotocol get the
//!   legacy plain-text frames: WS text/binary input goes to the child's
//!   stdin, stdout/stderr come back as binary frames, and a JSON control
//!   frame like `{"type":"resize","cols":N,"rows":N}` best-effort resizes
//!   the TTY via `stty` inside the container.
//! * `ws://127.0.0.1:<port>/attach/<token>` — streams the container log file
//!   (`journalctl -f -n 100 -o cat -u <unit>`) on the stdout stream when
//!   a Kubernetes subprotocol was negotiated, plain text frames otherwise.
//! * `GET /` — a self-contained, dependency-free HTML terminal page.
//!
//! Subprotocol selection follows kubectl's priority order: v5, v4, v3,
//! v2, v1. We implement v5 (v4 plus the close signal) and v4; older
//! subprotocols are accepted and served with v4 framing as a best effort.
//!
//! The legacy raw-HTTP stdio path is retained for ExecSync and for a
//! non-upgrade HTTP client: `POST /exec/<token>` sends the request body
//! as stdin and returns stdout+stderr; `GET /attach/<token>` returns a
//! chunked container-log stream.
//!
//! The bridge binds a fresh loopback TCP port per process and keeps a
//! registry of one-shot session tokens, so a caller can only reach the
//! exact command it was handed a URL for.

use std::borrow::Cow;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use futures_util::{SinkExt, StreamExt};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::process::{Child, Command};
use tokio::sync::OnceCell;
use tokio_tungstenite::accept_hdr_async;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::handshake::server::{
    Callback, ErrorResponse, Request, Response,
};
use tokio_tungstenite::tungstenite::http;
use tokio_tungstenite::tungstenite::protocol::frame::CloseFrame;
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;

pub const OUTPUT_CAP: usize = 16 * 1024 * 1024;
const MAX_HEADER_BYTES: usize = 16 * 1024;
const MAX_CONTROL_FRAME: usize = 4096;
const JOURNALCTL: &str = "journalctl";
const TAIL: &str = "tail";

// ---- Kubernetes WebSocket stream protocol (KEP-4006) ----------------------
//
// kubectl (client-go/tools/remotecommand/websocket.go) offers these
// subprotocols in priority order; the server echoes the one it selects in
// Sec-WebSocket-Protocol. Binary frames carry a stream-ID byte followed by
// the payload. See k8s.io/apimachinery/pkg/util/remotecommand.StreamType.
pub const STREAM_STDIN: u8 = 0;
pub const STREAM_STDOUT: u8 = 1;
pub const STREAM_STDERR: u8 = 2;
pub const STREAM_RESIZE: u8 = 3;
pub const STREAM_ERROR: u8 = 4;
/// V5 close-signal stream byte, sent as `[StreamClose, stream_id]`.
pub const STREAM_CLOSE: u8 = 255;

pub const PROTOCOL_V5: &str = "v5.channel.k8s.io";
pub const PROTOCOL_V4: &str = "v4.channel.k8s.io";
pub const PROTOCOL_V3: &str = "v3.channel.k8s.io";
pub const PROTOCOL_V2: &str = "v2.channel.k8s.io";
pub const PROTOCOL_V1: &str = "v1.channel.k8s.io";
/// kubectl's priority order (highest first).
pub const KUBERNETES_PROTOCOLS: [&str; 5] = [
    PROTOCOL_V5,
    PROTOCOL_V4,
    PROTOCOL_V3,
    PROTOCOL_V2,
    PROTOCOL_V1,
];

/// The stream framing selected on a WebSocket upgrade. `None` keeps the
/// original plain-text browser terminal behavior.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamProtocol {
    V5,
    V4,
    /// A v1/v2/v3 offer is accepted and served with v4 framing.
    LegacyK8s,
}
impl StreamProtocol {
    /// Whether the peer understands byte-prefixed stream frames.
    #[must_use]
    pub fn is_framed(self) -> bool {
        matches!(self, Self::V5 | Self::V4 | Self::LegacyK8s)
    }
    /// Whether `[StreamClose, id]` signals are understood (V5 only).
    #[must_use]
    pub fn understands_close_signal(self) -> bool {
        matches!(self, Self::V5)
    }
}

/// Pick the highest-priority Kubernetes subprotocol present in a raw
/// `Sec-WebSocket-Protocol` header value. Header tokens are RFC 6455
/// comma-separated and case-insensitive (the registered names are lower
/// case, but clients vary).
#[must_use]
pub fn select_protocol(offered: &str) -> Option<StreamProtocol> {
    let tokens: Vec<&str> = offered.split(',').map(str::trim).collect();
    for (i, name) in KUBERNETES_PROTOCOLS.iter().enumerate() {
        if tokens.iter().any(|t| t.eq_ignore_ascii_case(name)) {
            return Some(match i {
                0 => StreamProtocol::V5,
                1 => StreamProtocol::V4,
                _ => StreamProtocol::LegacyK8s,
            });
        }
    }
    None
}

/// Encode one stream frame: first byte is the stream ID, the rest is data.
#[must_use]
pub fn encode_stream_frame(stream_id: u8, payload: &[u8]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(payload.len().saturating_add(1));
    frame.push(stream_id);
    frame.extend_from_slice(payload);
    frame
}

/// Encode a V5 stream-close signal frame: `[StreamClose, stream_id]`.
#[must_use]
pub fn encode_close_stream(stream_id: u8) -> Vec<u8> {
    vec![STREAM_CLOSE, stream_id]
}

/// Decode a stream frame. Returns the stream ID and payload. A
/// `[StreamClose, id]` frame is reported as `(STREAM_CLOSE, &[id])` so
/// callers can distinguish it from ordinary stream data.
#[must_use]
pub fn decode_stream_frame(frame: &[u8]) -> Option<(u8, &[u8])> {
    let (&id, rest) = frame.split_first()?;
    Some((id, rest))
}

/// `metav1.Status` for the error stream: success on a clean exit,
/// `NonZeroExitCode` with an ExitCode cause otherwise (mirrors client-go's
/// `errorDecoderV4`).
#[must_use]
pub fn error_stream_status(exit_code: i32) -> Vec<u8> {
    let (status, reason, causes, message) = if exit_code == 0 {
        ("Success", None, Vec::new(), "")
    } else {
        (
            "Failure",
            Some("NonZeroExitCode"),
            vec![serde_json::json!({
                "type": "ExitCode",
                "status": "Failure",
                "message": exit_code.to_string(),
            })],
            "command terminated with non-zero exit code",
        )
    };
    let mut map = serde_json::Map::new();
    map.insert("apiVersion".to_owned(), serde_json::Value::from("v1"));
    map.insert("kind".to_owned(), serde_json::Value::from("Status"));
    map.insert("status".to_owned(), serde_json::Value::from(status));
    map.insert("message".to_owned(), serde_json::Value::from(message));
    map.insert(
        "code".to_owned(),
        serde_json::Value::from(i32::from(exit_code != 0)),
    );
    if let Some(reason) = reason {
        map.insert("reason".to_owned(), serde_json::Value::from(reason));
        map.insert(
            "details".to_owned(),
            serde_json::json!({ "causes": causes }),
        );
    }
    serde_json::to_vec(&serde_json::Value::Object(map)).unwrap_or_default()
}

/// A terminal size from the resize stream. kubectl sends JSON
/// `metav1.TerminalSize` (`Width`/`Height`); accept lowercase aliases
/// too for hand-written clients. Zero or missing dimensions are invalid.
#[must_use]
pub fn parse_terminal_size(text: &str) -> Option<(u16, u16)> {
    if text.len() > MAX_CONTROL_FRAME {
        return None;
    }
    let value: serde_json::Value = serde_json::from_str(text).ok()?;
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

/// Handshake callback: echoes the highest Kubernetes subprotocol the client
/// offered and records which framing to use for the connection.
#[derive(Debug, Clone)]
struct ProtocolCallback {
    selected: Arc<Mutex<Option<StreamProtocol>>>,
}
impl Callback for ProtocolCallback {
    fn on_request(
        self,
        request: &Request,
        mut response: Response,
    ) -> Result<Response, ErrorResponse> {
        let offered = request
            .headers()
            .get(http::header::SEC_WEBSOCKET_PROTOCOL)
            .and_then(|value| value.to_str().ok())
            .unwrap_or_default();
        if let Some(protocol) = select_protocol(offered) {
            // Serve v4 and older offers with v4 framing, which we implement;
            // echoing a lower version we don't actually speak would make
            // client-go dispatch to an incompatible decoder.
            let name = match protocol {
                StreamProtocol::V5 => PROTOCOL_V5,
                StreamProtocol::V4 | StreamProtocol::LegacyK8s => PROTOCOL_V4,
            };
            let value = http::HeaderValue::from_static(name);
            response
                .headers_mut()
                .insert(http::header::SEC_WEBSOCKET_PROTOCOL, value);
            if let Ok(mut guard) = self.selected.lock() {
                *guard = Some(protocol);
            }
        }
        Ok(response)
    }
}

/// Perform the WebSocket handshake, echoing the best Kubernetes
/// subprotocol when one was offered. `None` selects the legacy browser
/// terminal framing.
async fn accept_bridge_ws(
    stream: TcpStream,
) -> Result<
    (
        tokio_tungstenite::WebSocketStream<TcpStream>,
        Option<StreamProtocol>,
    ),
    Box<tokio_tungstenite::tungstenite::Error>,
> {
    let selected = Arc::new(Mutex::new(None));
    let callback = ProtocolCallback {
        selected: Arc::clone(&selected),
    };
    let ws = accept_hdr_async(stream, callback).await.map_err(Box::new)?;
    let protocol = selected.lock().map_or(None, |guard| *guard);
    Ok((ws, protocol))
}

#[derive(Debug)]
pub enum ExecError {
    FailedPrecondition(String),
    InvalidArgument(String),
    Internal(String),
    DeadlineExceeded(String),
}
impl std::fmt::Display for ExecError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::FailedPrecondition(m) => write!(f, "failed precondition: {m}"),
            Self::InvalidArgument(m) => write!(f, "invalid argument: {m}"),
            Self::Internal(m) => write!(f, "internal error: {m}"),
            Self::DeadlineExceeded(m) => write!(f, "deadline exceeded: {m}"),
        }
    }
}
impl std::error::Error for ExecError {}

/// Exec configuration: the crun engine is the single source of truth for
/// container PIDs and argv. No nsenter/setpriv fallback exists — exec
/// always goes through crun, which enters the container namespaces.
#[derive(Debug, Clone)]
pub struct ExecConfig {
    engine: Arc<crate::engine::CrunCriEngine>,
}
impl ExecConfig {
    #[must_use]
    pub fn new(engine: Arc<crate::engine::CrunCriEngine>) -> Self {
        Self { engine }
    }

    /// The crun argv for an exec against a container. Global options
    /// (--root, --bundle) precede the exec subcommand.
    #[must_use]
    pub fn exec_argv(&self, id: &str, cmd: &[String]) -> Vec<String> {
        self.engine.exec_argv(id, cmd)
    }

    /// The pod IP of a sandbox, for in-pod port forwarding.
    #[must_use]
    pub fn sandbox_ip(&self, id: &str) -> Option<String> {
        self.engine.sandbox_ip(id)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecOutcome {
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub exit_code: i32,
}

#[derive(Debug, Clone)]
enum Session {
    Exec {
        unit: String,
        pid: u32,
        uid: u32,
        gid: u32,
        cmd: Vec<String>,
    },
    Attach {
        unit: String,
        /// The container's real stdout/stderr file. When present, attach
        /// streams this file, which holds the container's stdout/stderr.
        log: Option<PathBuf>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ControlFrame {
    Resize { cols: u16, rows: u16 },
}

#[must_use]
pub fn parse_control_frame(text: &str) -> Option<ControlFrame> {
    if text.len() > MAX_CONTROL_FRAME {
        return None;
    }
    let value: serde_json::Value = serde_json::from_str(text).ok()?;
    if value.get("type")?.as_str()? != "resize" {
        return None;
    }
    let cols = u16::try_from(value.get("cols")?.as_u64()?).ok()?;
    let rows = u16::try_from(value.get("rows")?.as_u64()?).ok()?;
    if cols == 0 || rows == 0 {
        return None;
    }
    Some(ControlFrame::Resize { cols, rows })
}

fn normal_close() -> Message {
    Message::Close(Some(CloseFrame {
        code: CloseCode::Normal,
        reason: Cow::Borrowed(""),
    }))
}

/// Resolve a container PID from the engine's live state. crun exec does
/// not need this PID, but streaming callers use it to report status.
pub async fn main_pid(config: &ExecConfig, container_id: &str) -> Result<u32, ExecError> {
    let (_, pid, code) = config.engine.container_state(container_id).await;
    if pid == 0 || code.is_some() {
        return Err(ExecError::FailedPrecondition(format!(
            "container {container_id} is not running"
        )));
    }
    Ok(pid)
}

/// Build the crun exec argv for a container. crun enters the container's
/// namespaces and applies the OCI process identity and seccomp from the
/// bundle config.json.
#[must_use]
pub fn build_crun_exec_argv(
    engine: &crate::engine::CrunCriEngine,
    id: &str,
    cmd: &[String],
) -> Vec<String> {
    engine.exec_argv(id, cmd)
}

/// The single argv path for every exec/attach/resize: always crun.
fn argv_for_container(
    config: &ExecConfig,
    id: &str,
    _pid: u32,
    _uid: u32,
    _gid: u32,
    cmd: &[String],
) -> Vec<String> {
    config.exec_argv(id, cmd)
}

pub fn validate_cmd(cmd: &[String]) -> Result<(), ExecError> {
    if cmd.is_empty() || cmd.first().is_some_and(String::is_empty) {
        return Err(ExecError::InvalidArgument("empty command".to_owned()));
    }
    Ok(())
}
fn spawn(argv: &[String]) -> Result<Child, ExecError> {
    let (program, tail) = argv
        .split_first()
        .ok_or_else(|| ExecError::InvalidArgument("empty argv".to_owned()))?;
    Command::new(program)
        .args(tail)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .map_err(|e| ExecError::Internal(format!("spawn {program}: {e}")))
}

async fn apply_resize(
    config: &ExecConfig,
    unit: &str,
    pid: u32,
    uid: u32,
    gid: u32,
    cols: u16,
    rows: u16,
) {
    let argv = argv_for_container(
        config,
        unit,
        pid,
        uid,
        gid,
        &[
            "stty".to_owned(),
            "rows".to_owned(),
            rows.to_string(),
            "cols".to_owned(),
            cols.to_string(),
        ],
    );
    if let Ok(mut child) = spawn(&argv) {
        let _ = child.wait().await;
    }
}

const TERMINAL_HTML: &str = r#"<!doctype html>
<html><head><meta charset="utf-8"><title>CRI Exec Web Terminal</title>
<style>
 body{margin:0;background:#0b0e14;color:#d3d7cf;font:14px/1.4 monospace;height:100vh;display:flex;flex-direction:column}
 header{padding:8px 12px;background:#161b26;border-bottom:1px solid #31415a}
 #url{width:60%;background:#11151d;color:#d3d7cf;border:1px solid #31415a;padding:5px}
 button{background:#2b6cb0;color:#fff;border:0;padding:6px 12px;cursor:pointer}
 #out{flex:1;overflow:auto;padding:8px 12px;white-space:pre-wrap;word-break:break-all}
 #in{width:100%;box-sizing:border-box;background:#000;color:#8fce00;border:0;border-top:1px solid #31415a;padding:8px 12px;font:inherit;outline:none}
 small{color:#7a8699}
</style></head><body>
<header>CRI Exec Web Terminal — paste the ws:// URL and press Connect
 <small>(Send {"type":"resize","cols":N,"rows":N} as a text frame to resize)</small><br>
 <input id="url" placeholder="ws://127.0.0.1:PORT/exec/TOKEN"> <button id="connect">Connect</button>
 <span id="status">disconnected</span>
</header>
<pre id="out"></pre>
<input id="in" autocomplete="off" placeholder="type here…" disabled>
<script>
const out=document.getElementById('out'),input=document.getElementById('in');
const url=document.getElementById('url'),connect=document.getElementById('connect');
const status=document.getElementById('status');
let ws=null;
function append(s){out.textContent+=s;out.scrollTop=out.scrollHeight;}
connect.onclick=function(){
  if(ws){ws.close();ws=null;return;}
  try{ws=new WebSocket(url.value.trim());}catch(e){append('bad url: '+e+'
');return;}
  status.textContent='connecting…';ws.binaryType='arraybuffer';
  ws.onopen=function(){status.textContent='connected';input.disabled=false;input.focus();
    var c=Math.max(1,Math.floor(out.clientWidth/8)),r=Math.max(1,Math.floor(out.clientHeight/16));
    ws.send(JSON.stringify({type:'resize',cols:c,rows:r}));};
  ws.onmessage=function(e){if(typeof e.data==='string')append(e.data);else append(new TextDecoder().decode(e.data));};
  ws.onerror=function(){append('
[websocket error]
');};
  ws.onclose=function(){status.textContent='disconnected';input.disabled=true;ws=null;append('
[connection closed]
');};
};
input.onkeydown=function(e){if(e.key==='Enter'&&ws){ws.send(input.value+'
');input.value='';}};
</script></body></html>"#;

/// Report a spawn failure on the error stream for framed clients; legacy
/// clients get the close reason as before.
async fn send_spawn_error<S>(ws: &mut S, protocol: Option<StreamProtocol>, error: &str)
where
    S: SinkExt<Message> + Unpin,
{
    if protocol.is_some_and(StreamProtocol::is_framed) {
        let status = serde_json::json!({
            "apiVersion": "v1",
            "kind": "Status",
            "status": "Failure",
            "message": error,
            "reason": "InternalError",
            "code": 1,
        });
        if let Ok(bytes) = serde_json::to_vec(&status) {
            let _ = ws
                .send(Message::Binary(encode_stream_frame(STREAM_ERROR, &bytes)))
                .await;
        }
    }
    let _ = ws
        .send(Message::Close(Some(CloseFrame {
            code: CloseCode::Error,
            reason: Cow::Owned(error.to_owned()),
        })))
        .await;
}

#[allow(clippy::too_many_lines)]
async fn bridge_exec_ws(
    config: &ExecConfig,
    stream: TcpStream,
    unit: &str,
    pid: u32,
    uid: u32,
    gid: u32,
    cmd: &[String],
) {
    let (ws, protocol) = match accept_bridge_ws(stream).await {
        Ok(v) => v,
        Err(e) => {
            tracing::warn!("exec ws handshake: {e}");
            return;
        }
    };
    let argv = argv_for_container(config, unit, pid, uid, gid, cmd);
    let mut child = match spawn(&argv) {
        Ok(child) => child,
        Err(e) => {
            let mut ws = ws;
            send_spawn_error(&mut ws, protocol, &e.to_string()).await;
            return;
        }
    };
    let mut stdin = child.stdin.take();
    let mut stdout = child.stdout.take();
    let mut stderr = child.stderr.take();
    let (mut sink, mut source) = ws.split();
    let framed = protocol.is_some_and(StreamProtocol::is_framed);
    loop {
        tokio::select! {
            frame = source.next() => {
                match frame {
                    Some(Ok(Message::Text(text))) => {
                        if framed {
                            // kubectl sends resize as framed data; text frames are
                            // not part of the protocol, but be liberal: accept a
                            // legacy control frame or a TerminalSize JSON here.
                            if let Some(ControlFrame::Resize { cols, rows }) = parse_control_frame(&text) {
                                apply_resize(config, unit, pid, uid, gid, cols, rows).await;
                            }
                        } else if let Some(ControlFrame::Resize { cols, rows }) = parse_control_frame(&text) {
                            apply_resize(config, unit, pid, uid, gid, cols, rows).await;
                        } else if let Some(pipe) = stdin.as_mut()
                            && pipe.write_all(text.as_bytes()).await.is_err() { break; }
                    }
                    Some(Ok(Message::Binary(bytes))) => {
                        if framed {
                            match decode_stream_frame(&bytes) {
                                Some((STREAM_CLOSE, _)) if protocol.is_some_and(StreamProtocol::understands_close_signal) => break,
                                Some((STREAM_RESIZE, payload)) => {
                                    if let Ok(text) = std::str::from_utf8(payload)
                                        && let Some((cols, rows)) = parse_terminal_size(text)
                                    { apply_resize(config, unit, pid, uid, gid, cols, rows).await; }
                                }
                                Some((STREAM_STDIN, payload)) => {
                                    if let Some(pipe) = stdin.as_mut()
                                        && pipe.write_all(payload).await.is_err() { break; }
                                }
                                _ => {}
                            }
                        } else if let Some(pipe) = stdin.as_mut()
                            && pipe.write_all(&bytes).await.is_err() { break; }
                    }
                    Some(Ok(Message::Close(_))) | None => break,
                    Some(Ok(Message::Ping(_) | Message::Pong(_) | Message::Frame(_))) => {}
                    Some(Err(e)) => { tracing::debug!("exec ws read: {e}"); break; }
                }
            }
            out = async {
                match stdout.as_mut() {
                    Some(pipe) => { let mut buf = [0_u8; 8192]; pipe.read(&mut buf).await.map(|n| (n, buf)) }
                    None => std::future::pending().await,
                }
            } => {
                match out {
                    Ok((0, _)) => stdout = None,
                    Ok((n, buf)) => {
                        if let Some(chunk) = buf.get(..n) {
                            let message = if framed {
                                Message::Binary(encode_stream_frame(STREAM_STDOUT, chunk))
                            } else {
                                Message::Binary(chunk.to_vec())
                            };
                            if sink.send(message).await.is_err() { break; }
                        }
                    }
                    Err(e) => { tracing::debug!("exec child stdout: {e}"); break; }
                }
            }
            err = async {
                match stderr.as_mut() {
                    Some(pipe) => { let mut buf = [0_u8; 8192]; pipe.read(&mut buf).await.map(|n| (n, buf)) }
                    None => std::future::pending().await,
                }
            } => {
                match err {
                    Ok((0, _)) => stderr = None,
                    Ok((n, buf)) => {
                        if let Some(chunk) = buf.get(..n) {
                            let message = if framed {
                                Message::Binary(encode_stream_frame(STREAM_STDERR, chunk))
                            } else {
                                Message::Binary(chunk.to_vec())
                            };
                            if sink.send(message).await.is_err() { break; }
                        }
                    }
                    Err(e) => { tracing::debug!("exec child stderr: {e}"); break; }
                }
            }
            status = child.wait() => {
                if let Ok(status) = status { tracing::debug!("exec ws child exited {status}"); }
                break;
            }
        }
        if stdout.is_none() && stderr.is_none() {
            break;
        }
    }
    drop(stdin.take());
    let status = child.wait().await.unwrap_or_else(|_| {
        #[cfg(unix)]
        {
            use std::os::unix::process::ExitStatusExt;
            std::process::ExitStatus::from_raw(1)
        }
        #[cfg(not(unix))]
        {
            std::process::ExitStatus::from_raw(1)
        }
    });
    let code = status.code().unwrap_or(1);
    if framed {
        let _ = sink
            .send(Message::Binary(encode_stream_frame(
                STREAM_ERROR,
                &error_stream_status(code),
            )))
            .await;
        if protocol.is_some_and(StreamProtocol::understands_close_signal) {
            let _ = sink
                .send(Message::Binary(encode_close_stream(STREAM_STDOUT)))
                .await;
        }
    }
    let _ = sink.send(normal_close()).await;
}

/// Build the attach command. A container's stdout/stderr go to a real log
/// file, so that file is the authoritative
/// source; journald is the fallback for sessions with no log path.
fn attach_command(_config: &ExecConfig, unit: &str, log: Option<&Path>) -> Command {
    if let Some(path) = log {
        let mut command = Command::new(TAIL);
        command.args(["-f", "-n", "100"]);
        command.arg(path);
        return command;
    }
    let mut command = Command::new(JOURNALCTL);
    command.args(["-f", "-n", "100", "-o", "cat", "-u", unit]);
    command
}

async fn bridge_attach_ws(config: &ExecConfig, stream: TcpStream, unit: &str, log: Option<&Path>) {
    let (mut ws, protocol) = match accept_bridge_ws(stream).await {
        Ok(v) => v,
        Err(e) => {
            tracing::warn!("attach ws handshake: {e}");
            return;
        }
    };
    let mut command = attach_command(config, unit, log);
    command
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    let mut child = match command.spawn() {
        Ok(child) => child,
        Err(e) => {
            send_spawn_error(&mut ws, protocol, &format!("journalctl: {e}")).await;
            return;
        }
    };
    let framed = protocol.is_some_and(StreamProtocol::is_framed);
    let mut stdout = child.stdout.take();
    let mut buf = vec![0_u8; 8192];
    loop {
        tokio::select! {
            frame = ws.next() => {
                match frame {
                    None | Some(Ok(Message::Close(_)) | Err(_)) => break,
                    Some(Ok(_)) => {}
                }
            }
            read = async {
                match stdout.as_mut() {
                    Some(pipe) => pipe.read(&mut buf).await,
                    None => std::future::pending().await,
                }
            } => {
                match read {
                    Ok(0) => break,
                    Ok(n) => {
                        if let Some(chunk) = buf.get(..n) {
                            let message = if framed {
                                Message::Binary(encode_stream_frame(STREAM_STDOUT, chunk))
                            } else {
                                Message::Text(String::from_utf8_lossy(chunk).into_owned())
                            };
                            if ws.send(message).await.is_err() { break; }
                        }
                    }
                    Err(e) => { tracing::debug!("journald read: {e}"); break; }
                }
            }
        }
    }
    let _ = child.kill().await;
    if framed {
        let _ = ws
            .send(Message::Binary(encode_stream_frame(
                STREAM_ERROR,
                &error_stream_status(0),
            )))
            .await;
    }
    let _ = ws.send(normal_close()).await;
}

async fn read_capped<R: AsyncRead + Unpin>(reader: &mut R, cap: usize) -> std::io::Result<Vec<u8>> {
    let mut buf = vec![0_u8; 8192];
    let mut out = Vec::new();
    loop {
        let n = reader.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        if let Some(chunk) = buf.get(..n) {
            let _ = append_capped(&mut out, chunk, cap);
        }
    }
    Ok(out)
}

async fn run_captured(mut child: Child, stdin: Option<&[u8]>) -> Result<ExecOutcome, ExecError> {
    if let Some(bytes) = stdin
        && let Some(mut pipe) = child.stdin.take()
    {
        pipe.write_all(bytes)
            .await
            .map_err(|e| ExecError::Internal(format!("write stdin: {e}")))?;
    }
    drop(child.stdin.take());
    let mut stdout = child
        .stdout
        .take()
        .ok_or_else(|| ExecError::Internal("no stdout pipe".to_owned()))?;
    let mut stderr = child
        .stderr
        .take()
        .ok_or_else(|| ExecError::Internal("no stderr pipe".to_owned()))?;
    let out_fut = read_capped(&mut stdout, OUTPUT_CAP);
    let err_fut = read_capped(&mut stderr, OUTPUT_CAP);
    let (out, err) = tokio::join!(out_fut, err_fut);
    let stdout = out.map_err(|e| ExecError::Internal(format!("read stdout: {e}")))?;
    let stderr = err.map_err(|e| ExecError::Internal(format!("read stderr: {e}")))?;
    let status = child
        .wait()
        .await
        .map_err(|e| ExecError::Internal(format!("wait: {e}")))?;
    #[cfg(unix)]
    let exit_code = status.code().unwrap_or(1);
    #[cfg(not(unix))]
    let exit_code = if status.success() { 0 } else { 1 };
    Ok(ExecOutcome {
        stdout,
        stderr,
        exit_code,
    })
}

pub async fn exec_sync(
    config: &ExecConfig,
    container_id: &str,
    cmd: &[String],
    timeout_secs: i64,
) -> Result<ExecOutcome, ExecError> {
    exec_sync_unit(config, &unit_for_id(container_id), cmd, timeout_secs).await
}

/// Exec against a resolved crun container ID.
pub async fn exec_sync_unit(
    config: &ExecConfig,
    unit: &str,
    cmd: &[String],
    timeout_secs: i64,
) -> Result<ExecOutcome, ExecError> {
    validate_cmd(cmd)?;
    let pid = main_pid(config, unit).await?;
    let argv = argv_for_container(config, unit, pid, 0, 0, cmd);
    let child = spawn(&argv)?;
    let run = run_captured(child, None);
    if timeout_secs > 0 {
        let duration =
            std::time::Duration::from_secs(u64::try_from(timeout_secs).unwrap_or(u64::MAX));
        match tokio::time::timeout(duration, run).await {
            Ok(result) => result,
            Err(_) => Err(ExecError::DeadlineExceeded(format!(
                "{unit} exec timed out after {timeout_secs}s"
            ))),
        }
    } else {
        run.await
    }
}

/// CRI container IDs are crun container IDs verbatim.
#[must_use]
pub fn unit_for_id(container_id: &str) -> String {
    container_id.to_owned()
}

#[derive(Debug, Clone)]
pub struct StdioBridge {
    config: ExecConfig,
    base_url: Arc<OnceCell<String>>,
    sessions: Arc<Mutex<HashMap<String, Session>>>,
    counter: Arc<AtomicU64>,
}
impl StdioBridge {
    #[must_use]
    pub fn new(config: ExecConfig) -> Self {
        Self {
            config,
            base_url: Arc::new(OnceCell::new()),
            sessions: Arc::new(Mutex::new(HashMap::new())),
            counter: Arc::new(AtomicU64::new(0)),
        }
    }
    /// The shared config carries the bundles dir, which selects crun exec
    /// (the only path that enters the container's actual namespaces).
    #[must_use]
    pub fn config(&self) -> &ExecConfig {
        &self.config
    }
    async fn ensure_listening(&self) -> Result<String, ExecError> {
        if let Some(url) = self.base_url.get() {
            return Ok(url.clone());
        }
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(|e| ExecError::Internal(format!("bind bridge: {e}")))?;
        let addr = listener
            .local_addr()
            .map_err(|e| ExecError::Internal(format!("local_addr: {e}")))?;
        let base = format!("http://{addr}");
        let _ = self.base_url.set(base.clone());
        let bridge = self.clone();
        let config = self.config.clone();
        tokio::spawn(async move {
            loop {
                match listener.accept().await {
                    Ok((stream, _)) => {
                        let b = bridge.clone();
                        let c = config.clone();
                        tokio::spawn(async move {
                            Box::pin(b.handle(stream, &c)).await;
                        });
                    }
                    Err(e) => {
                        tracing::warn!("exec bridge accept: {e}");
                        break;
                    }
                }
            }
        });
        Ok(base)
    }
    fn next_token(&self, kind: &str) -> String {
        let n = self.counter.fetch_add(1, Ordering::Relaxed);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        format!("{kind}-{}-{n:08x}-{nanos:x}", std::process::id())
    }
    fn insert(&self, session: Session, kind: &str) -> String {
        let token = self.next_token(kind);
        let mut map = self
            .sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        map.insert(token.clone(), session);
        token
    }
    pub async fn register_exec(
        &self,
        container_id: &str,
        cmd: &[String],
    ) -> Result<String, ExecError> {
        self.register_exec_unit(&unit_for_id(container_id), cmd)
            .await
    }

    /// Register an exec session against a crun container ID.
    pub async fn register_exec_unit(
        &self,
        unit: &str,
        cmd: &[String],
    ) -> Result<String, ExecError> {
        validate_cmd(cmd)?;
        let pid = main_pid(&self.config, unit).await?;
        let token = self.insert(
            Session::Exec {
                unit: unit.to_owned(),
                pid,
                uid: 0,
                gid: 0,
                cmd: cmd.to_vec(),
            },
            "exec",
        );
        let base = self.ensure_listening().await?;
        Ok(exec_url(&base, &token))
    }
    pub async fn register_attach(&self, container_id: &str) -> Result<String, ExecError> {
        self.register_attach_log(container_id, None).await
    }

    /// Register an attach session that streams the container's stdout/
    /// stderr log file instead of journald.
    pub async fn register_attach_log(
        &self,
        container_id: &str,
        log: Option<PathBuf>,
    ) -> Result<String, ExecError> {
        self.register_attach_log_unit(&unit_for_id(container_id), log)
            .await
    }

    /// Attach against a crun container ID.
    pub async fn register_attach_log_unit(
        &self,
        unit: &str,
        log: Option<PathBuf>,
    ) -> Result<String, ExecError> {
        let token = self.insert(
            Session::Attach {
                unit: unit.to_owned(),
                log,
            },
            "attach",
        );
        let base = self.ensure_listening().await?;
        Ok(attach_url(&base, &token))
    }
    #[allow(clippy::too_many_lines)]
    async fn handle(&self, mut stream: TcpStream, config: &ExecConfig) {
        // Peek first: a WebSocket upgrade must reach tungstenite with its
        // handshake bytes intact so the callback can negotiate the
        // Sec-WebSocket-Protocol subprotocol. Non-upgrade requests keep the
        // original manual HTTP parsing path below.
        let mut peek = [0_u8; MAX_HEADER_BYTES];
        let head_len = match stream.peek(&mut peek).await {
            Ok(n) => n,
            Err(e) => {
                tracing::warn!("exec bridge peek: {e}");
                return;
            }
        };
        let peek_text = String::from_utf8_lossy(peek.get(..head_len).unwrap_or_default());
        if let Some((method, target, upgrade)) = parse_request_head(&peek_text)
            && upgrade
            && method == "GET"
        {
            let path = target.split('?').next().unwrap_or_default();
            let session_info = path
                .strip_prefix("/exec/")
                .map(|t| ("exec", t))
                .or_else(|| path.strip_prefix("/attach/").map(|t| ("attach", t)));
            if let Some((_kind, token)) = session_info {
                let removed = {
                    let mut map = self
                        .sessions
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    map.remove(token)
                };
                if let Some(session) = removed {
                    match session {
                        Session::Exec {
                            unit,
                            pid,
                            uid,
                            gid,
                            cmd,
                        } => {
                            Box::pin(bridge_exec_ws(config, stream, &unit, pid, uid, gid, &cmd))
                                .await;
                        }
                        Session::Attach { unit, log } => {
                            bridge_attach_ws(config, stream, &unit, log.as_deref()).await;
                        }
                    }
                    return;
                }
            }
            let _ = stream
                .write_all(
                    b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await;
            return;
        }

        let (head, rest) = match read_head(&mut stream).await {
            Ok(v) => v,
            Err(e) => {
                tracing::warn!("exec bridge request head: {e}");
                return;
            }
        };
        let mut lines = head.lines();
        let request_line = lines.next().unwrap_or_default();
        let mut fields = request_line.split_whitespace();
        let method = fields.next().unwrap_or_default().to_owned();
        let target = fields.next().unwrap_or_default().to_owned();
        let content_length = head
            .lines()
            .find_map(|line| {
                let (k, v) = line.split_once(':')?;
                if k.eq_ignore_ascii_case("content-length") {
                    v.trim().parse::<usize>().ok()
                } else {
                    None
                }
            })
            .unwrap_or(0);
        if content_length > OUTPUT_CAP {
            let _ = stream
                .write_all(
                    b"HTTP/1.1 413 Payload Too Large
Content-Length: 0
Connection: close

",
                )
                .await;
            return;
        }
        let mut body = rest;
        if body.len() < content_length {
            let mut buf = vec![0_u8; content_length - body.len()];
            if stream.read_exact(&mut buf).await.is_err() {
                return;
            }
            body.extend_from_slice(&buf);
        }
        body.truncate(content_length);

        let path = target.split('?').next().unwrap_or_default();
        if path == "/" {
            if method == "GET" {
                write_body(
                    &mut stream,
                    TERMINAL_HTML.as_bytes(),
                    "text/html; charset=utf-8",
                )
                .await;
            } else {
                let _ = stream
                    .write_all(
                        b"HTTP/1.1 405 Method Not Allowed
Content-Length: 0
Connection: close

",
                    )
                    .await;
            }
            return;
        }
        let session = path
            .strip_prefix("/exec/")
            .map(|t| ("exec", t))
            .or_else(|| path.strip_prefix("/attach/").map(|t| ("attach", t)));
        let Some((kind, token)) = session else {
            let _ = stream
                .write_all(
                    b"HTTP/1.1 404 Not Found
Content-Length: 0
Connection: close

",
                )
                .await;
            return;
        };
        let removed = {
            let mut map = self
                .sessions
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            map.remove(token)
        };
        let Some(session) = removed else {
            let _ = stream
                .write_all(
                    b"HTTP/1.1 404 Not Found
Content-Length: 0
Connection: close

",
                )
                .await;
            return;
        };
        if (method == "GET" && kind == "exec") || (method != "GET" && kind == "attach") {
            let _ = stream
                .write_all(
                    b"HTTP/1.1 405 Method Not Allowed
Content-Length: 0
Connection: close

",
                )
                .await;
            return;
        }
        match session {
            Session::Exec {
                unit,
                pid,
                uid,
                gid,
                cmd,
            } => {
                let argv = argv_for_container(config, &unit, pid, uid, gid, &cmd);
                match spawn(&argv) {
                    Ok(child) => match run_captured(child, Some(&body)).await {
                        Ok(outcome) => {
                            let mut payload = outcome.stdout;
                            payload.extend_from_slice(&outcome.stderr);
                            write_body(&mut stream, &payload, "application/octet-stream").await;
                        }
                        Err(e) => write_error(&mut stream, &e).await,
                    },
                    Err(e) => write_error(&mut stream, &e).await,
                }
            }
            Session::Attach { unit, log } => {
                let mut command = attach_command(config, &unit, log.as_deref());
                command
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped())
                    .kill_on_drop(true);
                match command.spawn() {
                    Ok(mut child) => {
                        let header = b"HTTP/1.1 200 OK
Content-Type: text/plain; charset=utf-8
Transfer-Encoding: chunked
Connection: close

";
                        if stream.write_all(header).await.is_err() {
                            let _ = child.kill().await;
                            return;
                        }
                        let mut stdout = child.stdout.take();
                        if let Some(ref mut pipe) = stdout {
                            let mut buf = vec![0_u8; 8192];
                            loop {
                                match pipe.read(&mut buf).await {
                                    Ok(0) | Err(_) => break,
                                    Ok(n) => {
                                        if let Some(chunk) = buf.get(..n)
                                            && write_chunk(&mut stream, chunk).await.is_err()
                                        {
                                            break;
                                        }
                                    }
                                }
                            }
                        }
                        let _ = stream
                            .write_all(
                                b"0

",
                            )
                            .await;
                        let _ = child.kill().await;
                    }
                    Err(e) => {
                        write_error(
                            &mut stream,
                            &ExecError::Internal(format!("journalctl: {e}")),
                        )
                        .await;
                    }
                }
            }
        }
    }
}

/// Parse just enough of a (peeked, unconsumed) HTTP request head to decide
/// whether this is a WebSocket upgrade and which path it targets. Used only
/// to route upgrades to tungstenite with their bytes intact.
#[must_use]
fn parse_request_head(head: &str) -> Option<(&str, &str, bool)> {
    let mut lines = head.lines();
    let request_line = lines.next()?;
    let mut fields = request_line.split_whitespace();
    let method = fields.next()?;
    let target = fields.next()?;
    let upgrade = head.lines().any(|line| {
        let Some((key, value)) = line.split_once(':') else {
            return false;
        };
        key.eq_ignore_ascii_case("upgrade") && value.trim().eq_ignore_ascii_case("websocket")
    });
    Some((method, target, upgrade))
}

async fn read_head(stream: &mut TcpStream) -> std::io::Result<(String, Vec<u8>)> {
    let mut buf = Vec::new();
    let mut byte = [0_u8; 1];
    while buf.len() < MAX_HEADER_BYTES {
        let n = stream.read(&mut byte).await?;
        if n == 0 {
            break;
        }
        buf.push(byte[0]);
        if buf.ends_with(
            b"

",
        ) {
            let head_len = buf.len();
            let body = buf.split_off(head_len);
            let head = String::from_utf8_lossy(&buf).into_owned();
            return Ok((head, body));
        }
    }
    Err(std::io::Error::other(
        "request head too large or incomplete",
    ))
}
async fn write_chunk(stream: &mut TcpStream, data: &[u8]) -> std::io::Result<()> {
    stream
        .write_all(
            format!(
                "{:x}
",
                data.len()
            )
            .as_bytes(),
        )
        .await?;
    stream.write_all(data).await?;
    stream
        .write_all(
            b"
",
        )
        .await
}
async fn write_body(stream: &mut TcpStream, body: &[u8], content_type: &str) {
    let header = format!(
        "HTTP/1.1 200 OK
Content-Type: {content_type}
Content-Length: {}
Connection: close

",
        body.len()
    );
    if stream.write_all(header.as_bytes()).await.is_ok() {
        let _ = stream.write_all(body).await;
    }
}
async fn write_error(stream: &mut TcpStream, error: &ExecError) {
    let body = error.to_string();
    let header = format!(
        "HTTP/1.1 500 Internal Server Error
Content-Type: text/plain; charset=utf-8
Content-Length: {}
Connection: close

",
        body.len()
    );
    if stream.write_all(header.as_bytes()).await.is_ok() {
        let _ = stream.write_all(body.as_bytes()).await;
    }
}

#[must_use]
pub fn exec_url(base: &str, token: &str) -> String {
    let host = base
        .trim_start_matches("http://")
        .trim_start_matches("ws://")
        .trim_end_matches('/');
    format!("ws://{host}/exec/{token}")
}
#[must_use]
pub fn attach_url(base: &str, token: &str) -> String {
    let host = base
        .trim_start_matches("http://")
        .trim_start_matches("ws://")
        .trim_end_matches('/');
    format!("ws://{host}/attach/{token}")
}
#[must_use]
pub fn append_capped(buf: &mut Vec<u8>, chunk: &[u8], cap: usize) -> usize {
    if buf.len() >= cap {
        return 0;
    }
    let room = cap - buf.len();
    let take = chunk.len().min(room);
    if let Some(kept) = chunk.get(..take) {
        buf.extend_from_slice(kept);
    }
    take
}

#[cfg(test)]
mod tests {
    use super::*;
    /// Requirement: crun exec reuses the container bundle so the exec'd
    /// process gets the same OCI identity, namespaces and seccomp as the
    /// running container.
    #[test]
    fn crun_exec_argv_targets_the_container_bundle() {
        let engine = crate::engine::CrunCriEngine::new("test://local", "/tmp/kapi-test");
        let cfg = ExecConfig::new(Arc::new(engine));
        let cmd = vec!["sh".to_owned(), "-c".to_owned(), "true".to_owned()];
        let argv = cfg.exec_argv("abc", &cmd);
        let exec = argv.iter().position(|a| a == "exec").expect("exec");
        assert_eq!(argv.get(exec - 4).map(String::as_str), Some("--root"));
        assert_eq!(argv.get(exec - 2).map(String::as_str), Some("--bundle"));
        assert_eq!(argv.get(exec + 1).map(String::as_str), Some("abc"));
        assert_eq!(&argv[exec + 2..], cmd.as_slice());
    }

    #[test]
    fn exec_always_uses_crun() {
        let engine = crate::engine::CrunCriEngine::new("test://local", "/tmp/kapi-test");
        let cfg = ExecConfig::new(Arc::new(engine));
        let cmd = vec!["true".to_owned()];
        let argv = argv_for_container(&cfg, "abc", 123, 0, 0, &cmd);
        assert_eq!(argv.first().map(String::as_str), Some("crun"));
        assert_eq!(argv.get(5).map(String::as_str), Some("exec"));
    }

    #[test]
    fn empty_command_is_rejected() {
        assert!(validate_cmd(&[]).is_err());
        assert!(validate_cmd(&[String::new()]).is_err());
        assert!(validate_cmd(&["/bin/true".to_owned()]).is_ok());
    }
    #[test]
    fn output_cap_discards_the_tail() {
        let mut buf = Vec::new();
        let chunk = vec![b'x'; 1024];
        for _ in 0..20 {
            let _ = append_capped(&mut buf, &chunk, 4096);
        }
        assert_eq!(buf.len(), 4096);
        assert!(buf.iter().all(|b| *b == b'x'));
    }
    #[test]
    fn ws_url_shapes() {
        assert_eq!(
            exec_url("http://127.0.0.1:1234", "tok"),
            "ws://127.0.0.1:1234/exec/tok"
        );
        assert_eq!(
            exec_url("ws://127.0.0.1:1234", "tok"),
            "ws://127.0.0.1:1234/exec/tok"
        );
        assert_eq!(
            attach_url("http://127.0.0.1:1234/", "tok"),
            "ws://127.0.0.1:1234/attach/tok"
        );
        assert_eq!(
            attach_url("ws://127.0.0.1:1234/", "tok"),
            "ws://127.0.0.1:1234/attach/tok"
        );
    }
    #[test]
    fn control_frame_resize_parsing() {
        assert_eq!(
            parse_control_frame(r#"{"type":"resize","cols":120,"rows":40}"#),
            Some(ControlFrame::Resize {
                cols: 120,
                rows: 40
            })
        );
        assert_eq!(
            parse_control_frame(r#"{"type":"other","cols":8,"rows":8}"#),
            None
        );
        assert_eq!(
            parse_control_frame(r#"{"type":"resize","cols":0,"rows":8}"#),
            None
        );
        assert_eq!(parse_control_frame(r#"{"type":"resize","cols":8}"#), None);
        assert_eq!(parse_control_frame("not json"), None);
    }
    #[test]
    fn terminal_page_is_self_contained() {
        assert!(TERMINAL_HTML.contains("new WebSocket"));
        assert!(TERMINAL_HTML.contains("resize"));
        assert!(!TERMINAL_HTML.contains("http://"));
        assert!(!TERMINAL_HTML.contains("https://"));
    }
    #[test]
    fn normal_close_is_a_close_frame() {
        assert!(matches!(
            normal_close(),
            Message::Close(Some(CloseFrame {
                code: CloseCode::Normal,
                ..
            }))
        ));
    }
    #[test]
    fn subprotocol_chooses_highest_offered() {
        // kubectl priority: v5, v4, v3, v2, v1 — regardless of header order.
        assert_eq!(
            select_protocol("v4.channel.k8s.io, v5.channel.k8s.io"),
            Some(StreamProtocol::V5)
        );
        assert_eq!(
            select_protocol("v5.channel.k8s.io"),
            Some(StreamProtocol::V5)
        );
        assert_eq!(
            select_protocol("v4.channel.k8s.io"),
            Some(StreamProtocol::V4)
        );
        assert_eq!(
            select_protocol("v3.channel.k8s.io, v2.channel.k8s.io, v1.channel.k8s.io"),
            Some(StreamProtocol::LegacyK8s)
        );
        // Browser clients offer nothing — the custom text-frame path stays.
        assert_eq!(select_protocol(""), None);
        assert_eq!(select_protocol("chat, superchat"), None);
        // Header tokens are case-insensitive and whitespace-tolerant.
        assert_eq!(
            select_protocol(" V5.Channel.K8s.Io , chat"),
            Some(StreamProtocol::V5)
        );
    }

    #[test]
    fn stream_frame_prefix_byte_roundtrip() {
        let frame = encode_stream_frame(STREAM_STDOUT, b"hello");
        assert_eq!(frame, b"\x01hello");
        assert_eq!(
            decode_stream_frame(&frame),
            Some((STREAM_STDOUT, &b"hello"[..]))
        );
        assert_eq!(encode_stream_frame(STREAM_STDIN, b""), b"\x00");
        assert_eq!(decode_stream_frame(&[]), None);
        // Empty payload is still a valid stdin frame.
        assert_eq!(
            decode_stream_frame(&[STREAM_STDIN]),
            Some((STREAM_STDIN, &[][..]))
        );
        // V5 close signal is two bytes: [StreamClose, stream_id].
        assert_eq!(encode_close_stream(STREAM_STDOUT), b"\xff\x01");
        assert_eq!(
            decode_stream_frame(&encode_close_stream(STREAM_STDERR)),
            Some((STREAM_CLOSE, &[STREAM_STDERR][..]))
        );
    }

    #[test]
    fn error_stream_status_shapes() {
        let ok: serde_json::Value =
            serde_json::from_slice(&error_stream_status(0)).expect("valid JSON");
        assert_eq!(ok["apiVersion"], "v1");
        assert_eq!(ok["kind"], "Status");
        assert_eq!(ok["status"], "Success");
        assert!(ok.get("reason").is_none());
        let fail: serde_json::Value =
            serde_json::from_slice(&error_stream_status(137)).expect("valid JSON");
        assert_eq!(fail["status"], "Failure");
        assert_eq!(fail["reason"], "NonZeroExitCode");
        let cause = fail["details"]["causes"].get(0).expect("exit code cause");
        assert_eq!(cause["type"], "ExitCode");
        assert_eq!(cause["status"], "Failure");
        assert_eq!(cause["message"], "137");
    }

    #[test]
    fn terminal_size_json_parsing() {
        assert_eq!(
            parse_terminal_size(r#"{"Width":100,"Height":30}"#),
            Some((100, 30))
        );
        assert_eq!(
            parse_terminal_size(r#"{"width":80,"height":24}"#),
            Some((80, 24))
        );
        assert_eq!(parse_terminal_size(r#"{"Width":0,"Height":30}"#), None);
        assert_eq!(parse_terminal_size(r#"{"Width":100}"#), None);
        assert_eq!(parse_terminal_size(r#"{"Width":70000,"Height":30}"#), None);
        assert_eq!(parse_terminal_size("not json"), None);
    }

    #[test]
    fn request_head_detects_upgrade() {
        let head = "GET /exec/tok HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n";
        assert_eq!(parse_request_head(head), Some(("GET", "/exec/tok", true)));
        let plain = "POST /exec/tok HTTP/1.1\r\nHost: localhost\r\nContent-Length: 3\r\n\r\n";
        assert_eq!(
            parse_request_head(plain),
            Some(("POST", "/exec/tok", false))
        );
        assert_eq!(parse_request_head("garbage"), None);
    }

    #[test]
    fn protocol_capabilities() {
        assert!(StreamProtocol::V5.is_framed());
        assert!(StreamProtocol::V5.understands_close_signal());
        assert!(StreamProtocol::V4.is_framed());
        assert!(!StreamProtocol::V4.understands_close_signal());
        assert!(StreamProtocol::LegacyK8s.is_framed());
    }
}
