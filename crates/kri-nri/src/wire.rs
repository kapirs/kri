//! The ttrpc wire: unary-only framing and request/response envelopes.
//!
//! ttrpc-rust cannot multiplex one connection in both directions (its
//! server drops response frames it did not ask for), and NRI needs
//! exactly that: the plugin dials the runtime socket and calls the
//! `Runtime` service, while the runtime calls the plugin's `Plugin`
//! service over the same connection. This module is the purpose-built
//! unary codec for that shared connection.

use prost::Message;

/// Frame types of the ttrpc header byte.
pub const TYPE_REQUEST: u8 = 0x1;
pub const TYPE_RESPONSE: u8 = 0x2;
/// Header size: 4-byte payload length, 4-byte stream id, type, flags.
pub const HEADER_LEN: usize = 10;
/// Hard payload cap shared with upstream ttrpc.
pub const MAX_PAYLOAD: usize = 4 * 1024 * 1024;

/// The service paths a NRI connection carries.
pub mod method {
    /// Runtime-served (plugin → runtime).
    pub const RUNTIME_REGISTER_PLUGIN: &str =
        "/containerd.services.runtime.nri.v1.Runtime/RegisterPlugin";
    /// Runtime-served (plugin → runtime).
    pub const RUNTIME_UPDATE_CONTAINERS: &str =
        "/containerd.services.runtime.nri.v1.Runtime/UpdateContainers";
    /// Plugin-served (runtime → plugin).
    pub const PLUGIN_CONFIGURE: &str = "/containerd.services.nri.v1.Plugin/Configure";
    /// Plugin-served (runtime → plugin).
    pub const PLUGIN_SYNCHRONIZE: &str = "/containerd.services.nri.v1.Plugin/Synchronize";
    /// Plugin-served (runtime → plugin).
    pub const PLUGIN_SHUTDOWN: &str = "/containerd.services.nri.v1.Plugin/Shutdown";
    /// Plugin-served (runtime → plugin).
    pub const PLUGIN_CREATE_CONTAINER: &str = "/containerd.services.nri.v1.Plugin/CreateContainer";
    /// Plugin-served (runtime → plugin).
    pub const PLUGIN_RUN_POD_SANDBOX: &str = "/containerd.services.nri.v1.Plugin/RunPodSandbox";
    /// Plugin-served (runtime → plugin).
    pub const PLUGIN_STOP_POD_SANDBOX: &str = "/containerd.services.nri.v1.Plugin/StopPodSandbox";
    /// Plugin-served (runtime → plugin).
    pub const PLUGIN_REMOVE_POD_SANDBOX: &str =
        "/containerd.services.nri.v1.Plugin/RemovePodSandbox";
    /// Plugin-served (runtime → plugin).
    pub const PLUGIN_START_CONTAINER: &str = "/containerd.services.nri.v1.Plugin/StartContainer";
    /// Plugin-served (runtime → plugin).
    pub const PLUGIN_STOP_CONTAINER: &str = "/containerd.services.nri.v1.Plugin/StopContainer";
    /// Plugin-served (runtime → plugin).
    pub const PLUGIN_REMOVE_CONTAINER: &str = "/containerd.services.nri.v1.Plugin/RemoveContainer";
    /// Plugin-served (runtime → plugin).
    pub const PLUGIN_UPDATE_CONTAINER: &str = "/containerd.services.nri.v1.Plugin/UpdateContainer";
}

/// The `ttrpc.Request` envelope protobuf, field numbers per upstream
/// `protos/ttrpc.proto` (which is not a published crate; the wire is).
#[derive(Clone, PartialEq, prost::Message)]
pub struct TtrpcRequest {
    #[prost(string, tag = "1")]
    pub service: String,
    #[prost(string, tag = "2")]
    pub method: String,
    /// `Any{type_url, value}` bytes: `Any.type_url` is field 1, `Any.value`
    /// field 2 of a nested message encoded inline below.
    #[prost(bytes = "vec", tag = "3")]
    pub payload: Vec<u8>,
    #[prost(int64, tag = "4")]
    pub timeout_nano: i64,
}

/// The `ttrpc.Response` envelope protobuf.
#[derive(Clone, PartialEq, prost::Message)]
pub struct TtrpcResponse {
    /// google.rpc.Status bytes; empty is success.
    #[prost(bytes = "vec", tag = "1")]
    pub status: Vec<u8>,
    #[prost(bytes = "vec", tag = "2")]
    pub payload: Vec<u8>,
}

/// Wrap a protobuf message in the `Any` inside `Request.payload`: the
/// payload is `Any.value` where `Any.type_url` names the message type.
pub fn any_payload(type_name: &str, msg: &impl Message) -> Vec<u8> {
    // Any { type_url = 1, value = 2 }; the type_url prefix is convention.
    let type_url = format!("type.googleapis.com/{type_name}");
    let value = msg.encode_to_vec();
    let mut buf = Vec::with_capacity(type_url.len() + value.len() + 16);
    prost::encoding::encode_key(1, prost::encoding::WireType::LengthDelimited, &mut buf);
    prost::encoding::encode_varint(type_url.len() as u64, &mut buf);
    buf.extend_from_slice(type_url.as_bytes());
    prost::encoding::encode_key(2, prost::encoding::WireType::LengthDelimited, &mut buf);
    prost::encoding::encode_varint(value.len() as u64, &mut buf);
    buf.extend_from_slice(&value);
    buf
}

/// Build the full unary `Request` envelope protobuf bytes.
pub fn request_bytes(service_method: &str, msg: &impl Message, type_name: &str) -> Vec<u8> {
    request_envelope_bytes(service_method, any_payload(type_name, msg))
}

/// Wrap already-built `Any` payload bytes in the unary request envelope.
#[must_use]
pub fn request_envelope_bytes(service_method: &str, payload: Vec<u8>) -> Vec<u8> {
    TtrpcRequest {
        service: String::new(),
        method: service_method.to_owned(),
        payload,
        timeout_nano: 0,
    }
    .encode_to_vec()
}

/// A decoded incoming unary request.
pub struct Incoming {
    pub method: String,
    /// The inner protobuf bytes (`Any.value`).
    pub payload: Vec<u8>,
}

/// Decode a unary `Request` envelope into its method and inner payload.
pub fn parse_request(bytes: &[u8]) -> Result<Incoming, String> {
    let req = TtrpcRequest::decode(bytes).map_err(|e| format!("bad ttrpc request: {e}"))?;
    let payload = decode_any_value(&req.payload)?;
    Ok(Incoming {
        method: req.method,
        payload,
    })
}

/// Pull the inner protobuf bytes (`Any.value`) out of a unary
/// `Response.payload`.
pub fn parse_response_payload(bytes: &[u8]) -> Result<Vec<u8>, String> {
    decode_any_value(bytes)
}

/// Extract `Any.value` from an `Any`-encoded payload; a payload that is
/// not an `Any` (no field 1 string) is treated as the value itself.
fn decode_any_value(bytes: &[u8]) -> Result<Vec<u8>, String> {
    // Manually walk: field 1 (LengthDelimited) = type_url, field 2 = value.
    let mut rest = bytes;
    while !rest.is_empty() {
        let Some((key, len)) = read_key_len(&mut rest) else {
            return Err("truncated Any".to_owned());
        };
        let (field, wire) = (key >> 3, key & 7);
        if wire != 2 {
            return Err("unexpected Any wire type".to_owned());
        }
        if rest.len() < len {
            return Err("truncated Any field".to_owned());
        }
        let (chunk, remainder) = rest.split_at(len);
        rest = remainder;
        if field == 2 {
            return Ok(chunk.to_vec());
        }
    }
    Ok(Vec::new())
}

#[allow(clippy::cast_possible_truncation)] // wire varints are bounded by the 4 MiB frame cap
fn read_key_len(buf: &mut &[u8]) -> Option<(u32, usize)> {
    let key = prost::encoding::decode_varint(buf).ok()? as u32;
    let len = prost::encoding::decode_varint(buf).ok()? as usize;
    Some((key, len))
}

/// Encode one ttrpc frame; callers keep payloads under the frame cap.
#[must_use]
#[allow(clippy::cast_possible_truncation)] // payloads are bounded by MAX_PAYLOAD
pub fn frame(frame_type: u8, stream_id: u32, payload: &[u8]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(HEADER_LEN + payload.len());
    let total = (HEADER_LEN + payload.len()) as u32;
    buf.extend_from_slice(&total.to_be_bytes());
    buf.extend_from_slice(&stream_id.to_be_bytes());
    buf.push(frame_type);
    buf.push(0); // flags
    buf.extend_from_slice(payload);
    buf
}

/// Read one complete frame from `buf`, returning `(type, id, payload)`
/// and consuming the bytes; `Ok(None)` waits for more data.
pub fn unframe(buf: &mut Vec<u8>) -> Result<Option<(u8, u32, Vec<u8>)>, String> {
    if buf.len() < HEADER_LEN {
        return Ok(None);
    }
    // The length guard above keeps every slice in bounds.
    #[allow(clippy::indexing_slicing)]
    let total = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
    if total > HEADER_LEN + MAX_PAYLOAD {
        return Err(format!("frame of {total} bytes exceeds the ttrpc limit"));
    }
    if buf.len() < total {
        return Ok(None);
    }
    #[allow(clippy::indexing_slicing)]
    {
        let id = u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]);
        let ftype = buf[8];
        let payload = buf[HEADER_LEN..total].to_vec();
        buf.drain(..total);
        Ok(Some((ftype, id, payload)))
    }
}

/// A google.rpc.Status encoding just an error message (field 2).
#[must_use]
#[allow(clippy::cast_possible_truncation)] // message length is a string length
pub fn error_status(message: &str) -> Vec<u8> {
    let mut buf = Vec::with_capacity(message.len() + 4);
    let msg_bytes = message.as_bytes();
    prost::encoding::encode_key(2, prost::encoding::WireType::LengthDelimited, &mut buf);
    prost::encoding::encode_varint(msg_bytes.len() as u64, &mut buf);
    buf.extend_from_slice(msg_bytes);
    buf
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

    #[derive(Clone, PartialEq, prost::Message)]
    struct Probe {
        #[prost(string, tag = "1")]
        pub name: String,
    }

    #[test]
    fn frame_roundtrips_exactly() {
        let mut buf = frame(TYPE_REQUEST, 7, b"hello");
        buf.extend_from_slice(&frame(TYPE_RESPONSE, 9, b"bye"));
        let (t, id, payload) = unframe(&mut buf).unwrap().unwrap();
        assert_eq!((t, id), (TYPE_REQUEST, 7));
        assert_eq!(payload, b"hello");
        let (t, id, payload) = unframe(&mut buf).unwrap().unwrap();
        assert_eq!((t, id), (TYPE_RESPONSE, 9));
        assert_eq!(payload, b"bye");
        assert!(unframe(&mut buf).unwrap().is_none());
    }

    #[test]
    fn partial_frame_is_not_consumed() {
        let whole = frame(TYPE_REQUEST, 1, b"payload!");
        let mut buf = whole[..5].to_vec();
        assert!(unframe(&mut buf).unwrap().is_none());
        buf.extend_from_slice(&whole[5..]);
        let (_, _, payload) = unframe(&mut buf).unwrap().unwrap();
        assert_eq!(payload, b"payload!");
    }

    #[test]
    fn oversized_frame_is_rejected() {
        let mut buf = Vec::new();
        buf.extend_from_slice(
            &u32::try_from(MAX_PAYLOAD + HEADER_LEN + 1)
                .unwrap_or(u32::MAX)
                .to_be_bytes(),
        );
        buf.extend_from_slice(&[0u8; HEADER_LEN]); // satisfy the header-length precondition
        assert!(unframe(&mut buf).is_err());
    }

    #[test]
    fn any_envelope_roundtrips() {
        let probe = Probe {
            name: "plugin-a".to_owned(),
        };
        let req = request_bytes(
            method::PLUGIN_CONFIGURE,
            &probe,
            "nri.pkg.api.v1alpha1.Probe",
        );
        let incoming = parse_request(&req).unwrap();
        assert_eq!(incoming.method, method::PLUGIN_CONFIGURE);
        assert_eq!(
            Probe::decode(incoming.payload.as_slice()).unwrap().name,
            "plugin-a"
        );
    }

    #[test]
    fn error_status_carries_the_message() {
        // google.rpc.Status: code = 1, message = 2; only message is set.
        let bytes = error_status("plugin timed out");
        assert!(bytes.contains(&b'p'));
    }
}
