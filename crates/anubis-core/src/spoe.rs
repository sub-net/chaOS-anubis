//! Pure `#![no_std]` HAProxy SPOP v2.0 (Stream Processing Offload Protocol) codec.
//!
//! Implements the exact binary wire format from HAProxy `doc/SPOE.txt`:
//! - 4-byte BE frame length prefix
//! - `HAPROXY-HELLO (1)` <-> `AGENT-HELLO (101)` (including healthcheck handshakes)
//! - `HAPROXY-DISCONNECT (2)` <-> `AGENT-DISCONNECT (102)`
//! - `NOTIFY (3)` <-> `ACK (103)` with `ACTION_SET_VAR (1)` (`VAR_SCOPE_TXN = 2`)
//! - HAProxy Peers variable-length integer encoding (`< 240` 1-byte, `>= 240` base-128 tail)

use alloc::string::String;
use alloc::vec::Vec;

use crate::net_types::IpAddr;

pub const SPOP_VERSION: &str = "2.0";
pub const MAX_FRAME_SIZE: u32 = 16_384;

pub const FRAME_TYPE_HAPROXY_HELLO: u8 = 1;
pub const FRAME_TYPE_HAPROXY_DISCONNECT: u8 = 2;
pub const FRAME_TYPE_NOTIFY: u8 = 3;
pub const FRAME_TYPE_AGENT_HELLO: u8 = 101;
pub const FRAME_TYPE_AGENT_DISCONNECT: u8 = 102;
pub const FRAME_TYPE_ACK: u8 = 103;

pub const FRAME_FLAG_FIN: u32 = 0x0000_0001;
pub const FRAME_FLAG_ABORT: u32 = 0x0000_0002;

pub const TYPE_NULL: u8 = 0;
pub const TYPE_BOOL: u8 = 1;
pub const TYPE_INT32: u8 = 2;
pub const TYPE_UINT32: u8 = 3;
pub const TYPE_INT64: u8 = 4;
pub const TYPE_UINT64: u8 = 5;
pub const TYPE_IPV4: u8 = 6;
pub const TYPE_IPV6: u8 = 7;
pub const TYPE_STRING: u8 = 8;
pub const TYPE_BINARY: u8 = 9;

pub const ACTION_SET_VAR: u8 = 1;
pub const VAR_SCOPE_TXN: u8 = 2;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TypedData {
    Null,
    Bool(bool),
    Int32(i32),
    Uint32(u32),
    Int64(i64),
    Uint64(u64),
    Ipv4([u8; 4]),
    Ipv6([u8; 16]),
    String(String),
    Binary(Vec<u8>),
}

impl TypedData {
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(s) => Some(s.as_str()),
            Self::Binary(b) => core::str::from_utf8(b).ok(),
            _ => None,
        }
    }

    pub fn as_bool(&self) -> bool {
        match self {
            Self::Bool(b) => *b,
            Self::Int32(n) => *n != 0,
            Self::Uint32(n) => *n != 0,
            Self::Int64(n) => *n != 0,
            Self::Uint64(n) => *n != 0,
            Self::String(s) => !s.is_empty() && s != "0" && !s.eq_ignore_ascii_case("false"),
            _ => false,
        }
    }

    pub fn as_u64(&self) -> Option<u64> {
        match self {
            Self::Uint64(n) => Some(*n),
            Self::Uint32(n) => Some(*n as u64),
            Self::Int64(n) if *n >= 0 => Some(*n as u64),
            Self::Int32(n) if *n >= 0 => Some(*n as u64),
            Self::String(s) => s.trim().parse::<u64>().ok(),
            _ => None,
        }
    }

    pub fn as_ip(&self) -> Option<IpAddr> {
        match self {
            Self::Ipv4(b) => Some(IpAddr::V4(*b)),
            Self::Ipv6(b) => {
                if b[..10] == [0u8; 10] && b[10] == 0xff && b[11] == 0xff {
                    Some(IpAddr::V4([b[12], b[13], b[14], b[15]]))
                } else {
                    Some(IpAddr::V6(*b))
                }
            }
            Self::String(s) => IpAddr::parse(s),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpoeMessage {
    pub name: String,
    pub args: Vec<(String, TypedData)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SpoeFrame {
    HaproxyHello {
        max_frame_size: u32,
        healthcheck: bool,
    },
    HaproxyDisconnect {
        status_code: u32,
    },
    Notify {
        stream_id: u64,
        frame_id: u64,
        messages: Vec<SpoeMessage>,
    },
    Ack {
        stream_id: u64,
        frame_id: u64,
        actions: Vec<(String, TypedData)>,
    },
    AgentHello {
        max_frame_size: u32,
    },
    AgentDisconnect {
        status_code: u32,
        message: String,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameParseStatus<T> {
    Complete { frame: T, consumed: usize },
    Incomplete,
    Error(&'static str),
}

/// Encode a SPOP variable-length unsigned integer (HAProxy `intencode`).
pub fn encode_varint(val: u64, out: &mut Vec<u8>) {
    if val < 240 {
        out.push(val as u8);
    } else {
        out.push((val as u8) | 0xF0);
        let mut v = (val - 240) >> 4;
        while v >= 128 {
            out.push((v as u8) | 0x80);
            v = (v - 128) >> 7;
        }
        out.push(v as u8);
    }
}

/// Decode a SPOP variable-length unsigned integer (HAProxy `intdecode`).
pub fn decode_varint(input: &[u8]) -> Option<(u64, usize)> {
    let b0 = *input.first()? as u64;
    if b0 < 240 {
        return Some((b0, 1));
    }
    let mut val = b0;
    let mut shift = 4u32;
    let mut idx = 1usize;
    loop {
        if shift > 60 {
            return None;
        }
        let b = *input.get(idx)? as u64;
        idx += 1;
        val = val.checked_add(b.checked_shl(shift)?)?;
        if b < 128 {
            return Some((val, idx));
        }
        shift += 7;
    }
}

pub fn encode_string(s: &str, out: &mut Vec<u8>) {
    encode_varint(s.len() as u64, out);
    out.extend_from_slice(s.as_bytes());
}

pub fn decode_string(input: &[u8]) -> Option<(&str, usize)> {
    let (len, n) = decode_varint(input)?;
    let len = usize::try_from(len).ok()?;
    let end = n.checked_add(len)?;
    if end > input.len() {
        return None;
    }
    let s = core::str::from_utf8(&input[n..end]).ok()?;
    Some((s, end))
}

pub fn encode_typed_data(val: &TypedData, out: &mut Vec<u8>) {
    match val {
        TypedData::Null => out.push(TYPE_NULL),
        TypedData::Bool(false) => out.push(TYPE_BOOL),
        TypedData::Bool(true) => out.push(TYPE_BOOL | 0x10),
        TypedData::Int32(n) => {
            out.push(TYPE_INT32);
            encode_varint(*n as u32 as u64, out);
        }
        TypedData::Uint32(n) => {
            out.push(TYPE_UINT32);
            encode_varint(*n as u64, out);
        }
        TypedData::Int64(n) => {
            out.push(TYPE_INT64);
            encode_varint(*n as u64, out);
        }
        TypedData::Uint64(n) => {
            out.push(TYPE_UINT64);
            encode_varint(*n, out);
        }
        TypedData::Ipv4(b) => {
            out.push(TYPE_IPV4);
            out.extend_from_slice(b);
        }
        TypedData::Ipv6(b) => {
            out.push(TYPE_IPV6);
            out.extend_from_slice(b);
        }
        TypedData::String(s) => {
            out.push(TYPE_STRING);
            encode_string(s, out);
        }
        TypedData::Binary(b) => {
            out.push(TYPE_BINARY);
            encode_varint(b.len() as u64, out);
            out.extend_from_slice(b);
        }
    }
}

pub fn decode_typed_data(input: &[u8]) -> Option<(TypedData, usize)> {
    let tag = *input.first()?;
    let ty = tag & 0x0F;
    let flags = tag >> 4;
    let rest = &input[1..];
    match ty {
        TYPE_NULL => Some((TypedData::Null, 1)),
        TYPE_BOOL => Some((TypedData::Bool((flags & 0x01) != 0), 1)),
        TYPE_INT32 => {
            let (v, n) = decode_varint(rest)?;
            Some((TypedData::Int32(v as u32 as i32), 1 + n))
        }
        TYPE_UINT32 => {
            let (v, n) = decode_varint(rest)?;
            Some((TypedData::Uint32(v as u32), 1 + n))
        }
        TYPE_INT64 => {
            let (v, n) = decode_varint(rest)?;
            Some((TypedData::Int64(v as i64), 1 + n))
        }
        TYPE_UINT64 => {
            let (v, n) = decode_varint(rest)?;
            Some((TypedData::Uint64(v), 1 + n))
        }
        TYPE_IPV4 => {
            if rest.len() < 4 {
                return None;
            }
            Some((TypedData::Ipv4(rest[..4].try_into().unwrap()), 5))
        }
        TYPE_IPV6 => {
            if rest.len() < 16 {
                return None;
            }
            Some((TypedData::Ipv6(rest[..16].try_into().unwrap()), 17))
        }
        TYPE_STRING => {
            let (s, n) = decode_string(rest)?;
            Some((TypedData::String(String::from(s)), 1 + n))
        }
        TYPE_BINARY => {
            let (len, n) = decode_varint(rest)?;
            let len = usize::try_from(len).ok()?;
            let end = n.checked_add(len)?;
            if end > rest.len() {
                return None;
            }
            Some((TypedData::Binary(rest[n..end].to_vec()), 1 + end))
        }
        _ => None,
    }
}

/// Parse one length-prefixed SPOP frame from `buf`.
pub fn parse_frame(buf: &[u8]) -> FrameParseStatus<SpoeFrame> {
    if buf.len() < 4 {
        return FrameParseStatus::Incomplete;
    }
    let frame_len = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
    if frame_len == 0 || frame_len > 65_536 {
        return FrameParseStatus::Error("invalid spoe frame length");
    }
    let total = 4 + frame_len;
    if buf.len() < total {
        return FrameParseStatus::Incomplete;
    }

    let body = &buf[4..total];
    if body.len() < 7 {
        return FrameParseStatus::Error("truncated spoe frame header");
    }
    let frame_type = body[0];
    let _flags = u32::from_be_bytes([body[1], body[2], body[3], body[4]]);
    let Some((stream_id, n1)) = decode_varint(&body[5..]) else {
        return FrameParseStatus::Error("bad stream_id varint");
    };
    let Some((frame_id, n2)) = decode_varint(&body[5 + n1..]) else {
        return FrameParseStatus::Error("bad frame_id varint");
    };
    let payload = &body[5 + n1 + n2..];

    match frame_type {
        FRAME_TYPE_HAPROXY_HELLO => {
            let Some(kvs) = decode_kv_list(payload) else {
                return FrameParseStatus::Error("bad HAPROXY-HELLO kv-list");
            };
            let mut max_frame_size = MAX_FRAME_SIZE;
            let mut healthcheck = false;
            for (k, v) in kvs {
                match k.as_str() {
                    "max-frame-size" => {
                        if let Some(m) = v.as_u64() {
                            max_frame_size = (m as u32).min(MAX_FRAME_SIZE);
                        }
                    }
                    "healthcheck" => healthcheck = v.as_bool(),
                    _ => {}
                }
            }
            FrameParseStatus::Complete {
                frame: SpoeFrame::HaproxyHello {
                    max_frame_size,
                    healthcheck,
                },
                consumed: total,
            }
        }
        FRAME_TYPE_HAPROXY_DISCONNECT => {
            let Some(kvs) = decode_kv_list(payload) else {
                return FrameParseStatus::Error("bad HAPROXY-DISCONNECT kv-list");
            };
            let mut status_code = 0u32;
            for (k, v) in kvs {
                if k == "status-code"
                    && let Some(c) = v.as_u64()
                {
                    status_code = c as u32;
                }
            }
            FrameParseStatus::Complete {
                frame: SpoeFrame::HaproxyDisconnect { status_code },
                consumed: total,
            }
        }
        FRAME_TYPE_NOTIFY => {
            let Some(messages) = decode_messages(payload) else {
                return FrameParseStatus::Error("bad NOTIFY payload");
            };
            FrameParseStatus::Complete {
                frame: SpoeFrame::Notify {
                    stream_id,
                    frame_id,
                    messages,
                },
                consumed: total,
            }
        }
        FRAME_TYPE_AGENT_HELLO => {
            let Some(kvs) = decode_kv_list(payload) else {
                return FrameParseStatus::Error("bad AGENT-HELLO kv-list");
            };
            let mut max_frame_size = MAX_FRAME_SIZE;
            for (k, v) in kvs {
                if k == "max-frame-size"
                    && let Some(m) = v.as_u64()
                {
                    max_frame_size = m as u32;
                }
            }
            FrameParseStatus::Complete {
                frame: SpoeFrame::AgentHello { max_frame_size },
                consumed: total,
            }
        }
        FRAME_TYPE_AGENT_DISCONNECT => {
            let Some(kvs) = decode_kv_list(payload) else {
                return FrameParseStatus::Error("bad AGENT-DISCONNECT kv-list");
            };
            let mut status_code = 0u32;
            let mut message = String::new();
            for (k, v) in kvs {
                if k == "status-code"
                    && let Some(c) = v.as_u64()
                {
                    status_code = c as u32;
                } else if k == "message"
                    && let Some(s) = v.as_str()
                {
                    message = String::from(s);
                }
            }
            FrameParseStatus::Complete {
                frame: SpoeFrame::AgentDisconnect {
                    status_code,
                    message,
                },
                consumed: total,
            }
        }
        FRAME_TYPE_ACK => {
            let Some(actions) = decode_set_var_actions(payload) else {
                return FrameParseStatus::Error("bad ACK payload");
            };
            FrameParseStatus::Complete {
                frame: SpoeFrame::Ack {
                    stream_id,
                    frame_id,
                    actions,
                },
                consumed: total,
            }
        }
        _ => FrameParseStatus::Error("unsupported spoe frame type"),
    }
}

fn decode_kv_list(mut buf: &[u8]) -> Option<Vec<(String, TypedData)>> {
    let mut out = Vec::new();
    while !buf.is_empty() {
        let (k, n1) = decode_string(buf)?;
        buf = &buf[n1..];
        let (v, n2) = decode_typed_data(buf)?;
        buf = &buf[n2..];
        out.push((String::from(k), v));
    }
    Some(out)
}

fn decode_messages(mut buf: &[u8]) -> Option<Vec<SpoeMessage>> {
    let mut out = Vec::new();
    while !buf.is_empty() {
        let (name, n1) = decode_string(buf)?;
        buf = &buf[n1..];
        let nb_args = *buf.first()? as usize;
        buf = &buf[1..];
        let mut args = Vec::with_capacity(nb_args);
        for _ in 0..nb_args {
            let (ak, na) = decode_string(buf)?;
            buf = &buf[na..];
            let (av, nv) = decode_typed_data(buf)?;
            buf = &buf[nv..];
            args.push((String::from(ak), av));
        }
        out.push(SpoeMessage {
            name: String::from(name),
            args,
        });
    }
    Some(out)
}

fn decode_set_var_actions(mut buf: &[u8]) -> Option<Vec<(String, TypedData)>> {
    let mut out = Vec::new();
    while !buf.is_empty() {
        let action_type = *buf.first()?;
        let nb_args = *buf.get(1)?;
        buf = &buf[2..];
        if action_type == ACTION_SET_VAR && nb_args == 3 {
            let _scope = *buf.first()?;
            buf = &buf[1..];
            let (name, n1) = decode_string(buf)?;
            buf = &buf[n1..];
            let (val, n2) = decode_typed_data(buf)?;
            buf = &buf[n2..];
            out.push((String::from(name), val));
        } else {
            return None;
        }
    }
    Some(out)
}

fn write_frame(frame_type: u8, stream_id: u64, frame_id: u64, payload: &[u8], out: &mut Vec<u8>) {
    let mut body = Vec::with_capacity(16 + payload.len());
    body.push(frame_type);
    body.extend_from_slice(&FRAME_FLAG_FIN.to_be_bytes());
    encode_varint(stream_id, &mut body);
    encode_varint(frame_id, &mut body);
    body.extend_from_slice(payload);

    out.extend_from_slice(&(body.len() as u32).to_be_bytes());
    out.extend_from_slice(&body);
}

pub fn encode_agent_hello(max_frame_size: u32, out: &mut Vec<u8>) {
    let mut payload = Vec::with_capacity(80);
    encode_string("version", &mut payload);
    encode_typed_data(&TypedData::String(String::from(SPOP_VERSION)), &mut payload);
    encode_string("max-frame-size", &mut payload);
    encode_typed_data(&TypedData::Uint32(max_frame_size), &mut payload);
    encode_string("capabilities", &mut payload);
    encode_typed_data(&TypedData::String(String::from("pipelining")), &mut payload);
    write_frame(FRAME_TYPE_AGENT_HELLO, 0, 0, &payload, out);
}

pub fn encode_agent_disconnect(status_code: u32, message: &str, out: &mut Vec<u8>) {
    let mut payload = Vec::with_capacity(48);
    encode_string("status-code", &mut payload);
    encode_typed_data(&TypedData::Uint32(status_code), &mut payload);
    encode_string("message", &mut payload);
    encode_typed_data(&TypedData::String(String::from(message)), &mut payload);
    write_frame(FRAME_TYPE_AGENT_DISCONNECT, 0, 0, &payload, out);
}

/// Encode an `ACK` frame setting transaction-scoped (`txn`) variables in HAProxy.
pub fn encode_ack_set_vars(
    stream_id: u64,
    frame_id: u64,
    vars: &[(&str, TypedData)],
    out: &mut Vec<u8>,
) {
    let mut payload = Vec::with_capacity(128);
    for (name, val) in vars {
        payload.push(ACTION_SET_VAR);
        payload.push(3);
        payload.push(VAR_SCOPE_TXN);
        encode_string(name, &mut payload);
        encode_typed_data(val, &mut payload);
    }
    write_frame(FRAME_TYPE_ACK, stream_id, frame_id, &payload, out);
}

/// Encode a `HAPROXY-HELLO` frame (used by `anubis-ctl` and unit tests).
pub fn encode_haproxy_hello(max_frame_size: u32, healthcheck: bool, out: &mut Vec<u8>) {
    let mut payload = Vec::with_capacity(96);
    encode_string("supported-versions", &mut payload);
    encode_typed_data(&TypedData::String(String::from(SPOP_VERSION)), &mut payload);
    encode_string("max-frame-size", &mut payload);
    encode_typed_data(&TypedData::Uint32(max_frame_size), &mut payload);
    encode_string("capabilities", &mut payload);
    encode_typed_data(&TypedData::String(String::new()), &mut payload);
    if healthcheck {
        encode_string("healthcheck", &mut payload);
        encode_typed_data(&TypedData::Bool(true), &mut payload);
    }
    write_frame(FRAME_TYPE_HAPROXY_HELLO, 0, 0, &payload, out);
}

/// Encode a `NOTIFY` frame containing one message (used by `anubis-ctl` and unit tests).
pub fn encode_notify(
    stream_id: u64,
    frame_id: u64,
    msg_name: &str,
    args: &[(&str, TypedData)],
    out: &mut Vec<u8>,
) {
    let mut payload = Vec::with_capacity(256);
    encode_string(msg_name, &mut payload);
    payload.push(args.len() as u8);
    for (k, v) in args {
        encode_string(k, &mut payload);
        encode_typed_data(v, &mut payload);
    }
    write_frame(FRAME_TYPE_NOTIFY, stream_id, frame_id, &payload, out);
}
