//! Pure `#![no_std]` HAProxy SPOP v2.0 (Stream Processing Offload Protocol) codec.
//!
//! Implements the exact binary wire format from HAProxy `doc/SPOE.txt`:
//! - 4-byte BE frame length prefix
//! - `HAPROXY-HELLO (1)` <-> `AGENT-HELLO (101)` (including healthcheck handshakes)
//! - `HAPROXY-DISCONNECT (2)` <-> `AGENT-DISCONNECT (102)`
//! - `NOTIFY (3)` <-> `ACK (103)` with `ACTION_SET_VAR (1)` (`VAR_SCOPE_TXN = 2`)
//! - HAProxy Peers variable-length integer encoding (`< 240` 1-byte, `>= 240` base-128 tail)

use alloc::alloc::{Layout, alloc, dealloc, handle_alloc_error};
use alloc::string::String;
use alloc::vec::Vec;
use core::ptr;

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

#[cold]
#[inline(never)]
fn binary_as_str_cold(b: &[u8]) -> Option<&str> {
    validate_utf8_fast(b)
}

#[cold]
#[inline(never)]
fn str_as_bool_cold(s: &str) -> bool {
    !s.is_empty() && s != "0" && !s.eq_ignore_ascii_case("false")
}

#[cold]
#[inline(never)]
fn str_as_u64_cold(s: &str) -> Option<u64> {
    s.trim().parse::<u64>().ok()
}

#[cold]
#[inline(never)]
fn str_as_ip_cold(s: &str) -> Option<IpAddr> {
    IpAddr::parse(s)
}

impl TypedData {
    #[inline(always)]
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(s) => Some(s.as_str()),
            Self::Binary(b) => binary_as_str_cold(b),
            _ => None,
        }
    }

    #[inline(always)]
    pub fn as_bool(&self) -> bool {
        match self {
            Self::Bool(b) => *b,
            Self::Int32(n) => *n != 0,
            Self::Uint32(n) => *n != 0,
            Self::Int64(n) => *n != 0,
            Self::Uint64(n) => *n != 0,
            Self::String(s) => str_as_bool_cold(s),
            _ => false,
        }
    }

    #[inline(always)]
    pub fn as_u64(&self) -> Option<u64> {
        match self {
            Self::Uint64(n) => Some(*n),
            Self::Uint32(n) => Some(*n as u64),
            Self::Int64(n) if *n >= 0 => Some(*n as u64),
            Self::Int32(n) if *n >= 0 => Some(*n as u64),
            Self::String(s) => str_as_u64_cold(s),
            _ => None,
        }
    }

    #[inline(always)]
    pub fn as_ip(&self) -> Option<IpAddr> {
        match self {
            Self::Ipv4(b) => Some(IpAddr::V4(*b)),
            Self::Ipv6(b) => {
                let lo8 = u64::from_ne_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]);
                let mid4 = u32::from_be_bytes([b[8], b[9], b[10], b[11]]);
                if lo8 == 0 && mid4 == 0x0000_FFFF {
                    Some(IpAddr::V4([b[12], b[13], b[14], b[15]]))
                } else {
                    Some(IpAddr::V6(*b))
                }
            }
            Self::String(s) => str_as_ip_cold(s),
            _ => None,
        }
    }
}

/// Zero-allocation borrowed typed data for control frames (`HELLO` / `DISCONNECT`).
enum BorrowedTypedData<'a> {
    Null,
    Bool(bool),
    Int32(i32),
    Uint32(u32),
    Int64(i64),
    Uint64(u64),
    Ipv4,
    Ipv6,
    String(&'a str),
    Binary(&'a [u8]),
}

impl<'a> BorrowedTypedData<'a> {
    #[inline(always)]
    fn as_str(&self) -> Option<&'a str> {
        match *self {
            Self::String(s) => Some(s),
            Self::Binary(b) => binary_as_str_cold(b),
            _ => None,
        }
    }

    #[inline(always)]
    fn as_bool(&self) -> bool {
        match *self {
            Self::Bool(b) => b,
            Self::Int32(n) => n != 0,
            Self::Uint32(n) => n != 0,
            Self::Int64(n) => n != 0,
            Self::Uint64(n) => n != 0,
            Self::String(s) => str_as_bool_cold(s),
            _ => false,
        }
    }

    #[inline(always)]
    fn as_u64(&self) -> Option<u64> {
        match *self {
            Self::Uint64(n) => Some(n),
            Self::Uint32(n) => Some(n as u64),
            Self::Int64(n) if n >= 0 => Some(n as u64),
            Self::Int32(n) if n >= 0 => Some(n as u64),
            Self::String(s) => str_as_u64_cold(s),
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

#[inline(always)]
unsafe fn copy_short_bytes(src: *const u8, dst: *mut u8, len: usize) {
    unsafe {
        if len <= 16 {
            if len >= 8 {
                let a = ptr::read_unaligned(src as *const u64);
                let b = ptr::read_unaligned(src.add(len - 8) as *const u64);
                ptr::write_unaligned(dst as *mut u64, a);
                ptr::write_unaligned(dst.add(len - 8) as *mut u64, b);
            } else if len >= 4 {
                let a = ptr::read_unaligned(src as *const u32);
                let b = ptr::read_unaligned(src.add(len - 4) as *const u32);
                ptr::write_unaligned(dst as *mut u32, a);
                ptr::write_unaligned(dst.add(len - 4) as *mut u32, b);
            } else if len >= 2 {
                let a = ptr::read_unaligned(src as *const u16);
                let b = ptr::read_unaligned(src.add(len - 2) as *const u16);
                ptr::write_unaligned(dst as *mut u16, a);
                ptr::write_unaligned(dst.add(len - 2) as *mut u16, b);
            } else if len == 1 {
                *dst = *src;
            }
        } else if len <= 32 {
            let a = ptr::read_unaligned(src as *const u64);
            let b = ptr::read_unaligned(src.add(8) as *const u64);
            let c = ptr::read_unaligned(src.add(len - 16) as *const u64);
            let d = ptr::read_unaligned(src.add(len - 8) as *const u64);
            ptr::write_unaligned(dst as *mut u64, a);
            ptr::write_unaligned(dst.add(8) as *mut u64, b);
            ptr::write_unaligned(dst.add(len - 16) as *mut u64, c);
            ptr::write_unaligned(dst.add(len - 8) as *mut u64, d);
        } else {
            ptr::copy_nonoverlapping(src, dst, len);
        }
    }
}

/// Fused single-pass copy + ASCII check for strings of length > 32.
#[inline(never)]
unsafe fn copy_and_check_ascii_long(src: *const u8, dst: *mut u8, len: usize) -> bool {
    unsafe {
        let mut i = 0usize;
        let mut acc = 0u64;
        while i + 32 <= len {
            let w0 = ptr::read_unaligned(src.add(i) as *const u64);
            let w1 = ptr::read_unaligned(src.add(i + 8) as *const u64);
            let w2 = ptr::read_unaligned(src.add(i + 16) as *const u64);
            let w3 = ptr::read_unaligned(src.add(i + 24) as *const u64);
            ptr::write_unaligned(dst.add(i) as *mut u64, w0);
            ptr::write_unaligned(dst.add(i + 8) as *mut u64, w1);
            ptr::write_unaligned(dst.add(i + 16) as *mut u64, w2);
            ptr::write_unaligned(dst.add(i + 24) as *mut u64, w3);
            acc |= (w0 | w1) | (w2 | w3);
            i += 32;
        }
        if i < len {
            let tail_a = ptr::read_unaligned(src.add(len - 32) as *const u64);
            let tail_b = ptr::read_unaligned(src.add(len - 24) as *const u64);
            let tail_c = ptr::read_unaligned(src.add(len - 16) as *const u64);
            let tail_d = ptr::read_unaligned(src.add(len - 8) as *const u64);
            ptr::write_unaligned(dst.add(len - 32) as *mut u64, tail_a);
            ptr::write_unaligned(dst.add(len - 24) as *mut u64, tail_b);
            ptr::write_unaligned(dst.add(len - 16) as *mut u64, tail_c);
            ptr::write_unaligned(dst.add(len - 8) as *mut u64, tail_d);
            acc |= (tail_a | tail_b) | (tail_c | tail_d);
        }
        (acc & 0x8080_8080_8080_8080) == 0
    }
}

#[cold]
#[inline(never)]
unsafe fn verify_non_ascii_or_free(dst: *mut u8, len: usize) -> bool {
    let slice = unsafe { core::slice::from_raw_parts(dst, len) };
    if core::str::from_utf8(slice).is_ok() {
        true
    } else {
        unsafe { dealloc(dst, Layout::from_size_align_unchecked(len, 1)) };
        false
    }
}

#[inline(never)]
fn is_all_ascii_long(ptr: *const u8, len: usize) -> bool {
    let mut i = 0usize;
    let mut acc = 0u64;
    while i + 32 <= len {
        unsafe {
            let w0 = ptr::read_unaligned(ptr.add(i) as *const u64);
            let w1 = ptr::read_unaligned(ptr.add(i + 8) as *const u64);
            let w2 = ptr::read_unaligned(ptr.add(i + 16) as *const u64);
            let w3 = ptr::read_unaligned(ptr.add(i + 24) as *const u64);
            acc |= (w0 | w1) | (w2 | w3);
        }
        i += 32;
    }
    if i < len {
        unsafe {
            let w0 = ptr::read_unaligned(ptr.add(len - 32) as *const u64);
            let w1 = ptr::read_unaligned(ptr.add(len - 24) as *const u64);
            let w2 = ptr::read_unaligned(ptr.add(len - 16) as *const u64);
            let w3 = ptr::read_unaligned(ptr.add(len - 8) as *const u64);
            acc |= (w0 | w1) | (w2 | w3);
        }
    }
    (acc & 0x8080_8080_8080_8080) == 0
}

#[inline(always)]
fn is_all_ascii_raw(ptr: *const u8, len: usize) -> bool {
    if len <= 16 {
        if len >= 8 {
            let a = unsafe { ptr::read_unaligned(ptr as *const u64) };
            let b = unsafe { ptr::read_unaligned(ptr.add(len - 8) as *const u64) };
            return ((a | b) & 0x8080_8080_8080_8080) == 0;
        }
        if len >= 4 {
            let a = unsafe { ptr::read_unaligned(ptr as *const u32) };
            let b = unsafe { ptr::read_unaligned(ptr.add(len - 4) as *const u32) };
            return ((a | b) & 0x8080_8080) == 0;
        }
        if len == 0 {
            return true;
        }
        let acc = unsafe { *ptr | *ptr.add(len >> 1) | *ptr.add(len - 1) };
        return acc < 0x80;
    }
    if len <= 32 {
        unsafe {
            let a = ptr::read_unaligned(ptr as *const u64);
            let b = ptr::read_unaligned(ptr.add(8) as *const u64);
            let c = ptr::read_unaligned(ptr.add(len - 16) as *const u64);
            let d = ptr::read_unaligned(ptr.add(len - 8) as *const u64);
            return (((a | b) | (c | d)) & 0x8080_8080_8080_8080) == 0;
        }
    }
    is_all_ascii_long(ptr, len)
}

#[cold]
#[inline(never)]
fn validate_non_ascii_slice(bytes: &[u8]) -> Option<&str> {
    core::str::from_utf8(bytes).ok()
}

#[inline(always)]
fn validate_utf8_fast(bytes: &[u8]) -> Option<&str> {
    if is_all_ascii_raw(bytes.as_ptr(), bytes.len()) {
        return Some(unsafe { core::str::from_utf8_unchecked(bytes) });
    }
    validate_non_ascii_slice(bytes)
}

#[inline(always)]
fn varint_len(val: u64) -> usize {
    if val < 240 {
        return 1;
    }
    varint_len_slow(val)
}

#[cold]
#[inline(never)]
fn varint_len_slow(val: u64) -> usize {
    let mut len = 2usize;
    let mut v = (val - 240) >> 4;
    while v >= 128 {
        len += 1;
        v = (v - 128) >> 7;
    }
    len
}

/// Write a SPOP varint directly to `dst` (caller must guarantee >= `varint_len(val)` bytes).
#[inline(always)]
unsafe fn write_varint_raw(val: u64, dst: *mut u8) -> *mut u8 {
    unsafe {
        if val < 240 {
            *dst = val as u8;
            return dst.add(1);
        }
        write_varint_raw_slow(val, dst)
    }
}

#[cold]
#[inline(never)]
unsafe fn write_varint_raw_slow(val: u64, mut dst: *mut u8) -> *mut u8 {
    unsafe {
        *dst = (val as u8) | 0xF0;
        dst = dst.add(1);
        let mut v = (val - 240) >> 4;
        while v >= 128 {
            *dst = (v as u8) | 0x80;
            dst = dst.add(1);
            v = (v - 128) >> 7;
        }
        *dst = v as u8;
        dst.add(1)
    }
}

#[inline(always)]
unsafe fn write_bytes_raw(src: &[u8], dst: *mut u8) -> *mut u8 {
    let len = src.len();
    unsafe {
        copy_short_bytes(src.as_ptr(), dst, len);
        dst.add(len)
    }
}

#[inline(always)]
unsafe fn write_string_raw(s: &str, dst: *mut u8) -> *mut u8 {
    unsafe {
        let dst = write_varint_raw(s.len() as u64, dst);
        write_bytes_raw(s.as_bytes(), dst)
    }
}

#[inline(always)]
fn typed_data_len(val: &TypedData) -> usize {
    match val {
        TypedData::Null | TypedData::Bool(_) => 1,
        TypedData::Int32(n) => 1 + varint_len(*n as u32 as u64),
        TypedData::Uint32(n) => 1 + varint_len(*n as u64),
        TypedData::Int64(n) => 1 + varint_len(*n as u64),
        TypedData::Uint64(n) => 1 + varint_len(*n),
        TypedData::Ipv4(_) => 5,
        TypedData::Ipv6(_) => 17,
        TypedData::String(s) => 1 + varint_len(s.len() as u64) + s.len(),
        TypedData::Binary(b) => 1 + varint_len(b.len() as u64) + b.len(),
    }
}

#[inline(always)]
unsafe fn write_typed_data_raw(val: &TypedData, mut dst: *mut u8) -> *mut u8 {
    unsafe {
        match val {
            TypedData::Null => {
                *dst = TYPE_NULL;
                dst.add(1)
            }
            TypedData::Bool(b) => {
                *dst = TYPE_BOOL | ((*b as u8) << 4);
                dst.add(1)
            }
            TypedData::Int32(n) => {
                let v = *n as u32 as u64;
                if v < 240 {
                    ptr::write_unaligned(
                        dst as *mut u16,
                        u16::from_le_bytes([TYPE_INT32, v as u8]),
                    );
                    dst.add(2)
                } else {
                    *dst = TYPE_INT32;
                    write_varint_raw_slow(v, dst.add(1))
                }
            }
            TypedData::Uint32(n) => {
                let v = *n as u64;
                if v < 240 {
                    ptr::write_unaligned(
                        dst as *mut u16,
                        u16::from_le_bytes([TYPE_UINT32, v as u8]),
                    );
                    dst.add(2)
                } else {
                    *dst = TYPE_UINT32;
                    write_varint_raw_slow(v, dst.add(1))
                }
            }
            TypedData::Int64(n) => {
                *dst = TYPE_INT64;
                write_varint_raw(*n as u64, dst.add(1))
            }
            TypedData::Uint64(n) => {
                *dst = TYPE_UINT64;
                write_varint_raw(*n, dst.add(1))
            }
            TypedData::Ipv4(b) => {
                *dst = TYPE_IPV4;
                dst = dst.add(1);
                let w = ptr::read_unaligned(b.as_ptr() as *const u32);
                ptr::write_unaligned(dst as *mut u32, w);
                dst.add(4)
            }
            TypedData::Ipv6(b) => {
                *dst = TYPE_IPV6;
                dst = dst.add(1);
                let lo = ptr::read_unaligned(b.as_ptr() as *const u64);
                let hi = ptr::read_unaligned(b.as_ptr().add(8) as *const u64);
                ptr::write_unaligned(dst as *mut u64, lo);
                ptr::write_unaligned(dst.add(8) as *mut u64, hi);
                dst.add(16)
            }
            TypedData::String(s) => {
                let slen = s.len();
                if slen < 240 {
                    ptr::write_unaligned(
                        dst as *mut u16,
                        u16::from_le_bytes([TYPE_STRING, slen as u8]),
                    );
                    write_bytes_raw(s.as_bytes(), dst.add(2))
                } else {
                    *dst = TYPE_STRING;
                    dst = write_varint_raw_slow(slen as u64, dst.add(1));
                    write_bytes_raw(s.as_bytes(), dst)
                }
            }
            TypedData::Binary(b) => {
                *dst = TYPE_BINARY;
                dst = write_varint_raw(b.len() as u64, dst.add(1));
                write_bytes_raw(b, dst)
            }
        }
    }
}

/// Encode a SPOP variable-length unsigned integer (HAProxy `intencode`).
#[inline]
pub fn encode_varint(val: u64, out: &mut Vec<u8>) {
    if val < 240 {
        out.push(val as u8);
    } else {
        encode_varint_slow(val, out);
    }
}

#[cold]
#[inline(never)]
fn encode_varint_slow(val: u64, out: &mut Vec<u8>) {
    let mut tmp = [0u8; 10];
    tmp[0] = (val as u8) | 0xF0;
    let mut len = 1usize;
    let mut v = (val - 240) >> 4;
    while v >= 128 {
        tmp[len] = (v as u8) | 0x80;
        len += 1;
        v = (v - 128) >> 7;
    }
    tmp[len] = v as u8;
    out.extend_from_slice(&tmp[..len + 1]);
}

/// Decode a SPOP variable-length unsigned integer (HAProxy `intdecode`).
#[inline(always)]
pub fn decode_varint(input: &[u8]) -> Option<(u64, usize)> {
    let b0 = *input.first()? as u64;
    if b0 < 240 {
        return Some((b0, 1));
    }
    decode_varint_slow(input, b0)
}

#[inline(never)]
fn decode_varint_slow(input: &[u8], b0: u64) -> Option<(u64, usize)> {
    let mut val = b0;
    let mut shift = 4u32;
    let mut idx = 1usize;
    loop {
        if shift > 60 {
            return None;
        }
        let b = *input.get(idx)? as u64;
        idx += 1;
        val = val.checked_add(b << shift)?;
        if b < 128 {
            return Some((val, idx));
        }
        shift += 7;
    }
}

/// 2-register slow varint decoder (`next.is_null()` on error — zero stack `sret`!).
#[inline(never)]
unsafe fn read_varint_slow_ptr(cur: *const u8, end: *const u8, b0: u64) -> (u64, *const u8) {
    let mut val = b0;
    let mut shift = 4u32;
    let mut p = unsafe { cur.add(1) };
    // For shift <= 53 (first 8 tail bytes), val + (b << shift) cannot overflow u64:
    // max sum = 255 + 255*(2^4 + 2^11 + ... + 2^53) < 2^62.
    while shift <= 53 {
        if p >= end {
            return (0, ptr::null());
        }
        let b = unsafe { *p } as u64;
        p = unsafe { p.add(1) };
        val += b << shift;
        if b < 128 {
            return (val, p);
        }
        shift += 7;
    }
    // Final byte at shift == 60
    if p >= end {
        return (0, ptr::null());
    }
    let b = unsafe { *p } as u64;
    p = unsafe { p.add(1) };
    if b >= 128 {
        return (0, ptr::null());
    }
    match val.checked_add(b << 60) {
        Some(v) => (v, p),
        None => (0, ptr::null()),
    }
}

#[inline(always)]
unsafe fn read_varint_val(cur: *const u8, end: *const u8) -> Option<(u64, *const u8)> {
    if cur >= end {
        return None;
    }
    let b0 = unsafe { *cur } as u64;
    if b0 < 240 {
        return Some((b0, unsafe { cur.add(1) }));
    }
    let (v, np) = unsafe { read_varint_slow_ptr(cur, end, b0) };
    if np.is_null() { None } else { Some((v, np)) }
}

/// Allocate `len` bytes and fused-copy + ASCII/UTF-8 validate `cur[..len]`, returning raw buffer ptr
/// (null on invalid UTF-8). Caller constructs `String::from_raw_parts(dst, len, len)`.
#[inline(always)]
unsafe fn alloc_copy_utf8_buf(cur: *const u8, len: usize) -> *mut u8 {
    unsafe {
        if len == 0 {
            core::hint::unreachable_unchecked();
        }
        let layout = Layout::from_size_align_unchecked(len, 1);
        let dst = alloc(layout);
        if dst.is_null() {
            handle_alloc_error(layout);
        }
        let is_ascii = if len <= 16 {
            if len >= 8 {
                let a = ptr::read_unaligned(cur as *const u64);
                let b = ptr::read_unaligned(cur.add(len - 8) as *const u64);
                ptr::write_unaligned(dst as *mut u64, a);
                ptr::write_unaligned(dst.add(len - 8) as *mut u64, b);
                ((a | b) & 0x8080_8080_8080_8080) == 0
            } else if len >= 4 {
                let a = ptr::read_unaligned(cur as *const u32);
                let b = ptr::read_unaligned(cur.add(len - 4) as *const u32);
                ptr::write_unaligned(dst as *mut u32, a);
                ptr::write_unaligned(dst.add(len - 4) as *mut u32, b);
                ((a | b) & 0x8080_8080) == 0
            } else if len >= 2 {
                let a = ptr::read_unaligned(cur as *const u16);
                let b = ptr::read_unaligned(cur.add(len - 2) as *const u16);
                ptr::write_unaligned(dst as *mut u16, a);
                ptr::write_unaligned(dst.add(len - 2) as *mut u16, b);
                ((a | b) & 0x8080) == 0
            } else {
                let a = *cur;
                *dst = a;
                a < 0x80
            }
        } else if len <= 32 {
            let a = ptr::read_unaligned(cur as *const u64);
            let b = ptr::read_unaligned(cur.add(8) as *const u64);
            let c = ptr::read_unaligned(cur.add(len - 16) as *const u64);
            let d = ptr::read_unaligned(cur.add(len - 8) as *const u64);
            ptr::write_unaligned(dst as *mut u64, a);
            ptr::write_unaligned(dst.add(8) as *mut u64, b);
            ptr::write_unaligned(dst.add(len - 16) as *mut u64, c);
            ptr::write_unaligned(dst.add(len - 8) as *mut u64, d);
            (((a | b) | (c | d)) & 0x8080_8080_8080_8080) == 0
        } else {
            copy_and_check_ascii_long(cur, dst, len)
        };
        if !is_ascii && !verify_non_ascii_or_free(dst, len) {
            return ptr::null_mut();
        }
        dst
    }
}

/// Allocate `len` bytes and fused-copy + ASCII/UTF-8 validate `cur[..len]` directly into `out_str`.
#[inline(always)]
unsafe fn alloc_copy_utf8_into(cur: *const u8, len: usize, out_str: *mut String) -> bool {
    let dst = unsafe { alloc_copy_utf8_buf(cur, len) };
    if dst.is_null() {
        return false;
    }
    unsafe { ptr::write(out_str, String::from_raw_parts(dst, len, len)) };
    true
}

/// Fast key decoder writing directly into `out_str`, keeping `p` in a GP register (by value).
#[inline(always)]
unsafe fn read_key_into(p: *const u8, end: *const u8, out_str: *mut String) -> Option<*const u8> {
    if p >= end {
        return None;
    }
    let b0 = unsafe { *p };
    if b0 != 0 && b0 <= 16 {
        let len = b0 as usize;
        let cur = unsafe { p.add(1) };
        let rem = unsafe { end.offset_from(cur) as usize };
        if len > rem {
            return None;
        }
        unsafe {
            let layout = Layout::from_size_align_unchecked(len, 1);
            let dst = alloc(layout);
            if dst.is_null() {
                handle_alloc_error(layout);
            }
            let is_ascii = if len < 8 {
                if len >= 4 {
                    let a = ptr::read_unaligned(cur as *const u32);
                    let b = ptr::read_unaligned(cur.add(len - 4) as *const u32);
                    ptr::write_unaligned(dst as *mut u32, a);
                    ptr::write_unaligned(dst.add(len - 4) as *mut u32, b);
                    ((a | b) & 0x8080_8080) == 0
                } else if len >= 2 {
                    let a = ptr::read_unaligned(cur as *const u16);
                    let b = ptr::read_unaligned(cur.add(len - 2) as *const u16);
                    ptr::write_unaligned(dst as *mut u16, a);
                    ptr::write_unaligned(dst.add(len - 2) as *mut u16, b);
                    ((a | b) & 0x8080) == 0
                } else {
                    let a = *cur;
                    *dst = a;
                    a < 0x80
                }
            } else {
                let a = ptr::read_unaligned(cur as *const u64);
                let b = ptr::read_unaligned(cur.add(len - 8) as *const u64);
                ptr::write_unaligned(dst as *mut u64, a);
                ptr::write_unaligned(dst.add(len - 8) as *mut u64, b);
                ((a | b) & 0x8080_8080_8080_8080) == 0
            };
            if !is_ascii && !verify_non_ascii_or_free(dst, len) {
                return None;
            }
            ptr::write(out_str, String::from_raw_parts(dst, len, len));
            return Some(cur.add(len));
        }
    }
    unsafe { read_string_into_general(p, end, out_str) }
}

#[cold]
#[inline(never)]
unsafe fn read_string_into_general(
    p: *const u8,
    end: *const u8,
    out_str: *mut String,
) -> Option<*const u8> {
    let (len, cur) = unsafe { read_varint_val(p, end)? };
    if len == 0 {
        unsafe { ptr::write(out_str, String::new()) };
        return Some(cur);
    }
    let len = usize::try_from(len).ok()?;
    let rem = unsafe { end.offset_from(cur) as usize };
    if len > rem {
        return None;
    }
    if !unsafe { alloc_copy_utf8_into(cur, len, out_str) } {
        return None;
    }
    Some(unsafe { cur.add(len) })
}

#[cold]
#[inline(never)]
unsafe fn read_binary_into(p: *const u8, end: *const u8, dst: *mut TypedData) -> Option<*const u8> {
    let (len, sptr) = unsafe { read_varint_val(p, end)? };
    let len = usize::try_from(len).ok()?;
    let rem = unsafe { end.offset_from(sptr) as usize };
    if len > rem {
        return None;
    }
    let slice = unsafe { core::slice::from_raw_parts(sptr, len) };
    unsafe { ptr::write(dst, TypedData::Binary(slice.to_vec())) };
    Some(unsafe { sptr.add(len) })
}

#[inline(never)]
unsafe fn read_typed_data_other(
    ty: u8,
    next: *const u8,
    end: *const u8,
    dst: *mut TypedData,
) -> Option<*const u8> {
    match ty {
        TYPE_INT32 | TYPE_UINT32 | TYPE_INT64 | TYPE_UINT64 => {
            let (v, np) = unsafe { read_varint_val(next, end)? };
            let td = match ty {
                TYPE_INT32 => TypedData::Int32(v as u32 as i32),
                TYPE_UINT32 => TypedData::Uint32(v as u32),
                TYPE_INT64 => TypedData::Int64(v as i64),
                _ => TypedData::Uint64(v),
            };
            unsafe { ptr::write(dst, td) };
            Some(np)
        }
        TYPE_IPV6 => {
            let rem = unsafe { end.offset_from(next) as usize };
            if rem < 16 {
                return None;
            }
            let b = unsafe { ptr::read_unaligned(next as *const [u8; 16]) };
            unsafe { ptr::write(dst, TypedData::Ipv6(b)) };
            Some(unsafe { next.add(16) })
        }
        TYPE_NULL => {
            unsafe { ptr::write(dst, TypedData::Null) };
            Some(next)
        }
        TYPE_BINARY => unsafe { read_binary_into(next, end, dst) },
        _ => None,
    }
}

#[inline(always)]
unsafe fn read_typed_data_into(
    p: *const u8,
    end: *const u8,
    dst: *mut TypedData,
) -> Option<*const u8> {
    if p >= end {
        return None;
    }
    let tag = unsafe { *p };
    let next = unsafe { p.add(1) };
    let ty = tag & 0x0F;
    if ty == TYPE_STRING {
        let (len, cur) = unsafe { read_varint_val(next, end)? };
        if len == 0 {
            unsafe { ptr::write(dst, TypedData::String(String::new())) };
            return Some(cur);
        }
        let len = usize::try_from(len).ok()?;
        let rem = unsafe { end.offset_from(cur) as usize };
        if len > rem {
            return None;
        }
        let sbuf = unsafe { alloc_copy_utf8_buf(cur, len) };
        if sbuf.is_null() {
            return None;
        }
        unsafe {
            ptr::write(
                dst,
                TypedData::String(String::from_raw_parts(sbuf, len, len)),
            )
        };
        return Some(unsafe { cur.add(len) });
    }
    if ty == TYPE_BOOL {
        unsafe { ptr::write(dst, TypedData::Bool((tag & 0x10) != 0)) };
        return Some(next);
    }
    if ty == TYPE_IPV4 {
        let rem = unsafe { end.offset_from(next) as usize };
        if rem < 4 {
            return None;
        }
        let b = unsafe { ptr::read_unaligned(next as *const [u8; 4]) };
        unsafe { ptr::write(dst, TypedData::Ipv4(b)) };
        return Some(unsafe { next.add(4) });
    }
    unsafe { read_typed_data_other(ty, next, end, dst) }
}

#[inline]
pub fn encode_string(s: &str, out: &mut Vec<u8>) {
    let bytes = s.as_bytes();
    let vlen = varint_len(bytes.len() as u64);
    let total = vlen + bytes.len();
    let old = out.len();
    if out.capacity() - old < total {
        out.reserve(total);
    }
    unsafe {
        let dst = out.as_mut_ptr().add(old);
        let dst = write_varint_raw(bytes.len() as u64, dst);
        write_bytes_raw(bytes, dst);
        out.set_len(old + total);
    }
}

#[inline(always)]
pub fn decode_string(input: &[u8]) -> Option<(&str, usize)> {
    let b0 = *input.first()?;
    let (len, n) = if b0 < 240 {
        (b0 as usize, 1usize)
    } else {
        let (v, n) = decode_varint_slow(input, b0 as u64)?;
        (usize::try_from(v).ok()?, n)
    };
    let end = n.checked_add(len)?;
    if end > input.len() {
        return None;
    }
    let slice = unsafe { input.get_unchecked(n..end) };
    let s = validate_utf8_fast(slice)?;
    Some((s, end))
}

#[inline]
pub fn encode_typed_data(val: &TypedData, out: &mut Vec<u8>) {
    let total = typed_data_len(val);
    let old = out.len();
    if out.capacity() - old < total {
        out.reserve(total);
    }
    unsafe {
        write_typed_data_raw(val, out.as_mut_ptr().add(old));
        out.set_len(old + total);
    }
}

#[inline]
pub fn decode_typed_data(input: &[u8]) -> Option<(TypedData, usize)> {
    let start = input.as_ptr();
    let end = unsafe { start.add(input.len()) };
    let mut val = core::mem::MaybeUninit::<TypedData>::uninit();
    let np = unsafe { read_typed_data_into(start, end, val.as_mut_ptr())? };
    let used = unsafe { np.offset_from(start) as usize };
    Some((unsafe { val.assume_init() }, used))
}

#[inline(always)]
unsafe fn read_str_borrowed_ptr<'a>(p: *const u8, end: *const u8) -> Option<(&'a str, *const u8)> {
    let (len, cur) = unsafe { read_varint_val(p, end)? };
    let len = usize::try_from(len).ok()?;
    let rem = unsafe { end.offset_from(cur) as usize };
    if len > rem {
        return None;
    }
    let slice = unsafe { core::slice::from_raw_parts(cur, len) };
    let s = validate_utf8_fast(slice)?;
    Some((s, unsafe { cur.add(len) }))
}

#[inline(always)]
unsafe fn read_typed_data_borrowed_ptr<'a>(
    p: *const u8,
    end: *const u8,
) -> Option<(BorrowedTypedData<'a>, *const u8)> {
    if p >= end {
        return None;
    }
    let tag = unsafe { *p };
    let next = unsafe { p.add(1) };
    let ty = tag & 0x0F;
    match ty {
        TYPE_STRING => {
            let (s, np) = unsafe { read_str_borrowed_ptr(next, end)? };
            Some((BorrowedTypedData::String(s), np))
        }
        TYPE_BOOL => Some((BorrowedTypedData::Bool((tag & 0x10) != 0), next)),
        TYPE_INT32 | TYPE_UINT32 | TYPE_INT64 | TYPE_UINT64 => {
            let (v, np) = unsafe { read_varint_val(next, end)? };
            let b = match ty {
                TYPE_UINT32 => BorrowedTypedData::Uint32(v as u32),
                TYPE_INT32 => BorrowedTypedData::Int32(v as u32 as i32),
                TYPE_UINT64 => BorrowedTypedData::Uint64(v),
                _ => BorrowedTypedData::Int64(v as i64),
            };
            Some((b, np))
        }
        TYPE_NULL => Some((BorrowedTypedData::Null, next)),
        TYPE_IPV4 => {
            let rem = unsafe { end.offset_from(next) as usize };
            if rem < 4 {
                return None;
            }
            Some((BorrowedTypedData::Ipv4, unsafe { next.add(4) }))
        }
        TYPE_IPV6 => {
            let rem = unsafe { end.offset_from(next) as usize };
            if rem < 16 {
                return None;
            }
            Some((BorrowedTypedData::Ipv6, unsafe { next.add(16) }))
        }
        TYPE_BINARY => {
            let (len, cur) = unsafe { read_varint_val(next, end)? };
            let len = usize::try_from(len).ok()?;
            let rem = unsafe { end.offset_from(cur) as usize };
            if len > rem {
                return None;
            }
            let slice = unsafe { core::slice::from_raw_parts(cur, len) };
            Some((BorrowedTypedData::Binary(slice), unsafe { cur.add(len) }))
        }
        _ => None,
    }
}

/// Drop-safe builder for pre-sized `Vec<(String, TypedData)>` without per-push capacity checks.
struct PairVecGuard {
    vec: Vec<(String, TypedData)>,
    written: usize,
}

impl PairVecGuard {
    #[inline(always)]
    fn with_capacity(cap: usize) -> Self {
        Self {
            vec: Vec::with_capacity(cap),
            written: 0,
        }
    }

    #[inline(always)]
    fn finish(mut self) -> Vec<(String, TypedData)> {
        unsafe { self.vec.set_len(self.written) };
        self.written = 0;
        core::mem::take(&mut self.vec)
    }
}

impl Drop for PairVecGuard {
    fn drop(&mut self) {
        if self.written != 0 {
            unsafe { self.vec.set_len(self.written) };
        }
    }
}

#[inline(never)]
unsafe fn parse_control_frame_ptr(
    frame_type: u8,
    mut p: *const u8,
    end: *const u8,
    total: usize,
) -> FrameParseStatus<SpoeFrame> {
    match frame_type {
        FRAME_TYPE_HAPROXY_HELLO => {
            let mut max_frame_size = MAX_FRAME_SIZE;
            let mut healthcheck = false;
            while p < end {
                let Some((k, p1)) = (unsafe { read_str_borrowed_ptr(p, end) }) else {
                    return FrameParseStatus::Error("bad HAPROXY-HELLO kv-list");
                };
                let Some((v, p2)) = (unsafe { read_typed_data_borrowed_ptr(p1, end) }) else {
                    return FrameParseStatus::Error("bad HAPROXY-HELLO kv-list");
                };
                p = p2;
                match k.len() {
                    14 if k == "max-frame-size" => {
                        if let Some(m) = v.as_u64() {
                            max_frame_size = (m as u32).min(MAX_FRAME_SIZE);
                        }
                    }
                    11 if k == "healthcheck" => healthcheck = v.as_bool(),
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
            let mut status_code = 0u32;
            while p < end {
                let Some((k, p1)) = (unsafe { read_str_borrowed_ptr(p, end) }) else {
                    return FrameParseStatus::Error("bad HAPROXY-DISCONNECT kv-list");
                };
                let Some((v, p2)) = (unsafe { read_typed_data_borrowed_ptr(p1, end) }) else {
                    return FrameParseStatus::Error("bad HAPROXY-DISCONNECT kv-list");
                };
                p = p2;
                if k.len() == 11
                    && k == "status-code"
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
        FRAME_TYPE_AGENT_HELLO => {
            let mut max_frame_size = MAX_FRAME_SIZE;
            while p < end {
                let Some((k, p1)) = (unsafe { read_str_borrowed_ptr(p, end) }) else {
                    return FrameParseStatus::Error("bad AGENT-HELLO kv-list");
                };
                let Some((v, p2)) = (unsafe { read_typed_data_borrowed_ptr(p1, end) }) else {
                    return FrameParseStatus::Error("bad AGENT-HELLO kv-list");
                };
                p = p2;
                if k.len() == 14
                    && k == "max-frame-size"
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
            let mut status_code = 0u32;
            let mut message_slice: Option<&str> = None;
            while p < end {
                let Some((k, p1)) = (unsafe { read_str_borrowed_ptr(p, end) }) else {
                    return FrameParseStatus::Error("bad AGENT-DISCONNECT kv-list");
                };
                let Some((v, p2)) = (unsafe { read_typed_data_borrowed_ptr(p1, end) }) else {
                    return FrameParseStatus::Error("bad AGENT-DISCONNECT kv-list");
                };
                p = p2;
                if k.len() == 11
                    && k == "status-code"
                    && let Some(c) = v.as_u64()
                {
                    status_code = c as u32;
                } else if k.len() == 7
                    && k == "message"
                    && let Some(s) = v.as_str()
                {
                    message_slice = Some(s);
                }
            }
            FrameParseStatus::Complete {
                frame: SpoeFrame::AgentDisconnect {
                    status_code,
                    message: message_slice.map(String::from).unwrap_or_default(),
                },
                consumed: total,
            }
        }
        _ => FrameParseStatus::Error("unsupported spoe frame type"),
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

    if frame_len < 7 {
        return FrameParseStatus::Error("truncated spoe frame header");
    }
    let base = unsafe { buf.as_ptr().add(4) };
    let frame_type = unsafe { *base };
    let mut p = unsafe { base.add(5) };
    let end = unsafe { base.add(frame_len) };

    // Fast path for 1-byte stream_id and frame_id (< 240)
    let b0 = unsafe { *p };
    let b1 = unsafe { *p.add(1) };
    let (stream_id, frame_id) = if b0 < 240 && b1 < 240 {
        p = unsafe { p.add(2) };
        (b0 as u64, b1 as u64)
    } else {
        let Some((sid, p1)) = (unsafe { read_varint_val(p, end) }) else {
            return FrameParseStatus::Error("bad stream_id varint");
        };
        let Some((fid, p2)) = (unsafe { read_varint_val(p1, end) }) else {
            return FrameParseStatus::Error("bad frame_id varint");
        };
        p = p2;
        (sid, fid)
    };

    if frame_type == FRAME_TYPE_NOTIFY {
        let Some(messages) = (unsafe { decode_messages_ptr(p, end) }) else {
            return FrameParseStatus::Error("bad NOTIFY payload");
        };
        return FrameParseStatus::Complete {
            frame: SpoeFrame::Notify {
                stream_id,
                frame_id,
                messages,
            },
            consumed: total,
        };
    }
    if frame_type == FRAME_TYPE_ACK {
        let Some(actions) = (unsafe { decode_set_var_actions_ptr(p, end) }) else {
            return FrameParseStatus::Error("bad ACK payload");
        };
        return FrameParseStatus::Complete {
            frame: SpoeFrame::Ack {
                stream_id,
                frame_id,
                actions,
            },
            consumed: total,
        };
    }
    unsafe { parse_control_frame_ptr(frame_type, p, end, total) }
}

#[cold]
#[inline(never)]
unsafe fn drop_partial_pairs(
    base: *mut (String, TypedData),
    written: usize,
    cap: usize,
    name: String,
) {
    drop(name);
    if cap != 0 {
        let mut i = 0usize;
        while i < written {
            unsafe { ptr::drop_in_place(base.add(i)) };
            i += 1;
        }
        let layout = unsafe {
            Layout::from_size_align_unchecked(
                cap * core::mem::size_of::<(String, TypedData)>(),
                core::mem::align_of::<(String, TypedData)>(),
            )
        };
        unsafe { dealloc(base as *mut u8, layout) };
    }
}

#[inline(never)]
unsafe fn decode_messages_ptr(mut p: *const u8, end: *const u8) -> Option<Vec<SpoeMessage>> {
    if p >= end {
        return Some(Vec::new());
    }
    let mut name_slot = core::mem::MaybeUninit::<String>::uninit();
    p = unsafe { read_key_into(p, end, name_slot.as_mut_ptr())? };
    let name = unsafe { name_slot.assume_init() };
    if p >= end {
        return None;
    }
    let nb_args = unsafe { *p } as usize;
    p = unsafe { p.add(1) };
    let rem = unsafe { end.offset_from(p) as usize };
    if nb_args * 2 > rem {
        return None;
    }
    let args = if nb_args == 0 {
        Vec::new()
    } else {
        // nb_args <= 255 -> nb_args * size_of::<(String, TypedData)>() <= 14,280 (cannot overflow).
        let layout = unsafe {
            Layout::from_size_align_unchecked(
                nb_args * core::mem::size_of::<(String, TypedData)>(),
                core::mem::align_of::<(String, TypedData)>(),
            )
        };
        let base = unsafe { alloc(layout) as *mut (String, TypedData) };
        if base.is_null() {
            handle_alloc_error(layout);
        }
        let mut slot = base;
        let slot_end = unsafe { base.add(nb_args) };
        while slot < slot_end {
            let Some(p1) = (unsafe { read_key_into(p, end, ptr::addr_of_mut!((*slot).0)) }) else {
                let written = unsafe { slot.offset_from(base) as usize };
                unsafe { drop_partial_pairs(base, written, nb_args, name) };
                return None;
            };
            let Some(p2) = (unsafe { read_typed_data_into(p1, end, ptr::addr_of_mut!((*slot).1)) })
            else {
                unsafe { ptr::drop_in_place(ptr::addr_of_mut!((*slot).0)) };
                let written = unsafe { slot.offset_from(base) as usize };
                unsafe { drop_partial_pairs(base, written, nb_args, name) };
                return None;
            };
            p = p2;
            slot = unsafe { slot.add(1) };
        }
        unsafe { Vec::from_raw_parts(base, nb_args, nb_args) }
    };
    if p == end {
        let msg_layout = Layout::new::<SpoeMessage>();
        let dst = unsafe { alloc(msg_layout) as *mut SpoeMessage };
        if dst.is_null() {
            handle_alloc_error(msg_layout);
        }
        unsafe {
            ptr::write(ptr::addr_of_mut!((*dst).name), name);
            ptr::write(ptr::addr_of_mut!((*dst).args), args);
            return Some(Vec::from_raw_parts(dst, 1, 1));
        }
    }
    unsafe { decode_messages_multi(SpoeMessage { name, args }, p, end) }
}

#[cold]
#[inline(never)]
unsafe fn decode_messages_multi(
    first: SpoeMessage,
    mut p: *const u8,
    end: *const u8,
) -> Option<Vec<SpoeMessage>> {
    let mut out = Vec::with_capacity(2);
    out.push(first);
    while p < end {
        let mut name_slot = core::mem::MaybeUninit::<String>::uninit();
        p = unsafe { read_key_into(p, end, name_slot.as_mut_ptr())? };
        let name = unsafe { name_slot.assume_init() };
        if p >= end {
            return None;
        }
        let nb_args = unsafe { *p } as usize;
        p = unsafe { p.add(1) };
        let rem = unsafe { end.offset_from(p) as usize };
        if nb_args * 2 > rem {
            return None;
        }
        let mut guard = PairVecGuard::with_capacity(nb_args);
        let base = guard.vec.as_mut_ptr();
        let mut idx = 0usize;
        while idx < nb_args {
            let slot = unsafe { base.add(idx) };
            p = unsafe { read_key_into(p, end, ptr::addr_of_mut!((*slot).0))? };
            let Some(np) = (unsafe { read_typed_data_into(p, end, ptr::addr_of_mut!((*slot).1)) })
            else {
                unsafe { ptr::drop_in_place(ptr::addr_of_mut!((*slot).0)) };
                return None;
            };
            p = np;
            idx += 1;
            guard.written = idx;
        }
        out.push(SpoeMessage {
            name,
            args: guard.finish(),
        });
    }
    Some(out)
}

#[cold]
#[inline(never)]
fn grow_pair_vec_cold(guard: &mut PairVecGuard) {
    let idx = guard.written;
    unsafe { guard.vec.set_len(idx) };
    guard.vec.reserve(1);
    unsafe { guard.vec.set_len(0) };
}

#[inline(never)]
unsafe fn decode_set_var_actions_ptr(
    mut p: *const u8,
    end: *const u8,
) -> Option<Vec<(String, TypedData)>> {
    if p >= end {
        return Some(Vec::new());
    }
    const SET_VAR_HDR: u16 = u16::from_le_bytes([ACTION_SET_VAR, 3]);
    let rem0 = unsafe { end.offset_from(p) as usize };
    if rem0 < 3 || unsafe { ptr::read_unaligned(p as *const u16) } != SET_VAR_HDR {
        return None;
    }
    let mut guard = PairVecGuard::with_capacity(5);
    let mut base = guard.vec.as_mut_ptr();
    let mut cap = guard.vec.capacity();
    let mut idx = 0usize;
    loop {
        p = unsafe { p.add(3) };
        if idx == cap {
            grow_pair_vec_cold(&mut guard);
            base = guard.vec.as_mut_ptr();
            cap = guard.vec.capacity();
        }
        let slot = unsafe { base.add(idx) };
        p = unsafe { read_key_into(p, end, ptr::addr_of_mut!((*slot).0))? };
        let Some(np) = (unsafe { read_typed_data_into(p, end, ptr::addr_of_mut!((*slot).1)) })
        else {
            unsafe { ptr::drop_in_place(ptr::addr_of_mut!((*slot).0)) };
            return None;
        };
        p = np;
        idx += 1;
        guard.written = idx;
        if p >= end {
            break;
        }
        let rem = unsafe { end.offset_from(p) as usize };
        if rem < 3 || unsafe { ptr::read_unaligned(p as *const u16) } != SET_VAR_HDR {
            return None;
        }
    }
    Some(guard.finish())
}

#[inline(always)]
unsafe fn write_frame_header_raw(
    body_len: usize,
    frame_type: u8,
    stream_id: u64,
    frame_id: u64,
    dst: *mut u8,
) -> *mut u8 {
    unsafe {
        let len_be = (body_len as u32).to_be();
        ptr::write_unaligned(dst as *mut u32, len_be);
        let type_and_zeros = u32::from_le_bytes([frame_type, 0, 0, 0]);
        ptr::write_unaligned(dst.add(4) as *mut u32, type_and_zeros);
        *dst.add(8) = 1; // FRAME_FLAG_FIN BE LSB
        let d = dst.add(9);
        if stream_id < 240 && frame_id < 240 {
            ptr::write_unaligned(
                d as *mut u16,
                u16::from_le_bytes([stream_id as u8, frame_id as u8]),
            );
            d.add(2)
        } else {
            let d = write_varint_raw(stream_id, d);
            write_varint_raw(frame_id, d)
        }
    }
}

pub fn encode_agent_hello(max_frame_size: u32, out: &mut Vec<u8>) {
    const PREFIX: &[u8] = b"\x07version\x08\x032.0\x0emax-frame-size\x03";
    const SUFFIX: &[u8] = b"\x0ccapabilities\x08\x0apipelining";

    let vlen = varint_len(max_frame_size as u64);
    let body_len = 7 + PREFIX.len() + vlen + SUFFIX.len();
    let total = 4 + body_len;
    let old = out.len();
    if out.capacity() - old < total {
        out.reserve(total);
    }
    unsafe {
        let dst = out.as_mut_ptr().add(old);
        let dst = write_frame_header_raw(body_len, FRAME_TYPE_AGENT_HELLO, 0, 0, dst);
        let dst = write_bytes_raw(PREFIX, dst);
        let dst = write_varint_raw(max_frame_size as u64, dst);
        write_bytes_raw(SUFFIX, dst);
        out.set_len(old + total);
    }
}

pub fn encode_agent_disconnect(status_code: u32, message: &str, out: &mut Vec<u8>) {
    const PREFIX: &[u8] = b"\x0bstatus-code\x03";
    const MSG_HDR: &[u8] = b"\x07message\x08";

    let sc_len = varint_len(status_code as u64);
    let msg_vlen = varint_len(message.len() as u64);
    let body_len = 7 + PREFIX.len() + sc_len + MSG_HDR.len() + msg_vlen + message.len();
    let total = 4 + body_len;
    let old = out.len();
    if out.capacity() - old < total {
        out.reserve(total);
    }
    unsafe {
        let dst = out.as_mut_ptr().add(old);
        let dst = write_frame_header_raw(body_len, FRAME_TYPE_AGENT_DISCONNECT, 0, 0, dst);
        let dst = write_bytes_raw(PREFIX, dst);
        let dst = write_varint_raw(status_code as u64, dst);
        let dst = write_bytes_raw(MSG_HDR, dst);
        write_string_raw(message, dst);
        out.set_len(old + total);
    }
}

/// Encode an `ACK` frame setting transaction-scoped (`txn`) variables in HAProxy.
#[inline]
pub fn encode_ack_set_vars(
    stream_id: u64,
    frame_id: u64,
    vars: &[(&str, TypedData)],
    out: &mut Vec<u8>,
) {
    let mut body_len = 5 + varint_len(stream_id) + varint_len(frame_id);
    for (name, val) in vars {
        body_len += 3 + varint_len(name.len() as u64) + name.len() + typed_data_len(val);
    }
    let total = 4 + body_len;
    let old = out.len();
    if out.capacity() - old < total {
        out.reserve(total);
    }
    unsafe {
        let mut dst = write_frame_header_raw(
            body_len,
            FRAME_TYPE_ACK,
            stream_id,
            frame_id,
            out.as_mut_ptr().add(old),
        );
        for (name, val) in vars {
            let nlen = name.len();
            if nlen < 240 {
                ptr::write_unaligned(
                    dst as *mut u32,
                    u32::from_le_bytes([ACTION_SET_VAR, 3, VAR_SCOPE_TXN, nlen as u8]),
                );
                dst = write_bytes_raw(name.as_bytes(), dst.add(4));
            } else {
                *dst = ACTION_SET_VAR;
                *dst.add(1) = 3;
                *dst.add(2) = VAR_SCOPE_TXN;
                dst = write_varint_raw_slow(nlen as u64, dst.add(3));
                dst = write_bytes_raw(name.as_bytes(), dst);
            }
            dst = write_typed_data_raw(val, dst);
        }
        out.set_len(old + total);
    }
}

/// Encode a `HAPROXY-HELLO` frame (used by `anubis-ctl` and unit tests).
pub fn encode_haproxy_hello(max_frame_size: u32, healthcheck: bool, out: &mut Vec<u8>) {
    const PREFIX: &[u8] = b"\x12supported-versions\x08\x032.0\x0emax-frame-size\x03";
    const CAP_EMPTY: &[u8] = b"\x0ccapabilities\x08\x00";
    const HEALTHCHECK_TRUE: &[u8] = b"\x0bhealthcheck\x11";

    let vlen = varint_len(max_frame_size as u64);
    let hc_len = if healthcheck {
        HEALTHCHECK_TRUE.len()
    } else {
        0
    };
    let body_len = 7 + PREFIX.len() + vlen + CAP_EMPTY.len() + hc_len;
    let total = 4 + body_len;
    let old = out.len();
    if out.capacity() - old < total {
        out.reserve(total);
    }
    unsafe {
        let dst = out.as_mut_ptr().add(old);
        let dst = write_frame_header_raw(body_len, FRAME_TYPE_HAPROXY_HELLO, 0, 0, dst);
        let dst = write_bytes_raw(PREFIX, dst);
        let dst = write_varint_raw(max_frame_size as u64, dst);
        let dst = write_bytes_raw(CAP_EMPTY, dst);
        if healthcheck {
            write_bytes_raw(HEALTHCHECK_TRUE, dst);
        }
        out.set_len(old + total);
    }
}

/// Encode a `NOTIFY` frame containing one message (used by `anubis-ctl` and unit tests).
pub fn encode_notify(
    stream_id: u64,
    frame_id: u64,
    msg_name: &str,
    args: &[(&str, TypedData)],
    out: &mut Vec<u8>,
) {
    let mut body_len = 5
        + varint_len(stream_id)
        + varint_len(frame_id)
        + varint_len(msg_name.len() as u64)
        + msg_name.len()
        + 1;
    for (k, v) in args {
        body_len += varint_len(k.len() as u64) + k.len() + typed_data_len(v);
    }
    let total = 4 + body_len;
    let old = out.len();
    if out.capacity() - old < total {
        out.reserve(total);
    }
    unsafe {
        let mut dst = write_frame_header_raw(
            body_len,
            FRAME_TYPE_NOTIFY,
            stream_id,
            frame_id,
            out.as_mut_ptr().add(old),
        );
        dst = write_string_raw(msg_name, dst);
        *dst = args.len() as u8;
        dst = dst.add(1);
        for (k, v) in args {
            dst = write_string_raw(k, dst);
            dst = write_typed_data_raw(v, dst);
        }
        out.set_len(old + total);
    }
}
