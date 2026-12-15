//! Stateless Ed25519 pass cookies and HMAC-SHA256 proof-of-work challenges (`#![no_std]`).

use alloc::string::String;
use alloc::vec::Vec;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::net_types::IpAddr;

type HmacSha256 = Hmac<Sha256>;

pub const COOKIE_NAME: &str = "anubis-chaos-auth";
const CHALLENGE_VERSION: u8 = 1;
const COOKIE_VERSION: u8 = 1;

/// Challenge algorithm matching Sub-Net `botPolicies.yaml.j2`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ChallengeAlgo {
    Fast = 1,
    MetaRefresh = 2,
}

impl ChallengeAlgo {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Fast => "fast",
            Self::MetaRefresh => "metarefresh",
        }
    }

    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::Fast),
            2 => Some(Self::MetaRefresh),
            _ => None,
        }
    }
}

/// Shared cryptographic key material (32-byte Ed25519 seed from OpenBao `secret/ansible/anubis`).
#[derive(Clone)]
pub struct KeyRing {
    signing: SigningKey,
    verifying: VerifyingKey,
    hmac_key: [u8; 32],
}

impl KeyRing {
    pub fn from_seed(seed: [u8; 32]) -> Self {
        let signing = SigningKey::from_bytes(&seed);
        let verifying = signing.verifying_key();
        let mut h = Sha256::new();
        h.update(b"chaos-anubis-hmac-v1:");
        h.update(seed);
        let hmac_key: [u8; 32] = h.finalize().into();
        Self {
            signing,
            verifying,
            hmac_key,
        }
    }

    pub fn from_hex(hex_str: &str) -> Option<Self> {
        let seed = decode_hex_32(hex_str)?;
        Some(Self::from_seed(seed))
    }

    pub fn pubkey_bytes(&self) -> [u8; 32] {
        self.verifying.to_bytes()
    }
}

/// Compute 8-byte client affinity tag binding IP (/32 v4 or /64 v6) + User-Agent.
pub fn client_binding(ip: IpAddr, user_agent: &str) -> [u8; 8] {
    let mut h = Sha256::new();
    let (bytes, fam) = ip.binding_bytes();
    h.update([fam]);
    h.update(bytes);
    h.update([0u8]);
    h.update(user_agent.as_bytes());
    let digest = h.finalize();
    let mut out = [0u8; 8];
    out.copy_from_slice(&digest[..8]);
    out
}

/// Decoded stateless challenge token (43 bytes raw + 16 bytes HMAC = 59 bytes -> 79 base64url chars).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChallengeToken {
    pub issued_at: u64,
    pub expires_at: u64,
    pub difficulty: u8,
    pub algo: ChallengeAlgo,
    pub binding: [u8; 8],
    pub nonce: [u8; 16],
}

const CHALLENGE_BODY_LEN: usize = 1 + 8 + 8 + 1 + 1 + 8 + 16; // 43
const CHALLENGE_RAW_LEN: usize = CHALLENGE_BODY_LEN + 16; // 59

impl ChallengeToken {
    #[allow(clippy::too_many_arguments)]
    pub fn issue(
        keys: &KeyRing,
        now_sec: u64,
        ttl_sec: u64,
        difficulty: u8,
        algo: ChallengeAlgo,
        ip: IpAddr,
        user_agent: &str,
        nonce: [u8; 16],
    ) -> (Self, String) {
        let tok = Self {
            issued_at: now_sec,
            expires_at: now_sec.saturating_add(ttl_sec),
            difficulty,
            algo,
            binding: client_binding(ip, user_agent),
            nonce,
        };
        let encoded = tok.encode(keys);
        (tok, encoded)
    }

    pub fn encode(&self, keys: &KeyRing) -> String {
        let mut raw = [0u8; CHALLENGE_RAW_LEN];
        raw[0] = CHALLENGE_VERSION;
        raw[1..9].copy_from_slice(&self.issued_at.to_le_bytes());
        raw[9..17].copy_from_slice(&self.expires_at.to_le_bytes());
        raw[17] = self.difficulty;
        raw[18] = self.algo as u8;
        raw[19..27].copy_from_slice(&self.binding);
        raw[27..43].copy_from_slice(&self.nonce);

        let mut mac = HmacSha256::new_from_slice(&keys.hmac_key).expect("hmac key length");
        mac.update(&raw[..CHALLENGE_BODY_LEN]);
        let tag = mac.finalize().into_bytes();
        raw[CHALLENGE_BODY_LEN..].copy_from_slice(&tag[..16]);

        base64url_encode(&raw)
    }

    pub fn verify_and_decode(
        keys: &KeyRing,
        token_str: &str,
        ip: IpAddr,
        user_agent: &str,
        now_sec: u64,
    ) -> Result<Self, VerifyError> {
        let raw = base64url_decode(token_str).ok_or(VerifyError::MalformedToken)?;
        if raw.len() != CHALLENGE_RAW_LEN || raw[0] != CHALLENGE_VERSION {
            return Err(VerifyError::MalformedToken);
        }

        let mut mac = HmacSha256::new_from_slice(&keys.hmac_key).expect("hmac key length");
        mac.update(&raw[..CHALLENGE_BODY_LEN]);
        let expected = mac.finalize().into_bytes();
        if raw[CHALLENGE_BODY_LEN..].ct_eq(&expected[..16]).unwrap_u8() != 1 {
            return Err(VerifyError::BadSignature);
        }

        let issued_at = u64::from_le_bytes(raw[1..9].try_into().unwrap());
        let expires_at = u64::from_le_bytes(raw[9..17].try_into().unwrap());
        let difficulty = raw[17];
        let algo = ChallengeAlgo::from_u8(raw[18]).ok_or(VerifyError::MalformedToken)?;
        let mut binding = [0u8; 8];
        binding.copy_from_slice(&raw[19..27]);
        let mut nonce = [0u8; 16];
        nonce.copy_from_slice(&raw[27..43]);

        if now_sec > expires_at {
            return Err(VerifyError::Expired);
        }
        let expected_binding = client_binding(ip, user_agent);
        if binding.ct_eq(&expected_binding).unwrap_u8() != 1 {
            return Err(VerifyError::BindingMismatch);
        }

        Ok(Self {
            issued_at,
            expires_at,
            difficulty,
            algo,
            binding,
            nonce,
        })
    }
}

/// Verify SHA-256 leading-hex-zeros proof of work:
/// `SHA256(token_str + ":" + solution_nonce)` must start with `difficulty` zero hex nibbles.
pub fn verify_pow_fast(token_str: &str, solution_nonce: &str, difficulty: u8) -> bool {
    if solution_nonce.is_empty() || solution_nonce.len() > 32 || difficulty > 64 {
        return false;
    }
    let mut h = Sha256::new();
    h.update(token_str.as_bytes());
    h.update(b":");
    h.update(solution_nonce.as_bytes());
    let digest = h.finalize();
    has_leading_zero_nibbles(&digest, difficulty as usize)
}

#[inline]
pub fn has_leading_zero_nibbles(digest: &[u8], nibbles: usize) -> bool {
    let full_bytes = nibbles / 2;
    if full_bytes > digest.len() {
        return false;
    }
    for &b in &digest[..full_bytes] {
        if b != 0 {
            return false;
        }
    }
    if nibbles % 2 == 1 {
        if full_bytes >= digest.len() {
            return false;
        }
        if (digest[full_bytes] & 0xF0) != 0 {
            return false;
        }
    }
    true
}

/// Solve a `fast` PoW challenge (used by unit tests and `anubis-ctl` live QEMU proof).
pub fn solve_pow_fast(token_str: &str, difficulty: u8) -> u64 {
    let mut buf = [0u8; 24];
    for nonce in 0u64.. {
        let s = fmt_u64_into(nonce, &mut buf);
        if verify_pow_fast(token_str, s, difficulty) {
            return nonce;
        }
    }
    unreachable!()
}

fn fmt_u64_into(mut n: u64, buf: &mut [u8; 24]) -> &str {
    if n == 0 {
        buf[0] = b'0';
        return core::str::from_utf8(&buf[..1]).unwrap();
    }
    let mut i = buf.len();
    while n > 0 {
        i -= 1;
        buf[i] = b'0' + (n % 10) as u8;
        n /= 10;
    }
    core::str::from_utf8(&buf[i..]).unwrap()
}

/// Ed25519-signed stateless pass cookie (25 bytes payload + 64 bytes signature = 89 bytes -> 119 base64url chars).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PassCookie {
    pub issued_at: u64,
    pub expires_at: u64,
    pub binding: [u8; 8],
}

const COOKIE_BODY_LEN: usize = 1 + 8 + 8 + 8; // 25
const COOKIE_RAW_LEN: usize = COOKIE_BODY_LEN + 64; // 89

impl PassCookie {
    #[allow(clippy::too_many_arguments)]
    pub fn issue(
        keys: &KeyRing,
        now_sec: u64,
        ttl_sec: u64,
        ip: IpAddr,
        user_agent: &str,
    ) -> String {
        let mut raw = [0u8; COOKIE_RAW_LEN];
        raw[0] = COOKIE_VERSION;
        raw[1..9].copy_from_slice(&now_sec.to_le_bytes());
        raw[9..17].copy_from_slice(&now_sec.saturating_add(ttl_sec).to_le_bytes());
        raw[17..25].copy_from_slice(&client_binding(ip, user_agent));

        let sig: Signature = keys.signing.sign(&raw[..COOKIE_BODY_LEN]);
        raw[COOKIE_BODY_LEN..].copy_from_slice(&sig.to_bytes());
        base64url_encode(&raw)
    }

    pub fn verify(
        keys: &KeyRing,
        cookie_val: &str,
        ip: IpAddr,
        user_agent: &str,
        now_sec: u64,
    ) -> Result<Self, VerifyError> {
        let raw = base64url_decode(cookie_val).ok_or(VerifyError::MalformedToken)?;
        if raw.len() != COOKIE_RAW_LEN || raw[0] != COOKIE_VERSION {
            return Err(VerifyError::MalformedToken);
        }

        let sig_bytes: [u8; 64] = raw[COOKIE_BODY_LEN..].try_into().unwrap();
        let sig = Signature::from_bytes(&sig_bytes);
        keys.verifying
            .verify(&raw[..COOKIE_BODY_LEN], &sig)
            .map_err(|_| VerifyError::BadSignature)?;

        let issued_at = u64::from_le_bytes(raw[1..9].try_into().unwrap());
        let expires_at = u64::from_le_bytes(raw[9..17].try_into().unwrap());
        let mut binding = [0u8; 8];
        binding.copy_from_slice(&raw[17..25]);

        if now_sec > expires_at {
            return Err(VerifyError::Expired);
        }
        let expected_binding = client_binding(ip, user_agent);
        if binding.ct_eq(&expected_binding).unwrap_u8() != 1 {
            return Err(VerifyError::BindingMismatch);
        }

        Ok(Self {
            issued_at,
            expires_at,
            binding,
        })
    }
}

/// Extract `anubis-chaos-auth=<value>` from an HTTP `Cookie` header string.
pub fn extract_pass_cookie(cookie_header: &str) -> Option<&str> {
    for part in cookie_header.split(';') {
        let part = part.trim();
        if let Some((k, v)) = part.split_once('=')
            && k.trim() == COOKIE_NAME
            && !v.trim().is_empty()
        {
            return Some(v.trim());
        }
    }
    None
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerifyError {
    MalformedToken,
    BadSignature,
    Expired,
    BindingMismatch,
    ReplayDetected,
    InvalidPow,
    TooFast,
}

impl VerifyError {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MalformedToken => "malformed_token",
            Self::BadSignature => "bad_signature",
            Self::Expired => "expired",
            Self::BindingMismatch => "binding_mismatch",
            Self::ReplayDetected => "replay_detected",
            Self::InvalidPow => "invalid_pow",
            Self::TooFast => "too_fast",
        }
    }
}

pub fn decode_hex_32(s: &str) -> Option<[u8; 32]> {
    let s = s.trim();
    if s.len() != 64 {
        return None;
    }
    let bytes = s.as_bytes();
    let mut out = [0u8; 32];
    for i in 0..32 {
        let hi = hex_nibble(bytes[i * 2])?;
        let lo = hex_nibble(bytes[i * 2 + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Some(out)
}

#[inline]
fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

const B64_ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

pub fn base64url_encode(input: &[u8]) -> String {
    let mut out = String::with_capacity((input.len() * 4).div_ceil(3));
    let mut i = 0;
    while i + 3 <= input.len() {
        let v = ((input[i] as u32) << 16) | ((input[i + 1] as u32) << 8) | (input[i + 2] as u32);
        out.push(B64_ALPHABET[((v >> 18) & 0x3F) as usize] as char);
        out.push(B64_ALPHABET[((v >> 12) & 0x3F) as usize] as char);
        out.push(B64_ALPHABET[((v >> 6) & 0x3F) as usize] as char);
        out.push(B64_ALPHABET[(v & 0x3F) as usize] as char);
        i += 3;
    }
    let rem = input.len() - i;
    if rem == 1 {
        let v = (input[i] as u32) << 16;
        out.push(B64_ALPHABET[((v >> 18) & 0x3F) as usize] as char);
        out.push(B64_ALPHABET[((v >> 12) & 0x3F) as usize] as char);
    } else if rem == 2 {
        let v = ((input[i] as u32) << 16) | ((input[i + 1] as u32) << 8);
        out.push(B64_ALPHABET[((v >> 18) & 0x3F) as usize] as char);
        out.push(B64_ALPHABET[((v >> 12) & 0x3F) as usize] as char);
        out.push(B64_ALPHABET[((v >> 6) & 0x3F) as usize] as char);
    }
    out
}

pub fn base64url_decode(input: &str) -> Option<Vec<u8>> {
    let bytes = input.trim_end_matches('=').as_bytes();
    if bytes.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::with_capacity((bytes.len() * 3) / 4);
    let mut i = 0;
    while i + 4 <= bytes.len() {
        let a = b64_val(bytes[i])? as u32;
        let b = b64_val(bytes[i + 1])? as u32;
        let c = b64_val(bytes[i + 2])? as u32;
        let d = b64_val(bytes[i + 3])? as u32;
        let v = (a << 18) | (b << 12) | (c << 6) | d;
        out.push(((v >> 16) & 0xFF) as u8);
        out.push(((v >> 8) & 0xFF) as u8);
        out.push((v & 0xFF) as u8);
        i += 4;
    }
    let rem = bytes.len() - i;
    if rem == 2 {
        let a = b64_val(bytes[i])? as u32;
        let b = b64_val(bytes[i + 1])? as u32;
        let v = (a << 18) | (b << 12);
        out.push(((v >> 16) & 0xFF) as u8);
    } else if rem == 3 {
        let a = b64_val(bytes[i])? as u32;
        let b = b64_val(bytes[i + 1])? as u32;
        let c = b64_val(bytes[i + 2])? as u32;
        let v = (a << 18) | (b << 12) | (c << 6);
        out.push(((v >> 16) & 0xFF) as u8);
        out.push(((v >> 8) & 0xFF) as u8);
    }
    Some(out)
}

#[inline]
fn b64_val(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'-' => Some(62),
        b'_' => Some(63),
        _ => None,
    }
}
