//! Edge anti-bot policy evaluator (`#![no_std]`).
//!
//! Inspired by TecharoHQ Anubis's rule and suspicion-weight threshold model:
//! - Loopback + operator-configured `virtio-pmem`/NVDIMM trusted allowlist
//! - Operator-configured `virtio-pmem`/NVDIMM deny CIDR blocklist (zero-restart reload)
//! - Pathological bots (empty User-Agent, domain fronting, headless browsers, known AI scrapers)
//! - Common web routes (`/.well-known/*`, `/favicon.*`, `/robots.txt`)
//! - Optional Bearer-authenticated `/api/` pass-through and Kroki GET render hosts
//! - Suspicion weight rules and tiered PoW / metarefresh thresholds (`0..30+`)

use alloc::string::String;
use alloc::vec::Vec;
use core::mem::MaybeUninit;
use core::ptr;

use crate::crypto::ChallengeAlgo;
use crate::net_types::{Cidr4, Cidr6, IpAddr};

/// Final policy decision for a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    Allow,
    Challenge { algo: ChallengeAlgo, difficulty: u8 },
    Deny,
}

impl Action {
    pub const fn as_spoe_int(self) -> i32 {
        match self {
            Self::Allow => 0,
            Self::Challenge { .. } => 1,
            Self::Deny => 2,
        }
    }

    pub const fn as_label(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Challenge { .. } => "challenge",
            Self::Deny => "deny",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Decision {
    pub action: Action,
    pub rule: &'static str,
    pub weight: i32,
}

/// Extracted request metadata supplied by HAProxy SPOE or the HTTP challenge listener.
#[derive(Debug, Clone, Copy)]
pub struct RequestMeta<'a> {
    pub src_ip: IpAddr,
    pub host: &'a str,
    pub method: &'a str,
    pub path: &'a str,
    pub user_agent: &'a str,
    pub has_bearer: bool,
    pub tls_sni: &'a str,
    pub sec_ch_ua: &'a str,
    pub has_cf_headers: bool,
    pub has_cf_worker: bool,
    pub has_firefox_ai: bool,
}

/// Default SHA-256 PoW difficulty (leading hex zeroes, 4 = 65,536 hashes avg).
pub const DEFAULT_POW_DIFFICULTY: u8 = 4;

/// Dynamic policy overlays hot-reloaded from `virtio-pmem` / NVDIMM (zero VM restart).
#[derive(Debug, Clone)]
pub struct DynamicPolicy {
    pub deny_v4: Vec<Cidr4>,
    pub deny_v6: Vec<Cidr6>,
    pub allow_v4: Vec<Cidr4>,
    pub allow_v6: Vec<Cidr6>,
    pub kroki_hosts: Vec<String>,
    pub api_bearer_hosts: Vec<String>,
    pub base_difficulty: u8,
}

impl Default for DynamicPolicy {
    fn default() -> Self {
        Self {
            deny_v4: Vec::new(),
            deny_v6: Vec::new(),
            allow_v4: Vec::new(),
            allow_v6: Vec::new(),
            kroki_hosts: Vec::new(),
            api_bearer_hosts: Vec::new(),
            base_difficulty: DEFAULT_POW_DIFFICULTY,
        }
    }
}

// Compile-time verified Cidr4 & Cidr6 layouts for AVX-512VL SIMD CIDR scanning.
const CIDR4_LAYOUT_NET0_MASK4: bool = core::mem::size_of::<Cidr4>() == 12
    && core::mem::offset_of!(Cidr4, net) == 0
    && core::mem::offset_of!(Cidr4, mask) == 4;

const CIDR6_LAYOUT_NET0_MASK16: bool = core::mem::size_of::<Cidr6>() == 48
    && core::mem::offset_of!(Cidr6, net) == 0
    && core::mem::offset_of!(Cidr6, mask) == 16;

#[cfg(target_arch = "x86_64")]
#[repr(C, align(32))]
struct Cidr4PermTable {
    net_ab: [u32; 8],
    net_c: [u32; 8],
    mask_ab: [u32; 8],
    mask_c: [u32; 8],
}

#[cfg(target_arch = "x86_64")]
static CIDR4_PERM: Cidr4PermTable = Cidr4PermTable {
    net_ab: [0, 3, 6, 9, 12, 15, 0, 0],
    net_c: [0, 1, 2, 3, 4, 5, 10, 13],
    mask_ab: [1, 4, 7, 10, 13, 0, 0, 0],
    mask_c: [0, 1, 2, 3, 4, 8, 11, 14],
};

/// Ring-0 safe AVX-512VL 8-entry-at-a-time Cidr4 scanner (requires `len >= 8` and `CIDR4_LAYOUT_NET0_MASK4`).
#[cfg(target_arch = "x86_64")]
#[unsafe(naked)]
unsafe extern "sysv64" fn cidr4_avx512vl_contains(
    ptr: *const Cidr4,
    len: usize,
    ip_u32: u32,
    perm: *const Cidr4PermTable,
) -> usize {
    core::arch::naked_asm!(
        "vpbroadcastd ymm8, edx",
        "vmovdqa32 ymm9, [rcx]",
        "vmovdqa32 ymm10, [rcx + 32]",
        "vmovdqa32 ymm11, [rcx + 64]",
        "vmovdqa32 ymm12, [rcx + 96]",
        "xor eax, eax",
        "2:",
        "vmovdqu32 ymm0, [rdi]",
        "vmovdqu32 ymm1, [rdi + 32]",
        "vmovdqu32 ymm2, [rdi + 64]",
        "vmovdqa32 ymm3, ymm9",
        "vpermi2d ymm3, ymm0, ymm1",
        "vmovdqa32 ymm4, ymm10",
        "vpermi2d ymm4, ymm3, ymm2",
        "vmovdqa32 ymm5, ymm11",
        "vpermi2d ymm5, ymm0, ymm1",
        "vmovdqa32 ymm6, ymm12",
        "vpermi2d ymm6, ymm5, ymm2",
        "vpandd ymm6, ymm6, ymm8",
        "vpcmpeqd k1, ymm6, ymm4",
        "kortestb k1, k1",
        "jnz 5f",
        "add rdi, 96",
        "sub rsi, 8",
        "cmp rsi, 8",
        "jae 2b",
        "test rsi, rsi",
        "jz 4f",
        "imul rsi, rsi, 12",
        "lea rdi, [rdi + rsi - 96]",
        "vmovdqu32 ymm0, [rdi]",
        "vmovdqu32 ymm1, [rdi + 32]",
        "vmovdqu32 ymm2, [rdi + 64]",
        "vmovdqa32 ymm3, ymm9",
        "vpermi2d ymm3, ymm0, ymm1",
        "vmovdqa32 ymm4, ymm10",
        "vpermi2d ymm4, ymm3, ymm2",
        "vmovdqa32 ymm5, ymm11",
        "vpermi2d ymm5, ymm0, ymm1",
        "vmovdqa32 ymm6, ymm12",
        "vpermi2d ymm6, ymm5, ymm2",
        "vpandd ymm6, ymm6, ymm8",
        "vpcmpeqd k1, ymm6, ymm4",
        "kortestb k1, k1",
        "setnz al",
        "4:",
        "vzeroupper",
        "ret",
        "5:",
        "mov eax, 1",
        "vzeroupper",
        "ret",
    );
}

/// Fused AVX-512VL scanner for BOTH `allow_v4` and `deny_v4` in ONE call + ONE `vzeroupper`!
/// Loads `CIDR4_PERM` ONCE. Returns `1` = allowed, `2` = denied, `0` = neither.
/// Works for any `allow_len` and `deny_len` (uses scalar tail for lists `< 8`).
#[cfg(target_arch = "x86_64")]
#[unsafe(naked)]
unsafe extern "sysv64" fn check_v4_allow_deny_avx512vl(
    allow_ptr: *const Cidr4,
    allow_len: usize,
    deny_ptr: *const Cidr4,
    deny_len: usize,
    ip_u32: u32,
    perm: *const Cidr4PermTable,
) -> usize {
    core::arch::naked_asm!(
        "vpbroadcastd ymm8, r8d",
        "vmovdqa32 ymm9, [r9]",
        "vmovdqa32 ymm10, [r9 + 32]",
        "vmovdqa32 ymm11, [r9 + 64]",
        "vmovdqa32 ymm12, [r9 + 96]",
        // ---- Check allow_v4 (rdi, rsi) ----
        "cmp rsi, 8",
        "jb 15f",
        "10:",
        "vmovdqu32 ymm0, [rdi]",
        "vmovdqu32 ymm1, [rdi + 32]",
        "vmovdqu32 ymm2, [rdi + 64]",
        "vmovdqa32 ymm3, ymm9",
        "vpermi2d ymm3, ymm0, ymm1",
        "vmovdqa32 ymm4, ymm10",
        "vpermi2d ymm4, ymm3, ymm2",
        "vmovdqa32 ymm5, ymm11",
        "vpermi2d ymm5, ymm0, ymm1",
        "vmovdqa32 ymm6, ymm12",
        "vpermi2d ymm6, ymm5, ymm2",
        "vpandd ymm6, ymm6, ymm8",
        "vpcmpeqd k1, ymm6, ymm4",
        "kortestb k1, k1",
        "jnz 91f",
        "add rdi, 96",
        "sub rsi, 8",
        "cmp rsi, 8",
        "jae 10b",
        "test rsi, rsi",
        "jz 20f",
        "imul rsi, rsi, 12",
        "lea rdi, [rdi + rsi - 96]",
        "vmovdqu32 ymm0, [rdi]",
        "vmovdqu32 ymm1, [rdi + 32]",
        "vmovdqu32 ymm2, [rdi + 64]",
        "vmovdqa32 ymm3, ymm9",
        "vpermi2d ymm3, ymm0, ymm1",
        "vmovdqa32 ymm4, ymm10",
        "vpermi2d ymm4, ymm3, ymm2",
        "vmovdqa32 ymm5, ymm11",
        "vpermi2d ymm5, ymm0, ymm1",
        "vmovdqa32 ymm6, ymm12",
        "vpermi2d ymm6, ymm5, ymm2",
        "vpandd ymm6, ymm6, ymm8",
        "vpcmpeqd k1, ymm6, ymm4",
        "kortestb k1, k1",
        "jnz 91f",
        "jmp 20f",
        // Scalar allow_v4 (< 8)
        "15:",
        "test rsi, rsi",
        "jz 20f",
        "16:",
        "mov eax, [rdi + 4]",
        "and eax, r8d",
        "cmp eax, [rdi]",
        "je 91f",
        "add rdi, 12",
        "dec rsi",
        "jnz 16b",
        // ---- Check deny_v4 (rdx, rcx) ----
        "20:",
        "cmp rcx, 8",
        "jb 25f",
        "21:",
        "vmovdqu32 ymm0, [rdx]",
        "vmovdqu32 ymm1, [rdx + 32]",
        "vmovdqu32 ymm2, [rdx + 64]",
        "vmovdqa32 ymm3, ymm9",
        "vpermi2d ymm3, ymm0, ymm1",
        "vmovdqa32 ymm4, ymm10",
        "vpermi2d ymm4, ymm3, ymm2",
        "vmovdqa32 ymm5, ymm11",
        "vpermi2d ymm5, ymm0, ymm1",
        "vmovdqa32 ymm6, ymm12",
        "vpermi2d ymm6, ymm5, ymm2",
        "vpandd ymm6, ymm6, ymm8",
        "vpcmpeqd k1, ymm6, ymm4",
        "kortestb k1, k1",
        "jnz 92f",
        "add rdx, 96",
        "sub rcx, 8",
        "cmp rcx, 8",
        "jae 21b",
        "test rcx, rcx",
        "jz 90f",
        "imul rcx, rcx, 12",
        "lea rdx, [rdx + rcx - 96]",
        "vmovdqu32 ymm0, [rdx]",
        "vmovdqu32 ymm1, [rdx + 32]",
        "vmovdqu32 ymm2, [rdx + 64]",
        "vmovdqa32 ymm3, ymm9",
        "vpermi2d ymm3, ymm0, ymm1",
        "vmovdqa32 ymm4, ymm10",
        "vpermi2d ymm4, ymm3, ymm2",
        "vmovdqa32 ymm5, ymm11",
        "vpermi2d ymm5, ymm0, ymm1",
        "vmovdqa32 ymm6, ymm12",
        "vpermi2d ymm6, ymm5, ymm2",
        "vpandd ymm6, ymm6, ymm8",
        "vpcmpeqd k1, ymm6, ymm4",
        "kortestb k1, k1",
        "jnz 92f",
        "jmp 90f",
        // Scalar deny_v4 (< 8)
        "25:",
        "test rcx, rcx",
        "jz 90f",
        "26:",
        "mov eax, [rdx + 4]",
        "and eax, r8d",
        "cmp eax, [rdx]",
        "je 92f",
        "add rdx, 12",
        "dec rcx",
        "jnz 26b",
        "90:",
        "xor eax, eax",
        "vzeroupper",
        "ret",
        "91:",
        "mov eax, 1",
        "vzeroupper",
        "ret",
        "92:",
        "mov eax, 2",
        "vzeroupper",
        "ret",
    );
}

/// Fused AVX-512VL scanner for BOTH `allow_v6` and `deny_v6` (4×128-bit Cidr6s per iter,
/// single-pumped YMM, ONE `vzeroupper`). Returns `1` = allowed, `2` = denied, `0` = neither.
/// Requires `CIDR6_LAYOUT_NET0_MASK16` (`net` at +0, `mask` at +16, stride 48).
#[cfg(target_arch = "x86_64")]
#[unsafe(naked)]
unsafe extern "sysv64" fn check_v6_allow_deny_avx512vl(
    allow_ptr: *const Cidr6,
    allow_len: usize,
    deny_ptr: *const Cidr6,
    deny_len: usize,
    v_lo: u64,
    v_hi: u64,
) -> usize {
    core::arch::naked_asm!(
        // Build ymm8 = [v_lo, v_hi, v_lo, v_hi]
        "vmovq xmm8, r8",
        "vpinsrq xmm8, xmm8, r9, 1",
        "vinserti128 ymm8, ymm8, xmm8, 1",
        // ---- Check allow_v6 (rdi, rsi) ----
        "cmp rsi, 4",
        "jb 15f",
        "10:",
        "vmovdqu ymm0, [rdi]",
        "vmovdqu ymm1, [rdi + 48]",
        "vperm2i128 ymm4, ymm0, ymm1, 0x31",
        "vperm2i128 ymm5, ymm0, ymm1, 0x20",
        "vpandq ymm4, ymm4, ymm8",
        "vpxorq ymm4, ymm4, ymm5",
        "vmovdqu ymm2, [rdi + 96]",
        "vmovdqu ymm3, [rdi + 144]",
        "vperm2i128 ymm6, ymm2, ymm3, 0x31",
        "vperm2i128 ymm7, ymm2, ymm3, 0x20",
        "vpandq ymm6, ymm6, ymm8",
        "vpxorq ymm6, ymm6, ymm7",
        "vpshufd ymm5, ymm4, 0x4e",
        "vporq ymm4, ymm4, ymm5",
        "vpshufd ymm7, ymm6, 0x4e",
        "vporq ymm6, ymm6, ymm7",
        "vptestnmq k1, ymm4, ymm4",
        "vptestnmq k2, ymm6, ymm6",
        "korb k1, k1, k2",
        "kortestb k1, k1",
        "jnz 91f",
        "add rdi, 192",
        "sub rsi, 4",
        "cmp rsi, 4",
        "jae 10b",
        "15:",
        "test rsi, rsi",
        "jz 20f",
        "16:",
        "mov rax, [rdi + 24]",
        "and rax, r9",
        "cmp rax, [rdi + 8]",
        "jne 17f",
        "mov rax, [rdi + 16]",
        "and rax, r8",
        "cmp rax, [rdi]",
        "je 91f",
        "17:",
        "add rdi, 48",
        "dec rsi",
        "jnz 16b",
        // ---- Check deny_v6 (rdx, rcx) ----
        "20:",
        "cmp rcx, 4",
        "jb 25f",
        "21:",
        "vmovdqu ymm0, [rdx]",
        "vmovdqu ymm1, [rdx + 48]",
        "vperm2i128 ymm4, ymm0, ymm1, 0x31",
        "vperm2i128 ymm5, ymm0, ymm1, 0x20",
        "vpandq ymm4, ymm4, ymm8",
        "vpxorq ymm4, ymm4, ymm5",
        "vmovdqu ymm2, [rdx + 96]",
        "vmovdqu ymm3, [rdx + 144]",
        "vperm2i128 ymm6, ymm2, ymm3, 0x31",
        "vperm2i128 ymm7, ymm2, ymm3, 0x20",
        "vpandq ymm6, ymm6, ymm8",
        "vpxorq ymm6, ymm6, ymm7",
        "vpshufd ymm5, ymm4, 0x4e",
        "vporq ymm4, ymm4, ymm5",
        "vpshufd ymm7, ymm6, 0x4e",
        "vporq ymm6, ymm6, ymm7",
        "vptestnmq k1, ymm4, ymm4",
        "vptestnmq k2, ymm6, ymm6",
        "korb k1, k1, k2",
        "kortestb k1, k1",
        "jnz 92f",
        "add rdx, 192",
        "sub rcx, 4",
        "cmp rcx, 4",
        "jae 21b",
        "25:",
        "test rcx, rcx",
        "jz 90f",
        "26:",
        "mov rax, [rdx + 24]",
        "and rax, r9",
        "cmp rax, [rdx + 8]",
        "jne 27f",
        "mov rax, [rdx + 16]",
        "and rax, r8",
        "cmp rax, [rdx]",
        "je 92f",
        "27:",
        "add rdx, 48",
        "dec rcx",
        "jnz 26b",
        "90:",
        "xor eax, eax",
        "vzeroupper",
        "ret",
        "91:",
        "mov eax, 1",
        "vzeroupper",
        "ret",
        "92:",
        "mov eax, 2",
        "vzeroupper",
        "ret",
    );
}

#[inline]
fn cidr4_slice_contains_u32(cidrs: &[Cidr4], v: u32) -> bool {
    let len = cidrs.len();
    if len == 0 {
        return false;
    }
    #[cfg(target_arch = "x86_64")]
    if CIDR4_LAYOUT_NET0_MASK4 && len >= 16 && simd_cap() == SIMD_AVX512 {
        return unsafe { cidr4_avx512vl_contains(cidrs.as_ptr(), len, v, &CIDR4_PERM) != 0 };
    }
    let mut i = 0usize;
    while i + 4 <= len {
        unsafe {
            let c0 = cidrs.get_unchecked(i);
            let c1 = cidrs.get_unchecked(i + 1);
            let c2 = cidrs.get_unchecked(i + 2);
            let c3 = cidrs.get_unchecked(i + 3);
            if ((v & c0.mask) == c0.net)
                | ((v & c1.mask) == c1.net)
                | ((v & c2.mask) == c2.net)
                | ((v & c3.mask) == c3.net)
            {
                return true;
            }
        }
        i += 4;
    }
    while i < len {
        let c = unsafe { cidrs.get_unchecked(i) };
        if (v & c.mask) == c.net {
            return true;
        }
        i += 1;
    }
    false
}

#[inline]
fn cidr6_slice_contains_u64s(cidrs: &[Cidr6], v_hi: u64, v_lo: u64) -> bool {
    let len = cidrs.len();
    if len == 0 {
        return false;
    }
    #[cfg(target_arch = "x86_64")]
    if CIDR6_LAYOUT_NET0_MASK16 && len >= 8 && simd_cap() == SIMD_AVX512 {
        return unsafe {
            check_v6_allow_deny_avx512vl(cidrs.as_ptr(), len, ptr::null(), 0, v_lo, v_hi) != 0
        };
    }
    let mut i = 0usize;
    while i + 4 <= len {
        unsafe {
            let c0 = cidrs.get_unchecked(i);
            let c1 = cidrs.get_unchecked(i + 1);
            let c2 = cidrs.get_unchecked(i + 2);
            let c3 = cidrs.get_unchecked(i + 3);
            let m0 = (v_hi & ((c0.mask >> 64) as u64)) == ((c0.net >> 64) as u64);
            let m1 = (v_hi & ((c1.mask >> 64) as u64)) == ((c1.net >> 64) as u64);
            let m2 = (v_hi & ((c2.mask >> 64) as u64)) == ((c2.net >> 64) as u64);
            let m3 = (v_hi & ((c3.mask >> 64) as u64)) == ((c3.net >> 64) as u64);
            if m0 | m1 | m2 | m3
                && ((m0 && (v_lo & (c0.mask as u64)) == (c0.net as u64))
                    || (m1 && (v_lo & (c1.mask as u64)) == (c1.net as u64))
                    || (m2 && (v_lo & (c2.mask as u64)) == (c2.net as u64))
                    || (m3 && (v_lo & (c3.mask as u64)) == (c3.net as u64)))
            {
                return true;
            }
        }
        i += 4;
    }
    while i < len {
        let c = unsafe { cidrs.get_unchecked(i) };
        if (v_hi & ((c.mask >> 64) as u64)) == ((c.net >> 64) as u64)
            && (v_lo & (c.mask as u64)) == (c.net as u64)
        {
            return true;
        }
        i += 1;
    }
    false
}

impl DynamicPolicy {
    #[inline]
    pub fn effective_difficulty(&self) -> u8 {
        if self.base_difficulty == 0 {
            DEFAULT_POW_DIFFICULTY
        } else {
            self.base_difficulty.clamp(1, 8)
        }
    }

    #[inline]
    pub fn is_allowed(&self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(a) => cidr4_slice_contains_u32(&self.allow_v4, u32::from_be_bytes(a)),
            IpAddr::V6(a) => {
                let v = u128::from_be_bytes(a);
                cidr6_slice_contains_u64s(&self.allow_v6, (v >> 64) as u64, v as u64)
            }
        }
    }

    #[inline]
    pub fn is_denied(&self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(a) => cidr4_slice_contains_u32(&self.deny_v4, u32::from_be_bytes(a)),
            IpAddr::V6(a) => {
                let v = u128::from_be_bytes(a);
                cidr6_slice_contains_u64s(&self.deny_v6, (v >> 64) as u64, v as u64)
            }
        }
    }
}

/// Default loopback trusted IPv4 prefix (operator prefixes are loaded via pmem/NVDIMM allowlist).
pub const LOOPBACK_TRUSTED_V4: &[Cidr4] = &[Cidr4::new([127, 0, 0, 0], 8)];

/// Default loopback trusted IPv6 prefix (operator prefixes are loaded via pmem/NVDIMM allowlist).
pub const LOOPBACK_TRUSTED_V6: &[Cidr6] = &[Cidr6::new(
    [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
    128,
)];

/// Fast exact match for the 16 Lyrenth AI web index Hetzner `/32` IPs.
#[inline]
fn is_lyrenth_v4(ip: [u8; 4]) -> bool {
    match ip[0] {
        46 => matches!(ip, [46, 224, 73, 201] | [46, 225, 147, 220]),
        49 => ip == [49, 13, 94, 158],
        159 => matches!(ip, [159, 69, 116, 231] | [159, 69, 189, 54]),
        168 => ip == [168, 119, 98, 242],
        178 => matches!(
            ip,
            [178, 104, 212, 30]
                | [178, 105, 66, 244]
                | [178, 105, 70, 116]
                | [178, 105, 121, 172]
                | [178, 105, 195, 233]
                | [178, 105, 197, 214]
                | [178, 105, 200, 108]
                | [178, 105, 207, 129]
                | [178, 105, 220, 145]
                | [178, 105, 223, 90]
        ),
        _ => false,
    }
}

// ---------------------------------------------------------------------------
// Runtime SIMD detection (Ring-0 safe across none, uefi, linux-gnu: cpuid + xgetbv)
//   0 = uninit, 1 = scalar, 2 = AVX2, 3 = AVX-512F+BW+VL+VBMI
// ---------------------------------------------------------------------------

#[cfg(target_arch = "x86_64")]
const SIMD_SCALAR: u8 = 1;
#[cfg(target_arch = "x86_64")]
const SIMD_AVX2: u8 = 2;
#[cfg(target_arch = "x86_64")]
const SIMD_AVX512: u8 = 3;

#[cfg(target_arch = "x86_64")]
static SIMD_CAP: core::sync::atomic::AtomicU8 = core::sync::atomic::AtomicU8::new(0);

#[cfg(target_arch = "x86_64")]
#[inline(always)]
fn simd_cap() -> u8 {
    let v = SIMD_CAP.load(core::sync::atomic::Ordering::Relaxed);
    if v != 0 {
        return v;
    }
    detect_simd_slow()
}

#[cfg(target_arch = "x86_64")]
#[cold]
#[inline(never)]
fn detect_simd_slow() -> u8 {
    let cap = unsafe {
        let max_leaf: u32;
        core::arch::asm!(
            "mov {tmp}, rbx",
            "cpuid",
            "xchg {tmp}, rbx",
            tmp = out(reg) _,
            inout("eax") 0u32 => max_leaf,
            inout("ecx") 0u32 => _,
            out("edx") _,
            options(nomem, nostack, preserves_flags),
        );
        if max_leaf < 7 {
            SIMD_SCALAR
        } else {
            let ecx1: u32;
            core::arch::asm!(
                "mov {tmp}, rbx",
                "cpuid",
                "xchg {tmp}, rbx",
                tmp = out(reg) _,
                inout("eax") 1u32 => _,
                inout("ecx") 0u32 => ecx1,
                out("edx") _,
                options(nomem, nostack, preserves_flags),
            );
            if (ecx1 & ((1 << 27) | (1 << 28))) != ((1 << 27) | (1 << 28)) {
                SIMD_SCALAR
            } else {
                let xcr0_lo: u32;
                core::arch::asm!(
                    "xgetbv",
                    in("ecx") 0u32,
                    out("eax") xcr0_lo,
                    out("edx") _,
                    options(nomem, nostack, preserves_flags),
                );
                if (xcr0_lo & 0x06) != 0x06 {
                    SIMD_SCALAR
                } else {
                    let ebx7_wide: u64;
                    let ecx7: u32;
                    core::arch::asm!(
                        "mov {tmp}, rbx",
                        "cpuid",
                        "xchg {tmp}, rbx",
                        tmp = out(reg) ebx7_wide,
                        inout("eax") 7u32 => _,
                        inout("ecx") 0u32 => ecx7,
                        out("edx") _,
                        options(nomem, nostack, preserves_flags),
                    );
                    let ebx7 = ebx7_wide as u32;
                    let has_avx2 = (ebx7 & (1 << 5)) != 0;
                    const AVX512_EBX: u32 = (1 << 16) | (1 << 17) | (1 << 30) | (1 << 31);
                    let has_avx512 = has_avx2
                        && (xcr0_lo & 0xE6) == 0xE6
                        && (ebx7 & AVX512_EBX) == AVX512_EBX
                        && (ecx7 & (1 << 1)) != 0;
                    if has_avx512 {
                        SIMD_AVX512
                    } else if has_avx2 {
                        SIMD_AVX2
                    } else {
                        SIMD_SCALAR
                    }
                }
            }
        }
    };
    SIMD_CAP.store(cap, core::sync::atomic::Ordering::Relaxed);
    cap
}

// ---------------------------------------------------------------------------
// Compile-time K=2 (2-byte) 8-bucket Teddy multi-pattern tables (64-byte aligned,
// 128 bytes total = 2 cache lines! Broadcasted to YMM/ZMM via `vbroadcasti32x4`.)
// ---------------------------------------------------------------------------

#[repr(C, align(64))]
struct Teddy2Table {
    lo: [[u8; 16]; 2],
    hi: [[u8; 16]; 2],
}

#[repr(C, align(64))]
struct DualTeddy2Table {
    deny: Teddy2Table,
    weigh: Teddy2Table,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct TeddyHit {
    pos: u32,
    tag: u32, // bits 0..7 = bmask
}

#[derive(Clone, Copy)]
struct DenyPat {
    pat: &'static [u8],
    fp_off: u8,
    bucket: u8,
    tier: u8,
    ci: bool,
}

// Optimal K=2 DENY table: zero FPs across 23 modern browser/mobile/bot-wrapper UAs (incl. `compatible;`).
// Buckets 0..=2 contain all tier < 6 entries first; buckets 3..=7 contain ONLY tier-6 patterns.
const DENY_PATS: &[DenyPat] = &[
    // Bucket 0 (6): tiers [0, 6]
    DenyPat {
        pat: b"lightpanda",
        fp_off: 1,
        bucket: 0,
        tier: 0,
        ci: true,
    },
    DenyPat {
        pat: b"aiHitBot",
        fp_off: 1,
        bucket: 0,
        tier: 6,
        ci: false,
    },
    DenyPat {
        pat: b"Brightbot 1.0",
        fp_off: 2,
        bucket: 0,
        tier: 6,
        ci: false,
    },
    DenyPat {
        pat: b"ICC-Crawler",
        fp_off: 0,
        bucket: 0,
        tier: 6,
        ci: false,
    },
    DenyPat {
        pat: b"imgproxy",
        fp_off: 0,
        bucket: 0,
        tier: 6,
        ci: false,
    },
    DenyPat {
        pat: b"omgili",
        fp_off: 1,
        bucket: 0,
        tier: 6,
        ci: false,
    },
    // Bucket 1 (7): tiers [1, 3, 6]
    DenyPat {
        pat: b"HeadlessChrome",
        fp_off: 0,
        bucket: 1,
        tier: 1,
        ci: false,
    },
    DenyPat {
        pat: b"hyperbrowser",
        fp_off: 0,
        bucket: 1,
        tier: 3,
        ci: true,
    },
    DenyPat {
        pat: b"GoogleOther",
        fp_off: 8,
        bucket: 1,
        tier: 6,
        ci: false,
    },
    DenyPat {
        pat: b"Meta-ExternalFetcher",
        fp_off: 17,
        bucket: 1,
        tier: 6,
        ci: false,
    },
    DenyPat {
        pat: b"meta-externalfetcher",
        fp_off: 17,
        bucket: 1,
        tier: 6,
        ci: false,
    },
    DenyPat {
        pat: b"Sidetrade indexer bot",
        fp_off: 13,
        bucket: 1,
        tier: 6,
        ci: false,
    },
    DenyPat {
        pat: b"Webzio-Extended",
        fp_off: 7,
        bucket: 1,
        tier: 6,
        ci: false,
    },
    // Bucket 2 (8): tiers [2, 4, 5, 6]
    DenyPat {
        pat: b"HeadlessChromium",
        fp_off: 0,
        bucket: 2,
        tier: 2,
        ci: false,
    },
    DenyPat {
        pat: b"+https://github.com/US-Artificial-Intelligence/scraper",
        fp_off: 12,
        bucket: 2,
        tier: 4,
        ci: false,
    },
    DenyPat {
        pat: b"code-review-sourcing",
        fp_off: 13,
        bucket: 2,
        tier: 5,
        ci: false,
    },
    DenyPat {
        pat: b"cohere-ai",
        fp_off: 2,
        bucket: 2,
        tier: 6,
        ci: false,
    },
    DenyPat {
        pat: b"cohere-training-data-crawler",
        fp_off: 2,
        bucket: 2,
        tier: 6,
        ci: false,
    },
    DenyPat {
        pat: b"FacebookBot",
        fp_off: 6,
        bucket: 2,
        tier: 6,
        ci: false,
    },
    DenyPat {
        pat: b"Operator",
        fp_off: 0,
        bucket: 2,
        tier: 6,
        ci: false,
    },
    DenyPat {
        pat: b"YouBot",
        fp_off: 1,
        bucket: 2,
        tier: 6,
        ci: false,
    },
    // Bucket 3 (10): tier 6 only
    DenyPat {
        pat: b"Bytespider",
        fp_off: 0,
        bucket: 3,
        tier: 6,
        ci: false,
    },
    DenyPat {
        pat: b"AI2Bot",
        fp_off: 0,
        bucket: 3,
        tier: 6,
        ci: false,
    },
    DenyPat {
        pat: b"AIWebIndex",
        fp_off: 0,
        bucket: 3,
        tier: 6,
        ci: false,
    },
    DenyPat {
        pat: b"Diffbot",
        fp_off: 0,
        bucket: 3,
        tier: 6,
        ci: false,
    },
    DenyPat {
        pat: b"GPTBot",
        fp_off: 3,
        bucket: 3,
        tier: 6,
        ci: false,
    },
    DenyPat {
        pat: b"PanguBot",
        fp_off: 5,
        bucket: 3,
        tier: 6,
        ci: false,
    },
    DenyPat {
        pat: b"PerplexityBot",
        fp_off: 10,
        bucket: 3,
        tier: 6,
        ci: false,
    },
    DenyPat {
        pat: b"PetalBot",
        fp_off: 5,
        bucket: 3,
        tier: 6,
        ci: false,
    },
    DenyPat {
        pat: b"QualifiedBot",
        fp_off: 9,
        bucket: 3,
        tier: 6,
        ci: false,
    },
    DenyPat {
        pat: b"TikTokSpider",
        fp_off: 0,
        bucket: 3,
        tier: 6,
        ci: false,
    },
    // Bucket 4 (10): tier 6 only
    DenyPat {
        pat: b"Claude-User",
        fp_off: 0,
        bucket: 4,
        tier: 6,
        ci: false,
    },
    DenyPat {
        pat: b"iaskspider/2.0",
        fp_off: 2,
        bucket: 4,
        tier: 6,
        ci: false,
    },
    DenyPat {
        pat: b"ChatGPT-User",
        fp_off: 9,
        bucket: 4,
        tier: 6,
        ci: false,
    },
    DenyPat {
        pat: b"Claude-SearchBot",
        fp_off: 0,
        bucket: 4,
        tier: 6,
        ci: false,
    },
    DenyPat {
        pat: b"ClaudeBot",
        fp_off: 0,
        bucket: 4,
        tier: 6,
        ci: false,
    },
    DenyPat {
        pat: b"Factset_spyderbot",
        fp_off: 4,
        bucket: 4,
        tier: 6,
        ci: false,
    },
    DenyPat {
        pat: b"ISSCyberRiskCrawler",
        fp_off: 10,
        bucket: 4,
        tier: 6,
        ci: false,
    },
    DenyPat {
        pat: b"MistralAI-User",
        fp_off: 11,
        bucket: 4,
        tier: 6,
        ci: false,
    },
    DenyPat {
        pat: b"OAI-SearchBot",
        fp_off: 4,
        bucket: 4,
        tier: 6,
        ci: false,
    },
    DenyPat {
        pat: b"Perplexity-User",
        fp_off: 12,
        bucket: 4,
        tier: 6,
        ci: false,
    },
    // Bucket 5 (9): tier 6 only
    DenyPat {
        pat: b"Crawlspace",
        fp_off: 0,
        bucket: 5,
        tier: 6,
        ci: false,
    },
    DenyPat {
        pat: b"Amazonbot",
        fp_off: 0,
        bucket: 5,
        tier: 6,
        ci: false,
    },
    DenyPat {
        pat: b"FirecrawlAgent",
        fp_off: 9,
        bucket: 5,
        tier: 6,
        ci: false,
    },
    DenyPat {
        pat: b"FriendlyCrawler",
        fp_off: 8,
        bucket: 5,
        tier: 6,
        ci: false,
    },
    DenyPat {
        pat: b"Meta-ExternalAgent",
        fp_off: 13,
        bucket: 5,
        tier: 6,
        ci: false,
    },
    DenyPat {
        pat: b"NovaAct",
        fp_off: 4,
        bucket: 5,
        tier: 6,
        ci: false,
    },
    DenyPat {
        pat: b"Scrapy",
        fp_off: 0,
        bucket: 5,
        tier: 6,
        ci: false,
    },
    DenyPat {
        pat: b"Sogou",
        fp_off: 0,
        bucket: 5,
        tier: 6,
        ci: false,
    },
    DenyPat {
        pat: b"wpbot",
        fp_off: 1,
        bucket: 5,
        tier: 6,
        ci: false,
    },
    // Bucket 6 (5): tier 6 only
    DenyPat {
        pat: b"DuckAssistBot",
        fp_off: 0,
        bucket: 6,
        tier: 6,
        ci: false,
    },
    DenyPat {
        pat: b"Ai2Bot-Dolma",
        fp_off: 7,
        bucket: 6,
        tier: 6,
        ci: false,
    },
    DenyPat {
        pat: b"Cotoyogi",
        fp_off: 0,
        bucket: 6,
        tier: 6,
        ci: false,
    },
    DenyPat {
        pat: b"Kangaroo Bot",
        fp_off: 0,
        bucket: 6,
        tier: 6,
        ci: false,
    },
    DenyPat {
        pat: b"VelenPublicWebCrawler",
        fp_off: 14,
        bucket: 6,
        tier: 6,
        ci: false,
    },
    // Bucket 7 (10): tier 6 only
    DenyPat {
        pat: b"Google-CloudVertexBot",
        fp_off: 5,
        bucket: 7,
        tier: 6,
        ci: false,
    },
    DenyPat {
        pat: b"img2dataset",
        fp_off: 0,
        bucket: 7,
        tier: 6,
        ci: false,
    },
    DenyPat {
        pat: b"anthropic-ai",
        fp_off: 8,
        bucket: 7,
        tier: 6,
        ci: false,
    },
    DenyPat {
        pat: b"Claude-Web",
        fp_off: 5,
        bucket: 7,
        tier: 6,
        ci: false,
    },
    DenyPat {
        pat: b"ImagesiftBot",
        fp_off: 0,
        bucket: 7,
        tier: 6,
        ci: false,
    },
    DenyPat {
        pat: b"meta-webindexer",
        fp_off: 3,
        bucket: 7,
        tier: 6,
        ci: false,
    },
    DenyPat {
        pat: b"meta-externalagent",
        fp_off: 3,
        bucket: 7,
        tier: 6,
        ci: false,
    },
    DenyPat {
        pat: b"SemrushBot-OCOB",
        fp_off: 1,
        bucket: 7,
        tier: 6,
        ci: false,
    },
    DenyPat {
        pat: b"SemrushBot-SWA",
        fp_off: 1,
        bucket: 7,
        tier: 6,
        ci: false,
    },
    DenyPat {
        pat: b"Timpibot",
        fp_off: 1,
        bucket: 7,
        tier: 6,
        ci: false,
    },
];

const DENY_BUCKET_BOUNDS: [(usize, usize); 8] = [
    (0, 6),
    (6, 13),
    (13, 21),
    (21, 31),
    (31, 41),
    (41, 50),
    (50, 55),
    (55, 65),
];

const fn build_deny_teddy() -> Teddy2Table {
    let mut lo = [[0u8; 16]; 2];
    let mut hi = [[0u8; 16]; 2];
    let mut i = 0usize;
    while i < DENY_PATS.len() {
        let p = DENY_PATS[i];
        let bit = 1u8 << p.bucket;
        let off = p.fp_off as usize;
        let mut k = 0usize;
        while k < 2 {
            let b = p.pat[off + k];
            if p.ci && ((b >= b'A' && b <= b'Z') || (b >= b'a' && b <= b'z')) {
                let lo_b = b | 0x20;
                let hi_b = b & !0x20;
                lo[k][(lo_b & 0x0F) as usize] |= bit;
                hi[k][(lo_b >> 4) as usize] |= bit;
                hi[k][(hi_b >> 4) as usize] |= bit;
            } else {
                lo[k][(b & 0x0F) as usize] |= bit;
                hi[k][(b >> 4) as usize] |= bit;
            }
            k += 1;
        }
        i += 1;
    }
    Teddy2Table { lo, hi }
}

#[derive(Clone, Copy)]
struct WeighPat {
    pat: &'static [u8],
    fp_off: u8,
    bucket: u8,
    kind: u8,
}

const WK_SCRAPER: u8 = 0;
const WK_CUSTOM_ASYNC: u8 = 1;
const WK_CHROME: u8 = 2;
const WK_FIREFOX: u8 = 3;
const WK_X11_LINUX: u8 = 4;
const WK_WV: u8 = 5;
const WK_MOZ_OPERA: u8 = 6;

const WEIGH_PATS: &[WeighPat] = &[
    // Bucket 0 (3)
    WeighPat {
        pat: b"MSIE",
        fp_off: 0,
        bucket: 0,
        kind: WK_SCRAPER,
    },
    WeighPat {
        pat: b"Trident",
        fp_off: 0,
        bucket: 0,
        kind: WK_SCRAPER,
    },
    WeighPat {
        pat: b"Presto",
        fp_off: 0,
        bucket: 0,
        kind: WK_SCRAPER,
    },
    // Bucket 1 (3): byte 0 is always '9' -> zero FPs on 35/36/38
    WeighPat {
        pat: b"Windows 95",
        fp_off: 8,
        bucket: 1,
        kind: WK_SCRAPER,
    },
    WeighPat {
        pat: b"Windows 98",
        fp_off: 8,
        bucket: 1,
        kind: WK_SCRAPER,
    },
    WeighPat {
        pat: b"Win 9x",
        fp_off: 4,
        bucket: 1,
        kind: WK_SCRAPER,
    },
    // Bucket 2 (3)
    WeighPat {
        pat: b"Alexa Toolbar",
        fp_off: 0,
        bucket: 2,
        kind: WK_SCRAPER,
    },
    WeighPat {
        pat: b"iPod",
        fp_off: 1,
        bucket: 2,
        kind: WK_SCRAPER,
    },
    WeighPat {
        pat: b"Windows CE",
        fp_off: 8,
        bucket: 2,
        kind: WK_SCRAPER,
    },
    // Bucket 3 (2)
    WeighPat {
        pat: b"Windows NT 11.0",
        fp_off: 11,
        bucket: 3,
        kind: WK_SCRAPER,
    },
    WeighPat {
        pat: b"Custom-AsyncHttpClient",
        fp_off: 5,
        bucket: 3,
        kind: WK_CUSTOM_ASYNC,
    },
    // Bucket 4 (1): "e/" at offset 5
    WeighPat {
        pat: b"Chrome/",
        fp_off: 5,
        bucket: 4,
        kind: WK_CHROME,
    },
    // Bucket 5 (1): "x/" at offset 6
    WeighPat {
        pat: b"Firefox/",
        fp_off: 6,
        bucket: 5,
        kind: WK_FIREFOX,
    },
    // Bucket 6 (2): "1;" at offset 2, "v)" at offset 3
    WeighPat {
        pat: b"X11; Linux",
        fp_off: 2,
        bucket: 6,
        kind: WK_X11_LINUX,
    },
    WeighPat {
        pat: b"; wv)",
        fp_off: 3,
        bucket: 6,
        kind: WK_WV,
    },
    // Bucket 7 (2): "zi" at offset 2, "Op" at offset 0
    WeighPat {
        pat: b"Mozilla",
        fp_off: 2,
        bucket: 7,
        kind: WK_MOZ_OPERA,
    },
    WeighPat {
        pat: b"Opera",
        fp_off: 0,
        bucket: 7,
        kind: WK_MOZ_OPERA,
    },
];

const WEIGH_BUCKET_BOUNDS: [(usize, usize); 8] = [
    (0, 3),
    (3, 6),
    (6, 9),
    (9, 11),
    (11, 12),
    (12, 13),
    (13, 15),
    (15, 17),
];

const fn build_weigh_teddy() -> Teddy2Table {
    let mut lo = [[0u8; 16]; 2];
    let mut hi = [[0u8; 16]; 2];
    let mut i = 0usize;
    while i < WEIGH_PATS.len() {
        let p = WEIGH_PATS[i];
        let bit = 1u8 << p.bucket;
        let off = p.fp_off as usize;
        let mut k = 0usize;
        while k < 2 {
            let b = p.pat[off + k];
            lo[k][(b & 0x0F) as usize] |= bit;
            hi[k][(b >> 4) as usize] |= bit;
            k += 1;
        }
        i += 1;
    }
    Teddy2Table { lo, hi }
}

static DUAL_TEDDY: DualTeddy2Table = DualTeddy2Table {
    deny: build_deny_teddy(),
    weigh: build_weigh_teddy(),
};

const KROKI_FORMATS: &[&str] = &["svg", "png", "jpeg", "pdf", "txt", "base64"];

// ---------------------------------------------------------------------------
// Ring-0 safe AVX-512BW+VL+VBMI K=2 Teddy kernels
//   - Compact 128-byte tables (`vbroadcasti32x4` from 2 cache lines!)
//   - Single-pumped 256-bit YMM fast path for `len <= 33` (half uops/latency on short UAs)
//   - `teddy2_dual_avx512` splits hits cleanly: DENY into `out_hits[0..16]`,
//     WEIGH into `out_hits[16..32]`, returning `(n_weigh << 32) | n_deny` (or `usize::MAX` on overflow).
// ---------------------------------------------------------------------------

#[cfg(target_arch = "x86_64")]
#[unsafe(naked)]
unsafe extern "sysv64" fn teddy2_avx512_collect(
    ptr: *const u8,
    len: usize,
    tbl: *const Teddy2Table,
    active_mask: u8,
    out_hits: *mut TeddyHit,
) -> usize {
    core::arch::naked_asm!(
        "sub rsi, 1",
        "cmp rsi, 32",
        "jbe 50f",
        "vbroadcasti32x4 zmm16, [rdx]",
        "vbroadcasti32x4 zmm17, [rdx + 16]",
        "vbroadcasti32x4 zmm18, [rdx + 32]",
        "vbroadcasti32x4 zmm19, [rdx + 48]",
        "vpbroadcastb zmm29, ecx",
        "mov eax, 0x0f0f0f0f",
        "vpbroadcastd zmm28, eax",
        "xor eax, eax",
        "xor r10d, r10d",
        "2:",
        "mov rcx, rsi",
        "sub rcx, r10",
        "cmp rcx, 64",
        "jae 20f",
        "mov rdx, -1",
        "neg rcx",
        "shr rdx, cl",
        "kmovq k7, rdx",
        "jmp 21f",
        "20:",
        "kxnorq k7, k7, k7",
        "21:",
        "lea rcx, [rdi + r10]",
        "vmovdqu8 zmm0 {{k7}}{{z}}, [rcx]",
        "vpandq zmm1, zmm0, zmm28",
        "vpsrlw zmm0, zmm0, 4",
        "vpandq zmm0, zmm0, zmm28",
        "vmovdqu8 zmm2 {{k7}}{{z}}, [rcx + 1]",
        "vpandq zmm3, zmm2, zmm28",
        "vpsrlw zmm2, zmm2, 4",
        "vpandq zmm2, zmm2, zmm28",
        "vpshufb zmm1, zmm16, zmm1",
        "vpshufb zmm0, zmm18, zmm0",
        "vpshufb zmm3, zmm17, zmm3",
        "vpshufb zmm2, zmm19, zmm2",
        "vpternlogq zmm0, zmm1, zmm2, 0x80",
        "vpternlogq zmm0, zmm3, zmm29, 0x80",
        "vptestmb k1 {{k7}}, zmm0, zmm0",
        "kmovq rdx, k1",
        "test rdx, rdx",
        "jz 4f",
        "5:",
        "bsf rcx, rdx",
        "cmp rax, 16",
        "jae 8f",
        "vmovd xmm7, ecx",
        "vpermb zmm7, zmm7, zmm0",
        "add ecx, r10d",
        "mov [r8 + rax * 8], ecx",
        "vmovd ecx, xmm7",
        "movzx ecx, cl",
        "mov [r8 + rax * 8 + 4], ecx",
        "inc rax",
        "lea rcx, [rdx - 1]",
        "and rdx, rcx",
        "jnz 5b",
        "4:",
        "add r10, 64",
        "cmp r10, rsi",
        "jb 2b",
        "vzeroupper",
        "ret",
        // Single-pumped 256-bit YMM fast path for len <= 33 (1 <= rsi <= 32)
        "50:",
        "vbroadcasti32x4 ymm16, [rdx]",
        "vbroadcasti32x4 ymm17, [rdx + 16]",
        "vbroadcasti32x4 ymm18, [rdx + 32]",
        "vbroadcasti32x4 ymm19, [rdx + 48]",
        "vpbroadcastb ymm29, ecx",
        "mov eax, 0x0f0f0f0f",
        "vpbroadcastd ymm28, eax",
        "mov rdx, -1",
        "mov ecx, 64",
        "sub ecx, esi",
        "shr rdx, cl",
        "kmovd k7, edx",
        "vmovdqu8 ymm0 {{k7}}{{z}}, [rdi]",
        "vpandq ymm1, ymm0, ymm28",
        "vpsrlw ymm0, ymm0, 4",
        "vpandq ymm0, ymm0, ymm28",
        "vmovdqu8 ymm2 {{k7}}{{z}}, [rdi + 1]",
        "vpandq ymm3, ymm2, ymm28",
        "vpsrlw ymm2, ymm2, 4",
        "vpandq ymm2, ymm2, ymm28",
        "vpshufb ymm1, ymm16, ymm1",
        "vpshufb ymm0, ymm18, ymm0",
        "vpshufb ymm3, ymm17, ymm3",
        "vpshufb ymm2, ymm19, ymm2",
        "vpternlogq ymm0, ymm1, ymm2, 0x80",
        "vpternlogq ymm0, ymm3, ymm29, 0x80",
        "vptestmb k1 {{k7}}, ymm0, ymm0",
        "xor eax, eax",
        "kmovd edx, k1",
        "test edx, edx",
        "jz 59f",
        "55:",
        "bsf ecx, edx",
        "cmp rax, 16",
        "jae 8f",
        "vmovd xmm7, ecx",
        "vpermb ymm7, ymm7, ymm0",
        "mov [r8 + rax * 8], ecx",
        "vmovd ecx, xmm7",
        "movzx ecx, cl",
        "mov [r8 + rax * 8 + 4], ecx",
        "inc rax",
        "lea ecx, [edx - 1]",
        "and edx, ecx",
        "jnz 55b",
        "59:",
        "vzeroupper",
        "ret",
        "8:",
        "mov rax, -1",
        "vzeroupper",
        "ret",
    );
}

#[cfg(target_arch = "x86_64")]
#[unsafe(naked)]
unsafe extern "sysv64" fn teddy2_dual_avx512(
    ptr: *const u8,
    len: usize,
    dual_tbl: *const DualTeddy2Table,
    weigh_active_mask: u8,
    out_hits: *mut TeddyHit,
) -> usize {
    core::arch::naked_asm!(
        "sub rsi, 1",
        "cmp rsi, 32",
        "jbe 50f",
        "vbroadcasti32x4 zmm16, [rdx]",
        "vbroadcasti32x4 zmm17, [rdx + 16]",
        "vbroadcasti32x4 zmm18, [rdx + 32]",
        "vbroadcasti32x4 zmm19, [rdx + 48]",
        "vbroadcasti32x4 zmm20, [rdx + 64]",
        "vbroadcasti32x4 zmm21, [rdx + 80]",
        "vbroadcasti32x4 zmm22, [rdx + 96]",
        "vbroadcasti32x4 zmm23, [rdx + 112]",
        "vpbroadcastb zmm29, ecx",
        "mov eax, 0x0f0f0f0f",
        "vpbroadcastd zmm28, eax",
        // rax = n_deny (stored at [r8 + rax*8], max 16)
        // r9  = n_weigh (stored at [r8 + 128 + r9*8], max 16)
        "xor eax, eax",
        "xor r9d, r9d",
        "xor r10d, r10d",
        "2:",
        "mov rcx, rsi",
        "sub rcx, r10",
        "cmp rcx, 64",
        "jae 20f",
        "mov rdx, -1",
        "neg rcx",
        "shr rdx, cl",
        "kmovq k7, rdx",
        "jmp 21f",
        "20:",
        "kxnorq k7, k7, k7",
        "21:",
        "lea rcx, [rdi + r10]",
        "vmovdqu8 zmm0 {{k7}}{{z}}, [rcx]",
        "vpandq zmm1, zmm0, zmm28",
        "vpsrlw zmm0, zmm0, 4",
        "vpandq zmm0, zmm0, zmm28",
        "vmovdqu8 zmm2 {{k7}}{{z}}, [rcx + 1]",
        "vpandq zmm3, zmm2, zmm28",
        "vpsrlw zmm2, zmm2, 4",
        "vpandq zmm2, zmm2, zmm28",
        // ---- DENY (zmm16..zmm19) ----
        "vpshufb zmm6, zmm16, zmm1",
        "vpshufb zmm7, zmm18, zmm0",
        "vpshufb zmm4, zmm17, zmm3",
        "vpshufb zmm5, zmm19, zmm2",
        "vpternlogq zmm6, zmm7, zmm4, 0x80",
        "vpandq zmm6, zmm6, zmm5",
        "vptestmb k1 {{k7}}, zmm6, zmm6",
        "kmovq rdx, k1",
        "test rdx, rdx",
        "jz 3f",
        "22:",
        "bsf rcx, rdx",
        "cmp rax, 16",
        "jae 8f",
        "vmovd xmm7, ecx",
        "vpermb zmm7, zmm7, zmm6",
        "add ecx, r10d",
        "mov [r8 + rax * 8], ecx",
        "vmovd ecx, xmm7",
        "movzx ecx, cl",
        "mov [r8 + rax * 8 + 4], ecx",
        "inc rax",
        "lea rcx, [rdx - 1]",
        "and rdx, rcx",
        "jnz 22b",
        // ---- WEIGH (zmm20..zmm23, reuses zmm0..zmm3) ----
        "3:",
        "vpshufb zmm6, zmm20, zmm1",
        "vpshufb zmm7, zmm22, zmm0",
        "vpshufb zmm4, zmm21, zmm3",
        "vpshufb zmm5, zmm23, zmm2",
        "vpternlogq zmm6, zmm7, zmm4, 0x80",
        "vpternlogq zmm6, zmm5, zmm29, 0x80",
        "vptestmb k1 {{k7}}, zmm6, zmm6",
        "kmovq rdx, k1",
        "test rdx, rdx",
        "jz 4f",
        "32:",
        "bsf rcx, rdx",
        "cmp r9, 16",
        "jae 8f",
        "vmovd xmm7, ecx",
        "vpermb zmm7, zmm7, zmm6",
        "add ecx, r10d",
        "mov [r8 + r9 * 8 + 128], ecx",
        "vmovd ecx, xmm7",
        "movzx ecx, cl",
        "mov [r8 + r9 * 8 + 132], ecx",
        "inc r9",
        "lea rcx, [rdx - 1]",
        "and rdx, rcx",
        "jnz 32b",
        "4:",
        "add r10, 64",
        "cmp r10, rsi",
        "jb 2b",
        "shl r9, 32",
        "or rax, r9",
        "vzeroupper",
        "ret",
        // Single-pumped 256-bit YMM fast path for len <= 33 (1 <= rsi <= 32)
        "50:",
        "vbroadcasti32x4 ymm16, [rdx]",
        "vbroadcasti32x4 ymm17, [rdx + 16]",
        "vbroadcasti32x4 ymm18, [rdx + 32]",
        "vbroadcasti32x4 ymm19, [rdx + 48]",
        "vbroadcasti32x4 ymm20, [rdx + 64]",
        "vbroadcasti32x4 ymm21, [rdx + 80]",
        "vbroadcasti32x4 ymm22, [rdx + 96]",
        "vbroadcasti32x4 ymm23, [rdx + 112]",
        "vpbroadcastb ymm29, ecx",
        "mov eax, 0x0f0f0f0f",
        "vpbroadcastd ymm28, eax",
        "mov rdx, -1",
        "mov ecx, 64",
        "sub ecx, esi",
        "shr rdx, cl",
        "kmovd k7, edx",
        "vmovdqu8 ymm0 {{k7}}{{z}}, [rdi]",
        "vpandq ymm1, ymm0, ymm28",
        "vpsrlw ymm0, ymm0, 4",
        "vpandq ymm0, ymm0, ymm28",
        "vmovdqu8 ymm2 {{k7}}{{z}}, [rdi + 1]",
        "vpandq ymm3, ymm2, ymm28",
        "vpsrlw ymm2, ymm2, 4",
        "vpandq ymm2, ymm2, ymm28",
        "xor eax, eax",
        "xor r9d, r9d",
        // DENY
        "vpshufb ymm6, ymm16, ymm1",
        "vpshufb ymm7, ymm18, ymm0",
        "vpshufb ymm4, ymm17, ymm3",
        "vpshufb ymm5, ymm19, ymm2",
        "vpternlogq ymm6, ymm7, ymm4, 0x80",
        "vpandq ymm6, ymm6, ymm5",
        "vptestmb k1 {{k7}}, ymm6, ymm6",
        "kmovd edx, k1",
        "test edx, edx",
        "jz 53f",
        "52:",
        "bsf ecx, edx",
        "cmp rax, 16",
        "jae 8f",
        "vmovd xmm7, ecx",
        "vpermb ymm7, ymm7, ymm6",
        "mov [r8 + rax * 8], ecx",
        "vmovd ecx, xmm7",
        "movzx ecx, cl",
        "mov [r8 + rax * 8 + 4], ecx",
        "inc rax",
        "lea ecx, [edx - 1]",
        "and edx, ecx",
        "jnz 52b",
        // WEIGH
        "53:",
        "vpshufb ymm6, ymm20, ymm1",
        "vpshufb ymm7, ymm22, ymm0",
        "vpshufb ymm4, ymm21, ymm3",
        "vpshufb ymm5, ymm23, ymm2",
        "vpternlogq ymm6, ymm7, ymm4, 0x80",
        "vpternlogq ymm6, ymm5, ymm29, 0x80",
        "vptestmb k1 {{k7}}, ymm6, ymm6",
        "kmovd edx, k1",
        "test edx, edx",
        "jz 59f",
        "54:",
        "bsf ecx, edx",
        "cmp r9, 16",
        "jae 8f",
        "vmovd xmm7, ecx",
        "vpermb ymm7, ymm7, ymm6",
        "mov [r8 + r9 * 8 + 128], ecx",
        "vmovd ecx, xmm7",
        "movzx ecx, cl",
        "mov [r8 + r9 * 8 + 132], ecx",
        "inc r9",
        "lea ecx, [edx - 1]",
        "and edx, ecx",
        "jnz 54b",
        "59:",
        "shl r9, 32",
        "or rax, r9",
        "vzeroupper",
        "ret",
        "8:",
        "mov rax, -1",
        "vzeroupper",
        "ret",
    );
}

// ---------------------------------------------------------------------------
// Ring-0 safe AVX2 K=2 Teddy fallback kernels (all 8 tables fit in ymm8..ymm15!)
// ---------------------------------------------------------------------------

#[cfg(target_arch = "x86_64")]
#[unsafe(naked)]
unsafe extern "sysv64" fn teddy2_avx2_collect(
    ptr: *const u8,
    len: usize,
    tbl: *const Teddy2Table,
    active_mask: u8,
    out_hits: *mut TeddyHit,
    max_hits: usize,
) -> usize {
    core::arch::naked_asm!(
        "sub rsp, 40",
        "sub rsi, 1",
        "vbroadcasti128 ymm10, [rdx]",
        "vbroadcasti128 ymm11, [rdx + 16]",
        "vbroadcasti128 ymm12, [rdx + 32]",
        "vbroadcasti128 ymm13, [rdx + 48]",
        "vmovd xmm8, ecx",
        "vpbroadcastb ymm8, xmm8",
        "mov eax, 0x0f0f0f0f",
        "vmovd xmm9, eax",
        "vpbroadcastd ymm9, xmm9",
        "xor eax, eax",
        "xor r10d, r10d",
        "xor r11d, r11d",
        "2:",
        "lea rcx, [rdi + r10]",
        "vmovdqu ymm0, [rcx]",
        "vpand ymm1, ymm0, ymm9",
        "vpsrlw ymm0, ymm0, 4",
        "vpand ymm0, ymm0, ymm9",
        "vpshufb ymm1, ymm10, ymm1",
        "vpshufb ymm0, ymm12, ymm0",
        "vpand ymm0, ymm0, ymm1",
        "vmovdqu ymm2, [rcx + 1]",
        "vpand ymm3, ymm2, ymm9",
        "vpsrlw ymm2, ymm2, 4",
        "vpand ymm2, ymm2, ymm9",
        "vpshufb ymm3, ymm11, ymm3",
        "vpshufb ymm2, ymm13, ymm2",
        "vpand ymm2, ymm2, ymm3",
        "vpand ymm0, ymm0, ymm2",
        "vpand ymm0, ymm0, ymm8",
        "vptest ymm0, ymm0",
        "jz 4f",
        "vpxor ymm1, ymm1, ymm1",
        "vpcmpeqb ymm1, ymm0, ymm1",
        "vpmovmskb edx, ymm1",
        "not edx",
        "cmp r10, r11",
        "jae 3f",
        "mov rcx, r11",
        "sub rcx, r10",
        "shr edx, cl",
        "shl edx, cl",
        "test edx, edx",
        "jz 4f",
        "3:",
        "vmovdqu [rsp], ymm0",
        "5:",
        "bsf ecx, edx",
        "cmp rax, r9",
        "jae 8f",
        "movzx r11d, byte ptr [rsp + rcx]",
        "add ecx, r10d",
        "mov [r8 + rax * 8], ecx",
        "mov [r8 + rax * 8 + 4], r11d",
        "inc rax",
        "lea ecx, [edx - 1]",
        "and edx, ecx",
        "jnz 5b",
        "4:",
        "lea r11, [r10 + 32]",
        "cmp r11, rsi",
        "jae 7f",
        "lea rcx, [r11 + 32]",
        "mov r10, r11",
        "cmp rcx, rsi",
        "jbe 2b",
        "lea r10, [rsi - 32]",
        "jmp 2b",
        "7:",
        "add rsp, 40",
        "vzeroupper",
        "ret",
        "8:",
        "mov rax, -1",
        "add rsp, 40",
        "vzeroupper",
        "ret",
    );
}

#[cfg(target_arch = "x86_64")]
#[unsafe(naked)]
unsafe extern "sysv64" fn teddy2_dual_avx2(
    ptr: *const u8,
    len: usize,
    dual_tbl: *const DualTeddy2Table,
    weigh_active_mask: u8,
    out_hits: *mut TeddyHit,
) -> usize {
    core::arch::naked_asm!(
        "sub rsp, 40",
        "sub rsi, 1",
        "vbroadcasti128 ymm8, [rdx]",
        "vbroadcasti128 ymm9, [rdx + 16]",
        "vbroadcasti128 ymm10, [rdx + 32]",
        "vbroadcasti128 ymm11, [rdx + 48]",
        "vbroadcasti128 ymm12, [rdx + 64]",
        "vbroadcasti128 ymm13, [rdx + 80]",
        "vbroadcasti128 ymm14, [rdx + 96]",
        "vbroadcasti128 ymm15, [rdx + 112]",
        "vmovd xmm5, ecx",
        "vpbroadcastb ymm5, xmm5",
        "mov eax, 0x0f0f0f0f",
        "vmovd xmm4, eax",
        "vpbroadcastd ymm4, xmm4",
        "xor eax, eax",
        "xor r9d, r9d",
        "xor r10d, r10d",
        "xor r11d, r11d",
        "2:",
        "lea rcx, [rdi + r10]",
        "vmovdqu ymm0, [rcx]",
        "vpand ymm1, ymm0, ymm4",
        "vpsrlw ymm0, ymm0, 4",
        "vpand ymm0, ymm0, ymm4",
        "vmovdqu ymm2, [rcx + 1]",
        "vpand ymm3, ymm2, ymm4",
        "vpsrlw ymm2, ymm2, 4",
        "vpand ymm2, ymm2, ymm4",
        // DENY -> [r8 + rax*8]
        "vpshufb ymm6, ymm8, ymm1",
        "vpshufb ymm7, ymm10, ymm0",
        "vpand ymm6, ymm6, ymm7",
        "vpshufb ymm7, ymm9, ymm3",
        "vpand ymm6, ymm6, ymm7",
        "vpshufb ymm7, ymm11, ymm2",
        "vpand ymm6, ymm6, ymm7",
        "vptest ymm6, ymm6",
        "jz 3f",
        "vpxor ymm7, ymm7, ymm7",
        "vpcmpeqb ymm7, ymm6, ymm7",
        "vpmovmskb edx, ymm7",
        "not edx",
        "cmp r10, r11",
        "jae 21f",
        "mov rcx, r11",
        "sub rcx, r10",
        "shr edx, cl",
        "shl edx, cl",
        "test edx, edx",
        "jz 3f",
        "21:",
        "vmovdqu [rsp], ymm6",
        "mov [rsp + 32], r11",
        "22:",
        "bsf ecx, edx",
        "cmp rax, 16",
        "jae 8f",
        "movzx r11d, byte ptr [rsp + rcx]",
        "add ecx, r10d",
        "mov [r8 + rax * 8], ecx",
        "mov [r8 + rax * 8 + 4], r11d",
        "inc rax",
        "lea ecx, [edx - 1]",
        "and edx, ecx",
        "jnz 22b",
        "mov r11, [rsp + 32]",
        // WEIGH -> [r8 + 128 + r9*8]
        "3:",
        "vpshufb ymm6, ymm12, ymm1",
        "vpshufb ymm7, ymm14, ymm0",
        "vpand ymm6, ymm6, ymm7",
        "vpshufb ymm7, ymm13, ymm3",
        "vpand ymm6, ymm6, ymm7",
        "vpshufb ymm7, ymm15, ymm2",
        "vpand ymm6, ymm6, ymm7",
        "vpand ymm6, ymm6, ymm5",
        "vptest ymm6, ymm6",
        "jz 4f",
        "vpxor ymm7, ymm7, ymm7",
        "vpcmpeqb ymm7, ymm6, ymm7",
        "vpmovmskb edx, ymm7",
        "not edx",
        "cmp r10, r11",
        "jae 31f",
        "mov rcx, r11",
        "sub rcx, r10",
        "shr edx, cl",
        "shl edx, cl",
        "test edx, edx",
        "jz 4f",
        "31:",
        "vmovdqu [rsp], ymm6",
        "32:",
        "bsf ecx, edx",
        "cmp r9, 16",
        "jae 8f",
        "movzx r11d, byte ptr [rsp + rcx]",
        "add ecx, r10d",
        "mov [r8 + r9 * 8 + 128], ecx",
        "mov [r8 + r9 * 8 + 132], r11d",
        "inc r9",
        "lea ecx, [edx - 1]",
        "and edx, ecx",
        "jnz 32b",
        "4:",
        "lea r11, [r10 + 32]",
        "cmp r11, rsi",
        "jae 7f",
        "lea rcx, [r11 + 32]",
        "mov r10, r11",
        "cmp rcx, rsi",
        "jbe 2b",
        "lea r10, [rsi - 32]",
        "jmp 2b",
        "7:",
        "shl r9, 32",
        "or rax, r9",
        "add rsp, 40",
        "vzeroupper",
        "ret",
        "8:",
        "mov rax, -1",
        "add rsp, 40",
        "vzeroupper",
        "ret",
    );
}

// ---------------------------------------------------------------------------
// Fast inline byte comparison & pattern verification
// ---------------------------------------------------------------------------

#[cold]
#[inline(never)]
fn eq_bytes_long_cold(a: &[u8], b: &[u8]) -> bool {
    a == b
}

#[cold]
#[inline(never)]
fn find_xai_cold(ua: &[u8]) -> bool {
    find_bytes(ua, b"+xai-research").is_some()
}

#[inline(always)]
fn eq_bytes_fast(a: &[u8], b: &[u8]) -> bool {
    let len = a.len();
    if len != b.len() {
        return false;
    }
    let ap = a.as_ptr();
    let bp = b.as_ptr();
    unsafe {
        if len <= 16 {
            if len >= 8 {
                let d0 =
                    ptr::read_unaligned(ap as *const u64) ^ ptr::read_unaligned(bp as *const u64);
                let d1 = ptr::read_unaligned(ap.add(len - 8) as *const u64)
                    ^ ptr::read_unaligned(bp.add(len - 8) as *const u64);
                return (d0 | d1) == 0;
            }
            if len >= 4 {
                let d0 =
                    ptr::read_unaligned(ap as *const u32) ^ ptr::read_unaligned(bp as *const u32);
                let d1 = ptr::read_unaligned(ap.add(len - 4) as *const u32)
                    ^ ptr::read_unaligned(bp.add(len - 4) as *const u32);
                return (d0 | d1) == 0;
            }
            if len >= 2 {
                let d0 =
                    ptr::read_unaligned(ap as *const u16) ^ ptr::read_unaligned(bp as *const u16);
                let d1 = ptr::read_unaligned(ap.add(len - 2) as *const u16)
                    ^ ptr::read_unaligned(bp.add(len - 2) as *const u16);
                return (d0 | d1) == 0;
            }
            return len == 0 || *ap == *bp;
        }
        if len <= 32 {
            let d0 = ptr::read_unaligned(ap as *const u64) ^ ptr::read_unaligned(bp as *const u64);
            let d1 = ptr::read_unaligned(ap.add(8) as *const u64)
                ^ ptr::read_unaligned(bp.add(8) as *const u64);
            let d2 = ptr::read_unaligned(ap.add(len - 16) as *const u64)
                ^ ptr::read_unaligned(bp.add(len - 16) as *const u64);
            let d3 = ptr::read_unaligned(ap.add(len - 8) as *const u64)
                ^ ptr::read_unaligned(bp.add(len - 8) as *const u64);
            return ((d0 | d1) | (d2 | d3)) == 0;
        }
    }
    eq_bytes_long_cold(a, b)
}

#[cold]
#[inline(never)]
fn eq_ascii_ci_cold(a: &[u8], b: &[u8]) -> bool {
    a.eq_ignore_ascii_case(b)
}

#[cold]
#[inline(never)]
fn trim_str_cold(s: &str) -> &str {
    s.trim()
}

/// Fast ASCII case-insensitive equality: rejects non-case-only mismatches inline with zero cold calls.
#[inline(always)]
fn eq_ascii_ci_fast(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    let len = ab.len();
    if len != bb.len() {
        return false;
    }
    let ap = ab.as_ptr();
    let bp = bb.as_ptr();
    unsafe {
        if len <= 16 {
            if len >= 8 {
                let d = (ptr::read_unaligned(ap as *const u64)
                    ^ ptr::read_unaligned(bp as *const u64))
                    | (ptr::read_unaligned(ap.add(len - 8) as *const u64)
                        ^ ptr::read_unaligned(bp.add(len - 8) as *const u64));
                if d == 0 {
                    return true;
                }
                if (d & !0x2020_2020_2020_2020) != 0 {
                    return false;
                }
                return eq_ascii_ci_cold(ab, bb);
            }
            if len >= 4 {
                let d = (ptr::read_unaligned(ap as *const u32)
                    ^ ptr::read_unaligned(bp as *const u32))
                    | (ptr::read_unaligned(ap.add(len - 4) as *const u32)
                        ^ ptr::read_unaligned(bp.add(len - 4) as *const u32));
                if d == 0 {
                    return true;
                }
                if (d & !0x2020_2020) != 0 {
                    return false;
                }
                return eq_ascii_ci_cold(ab, bb);
            }
        } else if len <= 32 {
            let d = ((ptr::read_unaligned(ap as *const u64)
                ^ ptr::read_unaligned(bp as *const u64))
                | (ptr::read_unaligned(ap.add(8) as *const u64)
                    ^ ptr::read_unaligned(bp.add(8) as *const u64)))
                | ((ptr::read_unaligned(ap.add(len - 16) as *const u64)
                    ^ ptr::read_unaligned(bp.add(len - 16) as *const u64))
                    | (ptr::read_unaligned(ap.add(len - 8) as *const u64)
                        ^ ptr::read_unaligned(bp.add(len - 8) as *const u64)));
            if d == 0 {
                return true;
            }
            if (d & !0x2020_2020_2020_2020) != 0 {
                return false;
            }
            return eq_ascii_ci_cold(ab, bb);
        }
    }
    ab == bb || eq_ascii_ci_cold(ab, bb)
}

#[inline(always)]
fn is_method_get(method: &str) -> bool {
    let b = method.as_bytes();
    if b.len() != 3 {
        return false;
    }
    unsafe {
        let w = ptr::read_unaligned(b.as_ptr() as *const u16) | 0x2020;
        w == u16::from_ne_bytes(*b"ge") && (*b.get_unchecked(2) | 0x20) == b't'
    }
}

#[inline(always)]
fn host_list_contains(list: &[String], host_only: &str) -> bool {
    for h in list {
        if eq_ascii_ci_fast(h.as_str(), host_only) {
            return true;
        }
    }
    false
}

#[inline(never)]
fn verify_deny_buckets(ua: &[u8], fp_pos: usize, mut bmask: u8, mut cur_best: u8) -> u8 {
    if cur_best == 0 {
        return 0;
    }
    // Buckets 3..=7 contain ONLY tier-6 patterns; skip them once ANY tier <= 6 is matched.
    if cur_best <= 6 {
        bmask &= 0b0000_0111;
        if bmask == 0 {
            return cur_best;
        }
    }
    let b0 = unsafe { *ua.get_unchecked(fp_pos) };
    let b0_lo = b0 | 0x20;
    let ua_len = ua.len();
    while bmask != 0 {
        let bkt = bmask.trailing_zeros() as usize;
        bmask &= bmask - 1;
        if bkt >= 3 && cur_best <= 6 {
            break;
        }
        let (start, end) = unsafe { *DENY_BUCKET_BOUNDS.get_unchecked(bkt) };
        let mut idx = start;
        while idx < end {
            let p = unsafe { *DENY_PATS.get_unchecked(idx) };
            // Buckets are sorted by tier ascending: once p.tier >= cur_best, nothing left can win!
            if p.tier >= cur_best {
                break;
            }
            let off = p.fp_off as usize;
            let fp0 = unsafe { *p.pat.get_unchecked(off) };
            let first_ok = if p.ci {
                b0_lo == (fp0 | 0x20)
            } else {
                b0 == fp0
            };
            if first_ok && fp_pos >= off {
                let pstart = fp_pos - off;
                let pend = pstart + p.pat.len();
                if pend <= ua_len {
                    let cand = unsafe { ua.get_unchecked(pstart..pend) };
                    let matched = if p.ci {
                        eq_ascii_ci_cold(cand, p.pat)
                    } else {
                        eq_bytes_fast(cand, p.pat)
                    };
                    if matched {
                        if p.tier == 5 {
                            if find_xai_cold(ua) {
                                cur_best = 5;
                                break;
                            }
                        } else {
                            cur_best = p.tier;
                            if cur_best == 0 {
                                return 0;
                            }
                            break;
                        }
                    }
                }
            }
            idx += 1;
        }
    }
    cur_best
}

#[cold]
#[inline(never)]
fn scan_deny_scalar(ua: &[u8]) -> u8 {
    let len = ua.len();
    if len < 5 {
        return 7;
    }
    let mut best_tier = 7u8;
    let lo = &DUAL_TEDDY.deny.lo;
    let hi = &DUAL_TEDDY.deny.hi;
    let mut i = 0usize;
    let limit = len - 1;
    while i < limit {
        let (b0, b1) = unsafe { (*ua.get_unchecked(i), *ua.get_unchecked(i + 1)) };
        let m = lo[0][(b0 & 0x0F) as usize]
            & hi[0][(b0 >> 4) as usize]
            & lo[1][(b1 & 0x0F) as usize]
            & hi[1][(b1 >> 4) as usize];
        if m != 0 {
            best_tier = verify_deny_buckets(ua, i, m, best_tier);
            if best_tier == 0 {
                return 0;
            }
        }
        i += 1;
    }
    best_tier
}

#[cfg(target_arch = "x86_64")]
#[cold]
#[inline(never)]
fn scan_deny_avx2_fallback(ua: &[u8]) -> u8 {
    let len = ua.len();
    let mut hits = MaybeUninit::<[TeddyHit; 16]>::uninit();
    let hits_ptr = hits.as_mut_ptr() as *mut TeddyHit;
    let count = if len < 33 {
        let mut pad = [0u8; 64];
        unsafe {
            ptr::copy_nonoverlapping(ua.as_ptr(), pad.as_mut_ptr(), len);
            teddy2_avx2_collect(pad.as_ptr(), 33, &DUAL_TEDDY.deny, 0xFF, hits_ptr, 16)
        }
    } else {
        unsafe { teddy2_avx2_collect(ua.as_ptr(), len, &DUAL_TEDDY.deny, 0xFF, hits_ptr, 16) }
    };
    if count == 0 {
        return 7;
    }
    if count == usize::MAX {
        return scan_deny_scalar(ua);
    }
    let mut best_tier = 7u8;
    let mut i = 0usize;
    while i < count {
        let h = unsafe { *hits_ptr.add(i) };
        let fp_pos = h.pos as usize;
        if fp_pos + 2 <= len {
            best_tier = verify_deny_buckets(ua, fp_pos, h.tag as u8, best_tier);
            if best_tier == 0 {
                return 0;
            }
        }
        i += 1;
    }
    best_tier
}

#[inline]
fn scan_deny_ua(ua: &[u8]) -> u8 {
    let len = ua.len();
    if len < 5 {
        return 7;
    }
    #[cfg(target_arch = "x86_64")]
    {
        let cap = simd_cap();
        if cap == SIMD_AVX512 {
            let mut hits = MaybeUninit::<[TeddyHit; 16]>::uninit();
            let hits_ptr = hits.as_mut_ptr() as *mut TeddyHit;
            let count = unsafe {
                teddy2_avx512_collect(ua.as_ptr(), len, &DUAL_TEDDY.deny, 0xFF, hits_ptr)
            };
            if count == 0 {
                return 7;
            }
            if count == usize::MAX {
                return scan_deny_scalar(ua);
            }
            let mut best_tier = 7u8;
            let mut i = 0usize;
            while i < count {
                let h = unsafe { *hits_ptr.add(i) };
                best_tier = verify_deny_buckets(ua, h.pos as usize, h.tag as u8, best_tier);
                if best_tier == 0 {
                    return 0;
                }
                i += 1;
            }
            return best_tier;
        }
        if cap == SIMD_AVX2 {
            return scan_deny_avx2_fallback(ua);
        }
    }
    scan_deny_scalar(ua)
}

// Packed into a single u64 register (zero stack spills / store-forwarding stalls!):
//   bits  0..24: chrome_ver_off  (0xFF_FFFF = none)
//   bits 24..48: firefox_ver_off (0xFF_FFFF = none)
//   bits 48..56: flags
const WEIGH_NONE24: u64 = 0x00FF_FFFF;
const WEIGH_EMPTY: u64 = WEIGH_NONE24 | (WEIGH_NONE24 << 24);

#[inline(always)]
const fn weigh_init(skip_moz: bool) -> u64 {
    WEIGH_EMPTY | ((if skip_moz { WF_MOZ_OPERA as u64 } else { 0 }) << 48)
}

#[inline(always)]
const fn weigh_flags(w: u64) -> u8 {
    (w >> 48) as u8
}

#[inline(always)]
const fn weigh_chrome_off(w: u64) -> u32 {
    (w & WEIGH_NONE24) as u32
}

#[inline(always)]
const fn weigh_firefox_off(w: u64) -> u32 {
    ((w >> 24) & WEIGH_NONE24) as u32
}

const WF_SCRAPER: u8 = 1 << 0;
const WF_CUSTOM_ASYNC: u8 = 1 << 1;
const WF_X11_LINUX: u8 = 1 << 2;
const WF_WV: u8 = 1 << 3;
const WF_MOZ_OPERA: u8 = 1 << 4;

#[cold]
#[inline(never)]
fn verify_weigh_buckets_slow(ua: &[u8], fp_pos: usize, mut bmask: u8, mut w: u64) -> u64 {
    while bmask != 0 {
        let bkt = bmask.trailing_zeros() as usize;
        bmask &= bmask - 1;
        let (start, end) = unsafe { *WEIGH_BUCKET_BOUNDS.get_unchecked(bkt) };
        let mut idx = start;
        while idx < end {
            let p = unsafe { *WEIGH_PATS.get_unchecked(idx) };
            let off = p.fp_off as usize;
            if fp_pos >= off {
                let pstart = fp_pos - off;
                let pend = pstart + p.pat.len();
                if pend <= ua.len()
                    && eq_bytes_fast(unsafe { ua.get_unchecked(pstart..pend) }, p.pat)
                {
                    match p.kind {
                        WK_SCRAPER => w |= (WF_SCRAPER as u64) << 48,
                        WK_CUSTOM_ASYNC => w |= (WF_CUSTOM_ASYNC as u64) << 48,
                        WK_CHROME => {
                            if (w & WEIGH_NONE24) == WEIGH_NONE24 && pend < WEIGH_NONE24 as usize {
                                w = (w & !WEIGH_NONE24) | (pend as u64);
                            }
                        }
                        WK_FIREFOX => {
                            if ((w >> 24) & WEIGH_NONE24) == WEIGH_NONE24
                                && pend < WEIGH_NONE24 as usize
                            {
                                w = (w & !(WEIGH_NONE24 << 24)) | ((pend as u64) << 24);
                            }
                        }
                        WK_X11_LINUX => w |= (WF_X11_LINUX as u64) << 48,
                        WK_WV => w |= (WF_WV as u64) << 48,
                        WK_MOZ_OPERA => w |= (WF_MOZ_OPERA as u64) << 48,
                        _ => {}
                    }
                }
            }
            idx += 1;
        }
    }
    w
}

#[inline(always)]
fn verify_weigh_buckets(ua: &[u8], fp_pos: usize, bmask: u8, mut w: u64) -> u64 {
    if bmask == (1 << 4) {
        if (w & WEIGH_NONE24) == WEIGH_NONE24 && fp_pos >= 5 && fp_pos + 2 <= ua.len() {
            let p = unsafe { ua.as_ptr().add(fp_pos - 5) };
            let w0 = unsafe { ptr::read_unaligned(p as *const u32) };
            let w1 = unsafe { ptr::read_unaligned(p.add(3) as *const u32) };
            if w0 == u32::from_ne_bytes(*b"Chro") && w1 == u32::from_ne_bytes(*b"ome/") {
                let pend = fp_pos + 2;
                if pend < WEIGH_NONE24 as usize {
                    w = (w & !WEIGH_NONE24) | (pend as u64);
                }
            }
        }
        return w;
    }
    if bmask == (1 << 6) {
        if fp_pos >= 2 && fp_pos + 8 <= ua.len() {
            let p = unsafe { ua.as_ptr().add(fp_pos - 2) };
            let w0 = unsafe { ptr::read_unaligned(p as *const u64) };
            let w1 = unsafe { ptr::read_unaligned(p.add(2) as *const u64) };
            if w0 == u64::from_ne_bytes(*b"X11; Lin") && w1 == u64::from_ne_bytes(*b"1; Linux") {
                return w | ((WF_X11_LINUX as u64) << 48);
            }
        }
        if fp_pos >= 3 && fp_pos + 2 <= ua.len() {
            let p = unsafe { ua.as_ptr().add(fp_pos - 3) };
            let w0 = unsafe { ptr::read_unaligned(p as *const u32) };
            if w0 == u32::from_ne_bytes(*b"; wv") && unsafe { *p.add(4) } == b')' {
                return w | ((WF_WV as u64) << 48);
            }
        }
        return w;
    }
    if bmask == (1 << 5) {
        if ((w >> 24) & WEIGH_NONE24) == WEIGH_NONE24 && fp_pos >= 6 && fp_pos + 2 <= ua.len() {
            let p = unsafe { ua.as_ptr().add(fp_pos - 6) };
            if unsafe { ptr::read_unaligned(p as *const u64) } == u64::from_ne_bytes(*b"Firefox/") {
                let pend = fp_pos + 2;
                if pend < WEIGH_NONE24 as usize {
                    w = (w & !(WEIGH_NONE24 << 24)) | ((pend as u64) << 24);
                }
            }
        }
        return w;
    }
    verify_weigh_buckets_slow(ua, fp_pos, bmask, w)
}

#[cold]
#[inline(never)]
fn scan_weigh_scalar(ua: &[u8], skip_moz_bucket: bool) -> u64 {
    let mut w = weigh_init(skip_moz_bucket);
    let len = ua.len();
    if len < 4 {
        return w;
    }
    let active_mask = if skip_moz_bucket { 0x7Fu8 } else { 0xFFu8 };
    let lo = &DUAL_TEDDY.weigh.lo;
    let hi = &DUAL_TEDDY.weigh.hi;
    let mut i = 0usize;
    let limit = len - 1;
    while i < limit {
        let (b0, b1) = unsafe { (*ua.get_unchecked(i), *ua.get_unchecked(i + 1)) };
        let m = active_mask
            & lo[0][(b0 & 0x0F) as usize]
            & hi[0][(b0 >> 4) as usize]
            & lo[1][(b1 & 0x0F) as usize]
            & hi[1][(b1 >> 4) as usize];
        if m != 0 {
            w = verify_weigh_buckets(ua, i, m, w);
        }
        i += 1;
    }
    w
}

#[inline(always)]
fn starts_with_mozilla(ua: &[u8]) -> bool {
    if ua.len() < 7 {
        return false;
    }
    let p = ua.as_ptr();
    unsafe {
        ptr::read_unaligned(p as *const u32) == u32::from_ne_bytes(*b"Mozi")
            && ptr::read_unaligned(p.add(3) as *const u32) == u32::from_ne_bytes(*b"illa")
    }
}

#[cfg(target_arch = "x86_64")]
#[cold]
#[inline(never)]
fn scan_weigh_avx2_fallback(ua: &[u8], skip_moz: bool) -> u64 {
    let len = ua.len();
    let mut hits = MaybeUninit::<[TeddyHit; 16]>::uninit();
    let hits_ptr = hits.as_mut_ptr() as *mut TeddyHit;
    let active_mask = if skip_moz { 0x7Fu8 } else { 0xFFu8 };
    let count = if len < 33 {
        let mut pad = [0u8; 64];
        unsafe {
            ptr::copy_nonoverlapping(ua.as_ptr(), pad.as_mut_ptr(), len);
            teddy2_avx2_collect(
                pad.as_ptr(),
                33,
                &DUAL_TEDDY.weigh,
                active_mask,
                hits_ptr,
                16,
            )
        }
    } else {
        unsafe {
            teddy2_avx2_collect(
                ua.as_ptr(),
                len,
                &DUAL_TEDDY.weigh,
                active_mask,
                hits_ptr,
                16,
            )
        }
    };
    if count == usize::MAX {
        return scan_weigh_scalar(ua, skip_moz);
    }
    let mut w = weigh_init(skip_moz);
    let mut i = 0usize;
    while i < count {
        let h = unsafe { *hits_ptr.add(i) };
        let fp_pos = h.pos as usize;
        if fp_pos + 2 <= len {
            w = verify_weigh_buckets(ua, fp_pos, h.tag as u8, w);
        }
        i += 1;
    }
    w
}

#[inline]
fn scan_weigh_ua(ua: &[u8]) -> u64 {
    let len = ua.len();
    let skip_moz = starts_with_mozilla(ua);
    if len < 4 {
        return WEIGH_EMPTY;
    }
    #[cfg(target_arch = "x86_64")]
    {
        let cap = simd_cap();
        if cap == SIMD_AVX512 {
            let mut hits = MaybeUninit::<[TeddyHit; 16]>::uninit();
            let hits_ptr = hits.as_mut_ptr() as *mut TeddyHit;
            let active_mask = if skip_moz { 0x7Fu8 } else { 0xFFu8 };
            let count = unsafe {
                teddy2_avx512_collect(ua.as_ptr(), len, &DUAL_TEDDY.weigh, active_mask, hits_ptr)
            };
            if count == usize::MAX {
                return scan_weigh_scalar(ua, skip_moz);
            }
            let mut w = weigh_init(skip_moz);
            let mut i = 0usize;
            while i < count {
                let h = unsafe { *hits_ptr.add(i) };
                w = verify_weigh_buckets(ua, h.pos as usize, h.tag as u8, w);
                i += 1;
            }
            return w;
        }
        if cap == SIMD_AVX2 {
            return scan_weigh_avx2_fallback(ua, skip_moz);
        }
    }
    scan_weigh_scalar(ua, skip_moz)
}

#[cfg(target_arch = "x86_64")]
#[cold]
#[inline(never)]
fn scan_deny_and_weigh_avx2_fallback(ua: &[u8], skip_moz: bool) -> (u8, u64) {
    let len = ua.len();
    let mut hits = MaybeUninit::<[TeddyHit; 32]>::uninit();
    let h_ptr = hits.as_mut_ptr() as *mut TeddyHit;
    let active_mask = if skip_moz { 0x7Fu8 } else { 0xFFu8 };
    let packed = if len < 33 {
        let mut pad = [0u8; 64];
        unsafe {
            ptr::copy_nonoverlapping(ua.as_ptr(), pad.as_mut_ptr(), len);
            teddy2_dual_avx2(pad.as_ptr(), 33, &DUAL_TEDDY, active_mask, h_ptr)
        }
    } else {
        unsafe { teddy2_dual_avx2(ua.as_ptr(), len, &DUAL_TEDDY, active_mask, h_ptr) }
    };
    if packed == usize::MAX {
        return scan_deny_and_weigh_scalar(ua, skip_moz);
    }
    let n_deny = (packed as u32) as usize;
    let n_weigh = (packed >> 32) as usize;
    let mut best_tier = 7u8;
    let mut i = 0usize;
    while i < n_deny {
        let h = unsafe { *h_ptr.add(i) };
        let fp_pos = h.pos as usize;
        if fp_pos + 2 <= len {
            best_tier = verify_deny_buckets(ua, fp_pos, h.tag as u8, best_tier);
            if best_tier == 0 {
                break;
            }
        }
        i += 1;
    }
    if best_tier < 7 {
        return (best_tier, WEIGH_EMPTY);
    }
    let mut w = weigh_init(skip_moz);
    let w_ptr = unsafe { h_ptr.add(16) };
    let mut j = 0usize;
    while j < n_weigh {
        let h = unsafe { *w_ptr.add(j) };
        let fp_pos = h.pos as usize;
        if fp_pos + 2 <= len {
            w = verify_weigh_buckets(ua, fp_pos, h.tag as u8, w);
        }
        j += 1;
    }
    (7, w)
}

#[cold]
#[inline(never)]
fn scan_deny_and_weigh_scalar(ua: &[u8], skip_moz: bool) -> (u8, u64) {
    let best_tier = scan_deny_scalar(ua);
    if best_tier < 7 {
        return (best_tier, WEIGH_EMPTY);
    }
    (7, scan_weigh_scalar(ua, skip_moz))
}

/// Single-pass fused Deny + Weigh scan for requests that cannot hit Steps 8-9 Allow rules.
#[inline(always)]
fn scan_deny_and_weigh_ua(ua: &[u8]) -> (u8, u64) {
    let len = ua.len();
    let skip_moz = starts_with_mozilla(ua);
    if len < 4 {
        return (7, WEIGH_EMPTY);
    }
    #[cfg(target_arch = "x86_64")]
    {
        let cap = simd_cap();
        if cap == SIMD_AVX512 {
            let mut hits = MaybeUninit::<[TeddyHit; 32]>::uninit();
            let h_ptr = hits.as_mut_ptr() as *mut TeddyHit;
            let active_mask = if skip_moz { 0x7Fu8 } else { 0xFFu8 };
            let packed =
                unsafe { teddy2_dual_avx512(ua.as_ptr(), len, &DUAL_TEDDY, active_mask, h_ptr) };
            if packed == usize::MAX {
                return scan_deny_and_weigh_scalar(ua, skip_moz);
            }
            let n_deny = (packed as u32) as usize;
            let n_weigh = packed >> 32;
            if n_deny != 0 {
                let mut best_tier = 7u8;
                let mut i = 0usize;
                while i < n_deny {
                    let h = unsafe { *h_ptr.add(i) };
                    best_tier = verify_deny_buckets(ua, h.pos as usize, h.tag as u8, best_tier);
                    if best_tier == 0 {
                        return (0, WEIGH_EMPTY);
                    }
                    i += 1;
                }
                if best_tier < 7 {
                    return (best_tier, WEIGH_EMPTY);
                }
            }
            let mut w = weigh_init(skip_moz);
            let w_ptr = unsafe { h_ptr.add(16) };
            let mut j = 0usize;
            while j < n_weigh {
                let h = unsafe { *w_ptr.add(j) };
                w = verify_weigh_buckets(ua, h.pos as usize, h.tag as u8, w);
                j += 1;
            }
            return (7, w);
        }
        if cap == SIMD_AVX2 {
            return scan_deny_and_weigh_avx2_fallback(ua, skip_moz);
        }
    }
    scan_deny_and_weigh_scalar(ua, skip_moz)
}

#[inline]
fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    let nlen = needle.len();
    if nlen == 0 {
        return Some(0);
    }
    if nlen > haystack.len() {
        return None;
    }
    let first = needle[0];
    let last = needle[nlen - 1];
    let last_idx = nlen - 1;
    let limit = haystack.len() - nlen + 1;
    let mut i = 0usize;
    while i < limit {
        unsafe {
            if *haystack.get_unchecked(i) == first
                && *haystack.get_unchecked(i + last_idx) == last
                && eq_bytes_fast(haystack.get_unchecked(i..i + nlen), needle)
            {
                return Some(i);
            }
        }
        i += 1;
    }
    None
}

/// Ultra-fast SWAR scan of `sec_ch_ua` for `"lightpanda"` (`'p'|'P'` at offset +5).
#[inline]
fn contains_lightpanda_ci_fast(s: &str) -> bool {
    let h = s.as_bytes();
    let len = h.len();
    if len < 10 {
        return false;
    }
    let limit = len - 9;
    const TARGET_P: u64 = 0x7070_7070_7070_7070;
    if limit >= 8 {
        let base = unsafe { h.as_ptr().add(5) };
        let mut i = 0usize;
        let mut any_p = 0u64;
        while i + 8 <= limit {
            let w = unsafe { ptr::read_unaligned(base.add(i) as *const u64) };
            let xp = (w | 0x2020_2020_2020_2020) ^ TARGET_P;
            any_p |= xp.wrapping_sub(0x0101_0101_0101_0101) & !xp & 0x8080_8080_8080_8080;
            i += 8;
        }
        let tail_w = unsafe { ptr::read_unaligned(base.add(limit - 8) as *const u64) };
        let txp = (tail_w | 0x2020_2020_2020_2020) ^ TARGET_P;
        any_p |= txp.wrapping_sub(0x0101_0101_0101_0101) & !txp & 0x8080_8080_8080_8080;
        if any_p == 0 {
            return false;
        }
    }
    contains_lightpanda_ci_slow(h)
}

#[cold]
#[inline(never)]
fn contains_lightpanda_ci_slow(h: &[u8]) -> bool {
    let limit = h.len() - 9;
    let mut i = 0usize;
    while i < limit {
        if unsafe { *h.get_unchecked(i + 5) | 0x20 } == b'p'
            && unsafe { h.get_unchecked(i..i + 10) }.eq_ignore_ascii_case(b"lightpanda")
        {
            return true;
        }
        i += 1;
    }
    false
}

#[inline]
fn resolve_deny_rule(best_tier: u8, lyrenth: bool) -> &'static str {
    match best_tier {
        0 => "lightpanda",
        1 => "headless-chrome",
        2 => "headless-chromium",
        3 => "hyperbrowser",
        4 => "us-artificial-intelligence-scraper",
        _ if lyrenth => "lyrenth-ai-web-index-ips",
        5 => "xai-crawler-user-agent",
        _ => "ai-block-aggressive",
    }
}

/// Evaluate anti-bot policy rules in priority order (without cookie check).
pub fn evaluate_policy(req: &RequestMeta<'_>, dynamic: &DynamicPolicy) -> Decision {
    // 1 & 2. Single IpAddr dispatch + fused allow/deny AVX-512VL CIDR scan.
    let lyrenth = match req.src_ip {
        IpAddr::V4(v4) => {
            if v4[0] == 127 {
                return Decision {
                    action: Action::Allow,
                    rule: "trusted-networks",
                    weight: 0,
                };
            }
            let alen = dynamic.allow_v4.len();
            let dlen = dynamic.deny_v4.len();
            if (alen | dlen) != 0 {
                let ip_u32 = u32::from_be_bytes(v4);
                #[cfg(target_arch = "x86_64")]
                if CIDR4_LAYOUT_NET0_MASK4 && (alen >= 8 || dlen >= 8) && simd_cap() == SIMD_AVX512
                {
                    let res = unsafe {
                        check_v4_allow_deny_avx512vl(
                            dynamic.allow_v4.as_ptr(),
                            alen,
                            dynamic.deny_v4.as_ptr(),
                            dlen,
                            ip_u32,
                            &CIDR4_PERM,
                        )
                    };
                    if res != 0 {
                        return if res == 1 {
                            Decision {
                                action: Action::Allow,
                                rule: "trusted-networks",
                                weight: 0,
                            }
                        } else {
                            Decision {
                                action: Action::Deny,
                                rule: "pmem-deny-cidr",
                                weight: 0,
                            }
                        };
                    }
                } else {
                    if cidr4_slice_contains_u32(&dynamic.allow_v4, ip_u32) {
                        return Decision {
                            action: Action::Allow,
                            rule: "trusted-networks",
                            weight: 0,
                        };
                    }
                    if cidr4_slice_contains_u32(&dynamic.deny_v4, ip_u32) {
                        return Decision {
                            action: Action::Deny,
                            rule: "pmem-deny-cidr",
                            weight: 0,
                        };
                    }
                }
                #[cfg(not(target_arch = "x86_64"))]
                {
                    if cidr4_slice_contains_u32(&dynamic.allow_v4, ip_u32) {
                        return Decision {
                            action: Action::Allow,
                            rule: "trusted-networks",
                            weight: 0,
                        };
                    }
                    if cidr4_slice_contains_u32(&dynamic.deny_v4, ip_u32) {
                        return Decision {
                            action: Action::Deny,
                            rule: "pmem-deny-cidr",
                            weight: 0,
                        };
                    }
                }
            }
            is_lyrenth_v4(v4)
        }
        IpAddr::V6(v6) => {
            let v = u128::from_be_bytes(v6);
            let hi = (v >> 64) as u64;
            let lo = v as u64;
            if hi == 0 && lo == 1 {
                return Decision {
                    action: Action::Allow,
                    rule: "trusted-networks",
                    weight: 0,
                };
            }
            let alen = dynamic.allow_v6.len();
            let dlen = dynamic.deny_v6.len();
            if (alen | dlen) != 0 {
                #[cfg(target_arch = "x86_64")]
                if CIDR6_LAYOUT_NET0_MASK16 && (alen >= 4 || dlen >= 4) && simd_cap() == SIMD_AVX512
                {
                    let res = unsafe {
                        check_v6_allow_deny_avx512vl(
                            dynamic.allow_v6.as_ptr(),
                            alen,
                            dynamic.deny_v6.as_ptr(),
                            dlen,
                            lo,
                            hi,
                        )
                    };
                    if res != 0 {
                        return if res == 1 {
                            Decision {
                                action: Action::Allow,
                                rule: "trusted-networks",
                                weight: 0,
                            }
                        } else {
                            Decision {
                                action: Action::Deny,
                                rule: "pmem-deny-cidr",
                                weight: 0,
                            }
                        };
                    }
                } else {
                    if cidr6_slice_contains_u64s(&dynamic.allow_v6, hi, lo) {
                        return Decision {
                            action: Action::Allow,
                            rule: "trusted-networks",
                            weight: 0,
                        };
                    }
                    if cidr6_slice_contains_u64s(&dynamic.deny_v6, hi, lo) {
                        return Decision {
                            action: Action::Deny,
                            rule: "pmem-deny-cidr",
                            weight: 0,
                        };
                    }
                }
                #[cfg(not(target_arch = "x86_64"))]
                {
                    if cidr6_slice_contains_u64s(&dynamic.allow_v6, hi, lo) {
                        return Decision {
                            action: Action::Allow,
                            rule: "trusted-networks",
                            weight: 0,
                        };
                    }
                    if cidr6_slice_contains_u64s(&dynamic.deny_v6, hi, lo) {
                        return Decision {
                            action: Action::Deny,
                            rule: "pmem-deny-cidr",
                            weight: 0,
                        };
                    }
                }
            }
            false
        }
    };

    // 3. Pathological bots: empty User-Agent (`bots/spec-violations.yaml`).
    if req.user_agent.is_empty() {
        return Decision {
            action: Action::Deny,
            rule: "no-user-agent",
            weight: 0,
        };
    }

    // 4. Domain fronting (`common/domain-fronting.yaml`).
    let host_only = strip_port(req.host);
    if !req.tls_sni.is_empty() && !eq_ascii_ci_fast(req.tls_sni, host_only) {
        return Decision {
            action: Action::Deny,
            rule: "domain-fronting",
            weight: 0,
        };
    }

    // 5a. Tier-0 LightPanda in Sec-CH-UA takes top Deny priority — short-circuit before scanning UA!
    if contains_lightpanda_ci_fast(req.sec_ch_ua) {
        return Decision {
            action: Action::Deny,
            rule: "lightpanda",
            weight: 0,
        };
    }

    // Determine cheaply whether Steps 8-9 could possibly ALLOW this request.
    // Note: Deny rules (Steps 5-7) ALWAYS run first and take strict priority over Steps 8-9.
    let pb = req.path.as_bytes();
    let step8_candidate = pb.len() >= 11
        && unsafe { *pb.get_unchecked(0) } == b'/'
        && matches!(unsafe { *pb.get_unchecked(1) }, b'.' | b'f' | b'r');
    let kroki_host_match = !dynamic.kroki_hosts.is_empty()
        && is_method_get(req.method)
        && host_list_contains(&dynamic.kroki_hosts, host_only);
    let bearer_api_match = req.has_bearer
        && !dynamic.api_bearer_hosts.is_empty()
        && pb.len() >= 5
        && unsafe { pb.get_unchecked(..5) } == b"/api/"
        && host_list_contains(&dynamic.api_bearer_hosts, host_only);

    let ua_bytes = req.user_agent.as_bytes();

    let wscan = if step8_candidate | kroki_host_match | bearer_api_match {
        let best_tier = scan_deny_ua(ua_bytes);
        if (best_tier < 7) | lyrenth {
            return Decision {
                action: Action::Deny,
                rule: resolve_deny_rule(best_tier, lyrenth),
                weight: 0,
            };
        }

        // 8. Common "keeping the internet working" routes (`common/keep-internet-working.yaml`).
        if step8_candidate {
            match unsafe { *pb.get_unchecked(1) } {
                b'.' => {
                    if pb.len() >= 13 && unsafe { pb.get_unchecked(..13) } == b"/.well-known/" {
                        return Decision {
                            action: Action::Allow,
                            rule: "well-known",
                            weight: 0,
                        };
                    }
                }
                b'f' => {
                    if pb.len() >= 12
                        && unsafe { pb.get_unchecked(..9) } == b"/favicon."
                        && is_favicon_ext(strip_query(unsafe { req.path.get_unchecked(9..) }))
                    {
                        return Decision {
                            action: Action::Allow,
                            rule: "favicon",
                            weight: 0,
                        };
                    }
                }
                b'r' if unsafe { pb.get_unchecked(..11) } == b"/robots.txt"
                    && (pb.len() == 11 || unsafe { *pb.get_unchecked(11) } == b'?') =>
                {
                    return Decision {
                        action: Action::Allow,
                        rule: "robots-txt",
                        weight: 0,
                    };
                }
                _ => {}
            }
        }

        // 9. Optional Kroki GET diagram embeds and Bearer-authenticated /api/ routes.
        if kroki_host_match && is_kroki_path(req.path) {
            return Decision {
                action: Action::Allow,
                rule: "kroki-get-renders",
                weight: 0,
            };
        }
        if bearer_api_match {
            return Decision {
                action: Action::Allow,
                rule: "bearer-auth-api-clients",
                weight: 0,
            };
        }

        scan_weigh_ua(ua_bytes)
    } else {
        // Guaranteed not to match Steps 8-9: run fused single-pass Deny + Weigh scan!
        let (best_tier, wscan) = scan_deny_and_weigh_ua(ua_bytes);
        if (best_tier < 7) | lyrenth {
            return Decision {
                action: Action::Deny,
                rule: resolve_deny_rule(best_tier, lyrenth),
                weight: 0,
            };
        }
        wscan
    };

    // 10. Accumulate WEIGH rules from scan results (single u64 register — zero stack spills!).
    let wflags = weigh_flags(wscan);
    let chrome_off = weigh_chrome_off(wscan);
    let firefox_off = weigh_firefox_off(wscan);
    let mut weight = 0i32;
    if req.has_cf_headers {
        weight += 15;
    }
    if req.has_cf_worker {
        weight += 15;
    }
    if (wflags & WF_CUSTOM_ASYNC) != 0 {
        weight += 10;
    }
    if (wflags & WF_SCRAPER) != 0 {
        weight += 20;
    }

    let has_chrome = chrome_off != WEIGH_NONE24 as u32;
    let chrome_major = if has_chrome {
        parse_leading_u32(unsafe { ua_bytes.get_unchecked(chrome_off as usize..) })
    } else {
        None
    };

    let mut eol = matches!(chrome_major, Some(m) if m < 125);
    if !eol
        && firefox_off != WEIGH_NONE24 as u32
        && let Some(m) =
            parse_leading_u32(unsafe { ua_bytes.get_unchecked(firefox_off as usize..) })
        && m < 125
    {
        eol = true;
    }
    if eol {
        weight += 20;
    }

    if let Some(major) = chrome_major
        && major >= 100
        && !req.tls_sni.is_empty()
        && (wflags & WF_WV) == 0
        && (req.sec_ch_ua.is_empty() || check_sec_ch_ua_mismatch(major, req.sec_ch_ua))
    {
        weight += 20;
    }

    if has_chrome && (wflags & WF_X11_LINUX) != 0 {
        weight += 10;
    }
    if req.has_firefox_ai {
        weight += 5;
    }
    if (wflags & WF_MOZ_OPERA) != 0 {
        weight += 10;
    }

    // 11. Thresholds: all untrusted traffic solves SHA-256 PoW (`base`, `base+1`, `base+2`).
    let base = dynamic.effective_difficulty();
    let (rule, algo, difficulty) = if weight < 20 {
        let r = if weight <= 0 {
            "default-proof-of-work"
        } else {
            "moderate-suspicion"
        };
        (r, ChallengeAlgo::Fast, base)
    } else if weight < 30 {
        (
            "mild-proof-of-work",
            ChallengeAlgo::Fast,
            base.saturating_add(1).min(8),
        )
    } else {
        (
            "extreme-suspicion",
            ChallengeAlgo::Fast,
            base.saturating_add(2).min(8),
        )
    };

    Decision {
        action: Action::Challenge { algo, difficulty },
        rule,
        weight,
    }
}

#[inline]
pub fn is_loopback_trusted(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4[0] == 127,
        IpAddr::V6(v6) => {
            let hi = u64::from_ne_bytes([v6[0], v6[1], v6[2], v6[3], v6[4], v6[5], v6[6], v6[7]]);
            let lo =
                u64::from_be_bytes([v6[8], v6[9], v6[10], v6[11], v6[12], v6[13], v6[14], v6[15]]);
            hi == 0 && lo == 1
        }
    }
}

#[cold]
#[inline(never)]
fn strip_port_has_colon(h: &str) -> &str {
    let hb = h.as_bytes();
    let len = hb.len();
    let mut colon_pos = usize::MAX;
    let mut i = 0usize;
    while i < len {
        if unsafe { *hb.get_unchecked(i) } == b':' {
            if colon_pos != usize::MAX {
                return h;
            }
            colon_pos = i;
        }
        i += 1;
    }
    if colon_pos != usize::MAX && colon_pos + 1 < len {
        unsafe { h.get_unchecked(..colon_pos) }
    } else {
        h
    }
}

#[inline]
pub fn strip_port(host: &str) -> &str {
    let b = host.as_bytes();
    let h = if !b.is_empty()
        && unsafe { *b.get_unchecked(0) } > b' '
        && unsafe { *b.get_unchecked(0) } < 0x7F
        && unsafe { *b.get_unchecked(b.len() - 1) } > b' '
        && unsafe { *b.get_unchecked(b.len() - 1) } < 0x7F
    {
        host
    } else {
        trim_str_cold(host)
    };
    let hb = h.as_bytes();
    let len = hb.len();
    if len != 0 && unsafe { *hb.get_unchecked(0) } == b'[' {
        let mut i = 1usize;
        while i < len {
            if unsafe { *hb.get_unchecked(i) } == b']' {
                return unsafe { h.get_unchecked(1..i) };
            }
            i += 1;
        }
        return h;
    }
    const COLON_MASK: u64 = 0x3A3A_3A3A_3A3A_3A3A;
    if len >= 8 {
        let mut any = 0u64;
        let mut i = 0usize;
        while i + 8 <= len {
            let w = unsafe { ptr::read_unaligned(hb.as_ptr().add(i) as *const u64) };
            let x = w ^ COLON_MASK;
            any |= x.wrapping_sub(0x0101_0101_0101_0101) & !x & 0x8080_8080_8080_8080;
            i += 8;
        }
        let tail_w = unsafe { ptr::read_unaligned(hb.as_ptr().add(len - 8) as *const u64) };
        let tx = tail_w ^ COLON_MASK;
        any |= tx.wrapping_sub(0x0101_0101_0101_0101) & !tx & 0x8080_8080_8080_8080;
        if any == 0 {
            return h;
        }
        return strip_port_has_colon(h);
    }
    let mut i = 0usize;
    while i < len {
        if unsafe { *hb.get_unchecked(i) } == b':' {
            return strip_port_has_colon(h);
        }
        i += 1;
    }
    h
}

#[inline]
fn strip_query(path: &str) -> &str {
    let b = path.as_bytes();
    let mut i = 0usize;
    while i < b.len() {
        if unsafe { *b.get_unchecked(i) } == b'?' {
            return unsafe { path.get_unchecked(..i) };
        }
        i += 1;
    }
    path
}

#[inline]
fn is_favicon_ext(ext: &str) -> bool {
    matches!(ext, "ico" | "png" | "gif" | "jpg" | "jpeg" | "svg")
}

fn is_kroki_path(path: &str) -> bool {
    let path_clean = strip_query(path);
    let Some(rest) = path_clean.strip_prefix('/') else {
        return false;
    };
    let Some((engine, after_engine)) = rest.split_once('/') else {
        return false;
    };
    if engine.is_empty()
        || !engine
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
    {
        return false;
    }
    let Some((fmt, after_fmt)) = after_engine.split_once('/') else {
        return false;
    };
    !after_fmt.is_empty() && KROKI_FORMATS.contains(&fmt)
}

pub fn contains_ascii_ci(haystack: &str, needle: &str) -> bool {
    let h = haystack.as_bytes();
    let n = needle.as_bytes();
    let nlen = n.len();
    if nlen == 0 {
        return true;
    }
    if nlen > h.len() {
        return false;
    }
    let first = n[0];
    let last = n[nlen - 1];
    let last_idx = nlen - 1;
    let limit = h.len() - nlen + 1;
    let mut i = 0usize;

    let first_lo = first.to_ascii_lowercase();
    let is_alpha = first_lo.is_ascii_lowercase();
    let target = (first_lo as u64).wrapping_mul(0x0101_0101_0101_0101);
    let fold_mask = if is_alpha {
        0x2020_2020_2020_2020u64
    } else {
        0u64
    };
    while i + 8 <= limit {
        let w = unsafe { ptr::read_unaligned(h.as_ptr().add(i) as *const u64) };
        let x = (w | fold_mask) ^ target;
        let mut z = x.wrapping_sub(0x0101_0101_0101_0101) & !x & 0x8080_8080_8080_8080;
        while z != 0 {
            let lane = (z.trailing_zeros() >> 3) as usize;
            z &= z - 1;
            let pos = i + lane;
            unsafe {
                if h.get_unchecked(pos + last_idx).eq_ignore_ascii_case(&last)
                    && h.get_unchecked(pos..pos + nlen).eq_ignore_ascii_case(n)
                {
                    return true;
                }
            }
        }
        i += 8;
    }
    while i < limit {
        unsafe {
            if h.get_unchecked(i).eq_ignore_ascii_case(&first)
                && h.get_unchecked(i + last_idx).eq_ignore_ascii_case(&last)
                && h.get_unchecked(i..i + nlen).eq_ignore_ascii_case(n)
            {
                return true;
            }
        }
        i += 1;
    }
    false
}

/// Parse leading ASCII decimal digits into `u32` (returns `None` on 0 digits or overflow).
#[inline(always)]
fn parse_leading_u32(bytes: &[u8]) -> Option<u32> {
    let len = bytes.len();
    if len == 0 {
        return None;
    }
    let d0 = unsafe { *bytes.get_unchecked(0) }.wrapping_sub(b'0');
    if d0 >= 10 {
        return None;
    }
    let mut val = d0 as u32;
    let fast_end = len.min(9);
    let mut i = 1usize;
    while i < fast_end {
        let d = unsafe { *bytes.get_unchecked(i) }.wrapping_sub(b'0');
        if d >= 10 {
            return Some(val);
        }
        val = val * 10 + d as u32;
        i += 1;
    }
    if i < len {
        let d = unsafe { *bytes.get_unchecked(i) }.wrapping_sub(b'0');
        if d < 10 {
            return parse_leading_u32_tail(val, unsafe { bytes.get_unchecked(i..) });
        }
    }
    Some(val)
}

#[cold]
#[inline(never)]
fn parse_leading_u32_tail(mut val: u32, rest: &[u8]) -> Option<u32> {
    for &b in rest {
        let d = b.wrapping_sub(b'0');
        if d >= 10 {
            break;
        }
        val = val.checked_mul(10)?.checked_add(d as u32)?;
    }
    Some(val)
}

#[cold]
#[inline(never)]
fn check_sec_ch_ua_mismatch_short(major: u32, ch: &[u8]) -> bool {
    let len = ch.len();
    if len == 0 {
        return true;
    }
    let end = len.saturating_sub(2);
    let mut found_any_v = false;
    let mut i = 1usize;
    while i < end {
        unsafe {
            if *ch.get_unchecked(i) == b'='
                && *ch.get_unchecked(i - 1) == b'v'
                && *ch.get_unchecked(i + 1) == b'"'
                && let Some(v) = parse_leading_u32(ch.get_unchecked(i + 2..))
            {
                found_any_v = true;
                if major.abs_diff(v) <= 1 {
                    return false;
                }
            }
        }
        i += 1;
    }
    found_any_v
}

/// Check that at least one quoted `v="<num>"` entry in `sec_ch_ua` matches `major` (within +/-1).
/// Caller handles `sec_ch_ua.is_empty()` inline.
#[inline]
fn check_sec_ch_ua_mismatch(major: u32, sec_ch_ua: &str) -> bool {
    let b = sec_ch_ua.as_bytes();
    let ch = if unsafe { *b.get_unchecked(0) } > b' '
        && unsafe { *b.get_unchecked(0) } < 0x7F
        && unsafe { *b.get_unchecked(b.len() - 1) } > b' '
        && unsafe { *b.get_unchecked(b.len() - 1) } < 0x7F
    {
        b
    } else {
        trim_str_cold(sec_ch_ua).as_bytes()
    };
    let len = ch.len();
    if len < 11 {
        return check_sec_ch_ua_mismatch_short(major, ch);
    }
    let end = len - 2;
    let mut found_any_v = false;
    let mut i = 1usize;
    const EQ_MASK: u64 = 0x3D3D_3D3D_3D3D_3D3D;
    loop {
        let pos = if i + 8 <= end { i } else { end - 8 };
        let w = unsafe { ptr::read_unaligned(ch.as_ptr().add(pos) as *const u64) };
        let x = w ^ EQ_MASK;
        let mut z = x.wrapping_sub(0x0101_0101_0101_0101) & !x & 0x8080_8080_8080_8080;
        while z != 0 {
            let lane = (z.trailing_zeros() >> 3) as usize;
            z &= z - 1;
            let eq_pos = pos + lane;
            unsafe {
                if *ch.get_unchecked(eq_pos - 1) == b'v'
                    && *ch.get_unchecked(eq_pos + 1) == b'"'
                    && let Some(v) = parse_leading_u32(ch.get_unchecked(eq_pos + 2..))
                {
                    found_any_v = true;
                    if major.abs_diff(v) <= 1 {
                        return false;
                    }
                }
            }
        }
        i += 8;
        if pos + 8 >= end {
            break;
        }
    }
    found_any_v
}

#[cfg(test)]
mod tests {
    use super::{cidr4_slice_contains_u32, cidr6_slice_contains_u64s, strip_port};
    use crate::net_types::{Cidr4, Cidr6};
    use alloc::vec::Vec;

    #[test]
    fn strip_port_swar_colon_semicolon_borrow() {
        assert_eq!(strip_port("a:;44300"), "a");
        assert_eq!(strip_port("example:;0"), "example");
        assert_eq!(strip_port("a:;;;443"), "a");
        assert_eq!(strip_port("a:;443:80"), "a:;443:80");
    }

    #[test]
    fn cidr4_avx512vl_exact_matches_and_misses() {
        for len in [1usize, 8, 15, 16, 17, 23, 24, 31, 32, 37] {
            let mut list = Vec::with_capacity(len);
            for i in 0..len {
                list.push(Cidr4::new([10, (i / 256) as u8, (i % 256) as u8, 0], 24));
            }
            for i in 0..len {
                let ip = u32::from_be_bytes([10, (i / 256) as u8, (i % 256) as u8, 42]);
                assert!(cidr4_slice_contains_u32(&list, ip), "miss at {i}/{len}");
            }
            assert!(!cidr4_slice_contains_u32(
                &list,
                u32::from_be_bytes([198, 51, 100, 10])
            ));
        }
    }

    #[test]
    fn cidr6_avx512vl_exact_matches_and_misses() {
        for len in [1usize, 3, 4, 5, 8, 9, 15, 16, 33] {
            let mut list = Vec::with_capacity(len);
            for i in 0..len {
                let mut b = [0u8; 16];
                b[0] = 0x20;
                b[1] = 0x01;
                b[2] = 0x0d;
                b[3] = 0xb8;
                b[4] = (i >> 8) as u8;
                b[5] = i as u8;
                b[15] = 7;
                list.push(Cidr6::new(b, 128));
            }
            for i in 0..len {
                let mut b = [0u8; 16];
                b[0] = 0x20;
                b[1] = 0x01;
                b[2] = 0x0d;
                b[3] = 0xb8;
                b[4] = (i >> 8) as u8;
                b[5] = i as u8;
                b[15] = 7;
                let v = u128::from_be_bytes(b);
                assert!(
                    cidr6_slice_contains_u64s(&list, (v >> 64) as u64, v as u64),
                    "v6 miss at {i}/{len}"
                );
                // Different low bit must NOT match /128
                let v_bad = v ^ 1;
                assert!(
                    !cidr6_slice_contains_u64s(&list, (v_bad >> 64) as u64, v_bad as u64),
                    "v6 false hit at {i}/{len}"
                );
            }
        }
    }
}
