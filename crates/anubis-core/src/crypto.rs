//! Stateless Ed25519 pass cookies and HMAC-SHA256 proof-of-work challenges (`#![no_std]`).

use alloc::string::String;
use alloc::vec::Vec;
use core::mem::MaybeUninit;
use core::sync::atomic::{AtomicU8, Ordering};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::net_types::IpAddr;

type HmacSha256 = Hmac<Sha256>;

pub const COOKIE_NAME: &str = "anubis-chaos-auth";
const CHALLENGE_VERSION: u8 = 1;
const COOKIE_VERSION: u8 = 1;

// ============================================================================
// Runtime CPUID capability detection (Ring-0 safe across none/uefi/linux-gnu)
// ============================================================================

const CAP_INIT: u8 = 1 << 7;
const CAP_SHANI: u8 = 1 << 0; // SSE2 + SSSE3 + SSE4.1 + SHA-NI

static CPU_CAPS: AtomicU8 = AtomicU8::new(0);

#[inline(always)]
fn cpu_caps() -> u8 {
    let c = CPU_CAPS.load(Ordering::Relaxed);
    if c != 0 {
        return c;
    }
    detect_cpu_caps()
}

#[cold]
#[inline(never)]
fn detect_cpu_caps() -> u8 {
    #[cfg(target_arch = "x86_64")]
    let caps = {
        let (max_leaf, _, _, _) = cpuid_leaf(0, 0);
        let mut c = CAP_INIT;
        if max_leaf >= 7 {
            let (_, _, ecx1, edx1) = cpuid_leaf(1, 0);
            let (_, ebx7, _, _) = cpuid_leaf(7, 0);

            let has_sse2 = (edx1 & (1 << 26)) != 0;
            let has_ssse3 = (ecx1 & (1 << 9)) != 0;
            let has_sse41 = (ecx1 & (1 << 19)) != 0;
            let has_sha = (ebx7 & (1 << 29)) != 0;

            if has_sse2 && has_ssse3 && has_sse41 && has_sha {
                c |= CAP_SHANI;
            }
        }
        c
    };
    #[cfg(not(target_arch = "x86_64"))]
    let caps = CAP_INIT;

    CPU_CAPS.store(caps, Ordering::Relaxed);
    caps
}

#[cfg(target_arch = "x86_64")]
#[inline(never)]
fn cpuid_leaf(leaf: u32, subleaf: u32) -> (u32, u32, u32, u32) {
    let eax: u32;
    let ebx: u32;
    let ecx: u32;
    let edx: u32;
    unsafe {
        core::arch::asm!(
            "push rbx",
            "cpuid",
            "mov {ebx_out:e}, ebx",
            "pop rbx",
            inout("eax") leaf => eax,
            inout("ecx") subleaf => ecx,
            ebx_out = out(reg) ebx,
            lateout("edx") edx,
            options(preserves_flags)
        );
    }
    (eax, ebx, ecx, edx)
}

// ============================================================================
// SHA-256 (FIPS 180-4) — Compact Ring-0 SHA-NI kernels + audited `sha2` fallback
// ============================================================================

#[cfg(target_arch = "x86_64")]
const SHA256_IV: [u32; 8] = [
    0x6a09_e667,
    0xbb67_ae85,
    0x3c6e_f372,
    0xa54f_f53a,
    0x510e_527f,
    0x9b05_688c,
    0x1f83_d9ab,
    0x5be0_cd19,
];

#[cfg(target_arch = "x86_64")]
#[repr(C, align(16))]
struct Sha256ShaniConsts {
    k: [u32; 64],              // +0..+256
    shuf_mask: [u8; 16],       // +256
    iv_state0: [u32; 4],       // +272: [f, e, b, a]
    iv_state1: [u32; 4],       // +288: [h, g, d, c]
    hmac_outer_w2: [u32; 4],   // +304: [0x8000_0000, 0, 0, 0]
    hmac_outer_w3: [u32; 4],   // +320: [0, 0, 0, 768]
    hmac_inner_w3: [u32; 4],   // +336: [0, 0, 0, 856]
    hmac_inner_w2_m: [u32; 4], // +352: [0xFFFF_FFFF, 0xFFFF_FFFF, 0xFFFF_FF00, 0]
    hmac_inner_w2_p: [u32; 4], // +368: [0, 0, 0x0000_0080, 0]
}

#[cfg(target_arch = "x86_64")]
static SHA256_CONSTS: Sha256ShaniConsts = Sha256ShaniConsts {
    k: [
        0x428a_2f98,
        0x7137_4491,
        0xb5c0_fbcf,
        0xe9b5_dba5,
        0x3956_c25b,
        0x59f1_11f1,
        0x923f_82a4,
        0xab1c_5ed5,
        0xd807_aa98,
        0x1283_5b01,
        0x2431_85be,
        0x550c_7dc3,
        0x72be_5d74,
        0x80de_b1fe,
        0x9bdc_06a7,
        0xc19b_f174,
        0xe49b_69c1,
        0xefbe_4786,
        0x0fc1_9dc6,
        0x240c_a1cc,
        0x2de9_2c6f,
        0x4a74_84aa,
        0x5cb0_a9dc,
        0x76f9_88da,
        0x983e_5152,
        0xa831_c66d,
        0xb003_27c8,
        0xbf59_7fc7,
        0xc6e0_0bf3,
        0xd5a7_9147,
        0x06ca_6351,
        0x1429_2967,
        0x27b7_0a85,
        0x2e1b_2138,
        0x4d2c_6dfc,
        0x5338_0d13,
        0x650a_7354,
        0x766a_0abb,
        0x81c2_c92e,
        0x9272_2c85,
        0xa2bf_e8a1,
        0xa81a_664b,
        0xc24b_8b70,
        0xc76c_51a3,
        0xd192_e819,
        0xd699_0624,
        0xf40e_3585,
        0x106a_a070,
        0x19a4_c116,
        0x1e37_6c08,
        0x2748_774c,
        0x34b0_bcb5,
        0x391c_0cb3,
        0x4ed8_aa4a,
        0x5b9c_ca4f,
        0x682e_6ff3,
        0x748f_82ee,
        0x78a5_636f,
        0x84c8_7814,
        0x8cc7_0208,
        0x90be_fffa,
        0xa450_6ceb,
        0xbef9_a3f7,
        0xc671_78f2,
    ],
    shuf_mask: [3, 2, 1, 0, 7, 6, 5, 4, 11, 10, 9, 8, 15, 14, 13, 12],
    iv_state0: [0x9b05_688c, 0x510e_527f, 0xbb67_ae85, 0x6a09_e667],
    iv_state1: [0x5be0_cd19, 0x1f83_d9ab, 0xa54f_f53a, 0x3c6e_f372],
    hmac_outer_w2: [0x8000_0000, 0, 0, 0],
    hmac_outer_w3: [0, 0, 0, 768],
    hmac_inner_w3: [0, 0, 0, 856],
    hmac_inner_w2_m: [0xFFFF_FFFF, 0xFFFF_FFFF, 0xFFFF_FF00, 0],
    hmac_inner_w2_p: [0, 0, 0x0000_0080, 0],
};

/// Pipelined SHA-NI block compression updating `state` in place.
#[cfg(target_arch = "x86_64")]
#[unsafe(naked)]
unsafe extern "sysv64" fn sha256_compress_shani(
    state: *mut u32,
    blocks: *const u8,
    num_blocks: usize,
    consts: *const Sha256ShaniConsts,
) {
    // rdi = state, rsi = blocks, rdx = num_blocks, rcx = consts
    core::arch::naked_asm!(
        "test rdx, rdx",
        "jz 2f",
        "movdqu xmm2, [rdi]",
        "movdqu xmm3, [rdi + 16]",
        "pshufd xmm2, xmm2, 0xB1",
        "pshufd xmm3, xmm3, 0x1B",
        "movdqa xmm1, xmm3",
        "shufps xmm1, xmm2, 0x4E", // STATE0 = [f, e, b, a]
        "shufps xmm3, xmm2, 0xE4", // STATE1 = [h, g, d, c]
        "movdqa xmm2, xmm3",
        "movdqa xmm10, [rcx + 256]", // SHUF_MASK
        "movdqu xmm4, [rsi]",
        "pshufb xmm4, xmm10",
        "1:",
        "movdqa xmm8, xmm1",
        "movdqa xmm9, xmm2",
        "movdqa xmm0, xmm4",
        "paddd xmm0, [rcx]",
        "sha256rnds2 xmm2, xmm1, xmm0",
        "movdqu xmm5, [rsi + 16]",
        "pshufb xmm5, xmm10",
        "pshufd xmm0, xmm0, 0x0E",
        "sha256rnds2 xmm1, xmm2, xmm0",
        "movdqa xmm0, xmm5",
        "paddd xmm0, [rcx + 16]",
        "sha256rnds2 xmm2, xmm1, xmm0",
        "movdqu xmm6, [rsi + 32]",
        "pshufb xmm6, xmm10",
        "pshufd xmm0, xmm0, 0x0E",
        "sha256rnds2 xmm1, xmm2, xmm0",
        "sha256msg1 xmm4, xmm5",
        "movdqa xmm0, xmm6",
        "paddd xmm0, [rcx + 32]",
        "sha256rnds2 xmm2, xmm1, xmm0",
        "movdqu xmm7, [rsi + 48]",
        "pshufb xmm7, xmm10",
        "pshufd xmm0, xmm0, 0x0E",
        "sha256rnds2 xmm1, xmm2, xmm0",
        "sha256msg1 xmm5, xmm6",
        "movdqa xmm0, xmm7",
        "paddd xmm0, [rcx + 48]",
        "sha256rnds2 xmm2, xmm1, xmm0",
        "movdqa xmm3, xmm7",
        "palignr xmm3, xmm6, 4",
        "paddd xmm4, xmm3",
        "sha256msg2 xmm4, xmm7",
        "pshufd xmm0, xmm0, 0x0E",
        "sha256rnds2 xmm1, xmm2, xmm0",
        "sha256msg1 xmm6, xmm7",
        "movdqa xmm0, xmm4",
        "paddd xmm0, [rcx + 64]",
        "sha256rnds2 xmm2, xmm1, xmm0",
        "movdqa xmm3, xmm4",
        "palignr xmm3, xmm7, 4",
        "paddd xmm5, xmm3",
        "sha256msg2 xmm5, xmm4",
        "pshufd xmm0, xmm0, 0x0E",
        "sha256rnds2 xmm1, xmm2, xmm0",
        "sha256msg1 xmm7, xmm4",
        "movdqa xmm0, xmm5",
        "paddd xmm0, [rcx + 80]",
        "sha256rnds2 xmm2, xmm1, xmm0",
        "movdqa xmm3, xmm5",
        "palignr xmm3, xmm4, 4",
        "paddd xmm6, xmm3",
        "sha256msg2 xmm6, xmm5",
        "pshufd xmm0, xmm0, 0x0E",
        "sha256rnds2 xmm1, xmm2, xmm0",
        "sha256msg1 xmm4, xmm5",
        "movdqa xmm0, xmm6",
        "paddd xmm0, [rcx + 96]",
        "sha256rnds2 xmm2, xmm1, xmm0",
        "movdqa xmm3, xmm6",
        "palignr xmm3, xmm5, 4",
        "paddd xmm7, xmm3",
        "sha256msg2 xmm7, xmm6",
        "pshufd xmm0, xmm0, 0x0E",
        "sha256rnds2 xmm1, xmm2, xmm0",
        "sha256msg1 xmm5, xmm6",
        "movdqa xmm0, xmm7",
        "paddd xmm0, [rcx + 112]",
        "sha256rnds2 xmm2, xmm1, xmm0",
        "movdqa xmm3, xmm7",
        "palignr xmm3, xmm6, 4",
        "paddd xmm4, xmm3",
        "sha256msg2 xmm4, xmm7",
        "pshufd xmm0, xmm0, 0x0E",
        "sha256rnds2 xmm1, xmm2, xmm0",
        "sha256msg1 xmm6, xmm7",
        "movdqa xmm0, xmm4",
        "paddd xmm0, [rcx + 128]",
        "sha256rnds2 xmm2, xmm1, xmm0",
        "movdqa xmm3, xmm4",
        "palignr xmm3, xmm7, 4",
        "paddd xmm5, xmm3",
        "sha256msg2 xmm5, xmm4",
        "pshufd xmm0, xmm0, 0x0E",
        "sha256rnds2 xmm1, xmm2, xmm0",
        "sha256msg1 xmm7, xmm4",
        "movdqa xmm0, xmm5",
        "paddd xmm0, [rcx + 144]",
        "sha256rnds2 xmm2, xmm1, xmm0",
        "movdqa xmm3, xmm5",
        "palignr xmm3, xmm4, 4",
        "paddd xmm6, xmm3",
        "sha256msg2 xmm6, xmm5",
        "pshufd xmm0, xmm0, 0x0E",
        "sha256rnds2 xmm1, xmm2, xmm0",
        "sha256msg1 xmm4, xmm5",
        "movdqa xmm0, xmm6",
        "paddd xmm0, [rcx + 160]",
        "sha256rnds2 xmm2, xmm1, xmm0",
        "movdqa xmm3, xmm6",
        "palignr xmm3, xmm5, 4",
        "paddd xmm7, xmm3",
        "sha256msg2 xmm7, xmm6",
        "pshufd xmm0, xmm0, 0x0E",
        "sha256rnds2 xmm1, xmm2, xmm0",
        "sha256msg1 xmm5, xmm6",
        "movdqa xmm0, xmm7",
        "paddd xmm0, [rcx + 176]",
        "sha256rnds2 xmm2, xmm1, xmm0",
        "movdqa xmm3, xmm7",
        "palignr xmm3, xmm6, 4",
        "paddd xmm4, xmm3",
        "sha256msg2 xmm4, xmm7",
        "pshufd xmm0, xmm0, 0x0E",
        "sha256rnds2 xmm1, xmm2, xmm0",
        "sha256msg1 xmm6, xmm7",
        "movdqa xmm0, xmm4",
        "paddd xmm0, [rcx + 192]",
        "sha256rnds2 xmm2, xmm1, xmm0",
        "movdqa xmm3, xmm4",
        "palignr xmm3, xmm7, 4",
        "paddd xmm5, xmm3",
        "sha256msg2 xmm5, xmm4",
        "pshufd xmm0, xmm0, 0x0E",
        "sha256rnds2 xmm1, xmm2, xmm0",
        "sha256msg1 xmm7, xmm4",
        "movdqa xmm0, xmm5",
        "paddd xmm0, [rcx + 208]",
        "sha256rnds2 xmm2, xmm1, xmm0",
        "movdqa xmm3, xmm5",
        "palignr xmm3, xmm4, 4",
        "paddd xmm6, xmm3",
        "sha256msg2 xmm6, xmm5",
        "pshufd xmm0, xmm0, 0x0E",
        "sha256rnds2 xmm1, xmm2, xmm0",
        "movdqa xmm0, xmm6",
        "paddd xmm0, [rcx + 224]",
        "sha256rnds2 xmm2, xmm1, xmm0",
        "movdqa xmm3, xmm6",
        "palignr xmm3, xmm5, 4",
        "paddd xmm7, xmm3",
        "sha256msg2 xmm7, xmm6",
        "pshufd xmm0, xmm0, 0x0E",
        "sha256rnds2 xmm1, xmm2, xmm0",
        "movdqa xmm0, xmm7",
        "paddd xmm0, [rcx + 240]",
        "sha256rnds2 xmm2, xmm1, xmm0",
        "add rsi, 64",
        "dec rdx",
        "pshufd xmm0, xmm0, 0x0E",
        "sha256rnds2 xmm1, xmm2, xmm0",
        "jz 3f",
        "movdqu xmm4, [rsi]",
        "pshufb xmm4, xmm10",
        "paddd xmm1, xmm8",
        "paddd xmm2, xmm9",
        "jmp 1b",
        "3:",
        "paddd xmm1, xmm8",
        "paddd xmm2, xmm9",
        "pshufd xmm1, xmm1, 0x1B",
        "pshufd xmm2, xmm2, 0x1B",
        "movdqa xmm3, xmm1",
        "punpcklqdq xmm1, xmm2",
        "punpckhqdq xmm3, xmm2",
        "movdqu [rdi], xmm1",
        "movdqu [rdi + 16], xmm3",
        "2:",
        "ret",
    );
}

/// Unified zero-PLT SHA-NI kernel for `verify_pow_fast` (`tok + ":" + nonce`, arbitrary `tok_len`, `1 <= nonce_len <= 32`).
/// Streams full 64-byte token blocks directly zero-copy, then transitions seamlessly into 1 or 2 staged tail blocks.
#[cfg(target_arch = "x86_64")]
#[unsafe(naked)]
unsafe extern "sysv64" fn sha256_pow_shani(
    tok_ptr: *const u8,               // rdi
    tok_len: usize,                   // rsi
    nonce_ptr: *const u8,             // rdx
    nonce_len: usize,                 // rcx (1..=32)
    consts: *const Sha256ShaniConsts, // r8
) -> u64 {
    core::arch::naked_asm!(
        "push rbx",
        "push r12",
        "sub rsp, 136", // rsp % 16 == 0; [rsp..rsp+128] = 1 or 2 tail blocks
        "mov rbx, rdi", // rbx = tok_ptr
        "lea r9, [rsi + rcx + 1]", // r9 = total = tok_len + 1 + nonce_len
        "mov r10, rdx", // r10 = nonce_ptr
        "mov r11, rcx", // r11 = nonce_len
        "mov rax, rsi",
        "and rax, -64", // rax = full_bytes = tok_len & !63
        "mov r12, rax",
        "shr r12, 6",               // r12 = full_blks
        "and esi, 63",              // rsi = tok_rem (0..=63)
        "lea rdx, [rsi + r11 + 1]", // rdx = rem_total = tok_rem + 1 + nonce_len (2..=96)
        // Zero only 64 bytes when rem_total < 56 (1 tail block), 128 bytes otherwise (2 tail blocks)
        "pxor xmm0, xmm0",
        "movdqa [rsp], xmm0",
        "movdqa [rsp + 16], xmm0",
        "movdqa [rsp + 32], xmm0",
        "movdqa [rsp + 48], xmm0",
        "cmp rdx, 56",
        "jb 10f",
        "movdqa [rsp + 64], xmm0",
        "movdqa [rsp + 80], xmm0",
        "movdqa [rsp + 96], xmm0",
        "movdqa [rsp + 112], xmm0",
        "10:",
        // Stage tok_rem + ':' + nonce + 0x80 into [rsp..]
        "mov rcx, rsi",         // rcx = tok_rem
        "lea rsi, [rbx + rax]", // rsi = tok_ptr + full_bytes
        "mov rdi, rsp",
        "call 7f",
        "mov byte ptr [rdi], 0x3a", // ':'
        "inc rdi",
        "mov rsi, r10", // nonce_ptr
        "mov rcx, r11", // nonce_len
        "call 7f",
        "mov byte ptr [rdi], 0x80",
        // Compute tail_blks (1 or 2) and store big-endian bit length
        "mov eax, 1",
        "mov ecx, 2",
        "cmp rdx, 56",
        "cmovae eax, ecx",
        "mov rdx, rax",
        "shl rdx, 6",
        "shl r9, 3",
        "bswap r9",
        "mov [rsp + rdx - 8], r9",
        "mov r9, rax", // r9 = tail_blks (1 or 2)
        // Initialize SHA-NI state & select Phase 1 (full_blks or tail directly)
        "movdqa xmm1, [r8 + 272]",
        "movdqa xmm2, [r8 + 288]",
        "movdqa xmm10, [r8 + 256]",
        "test r12, r12",
        "jz 11f",
        "mov rdi, rbx", // Phase 1: full_blks from tok_ptr
        "mov rsi, r12",
        "jmp 12f",
        "11:",
        "mov rdi, rsp", // Only tail blocks (tok_len < 64)
        "mov rsi, r9",
        "xor r9d, r9d",
        "12:",
        "movdqu xmm4, [rdi]",
        "pshufb xmm4, xmm10",
        // Continuous pipelined SHA-NI loop across full_blks -> tail_blks
        "1:",
        "movdqa xmm8, xmm1",
        "movdqa xmm9, xmm2",
        "movdqa xmm0, xmm4",
        "paddd xmm0, [r8]",
        "sha256rnds2 xmm2, xmm1, xmm0",
        "movdqu xmm5, [rdi + 16]",
        "pshufb xmm5, xmm10",
        "pshufd xmm0, xmm0, 0x0E",
        "sha256rnds2 xmm1, xmm2, xmm0",
        "movdqa xmm0, xmm5",
        "paddd xmm0, [r8 + 16]",
        "sha256rnds2 xmm2, xmm1, xmm0",
        "movdqu xmm6, [rdi + 32]",
        "pshufb xmm6, xmm10",
        "pshufd xmm0, xmm0, 0x0E",
        "sha256rnds2 xmm1, xmm2, xmm0",
        "sha256msg1 xmm4, xmm5",
        "movdqa xmm0, xmm6",
        "paddd xmm0, [r8 + 32]",
        "sha256rnds2 xmm2, xmm1, xmm0",
        "movdqu xmm7, [rdi + 48]",
        "pshufb xmm7, xmm10",
        "pshufd xmm0, xmm0, 0x0E",
        "sha256rnds2 xmm1, xmm2, xmm0",
        "sha256msg1 xmm5, xmm6",
        "movdqa xmm0, xmm7",
        "paddd xmm0, [r8 + 48]",
        "sha256rnds2 xmm2, xmm1, xmm0",
        "movdqa xmm3, xmm7",
        "palignr xmm3, xmm6, 4",
        "paddd xmm4, xmm3",
        "sha256msg2 xmm4, xmm7",
        "pshufd xmm0, xmm0, 0x0E",
        "sha256rnds2 xmm1, xmm2, xmm0",
        "sha256msg1 xmm6, xmm7",
        "movdqa xmm0, xmm4",
        "paddd xmm0, [r8 + 64]",
        "sha256rnds2 xmm2, xmm1, xmm0",
        "movdqa xmm3, xmm4",
        "palignr xmm3, xmm7, 4",
        "paddd xmm5, xmm3",
        "sha256msg2 xmm5, xmm4",
        "pshufd xmm0, xmm0, 0x0E",
        "sha256rnds2 xmm1, xmm2, xmm0",
        "sha256msg1 xmm7, xmm4",
        "movdqa xmm0, xmm5",
        "paddd xmm0, [r8 + 80]",
        "sha256rnds2 xmm2, xmm1, xmm0",
        "movdqa xmm3, xmm5",
        "palignr xmm3, xmm4, 4",
        "paddd xmm6, xmm3",
        "sha256msg2 xmm6, xmm5",
        "pshufd xmm0, xmm0, 0x0E",
        "sha256rnds2 xmm1, xmm2, xmm0",
        "sha256msg1 xmm4, xmm5",
        "movdqa xmm0, xmm6",
        "paddd xmm0, [r8 + 96]",
        "sha256rnds2 xmm2, xmm1, xmm0",
        "movdqa xmm3, xmm6",
        "palignr xmm3, xmm5, 4",
        "paddd xmm7, xmm3",
        "sha256msg2 xmm7, xmm6",
        "pshufd xmm0, xmm0, 0x0E",
        "sha256rnds2 xmm1, xmm2, xmm0",
        "sha256msg1 xmm5, xmm6",
        "movdqa xmm0, xmm7",
        "paddd xmm0, [r8 + 112]",
        "sha256rnds2 xmm2, xmm1, xmm0",
        "movdqa xmm3, xmm7",
        "palignr xmm3, xmm6, 4",
        "paddd xmm4, xmm3",
        "sha256msg2 xmm4, xmm7",
        "pshufd xmm0, xmm0, 0x0E",
        "sha256rnds2 xmm1, xmm2, xmm0",
        "sha256msg1 xmm6, xmm7",
        "movdqa xmm0, xmm4",
        "paddd xmm0, [r8 + 128]",
        "sha256rnds2 xmm2, xmm1, xmm0",
        "movdqa xmm3, xmm4",
        "palignr xmm3, xmm7, 4",
        "paddd xmm5, xmm3",
        "sha256msg2 xmm5, xmm4",
        "pshufd xmm0, xmm0, 0x0E",
        "sha256rnds2 xmm1, xmm2, xmm0",
        "sha256msg1 xmm7, xmm4",
        "movdqa xmm0, xmm5",
        "paddd xmm0, [r8 + 144]",
        "sha256rnds2 xmm2, xmm1, xmm0",
        "movdqa xmm3, xmm5",
        "palignr xmm3, xmm4, 4",
        "paddd xmm6, xmm3",
        "sha256msg2 xmm6, xmm5",
        "pshufd xmm0, xmm0, 0x0E",
        "sha256rnds2 xmm1, xmm2, xmm0",
        "sha256msg1 xmm4, xmm5",
        "movdqa xmm0, xmm6",
        "paddd xmm0, [r8 + 160]",
        "sha256rnds2 xmm2, xmm1, xmm0",
        "movdqa xmm3, xmm6",
        "palignr xmm3, xmm5, 4",
        "paddd xmm7, xmm3",
        "sha256msg2 xmm7, xmm6",
        "pshufd xmm0, xmm0, 0x0E",
        "sha256rnds2 xmm1, xmm2, xmm0",
        "sha256msg1 xmm5, xmm6",
        "movdqa xmm0, xmm7",
        "paddd xmm0, [r8 + 176]",
        "sha256rnds2 xmm2, xmm1, xmm0",
        "movdqa xmm3, xmm7",
        "palignr xmm3, xmm6, 4",
        "paddd xmm4, xmm3",
        "sha256msg2 xmm4, xmm7",
        "pshufd xmm0, xmm0, 0x0E",
        "sha256rnds2 xmm1, xmm2, xmm0",
        "sha256msg1 xmm6, xmm7",
        "movdqa xmm0, xmm4",
        "paddd xmm0, [r8 + 192]",
        "sha256rnds2 xmm2, xmm1, xmm0",
        "movdqa xmm3, xmm4",
        "palignr xmm3, xmm7, 4",
        "paddd xmm5, xmm3",
        "sha256msg2 xmm5, xmm4",
        "pshufd xmm0, xmm0, 0x0E",
        "sha256rnds2 xmm1, xmm2, xmm0",
        "sha256msg1 xmm7, xmm4",
        "movdqa xmm0, xmm5",
        "paddd xmm0, [r8 + 208]",
        "sha256rnds2 xmm2, xmm1, xmm0",
        "movdqa xmm3, xmm5",
        "palignr xmm3, xmm4, 4",
        "paddd xmm6, xmm3",
        "sha256msg2 xmm6, xmm5",
        "pshufd xmm0, xmm0, 0x0E",
        "sha256rnds2 xmm1, xmm2, xmm0",
        "movdqa xmm0, xmm6",
        "paddd xmm0, [r8 + 224]",
        "sha256rnds2 xmm2, xmm1, xmm0",
        "movdqa xmm3, xmm6",
        "palignr xmm3, xmm5, 4",
        "paddd xmm7, xmm3",
        "sha256msg2 xmm7, xmm6",
        "pshufd xmm0, xmm0, 0x0E",
        "sha256rnds2 xmm1, xmm2, xmm0",
        "movdqa xmm0, xmm7",
        "paddd xmm0, [r8 + 240]",
        "sha256rnds2 xmm2, xmm1, xmm0",
        "add rdi, 64",
        "dec rsi",
        "pshufd xmm0, xmm0, 0x0E",
        "sha256rnds2 xmm1, xmm2, xmm0",
        "jz 2f",
        "movdqu xmm4, [rdi]",
        "pshufb xmm4, xmm10",
        "paddd xmm1, xmm8",
        "paddd xmm2, xmm9",
        "jmp 1b",
        "2:",
        "test r9, r9",
        "jz 3f",
        "mov rdi, rsp",
        "mov rsi, r9",
        "xor r9d, r9d",
        "movdqu xmm4, [rdi]",
        "pshufb xmm4, xmm10",
        "paddd xmm1, xmm8",
        "paddd xmm2, xmm9",
        "jmp 1b",
        "3:",
        "paddd xmm1, xmm8",
        "pextrq rax, xmm1, 1",
        "add rsp, 136",
        "pop r12",
        "pop rbx",
        "ret",
        // Inline copy: rcx bytes from rsi -> rdi (non-overlapping, zero STLF stalls)
        "7:",
        "cmp rcx, 16",
        "jb 71f",
        "70:",
        "movdqu xmm0, [rsi]",
        "movdqu [rdi], xmm0",
        "add rsi, 16",
        "add rdi, 16",
        "sub rcx, 16",
        "cmp rcx, 16",
        "jae 70b",
        "71:",
        "test cl, 8",
        "jz 72f",
        "mov rax, [rsi]",
        "mov [rdi], rax",
        "add rsi, 8",
        "add rdi, 8",
        "72:",
        "test cl, 4",
        "jz 73f",
        "mov eax, [rsi]",
        "mov [rdi], eax",
        "add rsi, 4",
        "add rdi, 4",
        "73:",
        "test cl, 2",
        "jz 74f",
        "movzx eax, word ptr [rsi]",
        "mov [rdi], ax",
        "add rsi, 2",
        "add rdi, 2",
        "74:",
        "test cl, 1",
        "jz 75f",
        "mov al, [rsi]",
        "mov [rdi], al",
        "inc rdi",
        "75:",
        "ret",
    );
}

/// Single-call zero-PLT SHA-NI `client_binding` kernel for arbitrary UA length (1..N blocks).
/// Uses branchless 10B header + 4x overlapping 16B `blk0` staging and exact 1-vs-2 block tail zeroing.
#[cfg(target_arch = "x86_64")]
#[unsafe(naked)]
unsafe extern "sysv64" fn sha256_binding_shani(
    hdr_ptr: *const u8, // rdi: 10-byte buffer (zero-padded after hdr_len)
    hdr_len: usize,     // rsi: 6 or 10
    ua_ptr: *const u8,  // rdx
    ua_len: usize,      // rcx
    consts: *const Sha256ShaniConsts, // r8
) -> u64 {
    core::arch::naked_asm!(
        "push rbx",
        "sub rsp, 192", // rsp % 16 == 0; [rsp..+64] = blk0, [rsp+64..+192] = tail
        "lea r9, [rsi + rcx]", // r9 = total = hdr_len + ua_len
        "mov r10, rdx", // r10 = ua_ptr
        "mov r11, rcx", // r11 = ua_len
        "movdqa xmm1, [r8 + 272]",
        "movdqa xmm2, [r8 + 288]",
        "movdqa xmm10, [r8 + 256]",
        // Fast short path: total <= 119 -> stage directly into [rsp+64..rsp+192]
        "cmp r9, 120",
        "jae 10f",
        "pxor xmm0, xmm0",
        "movdqa [rsp + 64], xmm0",
        "movdqa [rsp + 80], xmm0",
        "movdqa [rsp + 96], xmm0",
        "movdqa [rsp + 112], xmm0",
        "cmp r9, 56",
        "jb 5f",
        "movdqa [rsp + 128], xmm0",
        "movdqa [rsp + 144], xmm0",
        "movdqa [rsp + 160], xmm0",
        "movdqa [rsp + 176], xmm0",
        "5:",
        // Copy 10-byte zero-padded hdr branchlessly, advance rdi by hdr_len
        "mov rax, [rdi]",
        "mov [rsp + 64], rax",
        "movzx eax, word ptr [rdi + 8]",
        "mov [rsp + 72], ax",
        "lea rdi, [rsp + 64 + rsi]",
        "mov rsi, r10",
        "mov rcx, r11",
        "call 7f",
        "mov byte ptr [rdi], 0x80",
        "mov eax, 1",
        "mov ecx, 2",
        "cmp r9, 56",
        "cmovae eax, ecx",
        "mov rsi, rax",
        "shl rax, 6",
        "shl r9, 3",
        "bswap r9",
        "mov [rsp + 64 + rax - 8], r9",
        "lea rax, [rsp + 64]",
        "call 9f",
        "jmp 20f",
        // Bulk path: total >= 120 (ua_len >= 110 >= 64)
        "10:",
        "mov rbx, 64",
        "sub rbx, rsi", // rbx = need0 = 64 - hdr_len (58 or 54)
        // Zero-STLF blk0 assembly via palignr -> 4 aligned 16B stores
        "movdqu xmm4, [r10]",
        "movdqu xmm5, [r10 + 16]",
        "movdqu xmm6, [r10 + 32]",
        "movdqu xmm7, [r10 + 48]",
        "movq xmm0, [rdi]",
        "cmp rsi, 6",
        "jne 15f",
        "palignr xmm7, xmm6, 10",
        "palignr xmm6, xmm5, 10",
        "palignr xmm5, xmm4, 10",
        "pslldq xmm4, 6",
        "por xmm4, xmm0",
        "jmp 16f",
        "15:",
        "movzx eax, word ptr [rdi + 8]",
        "pinsrw xmm0, eax, 4",
        "palignr xmm7, xmm6, 6",
        "palignr xmm6, xmm5, 6",
        "palignr xmm5, xmm4, 6",
        "pslldq xmm4, 10",
        "por xmm4, xmm0",
        "16:",
        "movdqa [rsp], xmm4",
        "movdqa [rsp + 16], xmm5",
        "movdqa [rsp + 32], xmm6",
        "movdqa [rsp + 48], xmm7",
        "add r10, rbx", // r10 = ua_rest_ptr
        "sub r11, rbx", // r11 = ua_rest_len
        // Pre-stage tail block(s) into [rsp+64..]: zero-STLF rem==0 path & exact 1-vs-2 block zeroing
        "mov rax, r11",
        "and rax, -64",
        "lea rsi, [r10 + rax]", // tail src
        "mov rcx, r11",
        "and rcx, 63", // rem = 0..=63
        "mov rbx, rcx",
        "pxor xmm0, xmm0",
        "test rcx, rcx",
        "jz 12f",
        "movdqa [rsp + 64], xmm0",
        "movdqa [rsp + 80], xmm0",
        "movdqa [rsp + 96], xmm0",
        "movdqa [rsp + 112], xmm0",
        "cmp rcx, 56",
        "jb 13f",
        "movdqa [rsp + 128], xmm0",
        "movdqa [rsp + 144], xmm0",
        "movdqa [rsp + 160], xmm0",
        "movdqa [rsp + 176], xmm0",
        "13:",
        "lea rdi, [rsp + 64]",
        "call 7f",
        "mov byte ptr [rdi], 0x80",
        "mov eax, 1",
        "mov ecx, 2",
        "cmp rbx, 56",
        "cmovae eax, ecx",
        "mov rbx, rax", // rbx = tail_blocks (1 or 2)
        "shl rax, 6",
        "shl r9, 3",
        "bswap r9",
        "mov [rsp + 64 + rax - 8], r9",
        "jmp 14f",
        // rem == 0 fast tail: 4 aligned 16B stores (zero STLF stall!)
        "12:",
        "mov eax, 0x80",
        "movd xmm3, eax",
        "movdqa [rsp + 64], xmm3",
        "movdqa [rsp + 80], xmm0",
        "movdqa [rsp + 96], xmm0",
        "shl r9, 3",
        "bswap r9",
        "movq xmm3, r9",
        "pslldq xmm3, 8",
        "movdqa [rsp + 112], xmm3",
        "mov ebx, 1",
        // Compress blk0 (1 block), then mid (full 64B blocks from ua_rest), then tail
        "14:",
        "mov rax, rsp",
        "mov esi, 1",
        "call 9f",
        "mov rsi, r11",
        "shr rsi, 6",
        "test rsi, rsi",
        "jz 11f",
        "mov rax, r10",
        "call 9f",
        "11:",
        "lea rax, [rsp + 64]",
        "mov rsi, rbx",
        "call 9f",
        "20:",
        "pextrq rax, xmm1, 1",
        "add rsp, 192",
        "pop rbx",
        "ret",
        // Inline copy: rcx bytes from rsi -> rdi (non-overlapping, zero STLF stalls)
        "7:",
        "cmp rcx, 16",
        "jb 71f",
        "70:",
        "movdqu xmm0, [rsi]",
        "movdqu [rdi], xmm0",
        "add rsi, 16",
        "add rdi, 16",
        "sub rcx, 16",
        "cmp rcx, 16",
        "jae 70b",
        "71:",
        "test cl, 8",
        "jz 72f",
        "mov rax, [rsi]",
        "mov [rdi], rax",
        "add rsi, 8",
        "add rdi, 8",
        "72:",
        "test cl, 4",
        "jz 73f",
        "mov eax, [rsi]",
        "mov [rdi], eax",
        "add rsi, 4",
        "add rdi, 4",
        "73:",
        "test cl, 2",
        "jz 74f",
        "movzx eax, word ptr [rsi]",
        "mov [rdi], ax",
        "add rsi, 2",
        "add rdi, 2",
        "74:",
        "test cl, 1",
        "jz 75f",
        "mov al, [rsi]",
        "mov [rdi], al",
        "inc rdi",
        "75:",
        "ret",
        // Local pipelined SHA-NI loop: rax = ptr, rsi = count (>0), r8 = consts
        "9:",
        "movdqu xmm4, [rax]",
        "pshufb xmm4, xmm10",
        "91:",
        "movdqa xmm8, xmm1",
        "movdqa xmm9, xmm2",
        "movdqa xmm0, xmm4",
        "paddd xmm0, [r8]",
        "sha256rnds2 xmm2, xmm1, xmm0",
        "movdqu xmm5, [rax + 16]",
        "pshufb xmm5, xmm10",
        "pshufd xmm0, xmm0, 0x0E",
        "sha256rnds2 xmm1, xmm2, xmm0",
        "movdqa xmm0, xmm5",
        "paddd xmm0, [r8 + 16]",
        "sha256rnds2 xmm2, xmm1, xmm0",
        "movdqu xmm6, [rax + 32]",
        "pshufb xmm6, xmm10",
        "pshufd xmm0, xmm0, 0x0E",
        "sha256rnds2 xmm1, xmm2, xmm0",
        "sha256msg1 xmm4, xmm5",
        "movdqa xmm0, xmm6",
        "paddd xmm0, [r8 + 32]",
        "sha256rnds2 xmm2, xmm1, xmm0",
        "movdqu xmm7, [rax + 48]",
        "pshufb xmm7, xmm10",
        "pshufd xmm0, xmm0, 0x0E",
        "sha256rnds2 xmm1, xmm2, xmm0",
        "sha256msg1 xmm5, xmm6",
        "movdqa xmm0, xmm7",
        "paddd xmm0, [r8 + 48]",
        "sha256rnds2 xmm2, xmm1, xmm0",
        "movdqa xmm3, xmm7",
        "palignr xmm3, xmm6, 4",
        "paddd xmm4, xmm3",
        "sha256msg2 xmm4, xmm7",
        "pshufd xmm0, xmm0, 0x0E",
        "sha256rnds2 xmm1, xmm2, xmm0",
        "sha256msg1 xmm6, xmm7",
        "movdqa xmm0, xmm4",
        "paddd xmm0, [r8 + 64]",
        "sha256rnds2 xmm2, xmm1, xmm0",
        "movdqa xmm3, xmm4",
        "palignr xmm3, xmm7, 4",
        "paddd xmm5, xmm3",
        "sha256msg2 xmm5, xmm4",
        "pshufd xmm0, xmm0, 0x0E",
        "sha256rnds2 xmm1, xmm2, xmm0",
        "sha256msg1 xmm7, xmm4",
        "movdqa xmm0, xmm5",
        "paddd xmm0, [r8 + 80]",
        "sha256rnds2 xmm2, xmm1, xmm0",
        "movdqa xmm3, xmm5",
        "palignr xmm3, xmm4, 4",
        "paddd xmm6, xmm3",
        "sha256msg2 xmm6, xmm5",
        "pshufd xmm0, xmm0, 0x0E",
        "sha256rnds2 xmm1, xmm2, xmm0",
        "sha256msg1 xmm4, xmm5",
        "movdqa xmm0, xmm6",
        "paddd xmm0, [r8 + 96]",
        "sha256rnds2 xmm2, xmm1, xmm0",
        "movdqa xmm3, xmm6",
        "palignr xmm3, xmm5, 4",
        "paddd xmm7, xmm3",
        "sha256msg2 xmm7, xmm6",
        "pshufd xmm0, xmm0, 0x0E",
        "sha256rnds2 xmm1, xmm2, xmm0",
        "sha256msg1 xmm5, xmm6",
        "movdqa xmm0, xmm7",
        "paddd xmm0, [r8 + 112]",
        "sha256rnds2 xmm2, xmm1, xmm0",
        "movdqa xmm3, xmm7",
        "palignr xmm3, xmm6, 4",
        "paddd xmm4, xmm3",
        "sha256msg2 xmm4, xmm7",
        "pshufd xmm0, xmm0, 0x0E",
        "sha256rnds2 xmm1, xmm2, xmm0",
        "sha256msg1 xmm6, xmm7",
        "movdqa xmm0, xmm4",
        "paddd xmm0, [r8 + 128]",
        "sha256rnds2 xmm2, xmm1, xmm0",
        "movdqa xmm3, xmm4",
        "palignr xmm3, xmm7, 4",
        "paddd xmm5, xmm3",
        "sha256msg2 xmm5, xmm4",
        "pshufd xmm0, xmm0, 0x0E",
        "sha256rnds2 xmm1, xmm2, xmm0",
        "sha256msg1 xmm7, xmm4",
        "movdqa xmm0, xmm5",
        "paddd xmm0, [r8 + 144]",
        "sha256rnds2 xmm2, xmm1, xmm0",
        "movdqa xmm3, xmm5",
        "palignr xmm3, xmm4, 4",
        "paddd xmm6, xmm3",
        "sha256msg2 xmm6, xmm5",
        "pshufd xmm0, xmm0, 0x0E",
        "sha256rnds2 xmm1, xmm2, xmm0",
        "sha256msg1 xmm4, xmm5",
        "movdqa xmm0, xmm6",
        "paddd xmm0, [r8 + 160]",
        "sha256rnds2 xmm2, xmm1, xmm0",
        "movdqa xmm3, xmm6",
        "palignr xmm3, xmm5, 4",
        "paddd xmm7, xmm3",
        "sha256msg2 xmm7, xmm6",
        "pshufd xmm0, xmm0, 0x0E",
        "sha256rnds2 xmm1, xmm2, xmm0",
        "sha256msg1 xmm5, xmm6",
        "movdqa xmm0, xmm7",
        "paddd xmm0, [r8 + 176]",
        "sha256rnds2 xmm2, xmm1, xmm0",
        "movdqa xmm3, xmm7",
        "palignr xmm3, xmm6, 4",
        "paddd xmm4, xmm3",
        "sha256msg2 xmm4, xmm7",
        "pshufd xmm0, xmm0, 0x0E",
        "sha256rnds2 xmm1, xmm2, xmm0",
        "sha256msg1 xmm6, xmm7",
        "movdqa xmm0, xmm4",
        "paddd xmm0, [r8 + 192]",
        "sha256rnds2 xmm2, xmm1, xmm0",
        "movdqa xmm3, xmm4",
        "palignr xmm3, xmm7, 4",
        "paddd xmm5, xmm3",
        "sha256msg2 xmm5, xmm4",
        "pshufd xmm0, xmm0, 0x0E",
        "sha256rnds2 xmm1, xmm2, xmm0",
        "sha256msg1 xmm7, xmm4",
        "movdqa xmm0, xmm5",
        "paddd xmm0, [r8 + 208]",
        "sha256rnds2 xmm2, xmm1, xmm0",
        "movdqa xmm3, xmm5",
        "palignr xmm3, xmm4, 4",
        "paddd xmm6, xmm3",
        "sha256msg2 xmm6, xmm5",
        "pshufd xmm0, xmm0, 0x0E",
        "sha256rnds2 xmm1, xmm2, xmm0",
        "movdqa xmm0, xmm6",
        "paddd xmm0, [r8 + 224]",
        "sha256rnds2 xmm2, xmm1, xmm0",
        "movdqa xmm3, xmm6",
        "palignr xmm3, xmm5, 4",
        "paddd xmm7, xmm3",
        "sha256msg2 xmm7, xmm6",
        "pshufd xmm0, xmm0, 0x0E",
        "sha256rnds2 xmm1, xmm2, xmm0",
        "movdqa xmm0, xmm7",
        "paddd xmm0, [r8 + 240]",
        "sha256rnds2 xmm2, xmm1, xmm0",
        "add rax, 64",
        "dec rsi",
        "pshufd xmm0, xmm0, 0x0E",
        "sha256rnds2 xmm1, xmm2, xmm0",
        "jz 92f",
        "movdqu xmm4, [rax]",
        "pshufb xmm4, xmm10",
        "paddd xmm1, xmm8",
        "paddd xmm2, xmm9",
        "jmp 91b",
        "92:",
        "paddd xmm1, xmm8",
        "paddd xmm2, xmm9",
        "ret",
    );
}

/// Fused single-call HMAC-SHA256 for 43-byte ChallengeToken body returning 16-byte tag.
/// Keeps inner digest in XMM registers directly into outer block (zero intermediate store/swap).
#[cfg(target_arch = "x86_64")]
#[unsafe(naked)]
unsafe extern "sysv64" fn hmac43_tag16_shani(
    ipad_opad_shani: *const u32, // 64 bytes: ipad_st0(16), ipad_st1(16), opad_st0(16), opad_st1(16)
    msg43_blk: *const u8,        // 64-byte padded inner block
    consts: *const Sha256ShaniConsts,
    out_tag16: *mut u8,
) {
    // rdi = ipad_opad_shani, rsi = msg43_blk, rdx = consts, rcx = out_tag16
    core::arch::naked_asm!(
        "movdqa xmm10, [rdx + 256]",
        "movdqu xmm4, [rsi]",
        "movdqu xmm5, [rsi + 16]",
        "movdqu xmm6, [rsi + 32]",
        "movdqu xmm7, [rsi + 48]",
        "pshufb xmm4, xmm10",
        "pshufb xmm5, xmm10",
        "pshufb xmm6, xmm10",
        "pshufb xmm7, xmm10",
        "movdqu xmm1, [rdi]",
        "movdqu xmm2, [rdi + 16]",
        "call 9f",
        // Inner STATE0=[f,e,b,a], STATE1=[h,g,d,c] -> outer W[0..7]=[a,b,c,d],[e,f,g,h]
        "pshufd xmm4, xmm1, 0x1B",
        "pshufd xmm3, xmm2, 0x1B",
        "movdqa xmm5, xmm4",
        "punpcklqdq xmm4, xmm3",
        "punpckhqdq xmm5, xmm3",
        "movdqa xmm6, [rdx + 304]",
        "movdqa xmm7, [rdx + 320]",
        "movdqu xmm1, [rdi + 32]",
        "movdqu xmm2, [rdi + 48]",
        "call 9f",
        "pshufd xmm1, xmm1, 0x1B",
        "pshufd xmm2, xmm2, 0x1B",
        "punpcklqdq xmm1, xmm2",
        "pshufb xmm1, xmm10",
        "movdqu [rcx], xmm1",
        "ret",
        "9:",
        "movdqa xmm8, xmm1",
        "movdqa xmm9, xmm2",
        "movdqa xmm0, xmm4",
        "paddd xmm0, [rdx]",
        "sha256rnds2 xmm2, xmm1, xmm0",
        "pshufd xmm0, xmm0, 0x0E",
        "sha256rnds2 xmm1, xmm2, xmm0",
        "movdqa xmm0, xmm5",
        "paddd xmm0, [rdx + 16]",
        "sha256rnds2 xmm2, xmm1, xmm0",
        "pshufd xmm0, xmm0, 0x0E",
        "sha256rnds2 xmm1, xmm2, xmm0",
        "sha256msg1 xmm4, xmm5",
        "movdqa xmm0, xmm6",
        "paddd xmm0, [rdx + 32]",
        "sha256rnds2 xmm2, xmm1, xmm0",
        "pshufd xmm0, xmm0, 0x0E",
        "sha256rnds2 xmm1, xmm2, xmm0",
        "sha256msg1 xmm5, xmm6",
        "movdqa xmm0, xmm7",
        "paddd xmm0, [rdx + 48]",
        "sha256rnds2 xmm2, xmm1, xmm0",
        "movdqa xmm3, xmm7",
        "palignr xmm3, xmm6, 4",
        "paddd xmm4, xmm3",
        "sha256msg2 xmm4, xmm7",
        "pshufd xmm0, xmm0, 0x0E",
        "sha256rnds2 xmm1, xmm2, xmm0",
        "sha256msg1 xmm6, xmm7",
        "movdqa xmm0, xmm4",
        "paddd xmm0, [rdx + 64]",
        "sha256rnds2 xmm2, xmm1, xmm0",
        "movdqa xmm3, xmm4",
        "palignr xmm3, xmm7, 4",
        "paddd xmm5, xmm3",
        "sha256msg2 xmm5, xmm4",
        "pshufd xmm0, xmm0, 0x0E",
        "sha256rnds2 xmm1, xmm2, xmm0",
        "sha256msg1 xmm7, xmm4",
        "movdqa xmm0, xmm5",
        "paddd xmm0, [rdx + 80]",
        "sha256rnds2 xmm2, xmm1, xmm0",
        "movdqa xmm3, xmm5",
        "palignr xmm3, xmm4, 4",
        "paddd xmm6, xmm3",
        "sha256msg2 xmm6, xmm5",
        "pshufd xmm0, xmm0, 0x0E",
        "sha256rnds2 xmm1, xmm2, xmm0",
        "sha256msg1 xmm4, xmm5",
        "movdqa xmm0, xmm6",
        "paddd xmm0, [rdx + 96]",
        "sha256rnds2 xmm2, xmm1, xmm0",
        "movdqa xmm3, xmm6",
        "palignr xmm3, xmm5, 4",
        "paddd xmm7, xmm3",
        "sha256msg2 xmm7, xmm6",
        "pshufd xmm0, xmm0, 0x0E",
        "sha256rnds2 xmm1, xmm2, xmm0",
        "sha256msg1 xmm5, xmm6",
        "movdqa xmm0, xmm7",
        "paddd xmm0, [rdx + 112]",
        "sha256rnds2 xmm2, xmm1, xmm0",
        "movdqa xmm3, xmm7",
        "palignr xmm3, xmm6, 4",
        "paddd xmm4, xmm3",
        "sha256msg2 xmm4, xmm7",
        "pshufd xmm0, xmm0, 0x0E",
        "sha256rnds2 xmm1, xmm2, xmm0",
        "sha256msg1 xmm6, xmm7",
        "movdqa xmm0, xmm4",
        "paddd xmm0, [rdx + 128]",
        "sha256rnds2 xmm2, xmm1, xmm0",
        "movdqa xmm3, xmm4",
        "palignr xmm3, xmm7, 4",
        "paddd xmm5, xmm3",
        "sha256msg2 xmm5, xmm4",
        "pshufd xmm0, xmm0, 0x0E",
        "sha256rnds2 xmm1, xmm2, xmm0",
        "sha256msg1 xmm7, xmm4",
        "movdqa xmm0, xmm5",
        "paddd xmm0, [rdx + 144]",
        "sha256rnds2 xmm2, xmm1, xmm0",
        "movdqa xmm3, xmm5",
        "palignr xmm3, xmm4, 4",
        "paddd xmm6, xmm3",
        "sha256msg2 xmm6, xmm5",
        "pshufd xmm0, xmm0, 0x0E",
        "sha256rnds2 xmm1, xmm2, xmm0",
        "sha256msg1 xmm4, xmm5",
        "movdqa xmm0, xmm6",
        "paddd xmm0, [rdx + 160]",
        "sha256rnds2 xmm2, xmm1, xmm0",
        "movdqa xmm3, xmm6",
        "palignr xmm3, xmm5, 4",
        "paddd xmm7, xmm3",
        "sha256msg2 xmm7, xmm6",
        "pshufd xmm0, xmm0, 0x0E",
        "sha256rnds2 xmm1, xmm2, xmm0",
        "sha256msg1 xmm5, xmm6",
        "movdqa xmm0, xmm7",
        "paddd xmm0, [rdx + 176]",
        "sha256rnds2 xmm2, xmm1, xmm0",
        "movdqa xmm3, xmm7",
        "palignr xmm3, xmm6, 4",
        "paddd xmm4, xmm3",
        "sha256msg2 xmm4, xmm7",
        "pshufd xmm0, xmm0, 0x0E",
        "sha256rnds2 xmm1, xmm2, xmm0",
        "sha256msg1 xmm6, xmm7",
        "movdqa xmm0, xmm4",
        "paddd xmm0, [rdx + 192]",
        "sha256rnds2 xmm2, xmm1, xmm0",
        "movdqa xmm3, xmm4",
        "palignr xmm3, xmm7, 4",
        "paddd xmm5, xmm3",
        "sha256msg2 xmm5, xmm4",
        "pshufd xmm0, xmm0, 0x0E",
        "sha256rnds2 xmm1, xmm2, xmm0",
        "sha256msg1 xmm7, xmm4",
        "movdqa xmm0, xmm5",
        "paddd xmm0, [rdx + 208]",
        "sha256rnds2 xmm2, xmm1, xmm0",
        "movdqa xmm3, xmm5",
        "palignr xmm3, xmm4, 4",
        "paddd xmm6, xmm3",
        "sha256msg2 xmm6, xmm5",
        "pshufd xmm0, xmm0, 0x0E",
        "sha256rnds2 xmm1, xmm2, xmm0",
        "movdqa xmm0, xmm6",
        "paddd xmm0, [rdx + 224]",
        "sha256rnds2 xmm2, xmm1, xmm0",
        "movdqa xmm3, xmm6",
        "palignr xmm3, xmm5, 4",
        "paddd xmm7, xmm3",
        "sha256msg2 xmm7, xmm6",
        "pshufd xmm0, xmm0, 0x0E",
        "sha256rnds2 xmm1, xmm2, xmm0",
        "movdqa xmm0, xmm7",
        "paddd xmm0, [rdx + 240]",
        "sha256rnds2 xmm2, xmm1, xmm0",
        "pshufd xmm0, xmm0, 0x0E",
        "sha256rnds2 xmm1, xmm2, xmm0",
        "paddd xmm1, xmm8",
        "paddd xmm2, xmm9",
        "ret",
    );
}

/// 2-way interleaved zero-PLT SHA-NI saturating 2-cycle `sha256rnds2` throughput:
/// computes `HMAC-SHA256(ipad/opad, msg43)[..16]` and `client_binding(hdr, ua)` simultaneously.
#[cfg(target_arch = "x86_64")]
#[unsafe(naked)]
unsafe extern "sysv64" fn hmac43_and_binding_2x_shani(
    ipad_opad_shani: *const u32, // rdi: 64B [ipad_st0, ipad_st1, opad_st0, opad_st1]
    msg43_blk: *const u8,        // rsi: 64B padded inner block
    hdr_ptr: *const u8,          // rdx: 10B zero-padded IP header
    hdr_len: usize,              // rcx: 6 or 10
    ua_ptr: *const u8,           // r8
    args: *const u64,            // r9: [ua_len, consts_ptr, out_tag16_ptr]
) -> u64 {
    core::arch::naked_asm!(
        "push rbx",
        "push r12",
        "push r13",
        "push r14",
        "push r15",
        // Entry rsp % 16 == 8 -> 5 pushes = 40B -> rsp % 16 == 0!
        // [rsp +  0 ..  64]: saved XMM states (4 x 16B, 16-byte aligned)
        // [rsp + 64 .. 320]: bbuf (up to 4 x 64B = 256B, 16-byte aligned)
        "sub rsp, 320",
        "mov r12, rdi",        // ipad_opad_shani
        "mov r13, rsi",        // msg43_blk
        "mov r10, [r9]",       // ua_len
        "mov r14, [r9 + 8]",   // consts_ptr
        "mov r15, [r9 + 16]",  // out_tag16_ptr
        "lea r9, [rcx + r10]", // r9 = total_b = hdr_len + ua_len
        "lea rax, [r9 + 72]",
        "shr rax, 6",
        "mov rbx, rax", // rbx = b_n (1..=4)
        // Fast zero-STLF path when ua_len >= 64: build Stream B blk0 directly in xmm9..xmm12 via palignr!
        "cmp r10, 64",
        "jb 15f",
        // Stage only (b_n - 1) remaining blocks into [rsp+64..]
        "lea rsi, [rbx - 1]",
        "shl rsi, 6",
        "pxor xmm0, xmm0",
        "lea rdi, [rsp + 64]",
        "xor eax, eax",
        "10:",
        "movdqa [rdi + rax], xmm0",
        "movdqa [rdi + rax + 16], xmm0",
        "movdqa [rdi + rax + 32], xmm0",
        "movdqa [rdi + rax + 48], xmm0",
        "add eax, 64",
        "cmp rax, rsi",
        "jb 10b",
        // Copy ua[need0..ua_len] to [rsp+64..]
        "mov rax, 64",
        "sub rax, rcx", // rax = need0 (58 or 54)
        "push rcx",     // save hdr_len (rsp%16 == 8)
        "push rdx",     // save hdr_ptr (rsp%16 == 0)
        "lea rsi, [r8 + rax]",
        "mov rcx, r10",
        "sub rcx, rax",        // rcx = ua_len - need0
        "lea rdi, [rsp + 80]", // +64 + 16 for 2 pushes
        "call 7f",
        "mov byte ptr [rdi], 0x80",
        "pop rdx",
        "pop rcx",
        "lea rax, [rbx - 1]",
        "shl rax, 6",
        "shl r9, 3",
        "bswap r9",
        "mov [rsp + 64 + rax - 8], r9",
        // Build Stream B blk0 directly in xmm9..xmm12 from hdr + ua[0..64] (zero stack writes/STLF!)
        "movdqu xmm9, [r8]",
        "movdqu xmm10, [r8 + 16]",
        "movdqu xmm11, [r8 + 32]",
        "movdqu xmm12, [r8 + 48]",
        "movq xmm0, [rdx]",
        "cmp rcx, 6",
        "jne 16f",
        "palignr xmm12, xmm11, 10",
        "palignr xmm11, xmm10, 10",
        "palignr xmm10, xmm9, 10",
        "pslldq xmm9, 6",
        "por xmm9, xmm0",
        "jmp 17f",
        "16:",
        "movzx eax, word ptr [rdx + 8]",
        "pinsrw xmm0, eax, 4",
        "palignr xmm12, xmm11, 6",
        "palignr xmm11, xmm10, 6",
        "palignr xmm10, xmm9, 6",
        "pslldq xmm9, 10",
        "por xmm9, xmm0",
        "17:",
        "mov r8, r14",
        "movdqa xmm0, [r8 + 256]",
        "pshufb xmm9, xmm0",
        "pshufb xmm10, xmm0",
        "pshufb xmm11, xmm0",
        "pshufb xmm12, xmm0",
        "mov rdx, rsp", // so `add rdx, 64` lands directly on [rsp+64] (Block 1!)
        "jmp 18f",
        // Short UA path (ua_len < 64): stage 1 or 2 blocks in [rsp+64..]
        "15:",
        "pxor xmm0, xmm0",
        "lea rdi, [rsp + 64]",
        "mov rsi, rbx",
        "shl rsi, 6",
        "xor eax, eax",
        "19:",
        "movdqa [rdi + rax], xmm0",
        "movdqa [rdi + rax + 16], xmm0",
        "movdqa [rdi + rax + 32], xmm0",
        "movdqa [rdi + rax + 48], xmm0",
        "add eax, 64",
        "cmp rax, rsi",
        "jb 19b",
        "mov rax, [rdx]",
        "mov [rsp + 64], rax",
        "movzx eax, word ptr [rdx + 8]",
        "mov [rsp + 72], ax",
        "lea rdi, [rsp + 64 + rcx]",
        "mov rsi, r8",
        "mov rcx, r10",
        "call 7f",
        "mov byte ptr [rdi], 0x80",
        "mov rax, rbx",
        "shl rax, 6",
        "shl r9, 3",
        "bswap r9",
        "mov [rsp + 64 + rax - 8], r9",
        "mov r8, r14",
        "lea rdx, [rsp + 64]",
        "movdqa xmm0, [r8 + 256]",
        "movdqu xmm9, [rdx]",
        "movdqu xmm10, [rdx + 16]",
        "movdqu xmm11, [rdx + 32]",
        "movdqu xmm12, [rdx + 48]",
        "pshufb xmm9, xmm0",
        "pshufb xmm10, xmm0",
        "pshufb xmm11, xmm0",
        "pshufb xmm12, xmm0",
        // Common entry: xmm9..xmm12 = Stream B blk0 (byte-swapped), r8 = consts, rdx = prev blk ptr
        "18:",
        "mov rcx, rbx",
        "mov r9, r15",
        // Stream A init: ipad; Stream B init: IV
        "movdqu xmm1, [r12]",
        "movdqu xmm2, [r12 + 16]",
        "movdqa xmm3, [r8 + 272]",
        "movdqa xmm4, [r8 + 288]",
        // Stream A block 0 directly from raw_blk[0..43] + register padding (zero raw_blk mutation!)
        "movdqu xmm5, [r13]",
        "movdqu xmm6, [r13 + 16]",
        "movdqu xmm7, [r13 + 32]",
        "pshufb xmm5, xmm0",
        "pshufb xmm6, xmm0",
        "pshufb xmm7, xmm0",
        "pand xmm7, [r8 + 352]",
        "por xmm7, [r8 + 368]",
        "movdqa xmm8, [r8 + 336]",
        // Pass 1: 2-way interleaved (HMAC_inner || client_binding blk 0)
        "call 9f",
        // Stream A outer block W[0..15] directly from inner state
        "pshufd xmm5, xmm1, 0x1B",
        "pshufd xmm13, xmm2, 0x1B",
        "movdqa xmm6, xmm5",
        "punpcklqdq xmm5, xmm13",
        "punpckhqdq xmm6, xmm13",
        "movdqa xmm7, [r8 + 304]",
        "movdqa xmm8, [r8 + 320]",
        "movdqu xmm1, [r12 + 32]",
        "movdqu xmm2, [r12 + 48]",
        "dec rcx",
        "jz 1f",
        // b_n >= 2: 2-way interleaved Pass 2 (HMAC_outer || client_binding blk 1)
        "add rdx, 64",
        "movdqu xmm9, [rdx]",
        "movdqu xmm10, [rdx + 16]",
        "movdqu xmm11, [rdx + 32]",
        "movdqu xmm12, [rdx + 48]",
        "pshufb xmm9, [r8 + 256]",
        "pshufb xmm10, [r8 + 256]",
        "pshufb xmm11, [r8 + 256]",
        "pshufb xmm12, [r8 + 256]",
        "call 9f",
        // Finish remaining Stream B blocks (if b_n > 2) in 1-way SHA-NI
        "dec rcx",
        "jz 2f",
        "movdqa [rsp], xmm1",
        "movdqa [rsp + 16], xmm2",
        "movdqa xmm1, xmm3",
        "movdqa xmm2, xmm4",
        "3:",
        "add rdx, 64",
        "movdqu xmm5, [rdx]",
        "movdqu xmm6, [rdx + 16]",
        "movdqu xmm7, [rdx + 32]",
        "movdqu xmm8, [rdx + 48]",
        "pshufb xmm5, [r8 + 256]",
        "pshufb xmm6, [r8 + 256]",
        "pshufb xmm7, [r8 + 256]",
        "pshufb xmm8, [r8 + 256]",
        "movdqa [rsp + 32], xmm1",
        "movdqa [rsp + 48], xmm2",
        "call 8f",
        "paddd xmm1, [rsp + 32]",
        "paddd xmm2, [rsp + 48]",
        "dec rcx",
        "jnz 3b",
        "movdqa xmm3, xmm1",
        "movdqa xmm1, [rsp]",
        "movdqa xmm2, [rsp + 16]",
        "jmp 2f",
        // b_n == 1: run Stream A outer block alone
        "1:",
        "movdqa [rsp], xmm1",
        "movdqa [rsp + 16], xmm2",
        "call 8f",
        "paddd xmm1, [rsp]",
        "paddd xmm2, [rsp + 16]",
        "2:",
        "pshufd xmm1, xmm1, 0x1B",
        "pshufd xmm2, xmm2, 0x1B",
        "punpcklqdq xmm1, xmm2",
        "pshufb xmm1, [r8 + 256]",
        "movdqu [r9], xmm1",
        "pextrq rax, xmm3, 1",
        "add rsp, 320",
        "pop r15",
        "pop r14",
        "pop r13",
        "pop r12",
        "pop rbx",
        "ret",
        // Inline copy: rcx bytes from rsi -> rdi (non-overlapping, zero STLF stalls)
        "7:",
        "cmp rcx, 16",
        "jb 71f",
        "70:",
        "movdqu xmm0, [rsi]",
        "movdqu [rdi], xmm0",
        "add rsi, 16",
        "add rdi, 16",
        "sub rcx, 16",
        "cmp rcx, 16",
        "jae 70b",
        "71:",
        "test cl, 8",
        "jz 72f",
        "mov rax, [rsi]",
        "mov [rdi], rax",
        "add rsi, 8",
        "add rdi, 8",
        "72:",
        "test cl, 4",
        "jz 73f",
        "mov eax, [rsi]",
        "mov [rdi], eax",
        "add rsi, 4",
        "add rdi, 4",
        "73:",
        "test cl, 2",
        "jz 74f",
        "movzx eax, word ptr [rsi]",
        "mov [rdi], ax",
        "add rsi, 2",
        "add rdi, 2",
        "74:",
        "test cl, 1",
        "jz 75f",
        "mov al, [rsi]",
        "mov [rdi], al",
        "inc rdi",
        "75:",
        "ret",
        // 2-way interleaved 64-round SHA-NI block compression (saved states at [rsp+8..rsp+72])
        "9:",
        "movdqu [rsp + 8], xmm1",
        "movdqu [rsp + 24], xmm2",
        "movdqu [rsp + 40], xmm3",
        "movdqu [rsp + 56], xmm4",
        "movdqa xmm14, xmm5",
        "paddd xmm14, [r8]",
        "movdqa xmm0, xmm14",
        "sha256rnds2 xmm2, xmm1, xmm0",
        "movdqa xmm15, xmm9",
        "paddd xmm15, [r8]",
        "movdqa xmm0, xmm15",
        "sha256rnds2 xmm4, xmm3, xmm0",
        "pshufd xmm0, xmm14, 0x0E",
        "sha256rnds2 xmm1, xmm2, xmm0",
        "pshufd xmm0, xmm15, 0x0E",
        "sha256rnds2 xmm3, xmm4, xmm0",
        "movdqa xmm14, xmm6",
        "paddd xmm14, [r8 + 16]",
        "movdqa xmm0, xmm14",
        "sha256rnds2 xmm2, xmm1, xmm0",
        "movdqa xmm15, xmm10",
        "paddd xmm15, [r8 + 16]",
        "movdqa xmm0, xmm15",
        "sha256rnds2 xmm4, xmm3, xmm0",
        "pshufd xmm0, xmm14, 0x0E",
        "sha256rnds2 xmm1, xmm2, xmm0",
        "sha256msg1 xmm5, xmm6",
        "pshufd xmm0, xmm15, 0x0E",
        "sha256rnds2 xmm3, xmm4, xmm0",
        "sha256msg1 xmm9, xmm10",
        "movdqa xmm14, xmm7",
        "paddd xmm14, [r8 + 32]",
        "movdqa xmm0, xmm14",
        "sha256rnds2 xmm2, xmm1, xmm0",
        "movdqa xmm15, xmm11",
        "paddd xmm15, [r8 + 32]",
        "movdqa xmm0, xmm15",
        "sha256rnds2 xmm4, xmm3, xmm0",
        "pshufd xmm0, xmm14, 0x0E",
        "sha256rnds2 xmm1, xmm2, xmm0",
        "sha256msg1 xmm6, xmm7",
        "pshufd xmm0, xmm15, 0x0E",
        "sha256rnds2 xmm3, xmm4, xmm0",
        "sha256msg1 xmm10, xmm11",
        "movdqa xmm14, xmm8",
        "paddd xmm14, [r8 + 48]",
        "movdqa xmm0, xmm14",
        "sha256rnds2 xmm2, xmm1, xmm0",
        "movdqa xmm13, xmm8",
        "palignr xmm13, xmm7, 4",
        "paddd xmm5, xmm13",
        "sha256msg2 xmm5, xmm8",
        "movdqa xmm15, xmm12",
        "paddd xmm15, [r8 + 48]",
        "movdqa xmm0, xmm15",
        "sha256rnds2 xmm4, xmm3, xmm0",
        "movdqa xmm13, xmm12",
        "palignr xmm13, xmm11, 4",
        "paddd xmm9, xmm13",
        "sha256msg2 xmm9, xmm12",
        "pshufd xmm0, xmm14, 0x0E",
        "sha256rnds2 xmm1, xmm2, xmm0",
        "sha256msg1 xmm7, xmm8",
        "pshufd xmm0, xmm15, 0x0E",
        "sha256rnds2 xmm3, xmm4, xmm0",
        "sha256msg1 xmm11, xmm12",
        "movdqa xmm14, xmm5",
        "paddd xmm14, [r8 + 64]",
        "movdqa xmm0, xmm14",
        "sha256rnds2 xmm2, xmm1, xmm0",
        "movdqa xmm13, xmm5",
        "palignr xmm13, xmm8, 4",
        "paddd xmm6, xmm13",
        "sha256msg2 xmm6, xmm5",
        "movdqa xmm15, xmm9",
        "paddd xmm15, [r8 + 64]",
        "movdqa xmm0, xmm15",
        "sha256rnds2 xmm4, xmm3, xmm0",
        "movdqa xmm13, xmm9",
        "palignr xmm13, xmm12, 4",
        "paddd xmm10, xmm13",
        "sha256msg2 xmm10, xmm9",
        "pshufd xmm0, xmm14, 0x0E",
        "sha256rnds2 xmm1, xmm2, xmm0",
        "sha256msg1 xmm8, xmm5",
        "pshufd xmm0, xmm15, 0x0E",
        "sha256rnds2 xmm3, xmm4, xmm0",
        "sha256msg1 xmm12, xmm9",
        "movdqa xmm14, xmm6",
        "paddd xmm14, [r8 + 80]",
        "movdqa xmm0, xmm14",
        "sha256rnds2 xmm2, xmm1, xmm0",
        "movdqa xmm13, xmm6",
        "palignr xmm13, xmm5, 4",
        "paddd xmm7, xmm13",
        "sha256msg2 xmm7, xmm6",
        "movdqa xmm15, xmm10",
        "paddd xmm15, [r8 + 80]",
        "movdqa xmm0, xmm15",
        "sha256rnds2 xmm4, xmm3, xmm0",
        "movdqa xmm13, xmm10",
        "palignr xmm13, xmm9, 4",
        "paddd xmm11, xmm13",
        "sha256msg2 xmm11, xmm10",
        "pshufd xmm0, xmm14, 0x0E",
        "sha256rnds2 xmm1, xmm2, xmm0",
        "sha256msg1 xmm5, xmm6",
        "pshufd xmm0, xmm15, 0x0E",
        "sha256rnds2 xmm3, xmm4, xmm0",
        "sha256msg1 xmm9, xmm10",
        "movdqa xmm14, xmm7",
        "paddd xmm14, [r8 + 96]",
        "movdqa xmm0, xmm14",
        "sha256rnds2 xmm2, xmm1, xmm0",
        "movdqa xmm13, xmm7",
        "palignr xmm13, xmm6, 4",
        "paddd xmm8, xmm13",
        "sha256msg2 xmm8, xmm7",
        "movdqa xmm15, xmm11",
        "paddd xmm15, [r8 + 96]",
        "movdqa xmm0, xmm15",
        "sha256rnds2 xmm4, xmm3, xmm0",
        "movdqa xmm13, xmm11",
        "palignr xmm13, xmm10, 4",
        "paddd xmm12, xmm13",
        "sha256msg2 xmm12, xmm11",
        "pshufd xmm0, xmm14, 0x0E",
        "sha256rnds2 xmm1, xmm2, xmm0",
        "sha256msg1 xmm6, xmm7",
        "pshufd xmm0, xmm15, 0x0E",
        "sha256rnds2 xmm3, xmm4, xmm0",
        "sha256msg1 xmm10, xmm11",
        "movdqa xmm14, xmm8",
        "paddd xmm14, [r8 + 112]",
        "movdqa xmm0, xmm14",
        "sha256rnds2 xmm2, xmm1, xmm0",
        "movdqa xmm13, xmm8",
        "palignr xmm13, xmm7, 4",
        "paddd xmm5, xmm13",
        "sha256msg2 xmm5, xmm8",
        "movdqa xmm15, xmm12",
        "paddd xmm15, [r8 + 112]",
        "movdqa xmm0, xmm15",
        "sha256rnds2 xmm4, xmm3, xmm0",
        "movdqa xmm13, xmm12",
        "palignr xmm13, xmm11, 4",
        "paddd xmm9, xmm13",
        "sha256msg2 xmm9, xmm12",
        "pshufd xmm0, xmm14, 0x0E",
        "sha256rnds2 xmm1, xmm2, xmm0",
        "sha256msg1 xmm7, xmm8",
        "pshufd xmm0, xmm15, 0x0E",
        "sha256rnds2 xmm3, xmm4, xmm0",
        "sha256msg1 xmm11, xmm12",
        "movdqa xmm14, xmm5",
        "paddd xmm14, [r8 + 128]",
        "movdqa xmm0, xmm14",
        "sha256rnds2 xmm2, xmm1, xmm0",
        "movdqa xmm13, xmm5",
        "palignr xmm13, xmm8, 4",
        "paddd xmm6, xmm13",
        "sha256msg2 xmm6, xmm5",
        "movdqa xmm15, xmm9",
        "paddd xmm15, [r8 + 128]",
        "movdqa xmm0, xmm15",
        "sha256rnds2 xmm4, xmm3, xmm0",
        "movdqa xmm13, xmm9",
        "palignr xmm13, xmm12, 4",
        "paddd xmm10, xmm13",
        "sha256msg2 xmm10, xmm9",
        "pshufd xmm0, xmm14, 0x0E",
        "sha256rnds2 xmm1, xmm2, xmm0",
        "sha256msg1 xmm8, xmm5",
        "pshufd xmm0, xmm15, 0x0E",
        "sha256rnds2 xmm3, xmm4, xmm0",
        "sha256msg1 xmm12, xmm9",
        "movdqa xmm14, xmm6",
        "paddd xmm14, [r8 + 144]",
        "movdqa xmm0, xmm14",
        "sha256rnds2 xmm2, xmm1, xmm0",
        "movdqa xmm13, xmm6",
        "palignr xmm13, xmm5, 4",
        "paddd xmm7, xmm13",
        "sha256msg2 xmm7, xmm6",
        "movdqa xmm15, xmm10",
        "paddd xmm15, [r8 + 144]",
        "movdqa xmm0, xmm15",
        "sha256rnds2 xmm4, xmm3, xmm0",
        "movdqa xmm13, xmm10",
        "palignr xmm13, xmm9, 4",
        "paddd xmm11, xmm13",
        "sha256msg2 xmm11, xmm10",
        "pshufd xmm0, xmm14, 0x0E",
        "sha256rnds2 xmm1, xmm2, xmm0",
        "sha256msg1 xmm5, xmm6",
        "pshufd xmm0, xmm15, 0x0E",
        "sha256rnds2 xmm3, xmm4, xmm0",
        "sha256msg1 xmm9, xmm10",
        "movdqa xmm14, xmm7",
        "paddd xmm14, [r8 + 160]",
        "movdqa xmm0, xmm14",
        "sha256rnds2 xmm2, xmm1, xmm0",
        "movdqa xmm13, xmm7",
        "palignr xmm13, xmm6, 4",
        "paddd xmm8, xmm13",
        "sha256msg2 xmm8, xmm7",
        "movdqa xmm15, xmm11",
        "paddd xmm15, [r8 + 160]",
        "movdqa xmm0, xmm15",
        "sha256rnds2 xmm4, xmm3, xmm0",
        "movdqa xmm13, xmm11",
        "palignr xmm13, xmm10, 4",
        "paddd xmm12, xmm13",
        "sha256msg2 xmm12, xmm11",
        "pshufd xmm0, xmm14, 0x0E",
        "sha256rnds2 xmm1, xmm2, xmm0",
        "sha256msg1 xmm6, xmm7",
        "pshufd xmm0, xmm15, 0x0E",
        "sha256rnds2 xmm3, xmm4, xmm0",
        "sha256msg1 xmm10, xmm11",
        "movdqa xmm14, xmm8",
        "paddd xmm14, [r8 + 176]",
        "movdqa xmm0, xmm14",
        "sha256rnds2 xmm2, xmm1, xmm0",
        "movdqa xmm13, xmm8",
        "palignr xmm13, xmm7, 4",
        "paddd xmm5, xmm13",
        "sha256msg2 xmm5, xmm8",
        "movdqa xmm15, xmm12",
        "paddd xmm15, [r8 + 176]",
        "movdqa xmm0, xmm15",
        "sha256rnds2 xmm4, xmm3, xmm0",
        "movdqa xmm13, xmm12",
        "palignr xmm13, xmm11, 4",
        "paddd xmm9, xmm13",
        "sha256msg2 xmm9, xmm12",
        "pshufd xmm0, xmm14, 0x0E",
        "sha256rnds2 xmm1, xmm2, xmm0",
        "sha256msg1 xmm7, xmm8",
        "pshufd xmm0, xmm15, 0x0E",
        "sha256rnds2 xmm3, xmm4, xmm0",
        "sha256msg1 xmm11, xmm12",
        "movdqa xmm14, xmm5",
        "paddd xmm14, [r8 + 192]",
        "movdqa xmm0, xmm14",
        "sha256rnds2 xmm2, xmm1, xmm0",
        "movdqa xmm13, xmm5",
        "palignr xmm13, xmm8, 4",
        "paddd xmm6, xmm13",
        "sha256msg2 xmm6, xmm5",
        "movdqa xmm15, xmm9",
        "paddd xmm15, [r8 + 192]",
        "movdqa xmm0, xmm15",
        "sha256rnds2 xmm4, xmm3, xmm0",
        "movdqa xmm13, xmm9",
        "palignr xmm13, xmm12, 4",
        "paddd xmm10, xmm13",
        "sha256msg2 xmm10, xmm9",
        "pshufd xmm0, xmm14, 0x0E",
        "sha256rnds2 xmm1, xmm2, xmm0",
        "sha256msg1 xmm8, xmm5",
        "pshufd xmm0, xmm15, 0x0E",
        "sha256rnds2 xmm3, xmm4, xmm0",
        "sha256msg1 xmm12, xmm9",
        "movdqa xmm14, xmm6",
        "paddd xmm14, [r8 + 208]",
        "movdqa xmm0, xmm14",
        "sha256rnds2 xmm2, xmm1, xmm0",
        "movdqa xmm13, xmm6",
        "palignr xmm13, xmm5, 4",
        "paddd xmm7, xmm13",
        "sha256msg2 xmm7, xmm6",
        "movdqa xmm15, xmm10",
        "paddd xmm15, [r8 + 208]",
        "movdqa xmm0, xmm15",
        "sha256rnds2 xmm4, xmm3, xmm0",
        "movdqa xmm13, xmm10",
        "palignr xmm13, xmm9, 4",
        "paddd xmm11, xmm13",
        "sha256msg2 xmm11, xmm10",
        "pshufd xmm0, xmm14, 0x0E",
        "sha256rnds2 xmm1, xmm2, xmm0",
        "pshufd xmm0, xmm15, 0x0E",
        "sha256rnds2 xmm3, xmm4, xmm0",
        "movdqa xmm14, xmm7",
        "paddd xmm14, [r8 + 224]",
        "movdqa xmm0, xmm14",
        "sha256rnds2 xmm2, xmm1, xmm0",
        "movdqa xmm13, xmm7",
        "palignr xmm13, xmm6, 4",
        "paddd xmm8, xmm13",
        "sha256msg2 xmm8, xmm7",
        "movdqa xmm15, xmm11",
        "paddd xmm15, [r8 + 224]",
        "movdqa xmm0, xmm15",
        "sha256rnds2 xmm4, xmm3, xmm0",
        "movdqa xmm13, xmm11",
        "palignr xmm13, xmm10, 4",
        "paddd xmm12, xmm13",
        "sha256msg2 xmm12, xmm11",
        "pshufd xmm0, xmm14, 0x0E",
        "sha256rnds2 xmm1, xmm2, xmm0",
        "pshufd xmm0, xmm15, 0x0E",
        "sha256rnds2 xmm3, xmm4, xmm0",
        "movdqa xmm14, xmm8",
        "paddd xmm14, [r8 + 240]",
        "movdqa xmm0, xmm14",
        "sha256rnds2 xmm2, xmm1, xmm0",
        "movdqa xmm15, xmm12",
        "paddd xmm15, [r8 + 240]",
        "movdqa xmm0, xmm15",
        "sha256rnds2 xmm4, xmm3, xmm0",
        "pshufd xmm0, xmm14, 0x0E",
        "sha256rnds2 xmm1, xmm2, xmm0",
        "pshufd xmm0, xmm15, 0x0E",
        "sha256rnds2 xmm3, xmm4, xmm0",
        "paddd xmm1, [rsp + 8]",
        "paddd xmm2, [rsp + 24]",
        "paddd xmm3, [rsp + 40]",
        "paddd xmm4, [rsp + 56]",
        "ret",
        // 1-way SHA-NI on Stream A (STATE=xmm1,xmm2; W=xmm5..xmm8; consts=r8)
        "8:",
        "movdqa xmm0, xmm5",
        "paddd xmm0, [r8]",
        "sha256rnds2 xmm2, xmm1, xmm0",
        "pshufd xmm0, xmm0, 0x0E",
        "sha256rnds2 xmm1, xmm2, xmm0",
        "movdqa xmm0, xmm6",
        "paddd xmm0, [r8 + 16]",
        "sha256rnds2 xmm2, xmm1, xmm0",
        "pshufd xmm0, xmm0, 0x0E",
        "sha256rnds2 xmm1, xmm2, xmm0",
        "sha256msg1 xmm5, xmm6",
        "movdqa xmm0, xmm7",
        "paddd xmm0, [r8 + 32]",
        "sha256rnds2 xmm2, xmm1, xmm0",
        "pshufd xmm0, xmm0, 0x0E",
        "sha256rnds2 xmm1, xmm2, xmm0",
        "sha256msg1 xmm6, xmm7",
        "movdqa xmm0, xmm8",
        "paddd xmm0, [r8 + 48]",
        "sha256rnds2 xmm2, xmm1, xmm0",
        "movdqa xmm13, xmm8",
        "palignr xmm13, xmm7, 4",
        "paddd xmm5, xmm13",
        "sha256msg2 xmm5, xmm8",
        "pshufd xmm0, xmm0, 0x0E",
        "sha256rnds2 xmm1, xmm2, xmm0",
        "sha256msg1 xmm7, xmm8",
        "movdqa xmm0, xmm5",
        "paddd xmm0, [r8 + 64]",
        "sha256rnds2 xmm2, xmm1, xmm0",
        "movdqa xmm13, xmm5",
        "palignr xmm13, xmm8, 4",
        "paddd xmm6, xmm13",
        "sha256msg2 xmm6, xmm5",
        "pshufd xmm0, xmm0, 0x0E",
        "sha256rnds2 xmm1, xmm2, xmm0",
        "sha256msg1 xmm8, xmm5",
        "movdqa xmm0, xmm6",
        "paddd xmm0, [r8 + 80]",
        "sha256rnds2 xmm2, xmm1, xmm0",
        "movdqa xmm13, xmm6",
        "palignr xmm13, xmm5, 4",
        "paddd xmm7, xmm13",
        "sha256msg2 xmm7, xmm6",
        "pshufd xmm0, xmm0, 0x0E",
        "sha256rnds2 xmm1, xmm2, xmm0",
        "sha256msg1 xmm5, xmm6",
        "movdqa xmm0, xmm7",
        "paddd xmm0, [r8 + 96]",
        "sha256rnds2 xmm2, xmm1, xmm0",
        "movdqa xmm13, xmm7",
        "palignr xmm13, xmm6, 4",
        "paddd xmm8, xmm13",
        "sha256msg2 xmm8, xmm7",
        "pshufd xmm0, xmm0, 0x0E",
        "sha256rnds2 xmm1, xmm2, xmm0",
        "sha256msg1 xmm6, xmm7",
        "movdqa xmm0, xmm8",
        "paddd xmm0, [r8 + 112]",
        "sha256rnds2 xmm2, xmm1, xmm0",
        "movdqa xmm13, xmm8",
        "palignr xmm13, xmm7, 4",
        "paddd xmm5, xmm13",
        "sha256msg2 xmm5, xmm8",
        "pshufd xmm0, xmm0, 0x0E",
        "sha256rnds2 xmm1, xmm2, xmm0",
        "sha256msg1 xmm7, xmm8",
        "movdqa xmm0, xmm5",
        "paddd xmm0, [r8 + 128]",
        "sha256rnds2 xmm2, xmm1, xmm0",
        "movdqa xmm13, xmm5",
        "palignr xmm13, xmm8, 4",
        "paddd xmm6, xmm13",
        "sha256msg2 xmm6, xmm5",
        "pshufd xmm0, xmm0, 0x0E",
        "sha256rnds2 xmm1, xmm2, xmm0",
        "sha256msg1 xmm8, xmm5",
        "movdqa xmm0, xmm6",
        "paddd xmm0, [r8 + 144]",
        "sha256rnds2 xmm2, xmm1, xmm0",
        "movdqa xmm13, xmm6",
        "palignr xmm13, xmm5, 4",
        "paddd xmm7, xmm13",
        "sha256msg2 xmm7, xmm6",
        "pshufd xmm0, xmm0, 0x0E",
        "sha256rnds2 xmm1, xmm2, xmm0",
        "sha256msg1 xmm5, xmm6",
        "movdqa xmm0, xmm7",
        "paddd xmm0, [r8 + 160]",
        "sha256rnds2 xmm2, xmm1, xmm0",
        "movdqa xmm13, xmm7",
        "palignr xmm13, xmm6, 4",
        "paddd xmm8, xmm13",
        "sha256msg2 xmm8, xmm7",
        "pshufd xmm0, xmm0, 0x0E",
        "sha256rnds2 xmm1, xmm2, xmm0",
        "sha256msg1 xmm6, xmm7",
        "movdqa xmm0, xmm8",
        "paddd xmm0, [r8 + 176]",
        "sha256rnds2 xmm2, xmm1, xmm0",
        "movdqa xmm13, xmm8",
        "palignr xmm13, xmm7, 4",
        "paddd xmm5, xmm13",
        "sha256msg2 xmm5, xmm8",
        "pshufd xmm0, xmm0, 0x0E",
        "sha256rnds2 xmm1, xmm2, xmm0",
        "sha256msg1 xmm7, xmm8",
        "movdqa xmm0, xmm5",
        "paddd xmm0, [r8 + 192]",
        "sha256rnds2 xmm2, xmm1, xmm0",
        "movdqa xmm13, xmm5",
        "palignr xmm13, xmm8, 4",
        "paddd xmm6, xmm13",
        "sha256msg2 xmm6, xmm5",
        "pshufd xmm0, xmm0, 0x0E",
        "sha256rnds2 xmm1, xmm2, xmm0",
        "sha256msg1 xmm8, xmm5",
        "movdqa xmm0, xmm6",
        "paddd xmm0, [r8 + 208]",
        "sha256rnds2 xmm2, xmm1, xmm0",
        "movdqa xmm13, xmm6",
        "palignr xmm13, xmm5, 4",
        "paddd xmm7, xmm13",
        "sha256msg2 xmm7, xmm6",
        "pshufd xmm0, xmm0, 0x0E",
        "sha256rnds2 xmm1, xmm2, xmm0",
        "movdqa xmm0, xmm7",
        "paddd xmm0, [r8 + 224]",
        "sha256rnds2 xmm2, xmm1, xmm0",
        "movdqa xmm13, xmm7",
        "palignr xmm13, xmm6, 4",
        "paddd xmm8, xmm13",
        "sha256msg2 xmm8, xmm7",
        "pshufd xmm0, xmm0, 0x0E",
        "sha256rnds2 xmm1, xmm2, xmm0",
        "movdqa xmm0, xmm8",
        "paddd xmm0, [r8 + 240]",
        "sha256rnds2 xmm2, xmm1, xmm0",
        "pshufd xmm0, xmm0, 0x0E",
        "sha256rnds2 xmm1, xmm2, xmm0",
        "ret",
    );
}

/// Fused single-call zero-PLT `ChallengeToken::issue` kernel (for `hdr_len + ua_len <= 247`):
/// computes `client_binding`, writes `binding` into `raw_blk[19..27]`, computes HMAC-SHA256
/// tag over `raw_blk[0..43]`, and writes the 16-byte tag into `raw_blk[43..59]`.
#[cfg(target_arch = "x86_64")]
#[unsafe(naked)]
unsafe extern "sysv64" fn issue_binding_and_hmac43_shani(
    ipad_opad_shani: *const u32,   // rdi
    raw_blk: *mut u8,              // rsi: 64B padded token body
    hdr_ptr: *const u8,            // rdx: 10B zero-padded IP header
    hdr_len: usize,                // rcx: 6 or 10
    ua_ptr: *const u8,             // r8
    ua_len_and_consts: *const u64, // r9: [ua_len, consts_ptr]
) -> u64 {
    core::arch::naked_asm!(
        "push rbx",
        "push r12",
        "push r13",
        "sub rsp, 256",        // rsp % 16 == 0; [rsp..rsp+256] = bbuf (up to 4 blocks)
        "mov r12, rdi",        // r12 = ipad_opad_shani
        "mov r13, rsi",        // r13 = raw_blk
        "mov r10, [r9]",       // r10 = ua_len
        "mov rbx, [r9 + 8]",   // rbx = consts_ptr
        "lea r9, [rcx + r10]", // r9 = total_b = hdr_len + ua_len
        "lea rax, [r9 + 72]",
        "shr rax, 6",
        "mov r11, rax", // r11 = b_n (1..=4)
        "movdqa xmm10, [rbx + 256]",
        "movdqa xmm1, [rbx + 272]",
        "movdqa xmm2, [rbx + 288]",
        // Fast zero-STLF path when ua_len >= 64: run blk0 directly in xmm4..xmm7 via palignr!
        "cmp r10, 64",
        "jb 15f",
        "lea rsi, [r11 - 1]",
        "shl rsi, 6",
        "pxor xmm0, xmm0",
        "mov rdi, rsp",
        "xor eax, eax",
        "10:",
        "movdqa [rdi + rax], xmm0",
        "movdqa [rdi + rax + 16], xmm0",
        "movdqa [rdi + rax + 32], xmm0",
        "movdqa [rdi + rax + 48], xmm0",
        "add eax, 64",
        "cmp rax, rsi",
        "jb 10b",
        "mov rax, 64",
        "sub rax, rcx", // rax = need0
        "push rcx",     // save hdr_len
        "push rdx",     // save hdr_ptr
        "lea rsi, [r8 + rax]",
        "mov rcx, r10",
        "sub rcx, rax",
        "lea rdi, [rsp + 16]",
        "call 7f",
        "mov byte ptr [rdi], 0x80",
        "pop rdx",
        "pop rcx",
        "lea rax, [r11 - 1]",
        "shl rax, 6",
        "shl r9, 3",
        "bswap r9",
        "mov [rsp + rax - 8], r9",
        // Build blk0 in xmm4..xmm7 and compress register-resident via 8f (zero STLF!)
        "movdqu xmm4, [r8]",
        "movdqu xmm5, [r8 + 16]",
        "movdqu xmm6, [r8 + 32]",
        "movdqu xmm7, [r8 + 48]",
        "movq xmm0, [rdx]",
        "cmp rcx, 6",
        "jne 16f",
        "palignr xmm7, xmm6, 10",
        "palignr xmm6, xmm5, 10",
        "palignr xmm5, xmm4, 10",
        "pslldq xmm4, 6",
        "por xmm4, xmm0",
        "jmp 17f",
        "16:",
        "movzx eax, word ptr [rdx + 8]",
        "pinsrw xmm0, eax, 4",
        "palignr xmm7, xmm6, 6",
        "palignr xmm6, xmm5, 6",
        "palignr xmm5, xmm4, 6",
        "pslldq xmm4, 10",
        "por xmm4, xmm0",
        "17:",
        "pshufb xmm4, xmm10",
        "pshufb xmm5, xmm10",
        "pshufb xmm6, xmm10",
        "pshufb xmm7, xmm10",
        "call 8f",
        // Compress remaining (b_n - 1) blocks from [rsp..]
        "mov rdx, rsp",
        "lea rcx, [r11 - 1]",
        "movdqu xmm4, [rdx]",
        "pshufb xmm4, xmm10",
        "jmp 1f",
        // Short UA path (ua_len < 64)
        "15:",
        "pxor xmm0, xmm0",
        "mov rdi, rsp",
        "mov rsi, r11",
        "shl rsi, 6",
        "xor eax, eax",
        "19:",
        "movdqa [rdi + rax], xmm0",
        "movdqa [rdi + rax + 16], xmm0",
        "movdqa [rdi + rax + 32], xmm0",
        "movdqa [rdi + rax + 48], xmm0",
        "add eax, 64",
        "cmp rax, rsi",
        "jb 19b",
        "mov rax, [rdx]",
        "mov [rsp], rax",
        "movzx eax, word ptr [rdx + 8]",
        "mov [rsp + 8], ax",
        "lea rdi, [rsp + rcx]",
        "mov rsi, r8",
        "mov rcx, r10",
        "call 7f",
        "mov byte ptr [rdi], 0x80",
        "mov rax, r11",
        "shl rax, 6",
        "shl r9, 3",
        "bswap r9",
        "mov [rsp + rax - 8], r9",
        "mov rdx, rsp",
        "mov rcx, r11",
        "movdqu xmm4, [rdx]",
        "pshufb xmm4, xmm10",
        "1:",
        "call 9f",
        "add rdx, 64",
        "dec rcx",
        "jz 2f",
        "movdqu xmm4, [rdx]",
        "pshufb xmm4, xmm10",
        "jmp 1b",
        "2:",
        // Extract binding = (a << 32) | b -> big-endian bytes -> raw_blk[19..27]
        "pextrq rax, xmm1, 1",
        "mov r9, rax",
        "bswap r9",
        "mov [r13 + 19], r9",
        // HMAC inner block directly from raw_blk
        "movdqu xmm1, [r12]",
        "movdqu xmm2, [r12 + 16]",
        "mov rdx, r13",
        "movdqu xmm4, [rdx]",
        "pshufb xmm4, xmm10",
        "call 9f",
        // HMAC outer block directly from inner state registers
        "pshufd xmm4, xmm1, 0x1B",
        "pshufd xmm3, xmm2, 0x1B",
        "movdqa xmm5, xmm4",
        "punpcklqdq xmm4, xmm3",
        "punpckhqdq xmm5, xmm3",
        "movdqa xmm6, [rbx + 304]",
        "movdqa xmm7, [rbx + 320]",
        "movdqu xmm1, [r12 + 32]",
        "movdqu xmm2, [r12 + 48]",
        "call 8f",
        // Write 16B tag directly into raw_blk[43..59]
        "pshufd xmm1, xmm1, 0x1B",
        "pshufd xmm2, xmm2, 0x1B",
        "punpcklqdq xmm1, xmm2",
        "pshufb xmm1, xmm10",
        "movdqu [r13 + 43], xmm1",
        "add rsp, 256",
        "pop r13",
        "pop r12",
        "pop rbx",
        "ret",
        // Inline copy: rcx bytes from rsi -> rdi (non-overlapping, zero STLF stalls)
        "7:",
        "cmp rcx, 16",
        "jb 71f",
        "70:",
        "movdqu xmm0, [rsi]",
        "movdqu [rdi], xmm0",
        "add rsi, 16",
        "add rdi, 16",
        "sub rcx, 16",
        "cmp rcx, 16",
        "jae 70b",
        "71:",
        "test cl, 8",
        "jz 72f",
        "mov rax, [rsi]",
        "mov [rdi], rax",
        "add rsi, 8",
        "add rdi, 8",
        "72:",
        "test cl, 4",
        "jz 73f",
        "mov eax, [rsi]",
        "mov [rdi], eax",
        "add rsi, 4",
        "add rdi, 4",
        "73:",
        "test cl, 2",
        "jz 74f",
        "movzx eax, word ptr [rsi]",
        "mov [rdi], ax",
        "add rsi, 2",
        "add rdi, 2",
        "74:",
        "test cl, 1",
        "jz 75f",
        "mov al, [rsi]",
        "mov [rdi], al",
        "inc rdi",
        "75:",
        "ret",
        // Pipelined 1-block SHA-NI from memory [rdx]: xmm4 preloaded, consts=rbx
        "9:",
        "movdqa xmm8, xmm1",
        "movdqa xmm9, xmm2",
        "movdqa xmm0, xmm4",
        "paddd xmm0, [rbx]",
        "sha256rnds2 xmm2, xmm1, xmm0",
        "movdqu xmm5, [rdx + 16]",
        "pshufb xmm5, xmm10",
        "pshufd xmm0, xmm0, 0x0E",
        "sha256rnds2 xmm1, xmm2, xmm0",
        "movdqa xmm0, xmm5",
        "paddd xmm0, [rbx + 16]",
        "sha256rnds2 xmm2, xmm1, xmm0",
        "movdqu xmm6, [rdx + 32]",
        "pshufb xmm6, xmm10",
        "pshufd xmm0, xmm0, 0x0E",
        "sha256rnds2 xmm1, xmm2, xmm0",
        "sha256msg1 xmm4, xmm5",
        "movdqa xmm0, xmm6",
        "paddd xmm0, [rbx + 32]",
        "sha256rnds2 xmm2, xmm1, xmm0",
        "movdqu xmm7, [rdx + 48]",
        "pshufb xmm7, xmm10",
        "pshufd xmm0, xmm0, 0x0E",
        "sha256rnds2 xmm1, xmm2, xmm0",
        "sha256msg1 xmm5, xmm6",
        "jmp 80f",
        // Register-resident 1-block SHA-NI: W=xmm4..7, consts=rbx
        "8:",
        "movdqa xmm8, xmm1",
        "movdqa xmm9, xmm2",
        "movdqa xmm0, xmm4",
        "paddd xmm0, [rbx]",
        "sha256rnds2 xmm2, xmm1, xmm0",
        "pshufd xmm0, xmm0, 0x0E",
        "sha256rnds2 xmm1, xmm2, xmm0",
        "movdqa xmm0, xmm5",
        "paddd xmm0, [rbx + 16]",
        "sha256rnds2 xmm2, xmm1, xmm0",
        "pshufd xmm0, xmm0, 0x0E",
        "sha256rnds2 xmm1, xmm2, xmm0",
        "sha256msg1 xmm4, xmm5",
        "movdqa xmm0, xmm6",
        "paddd xmm0, [rbx + 32]",
        "sha256rnds2 xmm2, xmm1, xmm0",
        "pshufd xmm0, xmm0, 0x0E",
        "sha256rnds2 xmm1, xmm2, xmm0",
        "sha256msg1 xmm5, xmm6",
        "80:",
        "movdqa xmm0, xmm7",
        "paddd xmm0, [rbx + 48]",
        "sha256rnds2 xmm2, xmm1, xmm0",
        "movdqa xmm3, xmm7",
        "palignr xmm3, xmm6, 4",
        "paddd xmm4, xmm3",
        "sha256msg2 xmm4, xmm7",
        "pshufd xmm0, xmm0, 0x0E",
        "sha256rnds2 xmm1, xmm2, xmm0",
        "sha256msg1 xmm6, xmm7",
        "movdqa xmm0, xmm4",
        "paddd xmm0, [rbx + 64]",
        "sha256rnds2 xmm2, xmm1, xmm0",
        "movdqa xmm3, xmm4",
        "palignr xmm3, xmm7, 4",
        "paddd xmm5, xmm3",
        "sha256msg2 xmm5, xmm4",
        "pshufd xmm0, xmm0, 0x0E",
        "sha256rnds2 xmm1, xmm2, xmm0",
        "sha256msg1 xmm7, xmm4",
        "movdqa xmm0, xmm5",
        "paddd xmm0, [rbx + 80]",
        "sha256rnds2 xmm2, xmm1, xmm0",
        "movdqa xmm3, xmm5",
        "palignr xmm3, xmm4, 4",
        "paddd xmm6, xmm3",
        "sha256msg2 xmm6, xmm5",
        "pshufd xmm0, xmm0, 0x0E",
        "sha256rnds2 xmm1, xmm2, xmm0",
        "sha256msg1 xmm4, xmm5",
        "movdqa xmm0, xmm6",
        "paddd xmm0, [rbx + 96]",
        "sha256rnds2 xmm2, xmm1, xmm0",
        "movdqa xmm3, xmm6",
        "palignr xmm3, xmm5, 4",
        "paddd xmm7, xmm3",
        "sha256msg2 xmm7, xmm6",
        "pshufd xmm0, xmm0, 0x0E",
        "sha256rnds2 xmm1, xmm2, xmm0",
        "sha256msg1 xmm5, xmm6",
        "movdqa xmm0, xmm7",
        "paddd xmm0, [rbx + 112]",
        "sha256rnds2 xmm2, xmm1, xmm0",
        "movdqa xmm3, xmm7",
        "palignr xmm3, xmm6, 4",
        "paddd xmm4, xmm3",
        "sha256msg2 xmm4, xmm7",
        "pshufd xmm0, xmm0, 0x0E",
        "sha256rnds2 xmm1, xmm2, xmm0",
        "sha256msg1 xmm6, xmm7",
        "movdqa xmm0, xmm4",
        "paddd xmm0, [rbx + 128]",
        "sha256rnds2 xmm2, xmm1, xmm0",
        "movdqa xmm3, xmm4",
        "palignr xmm3, xmm7, 4",
        "paddd xmm5, xmm3",
        "sha256msg2 xmm5, xmm4",
        "pshufd xmm0, xmm0, 0x0E",
        "sha256rnds2 xmm1, xmm2, xmm0",
        "sha256msg1 xmm7, xmm4",
        "movdqa xmm0, xmm5",
        "paddd xmm0, [rbx + 144]",
        "sha256rnds2 xmm2, xmm1, xmm0",
        "movdqa xmm3, xmm5",
        "palignr xmm3, xmm4, 4",
        "paddd xmm6, xmm3",
        "sha256msg2 xmm6, xmm5",
        "pshufd xmm0, xmm0, 0x0E",
        "sha256rnds2 xmm1, xmm2, xmm0",
        "sha256msg1 xmm4, xmm5",
        "movdqa xmm0, xmm6",
        "paddd xmm0, [rbx + 160]",
        "sha256rnds2 xmm2, xmm1, xmm0",
        "movdqa xmm3, xmm6",
        "palignr xmm3, xmm5, 4",
        "paddd xmm7, xmm3",
        "sha256msg2 xmm7, xmm6",
        "pshufd xmm0, xmm0, 0x0E",
        "sha256rnds2 xmm1, xmm2, xmm0",
        "sha256msg1 xmm5, xmm6",
        "movdqa xmm0, xmm7",
        "paddd xmm0, [rbx + 176]",
        "sha256rnds2 xmm2, xmm1, xmm0",
        "movdqa xmm3, xmm7",
        "palignr xmm3, xmm6, 4",
        "paddd xmm4, xmm3",
        "sha256msg2 xmm4, xmm7",
        "pshufd xmm0, xmm0, 0x0E",
        "sha256rnds2 xmm1, xmm2, xmm0",
        "sha256msg1 xmm6, xmm7",
        "movdqa xmm0, xmm4",
        "paddd xmm0, [rbx + 192]",
        "sha256rnds2 xmm2, xmm1, xmm0",
        "movdqa xmm3, xmm4",
        "palignr xmm3, xmm7, 4",
        "paddd xmm5, xmm3",
        "sha256msg2 xmm5, xmm4",
        "pshufd xmm0, xmm0, 0x0E",
        "sha256rnds2 xmm1, xmm2, xmm0",
        "sha256msg1 xmm7, xmm4",
        "movdqa xmm0, xmm5",
        "paddd xmm0, [rbx + 208]",
        "sha256rnds2 xmm2, xmm1, xmm0",
        "movdqa xmm3, xmm5",
        "palignr xmm3, xmm4, 4",
        "paddd xmm6, xmm3",
        "sha256msg2 xmm6, xmm5",
        "pshufd xmm0, xmm0, 0x0E",
        "sha256rnds2 xmm1, xmm2, xmm0",
        "movdqa xmm0, xmm6",
        "paddd xmm0, [rbx + 224]",
        "sha256rnds2 xmm2, xmm1, xmm0",
        "movdqa xmm3, xmm6",
        "palignr xmm3, xmm5, 4",
        "paddd xmm7, xmm3",
        "sha256msg2 xmm7, xmm6",
        "pshufd xmm0, xmm0, 0x0E",
        "sha256rnds2 xmm1, xmm2, xmm0",
        "movdqa xmm0, xmm7",
        "paddd xmm0, [rbx + 240]",
        "sha256rnds2 xmm2, xmm1, xmm0",
        "pshufd xmm0, xmm0, 0x0E",
        "sha256rnds2 xmm1, xmm2, xmm0",
        "paddd xmm1, xmm8",
        "paddd xmm2, xmm9",
        "ret",
    );
}

#[cfg(target_arch = "x86_64")]
#[inline(always)]
fn sha256_state_to_shani(s: &[u32; 8]) -> [u32; 8] {
    // [f, e, b, a, h, g, d, c]
    [s[5], s[4], s[1], s[0], s[7], s[6], s[3], s[2]]
}

#[inline(always)]
fn ip_binding_header(ip: IpAddr) -> ([u8; 10], usize) {
    let mut hdr = [0u8; 10];
    let hlen = match ip {
        IpAddr::V4(b) => {
            hdr[0] = 4;
            hdr[1] = b[0];
            hdr[2] = b[1];
            hdr[3] = b[2];
            hdr[4] = b[3];
            6usize
        }
        IpAddr::V6(b) => {
            hdr[0] = 6;
            hdr[1] = b[0];
            hdr[2] = b[1];
            hdr[3] = b[2];
            hdr[4] = b[3];
            hdr[5] = b[4];
            hdr[6] = b[5];
            hdr[7] = b[6];
            hdr[8] = b[7];
            10usize
        }
    };
    (hdr, hlen)
}

#[cold]
#[inline(never)]
fn client_binding_fallback(ip: IpAddr, user_agent: &str) -> [u8; 8] {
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

#[cold]
#[inline(never)]
fn hmac_sha256_tag16_43_fallback(keys: &KeyRing, msg: &[u8; 43]) -> [u8; 16] {
    let mut mac = HmacSha256::new_from_slice(&keys.hmac_key).expect("hmac key length");
    mac.update(msg);
    let tag = mac.finalize().into_bytes();
    tag[..16].try_into().unwrap()
}

#[inline]
fn hmac_sha256_tag16_43(keys: &KeyRing, msg: &[u8; 43]) -> [u8; 16] {
    #[cfg(target_arch = "x86_64")]
    if (cpu_caps() & CAP_SHANI) != 0 {
        let mut blk = [0u8; 64];
        blk[..43].copy_from_slice(msg);
        blk[43] = 0x80;
        blk[62] = 0x03;
        blk[63] = 0x58;
        let mut tag = MaybeUninit::<[u8; 16]>::uninit();
        unsafe {
            hmac43_tag16_shani(
                keys.hmac_shani.as_ptr(),
                blk.as_ptr(),
                &SHA256_CONSTS as *const Sha256ShaniConsts,
                tag.as_mut_ptr().cast::<u8>(),
            );
            return tag.assume_init();
        }
    }
    hmac_sha256_tag16_43_fallback(keys, msg)
}

#[inline]
fn hmac43_and_binding_in_place(
    keys: &KeyRing,
    raw_blk: &[u8; 64],
    ip: IpAddr,
    user_agent: &str,
) -> ([u8; 16], [u8; 8]) {
    #[cfg(target_arch = "x86_64")]
    if (cpu_caps() & CAP_SHANI) != 0 {
        let (hdr, hlen) = ip_binding_header(ip);
        let ua_bytes = user_agent.as_bytes();
        if hlen + ua_bytes.len() <= 247 {
            let mut tag = MaybeUninit::<[u8; 16]>::uninit();
            let args: [u64; 3] = [
                ua_bytes.len() as u64,
                &SHA256_CONSTS as *const Sha256ShaniConsts as u64,
                tag.as_mut_ptr() as u64,
            ];
            unsafe {
                let top64 = hmac43_and_binding_2x_shani(
                    keys.hmac_shani.as_ptr(),
                    raw_blk.as_ptr(),
                    hdr.as_ptr(),
                    hlen,
                    ua_bytes.as_ptr(),
                    args.as_ptr(),
                );
                return (tag.assume_init(), top64.to_be_bytes());
            }
        }
    }
    let msg: &[u8; 43] = raw_blk[..43].try_into().unwrap();
    (
        hmac_sha256_tag16_43(keys, msg),
        client_binding(ip, user_agent),
    )
}

// ============================================================================
// Public API (Ed25519 via audited `ed25519-dalek` + fast SHA-NI/SSSE3 hot paths)
// ============================================================================

/// Challenge algorithm matching upstream Anubis policy rules.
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

/// Shared cryptographic key material (32-byte Ed25519 seed loaded via pmem/NVDIMM or cmdline).
#[derive(Clone)]
pub struct KeyRing {
    signing: SigningKey,
    verifying: VerifyingKey,
    hmac_key: [u8; 32],
    #[cfg(target_arch = "x86_64")]
    hmac_shani: [u32; 16], // [ipad_st0, ipad_st1, opad_st0, opad_st1]
}

impl KeyRing {
    pub fn from_seed(seed: [u8; 32]) -> Self {
        let signing = SigningKey::from_bytes(&seed);
        let verifying = signing.verifying_key();
        let mut h = Sha256::new();
        h.update(b"chaos-anubis-hmac-v1:");
        h.update(seed);
        let hmac_key: [u8; 32] = h.finalize().into();

        #[cfg(target_arch = "x86_64")]
        let hmac_shani = if (cpu_caps() & CAP_SHANI) != 0 {
            let mut ipad_blk = [0x36u8; 64];
            let mut opad_blk = [0x5cu8; 64];
            for (i, &k) in hmac_key.iter().enumerate() {
                ipad_blk[i] ^= k;
                opad_blk[i] ^= k;
            }
            let mut hmac_ipad = SHA256_IV;
            let mut hmac_opad = SHA256_IV;
            unsafe {
                sha256_compress_shani(
                    hmac_ipad.as_mut_ptr(),
                    ipad_blk.as_ptr(),
                    1,
                    &SHA256_CONSTS as *const Sha256ShaniConsts,
                );
                sha256_compress_shani(
                    hmac_opad.as_mut_ptr(),
                    opad_blk.as_ptr(),
                    1,
                    &SHA256_CONSTS as *const Sha256ShaniConsts,
                );
            }
            let ip_s = sha256_state_to_shani(&hmac_ipad);
            let op_s = sha256_state_to_shani(&hmac_opad);
            let mut out = [0u32; 16];
            out[..8].copy_from_slice(&ip_s);
            out[8..16].copy_from_slice(&op_s);
            out
        } else {
            [0u32; 16]
        };

        Self {
            signing,
            verifying,
            hmac_key,
            #[cfg(target_arch = "x86_64")]
            hmac_shani,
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
    #[cfg(target_arch = "x86_64")]
    if (cpu_caps() & CAP_SHANI) != 0 {
        let (hdr, hlen) = ip_binding_header(ip);
        let ua = user_agent.as_bytes();
        let top64 = unsafe {
            sha256_binding_shani(
                hdr.as_ptr(),
                hlen,
                ua.as_ptr(),
                ua.len(),
                &SHA256_CONSTS as *const Sha256ShaniConsts,
            )
        };
        return top64.to_be_bytes();
    }
    client_binding_fallback(ip, user_agent)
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
        let expires_at = now_sec.saturating_add(ttl_sec);

        #[cfg(target_arch = "x86_64")]
        if (cpu_caps() & CAP_SHANI) != 0 {
            let (hdr, hlen) = ip_binding_header(ip);
            let ua_bytes = user_agent.as_bytes();
            if hlen + ua_bytes.len() <= 247 {
                let mut raw_blk = [0u8; 64];
                raw_blk[0] = CHALLENGE_VERSION;
                raw_blk[1..9].copy_from_slice(&now_sec.to_le_bytes());
                raw_blk[9..17].copy_from_slice(&expires_at.to_le_bytes());
                raw_blk[17] = difficulty;
                raw_blk[18] = algo as u8;
                raw_blk[27..43].copy_from_slice(&nonce);
                raw_blk[43] = 0x80;
                raw_blk[62] = 0x03;
                raw_blk[63] = 0x58;

                let arg: [u64; 2] = [
                    ua_bytes.len() as u64,
                    &SHA256_CONSTS as *const Sha256ShaniConsts as u64,
                ];
                let top64 = unsafe {
                    issue_binding_and_hmac43_shani(
                        keys.hmac_shani.as_ptr(),
                        raw_blk.as_mut_ptr(),
                        hdr.as_ptr(),
                        hlen,
                        ua_bytes.as_ptr(),
                        arg.as_ptr(),
                    )
                };
                let tok = Self {
                    issued_at: now_sec,
                    expires_at,
                    difficulty,
                    algo,
                    binding: top64.to_be_bytes(),
                    nonce,
                };
                raw_blk[59] = 0;
                return (tok, base64url_encode_59(&raw_blk));
            }
        }

        let tok = Self {
            issued_at: now_sec,
            expires_at,
            difficulty,
            algo,
            binding: client_binding(ip, user_agent),
            nonce,
        };
        let encoded = tok.encode(keys);
        (tok, encoded)
    }

    pub fn encode(&self, keys: &KeyRing) -> String {
        let mut raw = [0u8; 64];
        raw[0] = CHALLENGE_VERSION;
        raw[1..9].copy_from_slice(&self.issued_at.to_le_bytes());
        raw[9..17].copy_from_slice(&self.expires_at.to_le_bytes());
        raw[17] = self.difficulty;
        raw[18] = self.algo as u8;
        raw[19..27].copy_from_slice(&self.binding);
        raw[27..43].copy_from_slice(&self.nonce);

        #[cfg(target_arch = "x86_64")]
        if (cpu_caps() & CAP_SHANI) != 0 {
            raw[43] = 0x80;
            raw[62] = 0x03;
            raw[63] = 0x58;
            unsafe {
                hmac43_tag16_shani(
                    keys.hmac_shani.as_ptr(),
                    raw.as_ptr(),
                    &SHA256_CONSTS as *const Sha256ShaniConsts,
                    raw.as_mut_ptr().add(CHALLENGE_BODY_LEN),
                );
            }
            raw[59] = 0;
            return base64url_encode_59(&raw);
        }

        let body: &[u8; 43] = raw[..43].try_into().unwrap();
        let tag = hmac_sha256_tag16_43(keys, body);
        raw[CHALLENGE_BODY_LEN..CHALLENGE_RAW_LEN].copy_from_slice(&tag);
        base64url_encode(&raw[..CHALLENGE_RAW_LEN])
    }

    pub fn verify_and_decode(
        keys: &KeyRing,
        token_str: &str,
        ip: IpAddr,
        user_agent: &str,
        now_sec: u64,
    ) -> Result<Self, VerifyError> {
        let mut raw_blk = [0u8; 64];
        if !base64url_decode_59_into(token_str, &mut raw_blk) || raw_blk[0] != CHALLENGE_VERSION {
            return Err(VerifyError::MalformedToken);
        }
        let (expected_tag, expected_binding) =
            hmac43_and_binding_in_place(keys, &raw_blk, ip, user_agent);
        if raw_blk[CHALLENGE_BODY_LEN..CHALLENGE_RAW_LEN]
            .ct_eq(&expected_tag)
            .unwrap_u8()
            != 1
        {
            return Err(VerifyError::BadSignature);
        }

        let issued_at = u64::from_le_bytes(raw_blk[1..9].try_into().unwrap());
        let expires_at = u64::from_le_bytes(raw_blk[9..17].try_into().unwrap());
        let difficulty = raw_blk[17];
        let algo = ChallengeAlgo::from_u8(raw_blk[18]).ok_or(VerifyError::MalformedToken)?;
        let mut binding = [0u8; 8];
        binding.copy_from_slice(&raw_blk[19..27]);
        let mut nonce = [0u8; 16];
        nonce.copy_from_slice(&raw_blk[27..43]);

        if now_sec > expires_at {
            return Err(VerifyError::Expired);
        }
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

#[cold]
#[inline(never)]
fn verify_pow_fast_fallback(token_str: &str, solution_nonce: &str, difficulty: u8) -> bool {
    let mut h = Sha256::new();
    h.update(token_str.as_bytes());
    h.update(b":");
    h.update(solution_nonce.as_bytes());
    let digest = h.finalize();
    has_leading_zero_nibbles(&digest, difficulty as usize)
}

/// Verify SHA-256 leading-hex-zeros proof of work:
/// `SHA256(token_str + ":" + solution_nonce)` must start with `difficulty` zero hex nibbles.
pub fn verify_pow_fast(token_str: &str, solution_nonce: &str, difficulty: u8) -> bool {
    if solution_nonce.is_empty() || solution_nonce.len() > 32 || difficulty > 64 {
        return false;
    }
    #[cfg(target_arch = "x86_64")]
    if difficulty <= 16 && (cpu_caps() & CAP_SHANI) != 0 {
        let tb = token_str.as_bytes();
        let nb = solution_nonce.as_bytes();
        let top64 = unsafe {
            sha256_pow_shani(
                tb.as_ptr(),
                tb.len(),
                nb.as_ptr(),
                nb.len(),
                &SHA256_CONSTS as *const Sha256ShaniConsts,
            )
        };
        return (top64.leading_zeros() as usize) >= ((difficulty as usize) * 4);
    }
    verify_pow_fast_fallback(token_str, solution_nonce, difficulty)
}

#[inline]
pub fn has_leading_zero_nibbles(digest: &[u8], nibbles: usize) -> bool {
    if nibbles <= 16 && digest.len() >= 8 {
        let w = u64::from_be_bytes([
            digest[0], digest[1], digest[2], digest[3], digest[4], digest[5], digest[6], digest[7],
        ]);
        return (w.leading_zeros() as usize) >= (nibbles * 4);
    }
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
    #[cfg(target_arch = "x86_64")]
    if (cpu_caps() & CAP_SHANI) != 0 {
        let tb = token_str.as_bytes();
        let prefix_len = tb.len() + 1;
        let full_blocks = prefix_len / 64;
        let rem_len = prefix_len % 64;

        let mut midstate = SHA256_IV;
        if full_blocks > 0 {
            let full_from_tb = (tb.len() / 64) * 64;
            if full_from_tb > 0 {
                unsafe {
                    sha256_compress_shani(
                        midstate.as_mut_ptr(),
                        tb.as_ptr(),
                        full_from_tb >> 6,
                        &SHA256_CONSTS as *const Sha256ShaniConsts,
                    );
                }
            }
            if full_blocks * 64 > full_from_tb {
                let mut blk = [0u8; 64];
                let left = tb.len() - full_from_tb;
                blk[..left].copy_from_slice(&tb[full_from_tb..]);
                blk[left] = b':';
                unsafe {
                    sha256_compress_shani(
                        midstate.as_mut_ptr(),
                        blk.as_ptr(),
                        1,
                        &SHA256_CONSTS as *const Sha256ShaniConsts,
                    );
                }
            }
        }

        let mut tail_base = [0u8; 128];
        if rem_len > 0 {
            let start = full_blocks * 64;
            let tb_rem = tb.len().saturating_sub(start);
            tail_base[..tb_rem].copy_from_slice(&tb[start..]);
            tail_base[tb_rem] = b':';
        }

        let mut num_buf = [0u8; 24];
        for nonce in 0u64.. {
            let s = fmt_u64_into(nonce, &mut num_buf).as_bytes();
            let mut tail = tail_base;
            let pos = rem_len + s.len();
            tail[rem_len..pos].copy_from_slice(s);
            tail[pos] = 0x80;
            let blks = if pos < 56 { 1 } else { 2 };
            let bit_len = ((prefix_len + s.len()) as u64) * 8;
            tail[blks * 64 - 8..blks * 64].copy_from_slice(&bit_len.to_be_bytes());
            let mut st = midstate;
            unsafe {
                sha256_compress_shani(
                    st.as_mut_ptr(),
                    tail.as_ptr(),
                    blks,
                    &SHA256_CONSTS as *const Sha256ShaniConsts,
                );
            }
            if difficulty <= 16 {
                let top64 = ((st[0] as u64) << 32) | (st[1] as u64);
                if (top64.leading_zeros() as usize) >= ((difficulty as usize) * 4) {
                    return nonce;
                }
            } else {
                let mut digest = [0u8; 32];
                for (dst, &w) in digest.as_chunks_mut::<4>().0.iter_mut().zip(st.iter()) {
                    *dst = w.to_be_bytes();
                }
                if has_leading_zero_nibbles(&digest, difficulty as usize) {
                    return nonce;
                }
            }
        }
        unreachable!()
    }

    let mut base = Sha256::new();
    base.update(token_str.as_bytes());
    base.update(b":");
    let mut buf = [0u8; 24];
    for nonce in 0u64.. {
        let s = fmt_u64_into(nonce, &mut buf);
        let mut h = base.clone();
        h.update(s.as_bytes());
        let digest = h.finalize();
        if has_leading_zero_nibbles(&digest, difficulty as usize) {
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
        let raw = base64url_decode_exact::<COOKIE_RAW_LEN>(cookie_val)
            .ok_or(VerifyError::MalformedToken)?;
        if raw[0] != COOKIE_VERSION {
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

const HEX_DEC: [u8; 256] = {
    let mut t = [0xFFu8; 256];
    let mut i = 0usize;
    while i < 10 {
        t[b'0' as usize + i] = i as u8;
        i += 1;
    }
    let mut j = 0usize;
    while j < 6 {
        t[b'a' as usize + j] = (10 + j) as u8;
        t[b'A' as usize + j] = (10 + j) as u8;
        j += 1;
    }
    t
};

pub fn decode_hex_32(s: &str) -> Option<[u8; 32]> {
    let s = s.trim();
    if s.len() != 64 {
        return None;
    }
    let bytes = s.as_bytes();
    let mut out = [0u8; 32];
    let mut bad = 0u8;
    for (i, dst) in out.iter_mut().enumerate() {
        let hi = HEX_DEC[bytes[i * 2] as usize];
        let lo = HEX_DEC[bytes[i * 2 + 1] as usize];
        bad |= hi | lo;
        *dst = (hi << 4) | lo;
    }
    if (bad & 0x80) != 0 {
        return None;
    }
    Some(out)
}

// ============================================================================
// Base64url (RFC 4648 §5) — SSSE3 vectorized hot path + scalar fallback
// ============================================================================

const B64_ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

const B64_DEC: [u8; 256] = {
    let mut t = [0xFFu8; 256];
    let mut i = 0usize;
    while i < 64 {
        t[B64_ALPHABET[i] as usize] = i as u8;
        i += 1;
    }
    t
};

#[cfg(target_arch = "x86_64")]
#[repr(C, align(16))]
struct B64Ssse3Consts {
    // Encode constants
    enc_shuf: [u8; 16],  // +0
    enc_mask0: [u32; 4], // +16: 0x0FC0_FC00
    enc_mul0: [u32; 4],  // +32: 0x0400_0040
    enc_mask1: [u32; 4], // +48: 0x003F_03F0
    enc_mul1: [u32; 4],  // +64: 0x0100_0010
    enc_c51: [u8; 16],   // +80
    enc_c26: [u8; 16],   // +96
    enc_c13: [u8; 16],   // +112
    enc_lut: [u8; 16],   // +128
    // Decode constants
    dec_mask_lo: [u8; 16],   // +144: 0x0F
    dec_hi_lut: [u8; 16],    // +160
    dec_lo_lut: [u8; 16],    // +176
    dec_shift_lut: [u8; 16], // +192
    dec_uscore: [u8; 16],    // +208: 0x5F
    dec_c33: [u8; 16],       // +224: 33
    dec_mul_b: [u8; 16],     // +240: [64, 1, 64, 1, ...]
    dec_mul_w: [u16; 8],     // +256: [4096, 1, 4096, 1, ...]
    dec_pack_shuf: [u8; 16], // +272
}

#[cfg(target_arch = "x86_64")]
static B64_SSSE3_CONSTS: B64Ssse3Consts = B64Ssse3Consts {
    enc_shuf: [1, 0, 2, 1, 4, 3, 5, 4, 7, 6, 8, 7, 10, 9, 11, 10],
    enc_mask0: [0x0FC0_FC00; 4],
    enc_mul0: [0x0400_0040; 4],
    enc_mask1: [0x003F_03F0; 4],
    enc_mul1: [0x0100_0010; 4],
    enc_c51: [51; 16],
    enc_c26: [26; 16],
    enc_c13: [13; 16],
    enc_lut: [
        71, 252, 252, 252, 252, 252, 252, 252, 252, 252, 252, 239, 32, 65, 0, 0,
    ],
    dec_mask_lo: [0x0F; 16],
    dec_hi_lut: [0, 0, 1, 2, 4, 24, 4, 8, 0, 0, 0, 0, 0, 0, 0, 0],
    dec_lo_lut: [10, 14, 14, 14, 14, 14, 14, 14, 14, 14, 12, 4, 4, 5, 4, 20],
    dec_shift_lut: [0, 0, 17, 4, 191, 191, 185, 185, 0, 0, 0, 0, 0, 0, 0, 0],
    dec_uscore: [0x5F; 16],
    dec_c33: [33; 16],
    dec_mul_b: [64, 1, 64, 1, 64, 1, 64, 1, 64, 1, 64, 1, 64, 1, 64, 1],
    dec_mul_w: [4096, 1, 4096, 1, 4096, 1, 4096, 1],
    dec_pack_shuf: [
        2, 1, 0, 6, 5, 4, 10, 9, 8, 14, 13, 12, 0x80, 0x80, 0x80, 0x80,
    ],
};

/// SSSE3 vectorized base64url encoder: encodes `chunks` x 12 bytes from `src` to `chunks` x 16 bytes at `dst`.
/// Caller must ensure `src` has at least `chunks * 12 + 4` readable bytes.
#[cfg(target_arch = "x86_64")]
#[unsafe(naked)]
unsafe extern "sysv64" fn b64url_encode_chunks_ssse3(
    src: *const u8,
    dst: *mut u8,
    chunks: usize,
    consts: *const B64Ssse3Consts,
) {
    // rdi = src, rsi = dst, rdx = chunks, rcx = consts
    core::arch::naked_asm!(
        "movdqa xmm8, [rcx + 0]",    // enc_shuf
        "movdqa xmm9, [rcx + 16]",   // enc_mask0
        "movdqa xmm10, [rcx + 32]",  // enc_mul0
        "movdqa xmm11, [rcx + 48]",  // enc_mask1
        "movdqa xmm12, [rcx + 64]",  // enc_mul1
        "movdqa xmm13, [rcx + 80]",  // enc_c51
        "movdqa xmm14, [rcx + 96]",  // enc_c26
        "movdqa xmm15, [rcx + 128]", // enc_lut
        "1:",
        "movdqu xmm0, [rdi]",
        "pshufb xmm0, xmm8",
        "movdqa xmm1, xmm0",
        "pand xmm0, xmm9",
        "pmulhuw xmm0, xmm10",
        "pand xmm1, xmm11",
        "pmullw xmm1, xmm12",
        "por xmm0, xmm1", // 16 x 6-bit indices
        "movdqa xmm2, xmm0",
        "psubusb xmm2, xmm13", // max(0, idx - 51)
        "movdqa xmm3, xmm14",
        "pcmpgtb xmm3, xmm0",     // 0xFF if idx < 26
        "pand xmm3, [rcx + 112]", // 13 if idx < 26 else 0
        "paddb xmm2, xmm3",       // lut_idx
        "movdqa xmm4, xmm15",
        "pshufb xmm4, xmm2", // delta
        "paddb xmm0, xmm4",  // ASCII base64url
        "movdqu [rsi], xmm0",
        "add rdi, 12",
        "add rsi, 16",
        "dec rdx",
        "jnz 1b",
        "ret",
    );
}

/// SSSE3 vectorized base64url decoder + full validator: decodes `chunks` x 16 chars from `src`
/// into `chunks` x 12 bytes at `dst` (writes 16 bytes per chunk, caller needs `chunks * 12 + 4` writable bytes).
/// Returns 0 if all chars valid, nonzero if any invalid char found.
#[cfg(target_arch = "x86_64")]
#[unsafe(naked)]
unsafe extern "sysv64" fn b64url_decode_chunks_ssse3(
    src: *const u8,
    dst: *mut u8,
    chunks: usize,
    consts: *const B64Ssse3Consts,
) -> u32 {
    // rdi = src, rsi = dst, rdx = chunks, rcx = consts
    core::arch::naked_asm!(
        "movdqa xmm8, [rcx + 144]",  // 0x0F
        "movdqa xmm9, [rcx + 160]",  // hi_lut
        "movdqa xmm10, [rcx + 176]", // lo_lut
        "movdqa xmm11, [rcx + 192]", // shift_lut
        "movdqa xmm12, [rcx + 208]", // 0x5F ('_')
        "movdqa xmm13, [rcx + 240]", // dec_mul_b
        "movdqa xmm14, [rcx + 256]", // dec_mul_w
        "movdqa xmm15, [rcx + 272]", // dec_pack_shuf
        "pxor xmm7, xmm7",           // zero
        "pxor xmm6, xmm6",           // err_acc
        "1:",
        "movdqu xmm0, [rdi]",
        "movdqa xmm1, xmm0",
        "pand xmm1, xmm8", // lo_nib = c & 0x0F
        "movdqa xmm2, xmm0",
        "psrlw xmm2, 4",
        "pand xmm2, xmm8", // hi_nib = (c >> 4) & 0x0F
        // Validate: hi_lut[hi_nib] & lo_lut[lo_nib] != 0
        "movdqa xmm3, xmm9",
        "pshufb xmm3, xmm2",
        "movdqa xmm4, xmm10",
        "pshufb xmm4, xmm1",
        "pand xmm3, xmm4",
        "pcmpeqb xmm3, xmm7", // 0xFF where invalid
        "por xmm6, xmm3",
        // Decode 6-bit values: c + shift_lut[hi_nib] + ((c == 0x5F) ? 33 : 0)
        "movdqa xmm5, xmm11",
        "pshufb xmm5, xmm2",
        "movdqa xmm3, xmm0",
        "pcmpeqb xmm3, xmm12",
        "pand xmm3, [rcx + 224]", // 33 where c == '_'
        "paddb xmm5, xmm3",
        "paddb xmm0, xmm5", // 16 x 6-bit values
        // Pack 16 x 6-bit -> 12 bytes
        "pmaddubsw xmm0, xmm13",
        "pmaddwd xmm0, xmm14",
        "pshufb xmm0, xmm15",
        "movdqu [rsi], xmm0",
        "add rdi, 16",
        "add rsi, 12",
        "dec rdx",
        "jnz 1b",
        "pmovmskb eax, xmm6",
        "ret",
    );
}

/// Specialized zero-tail SSSE3 encoder for 59-byte ChallengeToken (5 chunks = 60B -> 79 chars).
#[cfg(target_arch = "x86_64")]
#[inline]
fn base64url_encode_59(raw64: &[u8; 64]) -> String {
    if (cpu_caps() & CAP_SHANI) != 0 {
        let mut out: Vec<u8> = Vec::with_capacity(80);
        unsafe {
            b64url_encode_chunks_ssse3(raw64.as_ptr(), out.as_mut_ptr(), 5, &B64_SSSE3_CONSTS);
            out.set_len(79);
            return String::from_utf8_unchecked(out);
        }
    }
    base64url_encode(&raw64[..59])
}

pub fn base64url_encode(input: &[u8]) -> String {
    let len = input.len();
    let out_len = (len * 4).div_ceil(3);
    let mut out: Vec<u8> = Vec::with_capacity(out_len);
    let dst = out.as_mut_ptr();
    let src = input.as_ptr();
    let mut i = 0usize;
    let mut o = 0usize;

    #[cfg(target_arch = "x86_64")]
    if len >= 16 && (cpu_caps() & CAP_SHANI) != 0 {
        let chunks = (len - 4) / 12;
        if chunks > 0 {
            unsafe {
                b64url_encode_chunks_ssse3(src, dst, chunks, &B64_SSSE3_CONSTS);
            }
            i = chunks * 12;
            o = chunks * 16;
        }
    }

    unsafe {
        while i + 3 <= len {
            let v = ((*src.add(i) as u32) << 16)
                | ((*src.add(i + 1) as u32) << 8)
                | (*src.add(i + 2) as u32);
            *dst.add(o) = *B64_ALPHABET.get_unchecked(((v >> 18) & 0x3F) as usize);
            *dst.add(o + 1) = *B64_ALPHABET.get_unchecked(((v >> 12) & 0x3F) as usize);
            *dst.add(o + 2) = *B64_ALPHABET.get_unchecked(((v >> 6) & 0x3F) as usize);
            *dst.add(o + 3) = *B64_ALPHABET.get_unchecked((v & 0x3F) as usize);
            i += 3;
            o += 4;
        }
        let rem = len - i;
        if rem == 1 {
            let v = (*src.add(i) as u32) << 16;
            *dst.add(o) = *B64_ALPHABET.get_unchecked(((v >> 18) & 0x3F) as usize);
            *dst.add(o + 1) = *B64_ALPHABET.get_unchecked(((v >> 12) & 0x3F) as usize);
        } else if rem == 2 {
            let v = ((*src.add(i) as u32) << 16) | ((*src.add(i + 1) as u32) << 8);
            *dst.add(o) = *B64_ALPHABET.get_unchecked(((v >> 18) & 0x3F) as usize);
            *dst.add(o + 1) = *B64_ALPHABET.get_unchecked(((v >> 12) & 0x3F) as usize);
            *dst.add(o + 2) = *B64_ALPHABET.get_unchecked(((v >> 6) & 0x3F) as usize);
        }
        out.set_len(out_len);
        String::from_utf8_unchecked(out)
    }
}

/// Specialized SSSE3 decoder writing 59 bytes directly into a 64-byte buffer.
#[inline]
fn base64url_decode_59_into(input: &str, out64: &mut [u8; 64]) -> bool {
    let bytes = input.trim_end_matches('=').as_bytes();
    if bytes.len() != 79 {
        return false;
    }
    let src = bytes.as_ptr();
    let dst = out64.as_mut_ptr();
    let mut i = 0usize;
    let mut o = 0usize;
    let mut bad = 0u8;

    #[cfg(target_arch = "x86_64")]
    if (cpu_caps() & CAP_SHANI) != 0 {
        let err = unsafe { b64url_decode_chunks_ssse3(src, dst, 4, &B64_SSSE3_CONSTS) };
        if err != 0 {
            return false;
        }
        i = 64;
        o = 48;
    }

    unsafe {
        while i + 4 <= 79 {
            let a = *B64_DEC.get_unchecked(*src.add(i) as usize);
            let b = *B64_DEC.get_unchecked(*src.add(i + 1) as usize);
            let c = *B64_DEC.get_unchecked(*src.add(i + 2) as usize);
            let d = *B64_DEC.get_unchecked(*src.add(i + 3) as usize);
            bad |= a | b | c | d;
            let v = ((a as u32) << 18) | ((b as u32) << 12) | ((c as u32) << 6) | (d as u32);
            *dst.add(o) = ((v >> 16) & 0xFF) as u8;
            *dst.add(o + 1) = ((v >> 8) & 0xFF) as u8;
            *dst.add(o + 2) = (v & 0xFF) as u8;
            i += 4;
            o += 3;
        }
        let a = *B64_DEC.get_unchecked(*src.add(76) as usize);
        let b = *B64_DEC.get_unchecked(*src.add(77) as usize);
        let c = *B64_DEC.get_unchecked(*src.add(78) as usize);
        bad |= a | b | c;
        let v = ((a as u32) << 18) | ((b as u32) << 12) | ((c as u32) << 6);
        *dst.add(57) = ((v >> 16) & 0xFF) as u8;
        *dst.add(58) = ((v >> 8) & 0xFF) as u8;
    }
    (bad & 0x80) == 0
}

#[inline]
fn base64url_decode_exact<const N: usize>(input: &str) -> Option<[u8; N]> {
    let bytes = input.trim_end_matches('=').as_bytes();
    let expected_len = (N * 4).div_ceil(3);
    if bytes.len() != expected_len {
        return None;
    }
    let mut out = [0u8; N];
    let mut bad = 0u8;
    let src = bytes.as_ptr();
    let dst = out.as_mut_ptr();
    let mut i = 0usize;
    let mut o = 0usize;

    #[cfg(target_arch = "x86_64")]
    if N >= 16 && (cpu_caps() & CAP_SHANI) != 0 {
        let chunks = (N - 4) / 12;
        if chunks > 0 {
            let err = unsafe { b64url_decode_chunks_ssse3(src, dst, chunks, &B64_SSSE3_CONSTS) };
            if err != 0 {
                return None;
            }
            i = chunks * 16;
            o = chunks * 12;
        }
    }

    unsafe {
        while i + 4 <= expected_len {
            let a = *B64_DEC.get_unchecked(*src.add(i) as usize);
            let b = *B64_DEC.get_unchecked(*src.add(i + 1) as usize);
            let c = *B64_DEC.get_unchecked(*src.add(i + 2) as usize);
            let d = *B64_DEC.get_unchecked(*src.add(i + 3) as usize);
            bad |= a | b | c | d;
            let v = ((a as u32) << 18) | ((b as u32) << 12) | ((c as u32) << 6) | (d as u32);
            *dst.add(o) = ((v >> 16) & 0xFF) as u8;
            *dst.add(o + 1) = ((v >> 8) & 0xFF) as u8;
            *dst.add(o + 2) = (v & 0xFF) as u8;
            i += 4;
            o += 3;
        }
        let rem = expected_len - i;
        if rem == 2 {
            let a = *B64_DEC.get_unchecked(*src.add(i) as usize);
            let b = *B64_DEC.get_unchecked(*src.add(i + 1) as usize);
            bad |= a | b;
            let v = ((a as u32) << 18) | ((b as u32) << 12);
            *dst.add(o) = ((v >> 16) & 0xFF) as u8;
        } else if rem == 3 {
            let a = *B64_DEC.get_unchecked(*src.add(i) as usize);
            let b = *B64_DEC.get_unchecked(*src.add(i + 1) as usize);
            let c = *B64_DEC.get_unchecked(*src.add(i + 2) as usize);
            bad |= a | b | c;
            let v = ((a as u32) << 18) | ((b as u32) << 12) | ((c as u32) << 6);
            *dst.add(o) = ((v >> 16) & 0xFF) as u8;
            *dst.add(o + 1) = ((v >> 8) & 0xFF) as u8;
        }
    }
    if (bad & 0x80) != 0 {
        return None;
    }
    Some(out)
}

pub fn base64url_decode(input: &str) -> Option<Vec<u8>> {
    let bytes = input.trim_end_matches('=').as_bytes();
    if bytes.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::with_capacity((bytes.len() * 3) / 4);
    let mut bad = 0u8;
    let mut i = 0usize;
    while i + 4 <= bytes.len() {
        let a = B64_DEC[bytes[i] as usize];
        let b = B64_DEC[bytes[i + 1] as usize];
        let c = B64_DEC[bytes[i + 2] as usize];
        let d = B64_DEC[bytes[i + 3] as usize];
        bad |= a | b | c | d;
        let v = ((a as u32) << 18) | ((b as u32) << 12) | ((c as u32) << 6) | (d as u32);
        out.push(((v >> 16) & 0xFF) as u8);
        out.push(((v >> 8) & 0xFF) as u8);
        out.push((v & 0xFF) as u8);
        i += 4;
    }
    let rem = bytes.len() - i;
    if rem == 2 {
        let a = B64_DEC[bytes[i] as usize];
        let b = B64_DEC[bytes[i + 1] as usize];
        bad |= a | b;
        let v = ((a as u32) << 18) | ((b as u32) << 12);
        out.push(((v >> 16) & 0xFF) as u8);
    } else if rem == 3 {
        let a = B64_DEC[bytes[i] as usize];
        let b = B64_DEC[bytes[i + 1] as usize];
        let c = B64_DEC[bytes[i + 2] as usize];
        bad |= a | b | c;
        let v = ((a as u32) << 18) | ((b as u32) << 12) | ((c as u32) << 6);
        out.push(((v >> 16) & 0xFF) as u8);
        out.push(((v >> 8) & 0xFF) as u8);
    }
    if (bad & 0x80) != 0 {
        return None;
    }
    Some(out)
}

#[cfg(test)]
mod crypto_parity_tests {
    use super::*;

    #[test]
    fn shani_matches_reference_all_lengths() {
        let ip4 = IpAddr::V4([198, 51, 100, 77]);
        let ip6 = IpAddr::V6([0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 1]);
        for len in [
            0usize, 1, 31, 45, 49, 50, 55, 56, 63, 64, 65, 113, 114, 119, 120, 128, 255, 1014,
            1018, 1024, 1500,
        ] {
            let ua: String = (0..len)
                .map(|i| (b'!' + ((i * 37 + 13) % 90) as u8) as char)
                .collect();
            assert_eq!(
                client_binding(ip4, &ua),
                client_binding_fallback(ip4, &ua),
                "client_binding v4 mismatch at ua_len={len}"
            );
            assert_eq!(
                client_binding(ip6, &ua),
                client_binding_fallback(ip6, &ua),
                "client_binding v6 mismatch at ua_len={len}"
            );
            for nonce in ["0", "42", "999999", "12345678901234567890123456789012"] {
                for diff in [0u8, 1, 2, 4, 16, 17] {
                    assert_eq!(
                        verify_pow_fast(&ua, nonce, diff),
                        verify_pow_fast_fallback(&ua, nonce, diff),
                        "verify_pow_fast mismatch at tok_len={len} nonce_len={} diff={diff}",
                        nonce.len()
                    );
                }
            }
        }
    }

    #[test]
    fn b64url_ssse3_and_hmac_parity() {
        for len in 0..=100usize {
            let mut data = Vec::with_capacity(len);
            for i in 0..len {
                data.push(((i * 73 + len) & 0xFF) as u8);
            }
            let enc = base64url_encode(&data);
            let dec = base64url_decode(&enc).expect("decode");
            assert_eq!(dec, data, "b64 roundtrip len={len}");
        }
        let sample59 = [0xA5u8; 59];
        let enc59 = base64url_encode(&sample59);
        assert_eq!(base64url_decode_exact::<59>(&enc59), Some(sample59));
        for bad_byte in 0u8..=255 {
            if B64_DEC[bad_byte as usize] != 0xFF || bad_byte == b'=' {
                continue;
            }
            let mut mut_bytes = enc59.as_bytes().to_vec();
            mut_bytes[5] = bad_byte;
            if let Ok(s) = core::str::from_utf8(&mut_bytes) {
                assert_eq!(
                    base64url_decode_exact::<59>(s),
                    None,
                    "accepted bad byte {bad_byte:#x}"
                );
            }
        }
        let kr = KeyRing::from_seed([0x55; 32]);
        let msg = [0x3Cu8; 43];
        assert_eq!(
            hmac_sha256_tag16_43(&kr, &msg),
            hmac_sha256_tag16_43_fallback(&kr, &msg)
        );
        let ip = IpAddr::V6([0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 1]);
        for ua_len in [0usize, 5, 40, 80, 115, 180, 300] {
            let ua: String = (0..ua_len)
                .map(|i| (b'a' + (i % 26) as u8) as char)
                .collect();
            let (tok, tok_str) = ChallengeToken::issue(
                &kr,
                1_797_345_600,
                300,
                4,
                ChallengeAlgo::Fast,
                ip,
                &ua,
                [9u8; 16],
            );
            let dec = ChallengeToken::verify_and_decode(&kr, &tok_str, ip, &ua, 1_797_345_610)
                .expect("verify token");
            assert_eq!(dec, tok, "token mismatch at ua_len={ua_len}");
        }
    }
}
