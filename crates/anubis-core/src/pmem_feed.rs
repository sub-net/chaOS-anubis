//! Lock-free double-buffered `virtio-pmem` hot policy & key feed (`ANUBPM01`).
//!
//! Layout in host-shared `virtio-pmem` aperture (`share=on`):
//! - Offset `0..64`: global header (`magic`, `AtomicU64 generation`, `slot_size`)
//! - Offset `64 .. 64 + slot_size`: Slot 0 (even generations)
//! - Offset `64 + slot_size .. 64 + 2 * slot_size`: Slot 1 (odd generations)
//!
//! Host writers populate the inactive slot, flush/fence, and publish `generation + 1` with
//! `Release` ordering. The Ring-0 unikernel polls `generation` with `Acquire` ordering (< 1 us)
//! and verifies the slot's generation + truncated SHA-256 digest before swapping its live policy.

use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering, fence};
use sha2::{Digest, Sha256};

use crate::net_types::{Cidr4, Cidr6};

pub const PMEM_MAGIC: [u8; 8] = *b"ANUBPM01";
pub const GLOBAL_HEADER_LEN: usize = 64;
pub const SLOT_HEADER_LEN: usize = 80;
pub const DEFAULT_SLOT_SIZE: usize = 512 * 1024;
pub const MIN_PMEM_BYTES: usize = GLOBAL_HEADER_LEN + 2 * 4096;

const CIDR4_RECORD_LEN: usize = 8;
const CIDR6_RECORD_LEN: usize = 20;

/// Snapshot loaded from a consistent `virtio-pmem` slot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PmemSnapshot {
    pub generation: u64,
    pub epoch_sec: u64,
    pub key_seed: Option<[u8; 32]>,
    pub deny_v4: Vec<Cidr4>,
    pub deny_v6: Vec<Cidr6>,
    pub allow_v4: Vec<Cidr4>,
    pub allow_v6: Vec<Cidr6>,
}

/// Read the current published generation without copying any slot bytes (< 10 ns).
pub fn read_generation(aperture: &[u8]) -> Option<(u64, usize)> {
    if aperture.len() < MIN_PMEM_BYTES || aperture[..8] != PMEM_MAGIC {
        return None;
    }
    let gen_ptr = unsafe { aperture.as_ptr().add(8) as *const AtomicU64 };
    let generation = unsafe { (*gen_ptr).load(Ordering::Acquire) };
    let slot_size = u32::from_le_bytes(aperture[16..20].try_into().unwrap()) as usize;
    if slot_size < SLOT_HEADER_LEN || GLOBAL_HEADER_LEN + 2 * slot_size > aperture.len() {
        return None;
    }
    Some((generation, slot_size))
}

/// Attempt a tear-free read of the active slot if `generation > last_seen_gen`.
pub fn poll_snapshot(aperture: &[u8], last_seen_gen: u64) -> Option<PmemSnapshot> {
    let (gen1, slot_size) = read_generation(aperture)?;
    if gen1 == 0 || gen1 <= last_seen_gen {
        return None;
    }

    let slot_idx = (gen1 & 1) as usize;
    let slot_off = GLOBAL_HEADER_LEN + slot_idx * slot_size;
    let slot = &aperture[slot_off..slot_off + slot_size];

    let slot_gen = u64::from_le_bytes(slot[0..8].try_into().unwrap());
    if slot_gen != gen1 {
        return None;
    }
    let epoch_sec = u64::from_le_bytes(slot[8..16].try_into().unwrap());
    let has_key = u32::from_le_bytes(slot[16..20].try_into().unwrap()) != 0;
    let mut key_seed = [0u8; 32];
    key_seed.copy_from_slice(&slot[24..56]);
    let deny_v4_count = u32::from_le_bytes(slot[56..60].try_into().unwrap()) as usize;
    let deny_v6_count = u32::from_le_bytes(slot[60..64].try_into().unwrap()) as usize;
    let allow_v4_count = u32::from_le_bytes(slot[64..68].try_into().unwrap()) as usize;
    let allow_v6_count = u32::from_le_bytes(slot[68..72].try_into().unwrap()) as usize;
    let expected_hash = &slot[72..80];

    let body_bytes = deny_v4_count
        .checked_mul(CIDR4_RECORD_LEN)?
        .checked_add(deny_v6_count.checked_mul(CIDR6_RECORD_LEN)?)?
        .checked_add(allow_v4_count.checked_mul(CIDR4_RECORD_LEN)?)?
        .checked_add(allow_v6_count.checked_mul(CIDR6_RECORD_LEN)?)?;
    let total_used = SLOT_HEADER_LEN.checked_add(body_bytes)?;
    if total_used > slot.len() {
        return None;
    }

    let digest = slot_digest(&slot[..72], &slot[SLOT_HEADER_LEN..total_used]);
    if &digest[..8] != expected_hash {
        return None;
    }

    let mut pos = SLOT_HEADER_LEN;
    let deny_v4 = decode_v4_list(slot, &mut pos, deny_v4_count)?;
    let deny_v6 = decode_v6_list(slot, &mut pos, deny_v6_count)?;
    let allow_v4 = decode_v4_list(slot, &mut pos, allow_v4_count)?;
    let allow_v6 = decode_v6_list(slot, &mut pos, allow_v6_count)?;

    fence(Ordering::Acquire);
    let (gen2, _) = read_generation(aperture)?;
    if gen2 != gen1 {
        return None;
    }

    Some(PmemSnapshot {
        generation: gen1,
        epoch_sec,
        key_seed: has_key.then_some(key_seed),
        deny_v4,
        deny_v6,
        allow_v4,
        allow_v6,
    })
}

/// Publish a new snapshot into a host-writable `virtio-pmem` image buffer.
pub fn write_snapshot(
    aperture: &mut [u8],
    epoch_sec: u64,
    key_seed: Option<[u8; 32]>,
    deny_v4: &[Cidr4],
    deny_v6: &[Cidr6],
    allow_v4: &[Cidr4],
    allow_v6: &[Cidr6],
) -> Option<u64> {
    if aperture.len() < MIN_PMEM_BYTES {
        return None;
    }

    let (prev_gen, slot_size) = if aperture[..8] == PMEM_MAGIC {
        read_generation(aperture)?
    } else {
        let max_slot = (aperture.len() - GLOBAL_HEADER_LEN) / 2;
        let ss = max_slot.min(DEFAULT_SLOT_SIZE);
        if ss < SLOT_HEADER_LEN {
            return None;
        }
        aperture[..GLOBAL_HEADER_LEN].fill(0);
        aperture[..8].copy_from_slice(&PMEM_MAGIC);
        aperture[16..20].copy_from_slice(&(ss as u32).to_le_bytes());
        (0u64, ss)
    };

    let next_gen = prev_gen.checked_add(1)?;
    let body_bytes = deny_v4.len() * CIDR4_RECORD_LEN
        + deny_v6.len() * CIDR6_RECORD_LEN
        + allow_v4.len() * CIDR4_RECORD_LEN
        + allow_v6.len() * CIDR6_RECORD_LEN;
    let total_used = SLOT_HEADER_LEN + body_bytes;
    if total_used > slot_size {
        return None;
    }

    let slot_idx = (next_gen & 1) as usize;
    let slot_off = GLOBAL_HEADER_LEN + slot_idx * slot_size;
    let slot = &mut aperture[slot_off..slot_off + slot_size];

    slot[..SLOT_HEADER_LEN].fill(0);
    slot[0..8].copy_from_slice(&next_gen.to_le_bytes());
    slot[8..16].copy_from_slice(&epoch_sec.to_le_bytes());
    slot[16..20].copy_from_slice(&(u32::from(key_seed.is_some())).to_le_bytes());
    if let Some(seed) = key_seed {
        slot[24..56].copy_from_slice(&seed);
    }
    slot[56..60].copy_from_slice(&(deny_v4.len() as u32).to_le_bytes());
    slot[60..64].copy_from_slice(&(deny_v6.len() as u32).to_le_bytes());
    slot[64..68].copy_from_slice(&(allow_v4.len() as u32).to_le_bytes());
    slot[68..72].copy_from_slice(&(allow_v6.len() as u32).to_le_bytes());

    let mut pos = SLOT_HEADER_LEN;
    for c in deny_v4 {
        slot[pos..pos + 4].copy_from_slice(&c.octets());
        slot[pos + 4] = c.prefix;
        slot[pos + 5..pos + 8].fill(0);
        pos += CIDR4_RECORD_LEN;
    }
    for c in deny_v6 {
        slot[pos..pos + 16].copy_from_slice(&c.octets());
        slot[pos + 16] = c.prefix;
        slot[pos + 17..pos + 20].fill(0);
        pos += CIDR6_RECORD_LEN;
    }
    for c in allow_v4 {
        slot[pos..pos + 4].copy_from_slice(&c.octets());
        slot[pos + 4] = c.prefix;
        slot[pos + 5..pos + 8].fill(0);
        pos += CIDR4_RECORD_LEN;
    }
    for c in allow_v6 {
        slot[pos..pos + 16].copy_from_slice(&c.octets());
        slot[pos + 16] = c.prefix;
        slot[pos + 17..pos + 20].fill(0);
        pos += CIDR6_RECORD_LEN;
    }

    let digest = slot_digest(&slot[..72], &slot[SLOT_HEADER_LEN..total_used]);
    slot[72..80].copy_from_slice(&digest[..8]);

    fence(Ordering::Release);
    let gen_ptr = unsafe { aperture.as_mut_ptr().add(8) as *const AtomicU64 };
    unsafe { (*gen_ptr).store(next_gen, Ordering::Release) };
    Some(next_gen)
}

fn slot_digest(hdr_prefix: &[u8], body: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(PMEM_MAGIC);
    h.update(hdr_prefix);
    h.update(body);
    h.finalize().into()
}

fn decode_v4_list(slot: &[u8], pos: &mut usize, count: usize) -> Option<Vec<Cidr4>> {
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let p = *pos;
        let prefix = slot[p + 4];
        if prefix > 32 {
            return None;
        }
        out.push(Cidr4::new(
            [slot[p], slot[p + 1], slot[p + 2], slot[p + 3]],
            prefix,
        ));
        *pos += CIDR4_RECORD_LEN;
    }
    Some(out)
}

fn decode_v6_list(slot: &[u8], pos: &mut usize, count: usize) -> Option<Vec<Cidr6>> {
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let p = *pos;
        let prefix = slot[p + 16];
        if prefix > 128 {
            return None;
        }
        let mut octets = [0u8; 16];
        octets.copy_from_slice(&slot[p..p + 16]);
        out.push(Cidr6::new(octets, prefix));
        *pos += CIDR6_RECORD_LEN;
    }
    Some(out)
}
