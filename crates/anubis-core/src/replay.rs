//! Fixed-memory solved-challenge replay ring and VLAN 3120 raw Layer-2 (`0x88B5`) wire codec.

use alloc::vec;
use alloc::vec::Vec;

use crate::net_types::IpAddr;

/// Raw L2 `0x88B5` message type: replicate a consumed challenge nonce.
pub const MSG_REPLAY_ADD: u8 = 1;
/// Raw L2 `0x88B5` message type: replicate a honeypot hit IP across nodes.
pub const MSG_HONEYPOT_HIT: u8 = 2;
/// Raw L2 `0x88B5` message type: synchronize wall-clock Unix epoch seconds.
pub const MSG_CLOCK_SYNC: u8 = 3;

pub const REPLAY_ADD_WIRE_LEN: usize = 24;
pub const HONEYPOT_HIT_WIRE_LEN: usize = 25;
pub const CLOCK_SYNC_WIRE_LEN: usize = 8;

/// Default fixed capacity: 65,536 slots (~1.5 MiB RAM, zero unbounded growth).
pub const DEFAULT_REPLAY_SLOTS: usize = 65_536;

#[derive(Clone, Copy, Default)]
struct ReplaySlot {
    nonce: [u8; 16],
    expires_at: u64,
}

/// Fixed-capacity open-addressed hash table with automatic expiry eviction.
///
/// Guarantees O(1) bounded lookup/insert without heap growth under flood conditions.
pub struct ReplayRing {
    slots: Vec<ReplaySlot>,
    mask: usize,
    active_estimate: usize,
}

impl ReplayRing {
    /// Create a replay ring with `capacity_pow2` slots (rounded up to power of two, min 64).
    pub fn with_capacity(capacity_pow2: usize) -> Self {
        let cap = capacity_pow2.max(64).next_power_of_two();
        Self {
            slots: vec![ReplaySlot::default(); cap],
            mask: cap - 1,
            active_estimate: 0,
        }
    }

    pub fn capacity(&self) -> usize {
        self.slots.len()
    }

    pub fn active_estimate(&self) -> usize {
        self.active_estimate
    }

    #[inline]
    fn bucket_of(nonce: &[u8; 16], mask: usize) -> usize {
        let h = u64::from_le_bytes([
            nonce[0], nonce[1], nonce[2], nonce[3], nonce[4], nonce[5], nonce[6], nonce[7],
        ]);
        (h as usize) & mask
    }

    /// Check if `nonce` is already present and unexpired. If not, insert it.
    ///
    /// Returns `true` if the nonce is fresh (newly recorded), `false` if it is a replay.
    pub fn record_if_fresh(&mut self, nonce: [u8; 16], expires_at: u64, now_sec: u64) -> bool {
        let start = Self::bucket_of(&nonce, self.mask);
        let probe_limit = 8.min(self.slots.len());
        let mut free_idx: Option<usize> = None;
        let mut oldest_idx = start;
        let mut oldest_exp = u64::MAX;

        for step in 0..probe_limit {
            let idx = (start + step) & self.mask;
            let slot = self.slots[idx];
            if slot.expires_at > now_sec {
                if slot.nonce == nonce {
                    return false;
                }
                if slot.expires_at < oldest_exp {
                    oldest_exp = slot.expires_at;
                    oldest_idx = idx;
                }
            } else if free_idx.is_none() {
                free_idx = Some(idx);
            }
        }

        let target = free_idx.unwrap_or(oldest_idx);
        let was_live = self.slots[target].expires_at > now_sec;
        self.slots[target] = ReplaySlot { nonce, expires_at };
        if !was_live {
            self.active_estimate = (self.active_estimate + 1).min(self.slots.len());
        }
        true
    }

    /// Recompute exact count of live unexpired entries (used periodically or on `/metrics`).
    pub fn count_live(&mut self, now_sec: u64) -> usize {
        let live = self.slots.iter().filter(|s| s.expires_at > now_sec).count();
        self.active_estimate = live;
        live
    }
}

pub fn encode_replay_add(nonce: [u8; 16], expires_at: u64) -> [u8; REPLAY_ADD_WIRE_LEN] {
    let mut out = [0u8; REPLAY_ADD_WIRE_LEN];
    out[..16].copy_from_slice(&nonce);
    out[16..24].copy_from_slice(&expires_at.to_le_bytes());
    out
}

pub fn decode_replay_add(payload: &[u8]) -> Option<([u8; 16], u64)> {
    if payload.len() != REPLAY_ADD_WIRE_LEN {
        return None;
    }
    let mut nonce = [0u8; 16];
    nonce.copy_from_slice(&payload[..16]);
    let expires_at = u64::from_le_bytes(payload[16..24].try_into().unwrap());
    Some((nonce, expires_at))
}

pub fn encode_honeypot_hit(ip: IpAddr, seen_at: u64) -> [u8; HONEYPOT_HIT_WIRE_LEN] {
    let mut out = [0u8; HONEYPOT_HIT_WIRE_LEN];
    let (fam, bytes) = ip.to_wire_bytes();
    out[0] = fam;
    out[1..17].copy_from_slice(&bytes);
    out[17..25].copy_from_slice(&seen_at.to_le_bytes());
    out
}

pub fn decode_honeypot_hit(payload: &[u8]) -> Option<(IpAddr, u64)> {
    if payload.len() != HONEYPOT_HIT_WIRE_LEN {
        return None;
    }
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&payload[1..17]);
    let ip = IpAddr::from_wire_bytes(payload[0], bytes)?;
    let seen_at = u64::from_le_bytes(payload[17..25].try_into().unwrap());
    Some((ip, seen_at))
}

pub fn encode_clock_sync(epoch_sec: u64) -> [u8; CLOCK_SYNC_WIRE_LEN] {
    epoch_sec.to_le_bytes()
}

pub fn decode_clock_sync(payload: &[u8]) -> Option<u64> {
    if payload.len() != CLOCK_SYNC_WIRE_LEN {
        return None;
    }
    Some(u64::from_le_bytes(payload[..8].try_into().unwrap()))
}
