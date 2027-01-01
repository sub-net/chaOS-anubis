---
title: "chaOS-anubis SPOE, Pmem, and L2 Protocol"
summary: "SPOP v2.0 frame types, ANUBPM01 double-buffered pmem layout, 0x88B5 replay wire codecs, HAProxy integration, and Prometheus metrics."
nav_group: "Appliances"
nav_order: 25
tags: ["chaos", "anubis", "spop", "spoe", "pmem", "l2-fabric", "metrics"]
slug: "anubis-protocol"
---

# chaOS-anubis SPOE, Pmem, and L2 Protocol

This reference documents the wire protocols, persistent policy format, HAProxy integration, and metrics exposed by `chaOS-anubis`.

## HAProxy SPOP v2.0 Protocol (`spoe.rs`)

`crates/anubis-core/src/spoe.rs` implements binary SPOP v2.0 (`MAX_FRAME_SIZE = 16,384` bytes, 4-byte big-endian length prefix):

- **Frame types:** `HAPROXY-HELLO (1)` / `AGENT-HELLO (101)`, `HAPROXY-DISCONNECT (2)` / `AGENT-DISCONNECT (102)`, and `NOTIFY (3)` / `ACK (103)`.
- **Frame flags:** `FRAME_FLAG_FIN = 0x1`, `FRAME_FLAG_ABORT = 0x2`.
- **Variable output:** Uses `ACTION_SET_VAR (1)` with `VAR_SCOPE_TXN (2)` and prefix `anubis`.
- **Decision codes (`txn.anubis.action`):** `0` = `Allow`, `1` = `Challenge`, `2` = `Deny`.

Additional response variables include `txn.anubis.rule`, `txn.anubis.weight`, `txn.anubis.difficulty`, and `txn.anubis.algo` (`"fast"`, `"metarefresh"`, or `""`).

### Required HAProxy `req.fhdr()` Rule

In `deploy/spoe-anubis.conf`, pass `ua=req.fhdr(user-agent)`, `cookie=req.fhdr(cookie)`, and `sec_ch_ua=req.fhdr(sec-ch-ua)`. HAProxy's `req.hdr()` splits on commas (such as `(KHTML, like Gecko)`) and corrupts User-Agent strings.

Use `deploy/haproxy-anubis.cfg.snippet` to start in shadow canary mode (`txn.anubis_shadow`) before routing `CHALLENGE (1)` traffic to `bk_chaos_anubis_http`.

## Double-Buffered Hot Policy Image (`ANUBPM01`)

`crates/anubis-core/src/pmem_feed.rs` maps a shared `virtio-pmem` or ACPI `NFIT` `nvdimm` file:

- **Global header (`64 B` at offset `0`):** Magic `b"ANUBPM01"` (`0..8`), `AtomicU64` `generation` (`8..16`), and `u32` `slot_size` (`16..20`, default `512 KiB`).
- **Two alternating slots:** Slot `0` (even generations) starts at offset `64`. Slot `1` (odd generations) starts at offset `64 + slot_size`.
- **Slot header (`80 B`):** `slot_gen` (`0..8`), `epoch_sec` (`8..16`), `has_key` (`16..20`), 32-byte `key_seed` (`24..56`), `deny_v4_count` (`56..60`), `deny_v6_count` (`60..64`), `allow_v4_count` (`64..68`), `allow_v6_count` (`68..72`), and truncated SHA-256 `expected_hash` (`72..80`).
- **Records:** `CIDR4_RECORD_LEN = 8` bytes and `CIDR6_RECORD_LEN = 20` bytes.

The host tool `anubis-ctl pmem-write` writes the inactive slot, fences, and publishes `generation + 1` with `Release` ordering. The unikernel checks `generation` with `Acquire` ordering and verifies the slot hash before swapping policy live.

## Raw Layer-2 Replay Ring (`0x88B5`)

`crates/anubis-core/src/replay.rs` stores consumed challenge nonces in a fixed `65,536`-slot open-addressed table (`DEFAULT_REPLAY_SLOTS = 65_536`). It evicts expired entries automatically to keep heap usage bounded.

| Message Type | ID | Wire Payload Bytes | Purpose |
| :--- | ---: | ---: | :--- |
| `MSG_REPLAY_ADD` | `1` | `24 B` | Broadcast a solved 16-byte challenge nonce and expiry |
| `MSG_HONEYPOT_HIT` | `2` | `25 B` | Share a honeypot client IP across peer nodes |
| `MSG_CLOCK_SYNC` | `3` | `8 B` | Synchronize Unix epoch seconds across nodes |

## Runtime `-append` Options and Endpoints

Pass IPv6 documentation-style addresses such as `ip=2001:db8:100::31/64 gw=2001:db8:100::1 spoe_port=9000 http_port=8930 cluster=10`. Supported keys: `ip`, `gw`, `spoe_port`, `http_port`, `cluster`, `challenge_ttl` (`300 s`), `cookie_ttl` (`604800 s`), `difficulty` (`1..=8`, default `4`), `kroki_hosts`, and fallback `key` (`64` hex chars).

HTTP listener endpoints (`:8930`):

- `GET /healthz`: JSON status (`pmem_gen`, `pmem_deny_cidrs`, `l2_rx`, `l2_tx`, `replay_active`). Internal probes only.
- `GET /metrics`: Prometheus text format. Internal probes only.
- `GET /robots.txt`: Built-in crawler policy.
- `GET /.anubis/verify` and `GET /.anubis/honeypot/*`: PoW verification and tarpit endpoints.

Both `/healthz` and `/metrics` respond only when `is_internal_probe` is true (empty `X-Real-IP`, or a resolved client IP that is loopback or allowlisted). The client IP comes from `X-Real-IP`, falling back to the socket peer IP. External callers receive a challenge.

### Prometheus Metrics

- Counters: `chaos_anubis_spoe_requests_total{action="allow|challenge|deny"}`, `chaos_anubis_spoe_cookie_pass_total`, `chaos_anubis_http_requests_total`, `chaos_anubis_challenges_issued_total`, `chaos_anubis_challenges_verified_total`, `chaos_anubis_challenges_failed_total`, `chaos_anubis_replays_blocked_total`, `chaos_anubis_honeypot_hits_total`, `chaos_anubis_l2_tx_frames_total`, `chaos_anubis_l2_rx_frames_total`, `chaos_anubis_l2_replays_synced_total`.
- Gauges: `chaos_anubis_pmem_generation`, `chaos_anubis_pmem_deny_cidrs`, `chaos_anubis_replay_entries`, `chaos_anubis_pow_difficulty`, `chaos_anubis_uptime_seconds`, `chaos_anubis_heap_used_bytes`.

## Related Pages

- [chaOS-anubis (SPOE PoW Gate)](/chaos/anubis)
- [Raw Layer-2 Fabric and NFSv3 Client](/chaos/l2-fabric-and-nfsv3)
- [Proxmox VFIO, NVDIMM, and ivshmem-plain](/infra/proxmox-vfio)
