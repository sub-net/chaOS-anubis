---
title: "chaOS-anubis (SPOE PoW Gate)"
summary: "Ring-0 PVH anti-bot proof-of-work gate behind HAProxy SPOE v2.0 with Ed25519 cookies, raw L2 replay sync, and pmem hot reload."
nav_group: "Appliances"
nav_order: 20
tags: ["chaos", "anubis", "spoe", "haproxy", "pow", "ed25519", "l2-fabric"]
slug: "anubis"
---

# chaOS-anubis

**chaOS-anubis** is a `#![no_std]` Rust PVH unikernel anti-bot proof-of-work gate on [chaOS](/chaos/overview) that sits behind HAProxy 3.x via SPOP v2.0 (SPOE). Zero Linux kernel, zero libc, zero external Redis/Valkey cluster.

Source repository: [git.exil.es/chaos/chaOS-anubis](https://git.exil.es/chaos/chaOS-anubis) (MITNC-1.1). Inspired by TecharoHQ's upstream [Anubis](https://anubis.techaro.lol).

## Architecture

![chaOS-anubis Architecture](./architecture.svg)

- **Footprint:** `~909 KiB` release `x86_64-unknown-none` PVH ELF, **`~13-17 ms`** cold KVM boot, **`6.1 MiB`** fixed heap (`4 MiB` RX/TX buffers for `64+64=128` socket slots + `~1.5 MiB` replay ring), `<2%` vCPU under live edge traffic (MSI-X RX IRQ idle).
- **Split control plane:** HAProxy sends `~200 B` of request metadata to `:9000` over IPv6 (**`~0.14 ms`** measured RTT) and receives `ALLOW (0)`, `CHALLENGE (1)`, or `DENY (2)`. Allowed traffic goes straight from HAProxy to your origin backend with no response buffering or smuggling surface.
- **Challenge HTTP listener (`:8930`):** Handles only `CHALLENGE` hits and `/.anubis/*`, serving a WebCrypto SHA-256 PoW solver (`fast`) or `<meta http-equiv="refresh">` (`metarefresh`), verifying at `/.anubis/verify`, issuing stateless Ed25519 pass cookies (`anubis-chaos-auth`), and serving `/robots.txt`, `/healthz`, `/metrics`, and `/.anubis/honeypot/*`.
- **Stateless cookies + raw L2 replay ring:** HMAC-SHA256 challenge tokens and Ed25519 cookies verify across any node sharing the 32-byte seed. Solved challenge nonces live in a `65,536`-slot open-addressed replay table synced over raw Layer-2 `0x88B5` frames (`MTU 9000`).
- **Hot policy reload (`ANUBPM01`):** Double-buffered `virtio-pmem` or ACPI `NFIT` `nvdimm` snapshots (`64 B` header + `2 x 512 KiB` slots) reload allowlists, deny CIDRs, and keys in `<10 ns` (`Acquire` load) with zero VM restart.

## Quick Verification

```bash
rustup target add x86_64-unknown-none
cargo test --locked
./scripts/qemu-anubis-proof.sh
./scripts/qemu-anubis-l2-proof.sh
```

## Build PVH ELF and Seed Policy Image

```bash
PVH_LD="$(cargo metadata --locked --format-version 1 | python3 -c 'import sys,json,os; pkgs=json.load(sys.stdin)["packages"]; p=[x["manifest_path"] for x in pkgs if x["name"]=="chaos"][0]; print(os.path.join(os.path.dirname(p),"pvh.ld"))')"

RUSTFLAGS="-C link-arg=-T${PVH_LD} -C relocation-model=static -C llvm-args=-align-all-functions=5" \
  cargo build --release --locked -p chaos-anubis \
    --target x86_64-unknown-none --no-default-features --features pvh

cargo build --release --locked -p anubis-ctl

KEY_HEX="$(openssl rand -hex 32)"
./target/release/anubis-ctl pmem-write /var/lib/chaos/nvdimm/vm-9905.img \
  --size-mib 4 --key-hex "$KEY_HEX" \
  --allow 2001:db8::/32 --deny-file /etc/chaos-anubis/deny-cidrs.txt
```

## HAProxy Configuration Note

Always use `req.fhdr(user-agent)`, `req.fhdr(cookie)`, and `req.fhdr(sec-ch-ua)` in `spoe-anubis.conf`. HAProxy's `req.hdr()` splits on commas (such as inside `(KHTML, like Gecko)`), truncating browser User-Agents. Start in shadow mode first (`txn.anubis_shadow`) before enabling enforcement.

See [Anubis Protocol](/chaos/anubis-protocol) for SPOP v2.0 frames, `ANUBPM01` pmem layout, `0x88B5` replay messages, and metrics.
