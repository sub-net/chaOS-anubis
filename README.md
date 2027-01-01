# chaOS-anubis

Ring-0 `#![no_std]` Rust PVH unikernel anti-bot proof-of-work gate built on [chaOS](https://git.exil.es/chaos/chaOS), designed to sit behind HAProxy via SPOP v2.0 (SPOE) with zero Linux kernel, zero libc, and zero external Redis/Valkey cluster.

![chaOS-anubis Architecture](docs/architecture.svg)

- **Binary and boot time:** ~909 KiB release `x86_64-unknown-none` PVH ELF (`-kernel chaos-anubis-pvh.elf`), ~13–17 ms cold KVM boot, ~3.8 MiB fixed Ring-0 heap, <2% vCPU under live edge traffic (MSI-X RX IRQ idle).
- **Split HAProxy SPOE + HTTP architecture:** HAProxy sends ~200 B of request metadata to port `9000` over IPv6 (`~0.14 ms` measured RTT) and gets `ALLOW` (`0`), `CHALLENGE` (`1`), or `DENY` (`2`). Allowed traffic flows straight from HAProxy to your origin backend — no response body proxying, no WebSocket/SSE buffering, and no HTTP smuggling surface inside the unikernel.
- **Challenge and verification listener (`:8930`):** HAProxy routes only `CHALLENGE` hits and `/.anubis/*` to the embedded HTTP/1.1 engine, which serves a zero-dependency WebCrypto SHA-256 PoW solver (`fast`) or `<meta http-equiv="refresh">` (`metarefresh`), verifies solutions at `/.anubis/verify`, sets a stateless Ed25519 pass cookie (`anubis-chaos-auth`), and exposes `/robots.txt`, `/healthz`, `/metrics` (Prometheus), and `/.anubis/honeypot/*`.
- **Stateless multi-node sessions + raw L2 replay ring:** Challenges use HMAC-SHA256 tokens and pass cookies use Ed25519 signatures derived from a shared 32-byte key. Solved challenge nonces live in a fixed `65,536`-slot replay ring (`~1.5 MiB` RAM) synced across peer VMs over an optional second `virtio-net-pci` NIC carrying zero-IP raw Layer-2 Ethernet frames (EtherType `0x88B5`, MTU 9000).
- **Zero-restart hot policy reload:** Host tooling writes double-buffered `ANUBPM01` snapshots into a shared `virtio-pmem` or ACPI NFIT `nvdimm` file (`share=on`). The unikernel detects new generations with a `<10 ns` `Acquire` load and swaps trusted allowlists, CIDR blocklists, and signing keys live with zero VM restart.

## Quick Verification (Live QEMU PVH Proofs)

Requires Rust (`x86_64-unknown-none` target) and `qemu-system-x86_64` (no root or TAP bridge required):

```bash
rustup target add x86_64-unknown-none
cargo test --locked
./scripts/qemu-anubis-proof.sh
./scripts/qemu-anubis-l2-proof.sh
```

- `qemu-anubis-proof.sh` boots a live PVH VM over UNIX datagram sockets and proves IPv6 SPOE `ALLOW`/`DENY`/`CHALLENGE`, SHA-256 PoW solving, Ed25519 cookie pass-through, `403 replay_detected`, and live `virtio-pmem` generation-2 CIDR ban hot-reload without restarting the VM.
- `qemu-anubis-l2-proof.sh` boots **two** live PVH VMs linked by raw L2 Ethernet (`0x88B5`), solves a PoW challenge on VM1, and proves VM2 accepts VM1's stateless Ed25519 cookie over SPOE while rejecting a replay of VM1's solved challenge via the `0x88B5` L2 broadcast.

## How to Use

### 1. Build the PVH ELF and Host CLI

```bash
PVH_LD="$(cargo metadata --locked --format-version 1 | python3 -c 'import sys,json,os; pkgs=json.load(sys.stdin)["packages"]; p=[x["manifest_path"] for x in pkgs if x["name"]=="chaos"][0]; print(os.path.join(os.path.dirname(p),"pvh.ld"))')"

RUSTC_WRAPPER="" RUSTFLAGS="-C link-arg=-T${PVH_LD} -C relocation-model=static -C llvm-args=-align-all-functions=5" \
  cargo build --release --locked -p chaos-anubis \
    --target x86_64-unknown-none --no-default-features --features pvh

cargo build --release --locked -p anubis-ctl
```

The unikernel binary is written to `target/x86_64-unknown-none/release/BOOTX64` and the host CLI to `target/release/anubis-ctl`.

### 2. Seed the Shared Policy & Signing Key Image (`ANUBPM01`)

Generate a shared 32-byte Ed25519 seed (identical across all nodes in your cluster so pass cookies verify everywhere) and write a `4 MiB` shared pmem/NVDIMM backing file:

```bash
KEY_HEX="$(openssl rand -hex 32)"

# Seed trusted internal networks (allow) and blocked scraper/cloud ranges (deny)
./target/release/anubis-ctl pmem-write /var/lib/chaos/nvdimm/vm-9905.img \
  --size-mib 4 \
  --key-hex "$KEY_HEX" \
  --allow 2001:db8::/32 \
  --allow 198.51.100.0/24 \
  --deny-file /etc/chaos-anubis/deny-cidrs.txt
```

You can re-run `anubis-ctl pmem-write` at any time while the VM is running (for example from a cron job or threat-feed daemon). The unikernel picks up the new generation automatically without restarting.

### 3. Boot the Unikernel (Proxmox VE or QEMU)

#### QEMU Direct PVH

```bash
qemu-system-x86_64 \
  -nodefaults -enable-kvm -cpu host,host-phys-bits=true,+invtsc \
  -machine q35,nvdimm=on,sata=off,hpet=off,graphics=off \
  -smp 1 -m 256M,slots=2,maxmem=512M \
  -display none -monitor none -serial stdio \
  -kernel target/x86_64-unknown-none/release/BOOTX64 \
  -append "ip=2001:db8:100::31/64 gw=2001:db8:100::1 spoe_port=9000 http_port=8930 cluster=10" \
  -object memory-backend-file,id=nvdimm0,share=on,mem-path=/var/lib/chaos/nvdimm/vm-9905.img,size=4M \
  -device nvdimm,id=nv0,memdev=nvdimm0 \
  -device virtio-rng-pci \
  -netdev tap,id=net0,ifname=tap9905,script=no,downscript=no \
  -device virtio-net-pci,netdev=net0,disable-legacy=on,romfile=
```

#### Proxmox VE 9 Direct PVH Launch

```ini
bios: seabios
machine: q35
vga: serial0
serial0: socket
tablet: 0
balloon: 0
cores: 1
memory: 256
cpu: host,phys-bits=host,flags=+pdpe1gb
net0: virtio=...,bridge=vmbr0,firewall=0,mtu=1
# Optional NIC1 on a dedicated L2-only VLAN (no IP prefix) for 0x88B5 replay sync:
net1: virtio=...,bridge=vmbr3120,firewall=0,mtu=9000
args: -machine q35,sata=off,hpet=off,graphics=off,nvdimm=on -kernel /var/lib/chaos/kernels/vm-9905.elf -append "ip=2001:db8:100::31/64 gw=2001:db8:100::1 spoe_port=9000 http_port=8930 cluster=10" -m 256M,slots=2,maxmem=1284M -object memory-backend-file,id=nvdimm0,share=on,mem-path=/var/lib/chaos/nvdimm/vm-9905.img,size=4M -device nvdimm,id=nv0,memdev=nvdimm0
```

Supported `-append` options:
- `ip=<ipv6>/<prefix>` (default `fd00:dead:beef::30/64`)
- `gw=<ipv6>` (optional default IPv6 gateway)
- `spoe_port=<u16>` (default `9000`)
- `http_port=<u16>` (default `8930`)
- `cluster=<u16>` (default `10`, filters raw L2 `0x88B5` frames)
- `challenge_ttl=<sec>` (default `300`)
- `cookie_ttl=<sec>` (default `604800`, 7 days)
- `difficulty=<1..=8>` (default `4`, leading hex zeroes for SHA-256 PoW; tiered `base`, `base+1`, `base+2`)
- `kroki_hosts=<host1,host2>` (optional comma-separated hosts allowing `GET /<engine>/(svg|png|jpeg|pdf|txt|base64)/...`)
- `key=<64-hex>` (optional fallback if no pmem/NVDIMM key is attached)

### 4. Wire into HAProxy 3.x (Shadow Mode First, Then Enforcing)

Copy [`deploy/spoe-anubis.conf`](deploy/spoe-anubis.conf) to `/etc/haproxy/spoe-anubis.conf` and add the frontend/backend rules from [`deploy/haproxy-anubis.cfg.snippet`](deploy/haproxy-anubis.cfg.snippet).

1. **Start in shadow mode:** enable `send-spoe-group` and log `txn.anubis_shadow` (`<action>:<rule>:<weight>`) without changing traffic routing. Verify `0` SPOE errors and decision parity against your existing setup.
2. **Switch to enforcing mode:** route `/.anubis/*` and `var(txn.anubis.action) -m int eq 1` (`CHALLENGE`) to `bk_chaos_anubis_http`, deny `2` (`DENY`), and optionally fail closed (`503 Retry-After`) on `var(txn.anubis.error)` for strict backends.

> **HAProxy pitfall:** Always use `req.fhdr(user-agent)`, `req.fhdr(cookie)`, and `req.fhdr(sec-ch-ua)` in `spoe-anubis.conf`. HAProxy's `req.hdr()` splits on commas (such as inside `(KHTML, like Gecko)`), which truncates browser User-Agents.

### 5. Health Checks and Prometheus Metrics

```bash
curl -s http://[2001:db8:100::31]:8930/healthz
curl -s http://[2001:db8:100::31]:8930/metrics
curl -s http://[2001:db8:100::31]:8930/robots.txt
```

Exported Prometheus metrics include `chaos_anubis_spoe_requests_total{action="allow|challenge|deny"}`, `chaos_anubis_spoe_cookie_pass_total`, `chaos_anubis_challenges_issued_total`, `chaos_anubis_challenges_verified_total`, `chaos_anubis_replays_blocked_total`, `chaos_anubis_honeypot_hits_total`, `chaos_anubis_l2_replays_synced_total`, `chaos_anubis_pmem_generation`, `chaos_anubis_pmem_deny_cidrs`, and `chaos_anubis_heap_used_bytes`.

## Workspace Layout

| Path | Role |
|---|---|
| `crates/anubis-core` | `#![no_std]` SPOP v2.0 codec, policy evaluator, Ed25519/HMAC PoW crypto, L2 replay ring, `ANUBPM01` pmem codec, HTTP/1.1 challenge engine |
| `crates/unikernel` | `x86_64-unknown-none` PVH ELF Ring-0 unikernel (`BOOTX64`) |
| `crates/anubis-ctl` | Host `pmem-write` CLI and live IPv6 QEMU proof runner |
| `scripts/qemu-anubis-proof.sh` | Single-VM live QEMU KVM PVH proof |
| `scripts/qemu-anubis-l2-proof.sh` | Dual-VM raw L2 (`0x88B5`) live QEMU KVM PVH proof |
| `deploy/` | HAProxy `spoe-anubis.conf`, HAProxy shadow/enforcing config snippet, example `chaos-control` manifest |
| `docs/` | Sub-Net D2 architecture diagram (`architecture.d2` + `architecture.svg`) |

## Acknowledgements

Huge thanks to **Xe Iaso** and the [**TecharoHQ/anubis**](https://github.com/TecharoHQ/anubis) project and community! `chaOS-anubis` is directly inspired by Anubis's proof-of-work anti-AI-scraper approach, suspicion-weight threshold design, honeypot idea, and open-source bot policy ruleset. If you want a battle-tested, drop-in Go reverse-proxy bot wall with full CEL policies, GeoIP, and UI themes, use upstream [Anubis](https://anubis.techaro.lol).

Thanks also to the **HAProxy** team for SPOP/SPOE, the **smoltcp** maintainers for a rock-solid `#![no_std]` IPv6/TCP stack, and **RustCrypto** (`ed25519-dalek`, `sha2`, `hmac`) for pure `#![no_std]` cryptography.

## License

MITNC-1.1 (see [`LICENSE`](LICENSE)).

> **Contributing:** Development happens on [git.exil.es](https://git.exil.es) (GitHub is a mirror). If you want to contribute to this project, email **florian.berthold@sub-net.at** to request a `git.exil.es` account.
