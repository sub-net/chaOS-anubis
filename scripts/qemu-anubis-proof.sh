#!/usr/bin/env bash
set -euo pipefail

# Live single-VM QEMU KVM PVH proof for chaOS-anubis:
# - Boots PVH ELF (~60 ms) with 2 MiB virtio-pmem (share=on) + IPv6 MTU 9000 virtio-net
# - Verifies SPOE v2.0 ALLOW/DENY/CHALLENGE, SHA-256 PoW solve, Ed25519 cookie pass,
#   replay rejection, hot virtio-pmem CIDR ban reload (zero restart), /robots.txt, /healthz, /metrics.

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TARGET_DIR="${CARGO_TARGET_DIR:-$(cargo metadata --manifest-path "$ROOT_DIR/Cargo.toml" --format-version 1 --no-deps | python3 -c 'import sys,json; print(json.load(sys.stdin)["target_directory"])')}"
WORK_DIR="$(mktemp -d /tmp/chaos-anubis-proof.XXXXXX)"
QEMU_PID=""

cleanup() {
    local rc=$?
    if [[ -n "$QEMU_PID" ]] && kill -0 "$QEMU_PID" 2>/dev/null; then
        kill "$QEMU_PID" 2>/dev/null || true
        wait "$QEMU_PID" 2>/dev/null || true
    fi
    if [[ "$rc" -ne 0 && -f "$WORK_DIR/serial.log" ]]; then
        echo "--- COM1 serial log (on error) ---" >&2
        cat "$WORK_DIR/serial.log" >&2
    fi
    rm -rf "$WORK_DIR"
}
trap cleanup EXIT

PVH_LD="$(cargo metadata --manifest-path "$ROOT_DIR/Cargo.toml" --format-version 1 | python3 -c 'import sys,json,os; pkgs=json.load(sys.stdin)["packages"]; p=[x["manifest_path"] for x in pkgs if x["name"]=="chaos"][0]; print(os.path.join(os.path.dirname(p),"pvh.ld"))')"

echo "[1/3] Building chaos-anubis (PVH ELF, x86_64-unknown-none) and anubis-ctl..."
RUSTC_WRAPPER="" RUSTFLAGS="-C link-arg=-T${PVH_LD} -C relocation-model=static -C llvm-args=-align-all-functions=5" \
    cargo build \
        --release \
        --manifest-path "$ROOT_DIR/Cargo.toml" \
        -p chaos-anubis \
        --target x86_64-unknown-none \
        --no-default-features \
        --features pvh
cargo build --release --manifest-path "$ROOT_DIR/Cargo.toml" -p anubis-ctl

ELF_BIN="$TARGET_DIR/x86_64-unknown-none/release/BOOTX64"
CTL_BIN="$TARGET_DIR/release/anubis-ctl"
ls -lh "$ELF_BIN"

KEY_HEX="0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
PMEM_IMG="$WORK_DIR/policy.pmem"
"$CTL_BIN" pmem-write "$PMEM_IMG" --size-mib 2 --key-hex "$KEY_HEX"

ACCEL_ARGS=()
if [[ -r /dev/kvm && -w /dev/kvm ]]; then
    ACCEL_ARGS=(-enable-kvm -cpu "host,host-phys-bits=true,+invtsc")
else
    ACCEL_ARGS=(-cpu qemu64)
fi

HOST_SOCK="$WORK_DIR/host.sock"
GUEST_SOCK="$WORK_DIR/guest.sock"
SERIAL_LOG="$WORK_DIR/serial.log"

echo "[2/3] Booting live chaOS-anubis PVH VM + running IPv6 SPOE/HTTP/pmem proof..."
"$CTL_BIN" proof-single "$HOST_SOCK" "$GUEST_SOCK" "fd00:dead:beef::30" 9000 8930 "$PMEM_IMG" "$KEY_HEX" &
CLIENT_PID=$!

for _ in $(seq 1 50); do
    [[ -S "$HOST_SOCK" ]] && break
    sleep 0.02
done

qemu-system-x86_64 \
    -nodefaults \
    -machine q35,sata=off,hpet=off,graphics=off \
    "${ACCEL_ARGS[@]}" \
    -m 256M,slots=2,maxmem=512M \
    -display none -monitor none \
    -serial "file:$SERIAL_LOG" \
    -kernel "$ELF_BIN" \
    -append "ip=fd00:dead:beef::30/64 spoe_port=9000 http_port=8930 cluster=10" \
    -object "memory-backend-file,id=pmem0,share=on,mem-path=$PMEM_IMG,size=2M" \
    -device "virtio-pmem-pci,memdev=pmem0,id=vpmem0" \
    -device "virtio-rng-pci" \
    -netdev "dgram,id=net0,local.type=unix,local.path=$GUEST_SOCK,remote.type=unix,remote.path=$HOST_SOCK" \
    -device "virtio-net-pci,netdev=net0,disable-legacy=on,host_mtu=9000,romfile=" \
    -no-reboot &
QEMU_PID=$!

wait "$CLIENT_PID"

echo "[3/3] COM1 serial log:"
cat "$SERIAL_LOG"
echo "SINGLE-VM chaOS-anubis PVH PROOF PASSED."
