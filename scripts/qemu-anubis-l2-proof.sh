#!/usr/bin/env bash
set -euo pipefail

# Live Dual-VM QEMU KVM PVH proof for chaOS-anubis:
# - Two independent PVH VMs sharing the same Ed25519 key via virtio-pmem
# - Linked over NIC1 raw Layer-2 Ethernet fabric (0x88B5, MTU 9000)
# - Solves PoW on VM1 -> proves VM2 accepts stateless Ed25519 cookie AND blocks replay via 0x88B5!

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TARGET_DIR="${CARGO_TARGET_DIR:-$(cargo metadata --manifest-path "$ROOT_DIR/Cargo.toml" --format-version 1 --no-deps | python3 -c 'import sys,json; print(json.load(sys.stdin)["target_directory"])')}"
WORK_DIR="$(mktemp -d /tmp/chaos-anubis-l2.XXXXXX)"
PID1=""
PID2=""

cleanup() {
    local rc=$?
    for p in "$PID1" "$PID2"; do
        if [[ -n "$p" ]] && kill -0 "$p" 2>/dev/null; then
            kill "$p" 2>/dev/null || true
            wait "$p" 2>/dev/null || true
        fi
    done
    if [[ "$rc" -ne 0 ]]; then
        for f in "$WORK_DIR/vm1.log" "$WORK_DIR/vm2.log"; do
            if [[ -f "$f" ]]; then
                echo "--- $f (on error) ---" >&2
                cat "$f" >&2
            fi
        done
    fi
    rm -rf "$WORK_DIR"
}
trap cleanup EXIT

PVH_LD="$(cargo metadata --manifest-path "$ROOT_DIR/Cargo.toml" --format-version 1 | python3 -c 'import sys,json,os; pkgs=json.load(sys.stdin)["packages"]; p=[x["manifest_path"] for x in pkgs if x["name"]=="chaos"][0]; print(os.path.join(os.path.dirname(p),"pvh.ld"))')"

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

KEY_HEX="fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"
PMEM1="$WORK_DIR/p1.pmem"
PMEM2="$WORK_DIR/p2.pmem"
"$CTL_BIN" pmem-write "$PMEM1" --size-mib 2 --key-hex "$KEY_HEX"
"$CTL_BIN" pmem-write "$PMEM2" --size-mib 2 --key-hex "$KEY_HEX"

ACCEL_ARGS=()
if [[ -r /dev/kvm && -w /dev/kvm ]]; then
    ACCEL_ARGS=(-enable-kvm -cpu "host,host-phys-bits=true,+invtsc")
else
    ACCEL_ARGS=(-cpu qemu64)
fi

H1="$WORK_DIR/h1.sock"
G1="$WORK_DIR/g1.sock"
H2="$WORK_DIR/h2.sock"
G2="$WORK_DIR/g2.sock"
L2_1="$WORK_DIR/l2-1.sock"
L2_2="$WORK_DIR/l2-2.sock"

"$CTL_BIN" proof-dual-l2 "$H1" "$G1" "fd00:dead:beef::31" "$H2" "$G2" "fd00:dead:beef::32" 9000 8930 &
CLIENT_PID=$!

for _ in $(seq 1 50); do
    [[ -S "$H1" && -S "$H2" ]] && break
    sleep 0.02
done

# Start VM2 first so its L2 socket is bound before VM1 sends.
qemu-system-x86_64 \
    -nodefaults \
    -machine q35,sata=off,hpet=off,graphics=off \
    "${ACCEL_ARGS[@]}" \
    -m 256M,slots=2,maxmem=512M \
    -display none -monitor none \
    -serial "file:$WORK_DIR/vm2.log" \
    -kernel "$ELF_BIN" \
    -append "ip=fd00:dead:beef::32/64 spoe_port=9000 http_port=8930 cluster=10" \
    -object "memory-backend-file,id=pmem0,share=on,mem-path=$PMEM2,size=2M" \
    -device "virtio-pmem-pci,memdev=pmem0,id=vpmem0" \
    -device "virtio-rng-pci" \
    -netdev "dgram,id=net0,local.type=unix,local.path=$G2,remote.type=unix,remote.path=$H2" \
    -device "virtio-net-pci,netdev=net0,mac=52:54:00:aa:00:32,disable-legacy=on,host_mtu=9000,romfile=" \
    -netdev "dgram,id=l2,local.type=unix,local.path=$L2_2,remote.type=unix,remote.path=$L2_1" \
    -device "virtio-net-pci,netdev=l2,mac=52:54:00:88:b5:32,disable-legacy=on,host_mtu=9000,romfile=" \
    -no-reboot &
PID2=$!

for _ in $(seq 1 80); do
    [[ -S "$L2_2" ]] && grep -q "READY" "$WORK_DIR/vm2.log" 2>/dev/null && break
    sleep 0.05
done

qemu-system-x86_64 \
    -nodefaults \
    -machine q35,sata=off,hpet=off,graphics=off \
    "${ACCEL_ARGS[@]}" \
    -m 256M,slots=2,maxmem=512M \
    -display none -monitor none \
    -serial "file:$WORK_DIR/vm1.log" \
    -kernel "$ELF_BIN" \
    -append "ip=fd00:dead:beef::31/64 spoe_port=9000 http_port=8930 cluster=10" \
    -object "memory-backend-file,id=pmem0,share=on,mem-path=$PMEM1,size=2M" \
    -device "virtio-pmem-pci,memdev=pmem0,id=vpmem0" \
    -device "virtio-rng-pci" \
    -netdev "dgram,id=net0,local.type=unix,local.path=$G1,remote.type=unix,remote.path=$H1" \
    -device "virtio-net-pci,netdev=net0,mac=52:54:00:aa:00:31,disable-legacy=on,host_mtu=9000,romfile=" \
    -netdev "dgram,id=l2,local.type=unix,local.path=$L2_1,remote.type=unix,remote.path=$L2_2" \
    -device "virtio-net-pci,netdev=l2,mac=52:54:00:88:b5:31,disable-legacy=on,host_mtu=9000,romfile=" \
    -no-reboot &
PID1=$!

wait "$CLIENT_PID"

echo "--- VM1 COM1 ---"
cat "$WORK_DIR/vm1.log"
echo "--- VM2 COM1 ---"
cat "$WORK_DIR/vm2.log"
echo "DUAL-VM L2 (0x88B5) chaOS-anubis PVH PROOF PASSED."
