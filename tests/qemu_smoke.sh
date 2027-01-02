#!/usr/bin/env bash
# Automated QEMU boot-to-prompt smoke test for OpenROS-Rust ISO (target: <= 128 MB RAM).
# Accepts the console login banner ("OpenROS-Rust <ver> (Console Login)") or a legacy
# auto-login shell prompt. Uses KVM when available; TCG needs ~30 s to boot.
set -euo pipefail

ISO="${1:-build/openros-rust-0.1-x86_64.iso}"
[ -f "$ISO" ] || { echo "ISO not found: $ISO (build with sudo bash image/build.sh)" >&2; exit 1; }
command -v qemu-system-x86_64 >/dev/null 2>&1 || { echo "qemu-system-x86_64 not installed" >&2; exit 1; }

LOG="$(mktemp)"
trap 'rm -f "$LOG"' EXIT

KVM_ARGS=()
if [ -r /dev/kvm ] && [ -w /dev/kvm ]; then
    KVM_ARGS=(-enable-kvm)
fi

echo "Booting $ISO in QEMU (128 MiB RAM)..."
timeout 90 qemu-system-x86_64 \
    "${KVM_ARGS[@]}" \
    -machine pc \
    -m 128 \
    -smp 1 \
    -boot order=d \
    -cdrom "$ISO" \
    -nic user,restrict=on,model=virtio-net-pci \
    -display none -monitor none -serial stdio \
    </dev/null >"$LOG" 2>&1 || true

if grep -qE "Console Login|\[admin@OpenROS-Rust\]" "$LOG"; then
    echo "PASS: OpenROS-Rust booted to prompt within 128 MiB RAM."
else
    echo "FAIL: OpenROS-Rust prompt not observed. Serial log:" >&2
    cat "$LOG" >&2
    exit 1
fi
