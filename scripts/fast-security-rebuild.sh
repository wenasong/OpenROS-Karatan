#!/usr/bin/env bash
# OpenROS-Rust Fast Security Rebuild Pipeline
# Rapidly patches & rebuilds only the affected dependency layer when a CVE/CISA KEV hits:
#   --rust-only [crate...]  : Updates Rust crate(s) in Cargo.lock, rebuilds openrosd + ISO/.orospkg (~1-2 min, reuses kernel)
#   --libs-only [pkg...]    : Upgrades host system packages/libs, skips Rust & kernel compile, repackages ISO/.orospkg (~45s)
#   --kernel <ver>          : Bumps KERNEL_VERSION (e.g. next-20261229) and rebuilds Linux kernel + .ko modules + ISO/.orospkg
#   --audit                 : Runs OSV + CISA KEV scan after rebuild

set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/.." && pwd)"

MODE=""
RUN_AUDIT=0
KERNEL_VER=""
TARGETS=()

usage() {
    cat <<'EOF'
Usage:
  bash scripts/fast-security-rebuild.sh --rust-only [crate1 crate2 ...] [--audit]
  bash scripts/fast-security-rebuild.sh --libs-only [apt-pkg1 apt-pkg2 ...] [--audit]
  bash scripts/fast-security-rebuild.sh --kernel <next-YYYYMMDD|X.Y.Z> [--audit]
EOF
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --rust-only) MODE="rust" ;;
        --libs-only) MODE="libs" ;;
        --kernel)
            MODE="kernel"
            shift
            KERNEL_VER="${1:-}"
            [ -n "$KERNEL_VER" ] || { echo "ERROR: --kernel requires a version (e.g. next-20261229)" >&2; exit 1; }
            ;;
        --audit) RUN_AUDIT=1 ;;
        -h|--help) usage; exit 0 ;;
        *) TARGETS+=("$1") ;;
    esac
    shift
done

[ -n "$MODE" ] || { usage; exit 1; }

case "$MODE" in
    rust)
        echo "==> [Fast Security Rebuild: RUST] Updating Cargo.lock..."
        if [ "${#TARGETS[@]}" -gt 0 ]; then
            for crate in "${TARGETS[@]}"; do
                (cd "$ROOT" && cargo update -p "$crate")
            done
        else
            (cd "$ROOT" && cargo update)
        fi
        echo "==> Running workspace tests..."
        (cd "$ROOT" && cargo test --workspace --exclude openros-ebpf)
        echo "==> Rebuilding openrosd + SquashFS/ISO/.orospkg (reusing cached kernel & modules)..."
        bash "$ROOT/image/build.sh"
        ;;
    libs)
        if [ "${#TARGETS[@]}" -gt 0 ]; then
            echo "==> [Fast Security Rebuild: LIBS] Upgrading host packages: ${TARGETS[*]}..."
            apt-get update -qq
            apt-get install --only-upgrade -y "${TARGETS[@]}"
        fi
        echo "==> Repackaging SquashFS/ISO/.orospkg (reusing existing openrosd binary & cached kernel)..."
        SKIP_RUST_BUILD=1 bash "$ROOT/image/build.sh"
        ;;
    kernel)
        echo "==> [Fast Security Rebuild: KERNEL] Building Linux ${KERNEL_VER} + modules + ISO/.orospkg..."
        KERNEL_VERSION="$KERNEL_VER" FORCE_KERNEL_REBUILD=1 bash "$ROOT/image/build.sh"
        ;;
esac

if [ "$RUN_AUDIT" = "1" ]; then
    echo "==> Running post-rebuild CVE / CISA KEV verification..."
    python3 "$ROOT/scripts/cve_kev_audit.py" \
        --generate-sbom \
        --sbom-out "$ROOT/build/sbom.cdx.json" \
        --scan \
        --json-out "$ROOT/website/assets/security-status.json" \
        --md-out "$ROOT/build/cve-kev-report.md"
fi
