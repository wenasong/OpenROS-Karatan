#!/usr/bin/env bash
# build-ftlc.sh — Build OpenROS-Karatan native static C helpers (FTLC default).
#
# Usage:
#   bash native/build-ftlc.sh [target_dir]
#
# Environment overrides:
#   OPENROS_CC       Explicit compiler binary (overrides auto-detection)
#   OPENROS_STATIC=1 Force -static when using gcc/clang fallback
#   OPENROS_NO_STRIP=1 Skip stripping gcc/clang binaries
#   FTLC_CACHE=1     Enable FTLC persistent compile cache
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
OUT_DIR="${1:-$ROOT_DIR/build/native}"

resolve_compiler() {
    if [[ -n "${OPENROS_CC:-}" ]]; then
        if [[ -x "$OPENROS_CC" ]]; then
            printf '%s\n' "$OPENROS_CC"
            return 0
        fi
        if command -v "$OPENROS_CC" >/dev/null 2>&1; then
            command -v "$OPENROS_CC"
            return 0
        fi
        echo "error: OPENROS_CC='$OPENROS_CC' not found or not executable" >&2
        return 1
    fi

    if command -v ftlc >/dev/null 2>&1; then
        command -v ftlc
        return 0
    fi
    if [[ -x "${HOME:-/root}/.ftlc/bin/ftlc" ]]; then
        printf '%s\n' "${HOME:-/root}/.ftlc/bin/ftlc"
        return 0
    fi
    if [[ -x "${HOME:-/root}/.local/bin/ftlc" ]]; then
        printf '%s\n' "${HOME:-/root}/.local/bin/ftlc"
        return 0
    fi
    if command -v musl-gcc >/dev/null 2>&1; then
        command -v musl-gcc
        return 0
    fi
    if command -v gcc >/dev/null 2>&1; then
        command -v gcc
        return 0
    fi
    if command -v clang >/dev/null 2>&1; then
        command -v clang
        return 0
    fi

    echo "error: no C compiler found (checked ftlc, musl-gcc, gcc, clang)" >&2
    return 1
}

CC_BIN="$(resolve_compiler)"
CC_BASE="$(basename "$CC_BIN")"
CC_VER="$("$CC_BIN" --version 2>&1 | head -n 1 || true)"

IS_FTLC=0
IS_MUSL=0
if [[ "$CC_BASE" == ftlc* || "$CC_VER" == *ftlc* ]]; then
    IS_FTLC=1
elif [[ "$CC_BASE" == *musl-gcc* ]]; then
    IS_MUSL=1
fi

COMMON_FLAGS=(-Wall -Wextra -Werror)
LINK_FLAGS=()
if [[ "$IS_FTLC" -eq 1 ]]; then
    # FTLC emits standalone statically linked x86-64 ELFs by default and honors FTLC_CACHE=1.
    SMALL_OPT="-Os"
    FAST_OPT="-O3"
elif [[ "$IS_MUSL" -eq 1 ]]; then
    SMALL_OPT="-Os"
    FAST_OPT="-O3"
    COMMON_FLAGS+=(-fstack-protector-strong -D_FORTIFY_SOURCE=2)
    LINK_FLAGS=(-static -Wl,-z,relro,-z,now,-z,noexecstack)
else
    SMALL_OPT="-Os"
    FAST_OPT="-O3"
    COMMON_FLAGS+=(-fstack-protector-strong -D_FORTIFY_SOURCE=2)
    if [[ "${OPENROS_STATIC:-0}" == "1" ]]; then
        LINK_FLAGS=(-static -Wl,-z,relro,-z,now,-z,noexecstack)
    else
        COMMON_FLAGS+=(-fPIE)
        LINK_FLAGS=(-pie -Wl,-z,relro,-z,now,-z,noexecstack)
    fi
fi

mkdir -p "$OUT_DIR"

build_one() {
    local name="$1"
    local src="$SCRIPT_DIR/${name}.c"
    local opt="$2"
    local out="$OUT_DIR/$name"

    "$CC_BIN" "$opt" "${COMMON_FLAGS[@]}" "${LINK_FLAGS[@]}" "$src" -o "$out"
    chmod 755 "$out"

    # Strip non-FTLC binaries (FTLC already emits minimal sectionless static ELFs).
    if [[ "$IS_FTLC" -eq 0 && "${OPENROS_NO_STRIP:-0}" != "1" ]] && command -v strip >/dev/null 2>&1; then
        strip "$out" 2>/dev/null || true
    fi
}

build_one "openros-romon-tx"  "$SMALL_OPT"
build_one "openros-romon-rx"  "$SMALL_OPT"
build_one "openros-torch-cap" "$FAST_OPT"
build_one "openros-rawio"     "$FAST_OPT"

detect_linkage() {
    local bin="$1"
    if command -v file >/dev/null 2>&1; then
        local desc
        desc="$(file -b "$bin" 2>/dev/null || true)"
        if [[ "$desc" == *"statically linked"* ]]; then
            printf 'static'
            return 0
        elif [[ "$desc" == *"dynamically linked"* ]]; then
            printf 'dynamic'
            return 0
        fi
    fi
    if command -v ldd >/dev/null 2>&1; then
        local ldd_out
        ldd_out="$(ldd "$bin" 2>&1 || true)"
        if [[ "$ldd_out" == *"not a dynamic executable"* || "$ldd_out" == *"statically linked"* ]]; then
            printf 'static'
            return 0
        fi
        printf 'dynamic'
        return 0
    fi
    printf 'unknown'
}

echo "=== OpenROS-Karatan Native Helper Build Summary ==="
echo "Compiler : $CC_BIN ($CC_VER)"
if [[ "$IS_FTLC" -eq 1 ]]; then
    echo "Cache    : FTLC_CACHE=${FTLC_CACHE:-0}"
fi
echo "Output   : $OUT_DIR"
printf '%-20s %10s %10s  %-10s\n' "Binary" "Bytes" "KiB" "Linkage"
printf '%-20s %10s %10s  %-10s\n' "--------------------" "----------" "----------" "----------"

TOTAL_BYTES=0
for bin_name in openros-romon-tx openros-romon-rx openros-torch-cap openros-rawio; do
    bin_path="$OUT_DIR/$bin_name"
    bytes="$(stat -c %s "$bin_path")"
    TOTAL_BYTES=$((TOTAL_BYTES + bytes))
    kib="$(awk -v b="$bytes" 'BEGIN { printf "%.1f", b / 1024.0 }')"
    linkage="$(detect_linkage "$bin_path")"
    printf '%-20s %10d %10s  %-10s\n' "$bin_name" "$bytes" "$kib" "$linkage"
done

TOTAL_KIB="$(awk -v b="$TOTAL_BYTES" 'BEGIN { printf "%.1f", b / 1024.0 }')"
printf '%-20s %10s %10s  %-10s\n' "--------------------" "----------" "----------" "----------"
printf '%-20s %10d %10s  %-10s\n' "TOTAL" "$TOTAL_BYTES" "$TOTAL_KIB" "-"
