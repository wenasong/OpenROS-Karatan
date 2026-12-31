#!/usr/bin/env bash
# bench-ftlc.sh — Reproducible benchmark comparing FTLC (default) vs GCC & Clang
# across compile time, static binary size, startup latency, and packet framing/forwarding throughput.
#
# Usage:
#   bash native/bench-ftlc.sh [json_output_path]
#
# Default JSON output: build/ftlc-bench.json
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
JSON_OUT="${1:-$ROOT_DIR/build/ftlc-bench.json}"

TMP_WORK="$(mktemp -d "${TMPDIR:-/tmp}/openros-ftlc-bench.XXXXXX")"
trap 'rm -rf "$TMP_WORK"' EXIT

FTLC_BIN=""
if command -v ftlc >/dev/null 2>&1; then
    FTLC_BIN="$(command -v ftlc)"
elif [[ -x "${HOME:-/root}/.ftlc/bin/ftlc" ]]; then
    FTLC_BIN="${HOME:-/root}/.ftlc/bin/ftlc"
elif [[ -x "${HOME:-/root}/.local/bin/ftlc" ]]; then
    FTLC_BIN="${HOME:-/root}/.local/bin/ftlc"
fi

if [[ -z "$FTLC_BIN" ]]; then
    echo "error: ftlc is required to run bench-ftlc.sh" >&2
    exit 1
fi

GCC_BIN="$(command -v gcc || true)"
CLANG_BIN="$(command -v clang || true)"
TCPDUMP_BIN="$(command -v tcpdump || true)"

FTLC_VER="$("$FTLC_BIN" --version 2>&1 | head -n 1 || true)"
GCC_VER=""
if [[ -n "$GCC_BIN" ]]; then
    GCC_VER="$("$GCC_BIN" --version 2>&1 | head -n 1 || true)"
fi
CLANG_VER=""
if [[ -n "$CLANG_BIN" ]]; then
    CLANG_VER="$("$CLANG_BIN" --version 2>&1 | head -n 1 || true)"
fi

CPU_MODEL="$(grep -m1 'model name' /proc/cpuinfo 2>/dev/null | cut -d: -f2- | sed 's/^ *//' || uname -m)"
CPU_CORES="$(nproc 2>/dev/null || echo 1)"
KERNEL_VER="$(uname -srm)"
OS_NAME="$(grep -m1 '^PRETTY_NAME=' /etc/os-release 2>/dev/null | cut -d= -f2- | tr -d '"' || uname -s)"

COMPILE_RUNS=3
STARTUP_ITERS=200
STARTUP_TRIALS=3
TORCH_FRAMES=200000
EOIP_FRAMES=2000000
THROUGHPUT_TRIALS=3

median_int() {
    printf '%s\n' "$@" | sort -n | awk '{ a[NR] = $1 } END { print a[int((NR + 1) / 2)] }'
}

compile_suite() {
    local cc="$1"
    local out_dir="$2"
    shift 2
    local extra=("$@")
    mkdir -p "$out_dir"
    "$cc" -Os -Wall -Wextra -Werror "${extra[@]}" "$SCRIPT_DIR/openros-romon-tx.c"  -o "$out_dir/openros-romon-tx"
    "$cc" -Os -Wall -Wextra -Werror "${extra[@]}" "$SCRIPT_DIR/openros-romon-rx.c"  -o "$out_dir/openros-romon-rx"
    "$cc" -O3 -Wall -Wextra -Werror "${extra[@]}" "$SCRIPT_DIR/openros-torch-cap.c" -o "$out_dir/openros-torch-cap"
    "$cc" -O3 -Wall -Wextra -Werror "${extra[@]}" "$SCRIPT_DIR/openros-rawio.c"     -o "$out_dir/openros-rawio"
}

strip_suite() {
    local out_dir="$1"
    if command -v strip >/dev/null 2>&1; then
        strip "$out_dir/openros-romon-tx" "$out_dir/openros-romon-rx" \
              "$out_dir/openros-torch-cap" "$out_dir/openros-rawio" 2>/dev/null || true
    fi
}

bench_compile_ns() {
    local mode="$1"
    local cc="$2"
    local out_dir="$3"
    shift 3
    local extra=("$@")
    local times=()
    local i t0 t1
    for ((i = 0; i < COMPILE_RUNS; i++)); do
        rm -rf "$out_dir"
        t0="$(date +%s%N)"
        if [[ "$mode" == "ftlc_cold" ]]; then
            FTLC_CACHE=0 compile_suite "$cc" "$out_dir" --cache=off
        elif [[ "$mode" == "ftlc_cached" ]]; then
            FTLC_CACHE=1 FTLC_CACHE_DIR="$TMP_WORK/ftlc-cache" compile_suite "$cc" "$out_dir"
        else
            compile_suite "$cc" "$out_dir" "${extra[@]}"
        fi
        t1="$(date +%s%N)"
        times+=($((t1 - t0)))
    done
    median_int "${times[@]}"
}

bench_startup_ns() {
    local bin="$1"
    local i t0 t1 trial
    # Warm page cache
    for ((i = 0; i < 5; i++)); do
        "$bin" --help >/dev/null 2>&1 || true
    done
    local times=()
    for ((trial = 0; trial < STARTUP_TRIALS; trial++)); do
        t0="$(date +%s%N)"
        for ((i = 0; i < STARTUP_ITERS; i++)); do
            "$bin" --help >/dev/null 2>&1
        done
        t1="$(date +%s%N)"
        times+=($((t1 - t0)))
    done
    median_int "${times[@]}"
}

bench_torch_ns() {
    local bin="$1"
    local expected_bytes=$((24 + TORCH_FRAMES * 80))
    local actual_bytes
    actual_bytes="$("$bin" --self-test "$TORCH_FRAMES" | wc -c)"
    if [[ "$actual_bytes" -ne "$expected_bytes" ]]; then
        echo "error: $bin --self-test $TORCH_FRAMES produced $actual_bytes bytes (expected $expected_bytes)" >&2
        exit 1
    fi
    local times=()
    local trial t0 t1
    for ((trial = 0; trial < THROUGHPUT_TRIALS; trial++)); do
        t0="$(date +%s%N)"
        "$bin" --self-test "$TORCH_FRAMES" >/dev/null
        t1="$(date +%s%N)"
        times+=($((t1 - t0)))
    done
    median_int "${times[@]}"
}

bench_eoip_ns_and_csum() {
    local bin="$1"
    local times=()
    local csum=""
    local trial line ns cur_csum
    for ((trial = 0; trial < THROUGHPUT_TRIALS; trial++)); do
        line="$("$bin" --bench-eoip "$EOIP_FRAMES")"
        ns="$(printf '%s\n' "$line" | sed -n 's/.*elapsed_ns=\([0-9]*\).*/\1/p')"
        cur_csum="$(printf '%s\n' "$line" | sed -n 's/.*csum=\(0x[0-9a-fA-F]*\).*/\1/p')"
        if [[ -z "$ns" || -z "$cur_csum" ]]; then
            echo "error: unexpected --bench-eoip output: $line" >&2
            exit 1
        fi
        if [[ -n "$csum" && "$cur_csum" != "$csum" ]]; then
            echo "error: non-deterministic --bench-eoip checksum ($csum vs $cur_csum)" >&2
            exit 1
        fi
        csum="$cur_csum"
        times+=("$ns")
    done
    local med
    med="$(median_int "${times[@]}")"
    printf '%s %s\n' "$med" "$csum"
}

# ---- 1. Compile benchmarks ----
FTLC_DIR="$TMP_WORK/ftlc"
FTLC_COLD_NS="$(bench_compile_ns ftlc_cold "$FTLC_BIN" "$FTLC_DIR")"
# Prime isolated FTLC cache once, then measure warm cached compile time
FTLC_CACHE=1 FTLC_CACHE_DIR="$TMP_WORK/ftlc-cache" compile_suite "$FTLC_BIN" "$FTLC_DIR"
FTLC_CACHED_NS="$(bench_compile_ns ftlc_cached "$FTLC_BIN" "$FTLC_DIR")"

GCC_DYN_DIR="$TMP_WORK/gcc-dyn"
GCC_DYN_COMPILE_NS=0
HAS_GCC_DYN=0
GCC_STATIC_DIR="$TMP_WORK/gcc-static"
GCC_STATIC_COMPILE_NS=0
HAS_GCC_STATIC=0
if [[ -n "$GCC_BIN" ]]; then
    HAS_GCC_DYN=1
    GCC_DYN_COMPILE_NS="$(bench_compile_ns gcc_dyn "$GCC_BIN" "$GCC_DYN_DIR")"
    strip_suite "$GCC_DYN_DIR"

    if "$GCC_BIN" -Os -Wall -Wextra -Werror -static "$SCRIPT_DIR/openros-romon-tx.c" -o "$TMP_WORK/gcc-static-probe" >/dev/null 2>&1; then
        rm -f "$TMP_WORK/gcc-static-probe"
        HAS_GCC_STATIC=1
        GCC_STATIC_COMPILE_NS="$(bench_compile_ns gcc_static "$GCC_BIN" "$GCC_STATIC_DIR" -static)"
        strip_suite "$GCC_STATIC_DIR"
    fi
fi

CLANG_DYN_DIR="$TMP_WORK/clang-dyn"
CLANG_DYN_COMPILE_NS=0
HAS_CLANG_DYN=0
if [[ -n "$CLANG_BIN" ]]; then
    HAS_CLANG_DYN=1
    CLANG_DYN_COMPILE_NS="$(bench_compile_ns clang_dyn "$CLANG_BIN" "$CLANG_DYN_DIR")"
    strip_suite "$CLANG_DYN_DIR"
fi

# ---- 2. Binary sizes (and optional host tcpdump + shared libs) ----
TCPDUMP_BIN_BYTES=0
TCPDUMP_TOTAL_BYTES=0
TCPDUMP_LIB_COUNT=0
if [[ -n "$TCPDUMP_BIN" ]]; then
    TCPDUMP_BIN_BYTES="$(stat -L -c %s "$TCPDUMP_BIN" 2>/dev/null || echo 0)"
    TCPDUMP_TOTAL_BYTES="$TCPDUMP_BIN_BYTES"
    while IFS= read -r lib_path; do
        if [[ -n "$lib_path" && -e "$lib_path" ]]; then
            sz="$(stat -L -c %s "$lib_path" 2>/dev/null || echo 0)"
            TCPDUMP_TOTAL_BYTES=$((TCPDUMP_TOTAL_BYTES + sz))
            TCPDUMP_LIB_COUNT=$((TCPDUMP_LIB_COUNT + 1))
        fi
    done < <(ldd "$TCPDUMP_BIN" 2>/dev/null | awk '/=> \// { print $3 } /^\t\// { print $1 }' | sort -u)
fi

# ---- 3. Startup latency (200 invocations of openros-romon-tx --help) ----
FTLC_STARTUP_NS="$(bench_startup_ns "$FTLC_DIR/openros-romon-tx")"
GCC_DYN_STARTUP_NS=0
GCC_STATIC_STARTUP_NS=0
CLANG_DYN_STARTUP_NS=0
if [[ "$HAS_GCC_DYN" -eq 1 ]]; then
    GCC_DYN_STARTUP_NS="$(bench_startup_ns "$GCC_DYN_DIR/openros-romon-tx")"
fi
if [[ "$HAS_GCC_STATIC" -eq 1 ]]; then
    GCC_STATIC_STARTUP_NS="$(bench_startup_ns "$GCC_STATIC_DIR/openros-romon-tx")"
fi
if [[ "$HAS_CLANG_DYN" -eq 1 ]]; then
    CLANG_DYN_STARTUP_NS="$(bench_startup_ns "$CLANG_DYN_DIR/openros-romon-tx")"
fi

# ---- 4. Framing & EoIPv4 throughput ----
FTLC_TORCH_NS="$(bench_torch_ns "$FTLC_DIR/openros-torch-cap")"
read -r FTLC_EOIP_NS FTLC_EOIP_CSUM <<< "$(bench_eoip_ns_and_csum "$FTLC_DIR/openros-rawio")"

GCC_DYN_TORCH_NS=0
GCC_DYN_EOIP_NS=0
GCC_DYN_EOIP_CSUM=""
if [[ "$HAS_GCC_DYN" -eq 1 ]]; then
    GCC_DYN_TORCH_NS="$(bench_torch_ns "$GCC_DYN_DIR/openros-torch-cap")"
    read -r GCC_DYN_EOIP_NS GCC_DYN_EOIP_CSUM <<< "$(bench_eoip_ns_and_csum "$GCC_DYN_DIR/openros-rawio")"
    if [[ "$GCC_DYN_EOIP_CSUM" != "$FTLC_EOIP_CSUM" ]]; then
        echo "error: EoIP checksum mismatch FTLC ($FTLC_EOIP_CSUM) vs GCC ($GCC_DYN_EOIP_CSUM)" >&2
        exit 1
    fi
fi

GCC_STATIC_TORCH_NS=0
GCC_STATIC_EOIP_NS=0
GCC_STATIC_EOIP_CSUM=""
if [[ "$HAS_GCC_STATIC" -eq 1 ]]; then
    GCC_STATIC_TORCH_NS="$(bench_torch_ns "$GCC_STATIC_DIR/openros-torch-cap")"
    read -r GCC_STATIC_EOIP_NS GCC_STATIC_EOIP_CSUM <<< "$(bench_eoip_ns_and_csum "$GCC_STATIC_DIR/openros-rawio")"
    if [[ "$GCC_STATIC_EOIP_CSUM" != "$FTLC_EOIP_CSUM" ]]; then
        echo "error: EoIP checksum mismatch FTLC ($FTLC_EOIP_CSUM) vs GCC static ($GCC_STATIC_EOIP_CSUM)" >&2
        exit 1
    fi
fi

CLANG_DYN_TORCH_NS=0
CLANG_DYN_EOIP_NS=0
CLANG_DYN_EOIP_CSUM=""
if [[ "$HAS_CLANG_DYN" -eq 1 ]]; then
    CLANG_DYN_TORCH_NS="$(bench_torch_ns "$CLANG_DYN_DIR/openros-torch-cap")"
    read -r CLANG_DYN_EOIP_NS CLANG_DYN_EOIP_CSUM <<< "$(bench_eoip_ns_and_csum "$CLANG_DYN_DIR/openros-rawio")"
    if [[ "$CLANG_DYN_EOIP_CSUM" != "$FTLC_EOIP_CSUM" ]]; then
        echo "error: EoIP checksum mismatch FTLC ($FTLC_EOIP_CSUM) vs Clang ($CLANG_DYN_EOIP_CSUM)" >&2
        exit 1
    fi
fi

mkdir -p "$(dirname "$JSON_OUT")"

export JSON_OUT CPU_MODEL CPU_CORES KERNEL_VER OS_NAME
export FTLC_VER GCC_VER CLANG_VER
export FTLC_DIR GCC_DYN_DIR GCC_STATIC_DIR CLANG_DYN_DIR
export HAS_GCC_DYN HAS_GCC_STATIC HAS_CLANG_DYN
export FTLC_COLD_NS FTLC_CACHED_NS GCC_DYN_COMPILE_NS GCC_STATIC_COMPILE_NS CLANG_DYN_COMPILE_NS
export FTLC_STARTUP_NS GCC_DYN_STARTUP_NS GCC_STATIC_STARTUP_NS CLANG_DYN_STARTUP_NS
export FTLC_TORCH_NS GCC_DYN_TORCH_NS GCC_STATIC_TORCH_NS CLANG_DYN_TORCH_NS
export FTLC_EOIP_NS GCC_DYN_EOIP_NS GCC_STATIC_EOIP_NS CLANG_DYN_EOIP_NS FTLC_EOIP_CSUM
export STARTUP_ITERS TORCH_FRAMES EOIP_FRAMES
export TCPDUMP_BIN TCPDUMP_BIN_BYTES TCPDUMP_TOTAL_BYTES TCPDUMP_LIB_COUNT

python3 - <<'PY'
import json
import os
from datetime import datetime, timezone

bins = ["openros-romon-tx", "openros-romon-rx", "openros-torch-cap", "openros-rawio"]

def dir_sizes(path):
    res = {}
    total = 0
    for b in bins:
        sz = os.path.getsize(os.path.join(path, b))
        res[b] = sz
        total += sz
    res["total"] = total
    return res

def ns_to_ms(ns):
    return round(ns / 1e6, 2)

startup_iters = int(os.environ["STARTUP_ITERS"])
torch_frames = int(os.environ["TORCH_FRAMES"])
torch_bytes = 24 + torch_frames * 80
eoip_frames = int(os.environ["EOIP_FRAMES"])
eoip_bytes = eoip_frames * 64

def torch_metrics(ns):
    secs = ns / 1e9
    return {
        "elapsed_ms": round(ns / 1e6, 2),
        "mfps": round((torch_frames / secs) / 1e6, 2),
        "mb_per_s": round((torch_bytes / secs) / (1024 * 1024), 1),
    }

def eoip_metrics(ns):
    secs = ns / 1e9
    return {
        "elapsed_ms": round(ns / 1e6, 2),
        "mfps": round((eoip_frames / secs) / 1e6, 2),
        "gbps": round(((eoip_bytes * 8.0) / secs) / 1e9, 2),
    }

def startup_metrics(ns):
    total_ms = ns / 1e6
    return {
        "total_ms": round(total_ms, 2),
        "per_exec_ms": round(total_ms / startup_iters, 3),
    }

has_gcc_dyn = os.environ["HAS_GCC_DYN"] == "1"
has_gcc_static = os.environ["HAS_GCC_STATIC"] == "1"
has_clang_dyn = os.environ["HAS_CLANG_DYN"] == "1"

data = {
    "timestamp_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    "machine": {
        "os": os.environ["OS_NAME"],
        "kernel": os.environ["KERNEL_VER"],
        "cpu": os.environ["CPU_MODEL"],
        "cores": int(os.environ["CPU_CORES"]),
    },
    "compilers": {
        "ftlc": os.environ["FTLC_VER"],
        "gcc": os.environ["GCC_VER"] or None,
        "clang": os.environ["CLANG_VER"] or None,
    },
    "parameters": {
        "startup_invocations": startup_iters,
        "torch_self_test_frames": torch_frames,
        "torch_self_test_bytes": torch_bytes,
        "eoip_bench_frames": eoip_frames,
        "eoip_bench_bytes": eoip_bytes,
        "eoip_checksum": os.environ["FTLC_EOIP_CSUM"],
    },
    "compile_time_ms": {
        "ftlc_cold": ns_to_ms(int(os.environ["FTLC_COLD_NS"])),
        "ftlc_cached": ns_to_ms(int(os.environ["FTLC_CACHED_NS"])),
    },
    "binary_sizes_bytes": {
        "ftlc_static": dir_sizes(os.environ["FTLC_DIR"]),
    },
    "startup_latency": {
        "ftlc_static": startup_metrics(int(os.environ["FTLC_STARTUP_NS"])),
    },
    "torch_pcap_throughput": {
        "ftlc_static": torch_metrics(int(os.environ["FTLC_TORCH_NS"])),
    },
    "eoip_throughput": {
        "ftlc_static": eoip_metrics(int(os.environ["FTLC_EOIP_NS"])),
    },
}

if has_gcc_dyn:
    data["compile_time_ms"]["gcc_dynamic"] = ns_to_ms(int(os.environ["GCC_DYN_COMPILE_NS"]))
    data["binary_sizes_bytes"]["gcc_dynamic"] = dir_sizes(os.environ["GCC_DYN_DIR"])
    data["startup_latency"]["gcc_dynamic"] = startup_metrics(int(os.environ["GCC_DYN_STARTUP_NS"]))
    data["torch_pcap_throughput"]["gcc_dynamic"] = torch_metrics(int(os.environ["GCC_DYN_TORCH_NS"]))
    data["eoip_throughput"]["gcc_dynamic"] = eoip_metrics(int(os.environ["GCC_DYN_EOIP_NS"]))

if has_gcc_static:
    data["compile_time_ms"]["gcc_static"] = ns_to_ms(int(os.environ["GCC_STATIC_COMPILE_NS"]))
    data["binary_sizes_bytes"]["gcc_static"] = dir_sizes(os.environ["GCC_STATIC_DIR"])
    data["startup_latency"]["gcc_static"] = startup_metrics(int(os.environ["GCC_STATIC_STARTUP_NS"]))
    data["torch_pcap_throughput"]["gcc_static"] = torch_metrics(int(os.environ["GCC_STATIC_TORCH_NS"]))
    data["eoip_throughput"]["gcc_static"] = eoip_metrics(int(os.environ["GCC_STATIC_EOIP_NS"]))

if has_clang_dyn:
    data["compile_time_ms"]["clang_dynamic"] = ns_to_ms(int(os.environ["CLANG_DYN_COMPILE_NS"]))
    data["binary_sizes_bytes"]["clang_dynamic"] = dir_sizes(os.environ["CLANG_DYN_DIR"])
    data["startup_latency"]["clang_dynamic"] = startup_metrics(int(os.environ["CLANG_DYN_STARTUP_NS"]))
    data["torch_pcap_throughput"]["clang_dynamic"] = torch_metrics(int(os.environ["CLANG_DYN_TORCH_NS"]))
    data["eoip_throughput"]["clang_dynamic"] = eoip_metrics(int(os.environ["CLANG_DYN_EOIP_NS"]))

if os.environ.get("TCPDUMP_BIN"):
    data["host_tcpdump"] = {
        "path": os.environ["TCPDUMP_BIN"],
        "binary_bytes": int(os.environ["TCPDUMP_BIN_BYTES"]),
        "total_with_shared_libs_bytes": int(os.environ["TCPDUMP_TOTAL_BYTES"]),
        "shared_lib_count": int(os.environ["TCPDUMP_LIB_COUNT"]),
    }

json_out = os.environ["JSON_OUT"]
with open(json_out, "w", encoding="utf-8") as f:
    json.dump(data, f, indent=2)
    f.write("\n")

def fmt_kib(b):
    return f"{b / 1024.0:.1f} KiB"

print("# OpenROS-Karatan FTLC Native Helper Benchmarks")
print()
print(f"- **Machine**: {data['machine']['cpu']} ({data['machine']['cores']} cores), {data['machine']['os']} (`{data['machine']['kernel']}`)")
print(f"- **FTLC (default)**: `{data['compilers']['ftlc']}`")
if data["compilers"]["gcc"]:
    print(f"- **GCC**: `{data['compilers']['gcc']}`")
if data["compilers"]["clang"]:
    print(f"- **Clang**: `{data['compilers']['clang']}`")
print(f"- **EoIPv4 Determinism Checksum**: `{data['parameters']['eoip_checksum']}` (verified identical across all compilers)")
print()

print("## 1. Compile Time (All 4 Native Helpers, Median of 3 Runs)")
print()
print("| Toolchain | Linkage | Total Compile Time (ms) | Speedup vs GCC Dynamic |")
print("| --- | --- | ---: | ---: |")
gcc_ref = data["compile_time_ms"].get("gcc_dynamic")
def speedup(ms):
    if not gcc_ref or ms <= 0:
        return "-"
    return f"{gcc_ref / ms:.2f}x"

rows_c = [
    ("FTLC (default, cold)", "static (zero-dep)", data["compile_time_ms"]["ftlc_cold"]),
    ("FTLC (default, `FTLC_CACHE=1`)", "static (zero-dep)", data["compile_time_ms"]["ftlc_cached"]),
]
if has_gcc_dyn:
    rows_c.append(("GCC (`-Os`/`-O3`)", "dynamic (glibc)", data["compile_time_ms"]["gcc_dynamic"]))
if has_gcc_static:
    rows_c.append(("GCC (`-static`)", "static (glibc)", data["compile_time_ms"]["gcc_static"]))
if has_clang_dyn:
    rows_c.append(("Clang (`-Os`/`-O3`)", "dynamic (glibc)", data["compile_time_ms"]["clang_dynamic"]))
for label, link, ms in rows_c:
    print(f"| {label} | {link} | {ms:.2f} | {speedup(ms)} |")
print()

print("## 2. Binary Sizes (Stripped, All 4 Helpers)")
print()
print("| Toolchain | Linkage | `romon-tx` | `romon-rx` | `torch-cap` | `rawio` | Total |")
print("| --- | --- | ---: | ---: | ---: | ---: | ---: |")
rows_s = [("FTLC (default)", "static (zero-dep)", data["binary_sizes_bytes"]["ftlc_static"])]
if has_gcc_dyn:
    rows_s.append(("GCC (stripped)", "dynamic (glibc)", data["binary_sizes_bytes"]["gcc_dynamic"]))
if has_gcc_static:
    rows_s.append(("GCC `-static` (stripped)", "static (glibc)", data["binary_sizes_bytes"]["gcc_static"]))
if has_clang_dyn:
    rows_s.append(("Clang (stripped)", "dynamic (glibc)", data["binary_sizes_bytes"]["clang_dynamic"]))
for label, link, s in rows_s:
    print(
        f"| {label} | {link} | {fmt_kib(s['openros-romon-tx'])} | {fmt_kib(s['openros-romon-rx'])} | "
        f"{fmt_kib(s['openros-torch-cap'])} | {fmt_kib(s['openros-rawio'])} | **{fmt_kib(s['total'])}** |"
    )
if "host_tcpdump" in data:
    td = data["host_tcpdump"]
    print()
    print(
        f"> Host `tcpdump` comparison (`{td['path']}`): binary = {fmt_kib(td['binary_bytes'])}, "
        f"binary + {td['shared_lib_count']} shared libs = **{fmt_kib(td['total_with_shared_libs_bytes'])}** "
        f"vs FTLC `openros-torch-cap` = **{fmt_kib(data['binary_sizes_bytes']['ftlc_static']['openros-torch-cap'])}** (static, zero-dep)."
    )
else:
    print()
    print("> Host `tcpdump` is not installed on this machine (skipped host `tcpdump` + shared-library comparison).")
print()

print(f"## 3. Startup Latency (`openros-romon-tx --help` × {startup_iters}, Median of 3 Trials)")
print()
print("| Toolchain | Linkage | Total (ms) | Avg / Invocation (ms) |")
print("| --- | --- | ---: | ---: |")
rows_l = [("FTLC (default)", "static (zero-dep)", data["startup_latency"]["ftlc_static"])]
if has_gcc_dyn:
    rows_l.append(("GCC", "dynamic (glibc)", data["startup_latency"]["gcc_dynamic"]))
if has_gcc_static:
    rows_l.append(("GCC `-static`", "static (glibc)", data["startup_latency"]["gcc_static"]))
if has_clang_dyn:
    rows_l.append(("Clang", "dynamic (glibc)", data["startup_latency"]["clang_dynamic"]))
for label, link, m in rows_l:
    print(f"| {label} | {link} | {m['total_ms']:.2f} | {m['per_exec_ms']:.3f} |")
print()

print(f"## 4. Packet Framing & Forwarding Throughput")
print()
print(f"### 4a. Torch PCAP Stream Framing (`openros-torch-cap --self-test {torch_frames}` → `/dev/null`)")
print()
print("| Toolchain | Elapsed (ms) | Rate (Mfps) | Throughput (MiB/s) |")
print("| --- | ---: | ---: | ---: |")
rows_t = [("FTLC (default)", data["torch_pcap_throughput"]["ftlc_static"])]
if has_gcc_dyn:
    rows_t.append(("GCC", data["torch_pcap_throughput"]["gcc_dynamic"]))
if has_gcc_static:
    rows_t.append(("GCC `-static`", data["torch_pcap_throughput"]["gcc_static"]))
if has_clang_dyn:
    rows_t.append(("Clang", data["torch_pcap_throughput"]["clang_dynamic"]))
for label, m in rows_t:
    print(f"| {label} | {m['elapsed_ms']:.2f} | {m['mfps']:.2f} | {m['mb_per_s']:.1f} |")
print()

print(f"### 4b. EoIPv4 Encap + Decap Hot Path (`openros-rawio --bench-eoip {eoip_frames}`, 64B frames)")
print()
print("| Toolchain | Elapsed (ms) | Rate (Mfps) | Wire Throughput (Gbps) |")
print("| --- | ---: | ---: | ---: |")
rows_e = [("FTLC (default)", data["eoip_throughput"]["ftlc_static"])]
if has_gcc_dyn:
    rows_e.append(("GCC", data["eoip_throughput"]["gcc_dynamic"]))
if has_gcc_static:
    rows_e.append(("GCC `-static`", data["eoip_throughput"]["gcc_static"]))
if has_clang_dyn:
    rows_e.append(("Clang", data["eoip_throughput"]["clang_dynamic"]))
for label, m in rows_e:
    print(f"| {label} | {m['elapsed_ms']:.2f} | {m['mfps']:.2f} | {m['gbps']:.2f} |")
print()
print(f"JSON written to: `{json_out}`")
PY
