# FTLC Native Static Helpers & Benchmarks

OpenROS-Karatan uses **[FTLC](https://github.com/rysana-os/ftlc)** as the **default compiler** for its standalone C23 native helpers in `native/`.

---

## 1. Overview & Why FTLC Is the Default

The OpenROS-Karatan Rust workspace enforces `#![forbid(unsafe_code)]` across every crate (`Cargo.toml` `[workspace.lints.rust]`, Rust edition 2024). To keep the entire Rust codebase 100% memory-safe while still supporting low-level kernel packet interfaces (`AF_PACKET`/`SOCK_RAW`, raw IP protocol `112`/`47`, and `/dev/net/tun` TAP devices), those small kernel-boundary shims live as standalone static C helpers installed in `/sbin/`.

Using **FTLC** as the default compiler for `native/` provides four concrete advantages on router images and developer/CI hosts:

1. **Zero-dependency static x86-64 ELFs out of the box**: FTLC compiles C23 directly into standalone statically linked x86-64 binaries with its bundled libc—requiring neither `musl-tools` nor glibc `libc.a`.
2. **Tiny rootfs footprint**: All four helpers combined weigh **52.8 KiB** (`54,080` bytes)—**54.0x smaller** than GCC `-static` (`2,852.1 KiB`) and even smaller than stripped dynamic glibc builds (`60.5 KiB` GCC / `61.2 KiB` Clang) while needing zero runtime `.so` libraries.
3. **Instant builds**: Compiling all four helpers takes **112.21 ms** cold (**7.69x faster** than GCC dynamic) and **16.44 ms** with `FTLC_CACHE=1` (**52.46x faster**).
4. **Fast startup & wire-speed data path**: Process spawn latency drops to **0.895 ms/exec** (**2.81x faster** than dynamic GCC), while `openros-torch-cap` streams PCAP records at **28.57 Mfps (2,179.5 MiB/s)** and `openros-rawio` processes EoIPv4 encap+decap at **73.13 Mfps (37.44 Gbps)**.

All `native/*.c` sources define minimal `#ifndef`-guarded Linux ABI structures (`struct sockaddr_ll`, `struct packet_mreq`, `struct ifreq`, `IFF_TAP`, `IFF_NO_PI`, `TUNSETIFF`) and install `SIGINT`/`SIGTERM` handlers via `sigaction` with `sa_flags = 0` so blocking syscalls return `EINTR` cleanly on shutdown. Every file compiles with zero warnings under `-Wall -Wextra -Werror` across `ftlc`, `musl-gcc`, `gcc`, and `clang`, and passes FTLC's UndefinedBehaviorSanitizer (`-fsanitize=undefined`).

---

## 2. Quick Start & Compiler Selection

### Installing FTLC (x86-64 Linux)

Download the latest release binary from `rysana-os/ftlc` and verify its SHA-256 checksum against `checksums.txt`:

```bash
mkdir -p "$HOME/.ftlc/bin"
TMP_FTLC="$(mktemp -d)"
curl -fsSL "https://github.com/rysana-os/ftlc/releases/latest/download/ftlc-x64-linux" -o "$TMP_FTLC/ftlc-x64-linux"
curl -fsSL "https://github.com/rysana-os/ftlc/releases/latest/download/checksums.txt" -o "$TMP_FTLC/checksums.txt"
(cd "$TMP_FTLC" && grep -E '  ftlc-x64-linux$' checksums.txt | sha256sum -c -)
install -m 755 "$TMP_FTLC/ftlc-x64-linux" "$HOME/.ftlc/bin/ftlc"
rm -rf "$TMP_FTLC"
export PATH="$HOME/.ftlc/bin:$PATH"
ftlc --version
```

### Building the Native Helpers

```bash
# Default build into build/native/ using FTLC (auto-detected)
bash native/build-ftlc.sh

# Build with FTLC persistent compile cache enabled
FTLC_CACHE=1 bash native/build-ftlc.sh

# Install into a custom target directory (used by image/build.sh)
bash native/build-ftlc.sh "$ROOTFS_DIR/sbin"

# Explicitly override the compiler
OPENROS_CC=gcc bash native/build-ftlc.sh
OPENROS_CC=clang bash native/build-ftlc.sh
OPENROS_CC=gcc OPENROS_STATIC=1 bash native/build-ftlc.sh
```

### Compiler Resolution & Fallback Chain

[`native/build-ftlc.sh`](../native/build-ftlc.sh) automatically selects the compiler in this exact order:

```text
OPENROS_CC  ->  ftlc (on PATH)  ->  $HOME/.ftlc/bin/ftlc  ->  $HOME/.local/bin/ftlc
            ->  musl-gcc        ->  gcc                   ->  clang
```

| Build Option / Env Var | Behavior |
| --- | --- |
| `OPENROS_CC` | Explicit compiler path or name; bypasses auto-detection (errors if missing/not executable). |
| `FTLC_CACHE=1` | Enables FTLC's persistent compile cache for sub-20 ms incremental rebuilds. |
| `OPENROS_STATIC=1` | Adds `-static` when compiling with the `gcc` or `clang` fallback (`ftlc` and `musl-gcc` emit static binaries by default). |
| `OPENROS_NO_STRIP=1` | Skips running `strip` on non-FTLC binaries (FTLC already emits minimal static ELFs). |
| Optimization flags | `-Os` for `openros-romon-tx` and `openros-romon-rx`; `-O3` for `openros-torch-cap` and `openros-rawio`; `-Wall -Wextra -Werror` for all four. |

---

## 3. Architecture & CLI Reference

All four helpers are installed to `/sbin/` inside the router rootfs by [`image/build.sh`](../image/build.sh) (`bash "$ROOT/native/build-ftlc.sh" "$ROOTFS_DIR/sbin"`).

### 3.1 `openros-romon-tx` — L2 RoMON Raw-Frame Transmitter

- **Source**: [`native/openros-romon-tx.c`](../native/openros-romon-tx.c) (built with `-Os`)
- **Rust caller**: [`crates/openros-daemons/src/romon.rs`](../crates/openros-daemons/src/romon.rs) (`RomonTxPool`, override path with `OPENROS_ROMON_TX_BIN`, default `/sbin/openros-romon-tx`)
- **Modes**:
  - `openros-romon-tx --stream <iface>` *(default in `romon.rs`)*: Validates interface index up front via `if_nametoindex`, opens the `AF_PACKET`/`SOCK_RAW` (`EtherType 0x88BF`) socket once on the first valid frame, and loops reading `[u16_be len][raw_frame]` records (`14..=2048` bytes) from `stdin`. Exits `0` cleanly on EOF. Eliminates per-frame `fork+exec` overhead; `RomonTxPool` automatically respawns on write errors and falls back to legacy one-shot mode if `--stream` is unsupported or fails.
  - `openros-romon-tx <iface>` *(legacy one-shot)*: Reads a single raw Ethernet frame (`14..=2048` bytes) from `stdin` and transmits it on `<iface>`.
  - `openros-romon-tx --help` / `-h`: Prints usage and exits `0`.
- **Exit codes**: `0` success/EOF, `2` bad arguments, `3` interface not found, `4` bad/truncated frame, `5` socket error, `6` `sendto` error.

### 3.2 `openros-romon-rx` — L2 RoMON Raw-Frame Receiver

- **Source**: [`native/openros-romon-rx.c`](../native/openros-romon-rx.c) (built with `-Os`)
- **Rust caller**: [`crates/openros-daemons/src/romon.rs`](../crates/openros-daemons/src/romon.rs) (override path with `OPENROS_ROMON_RX_BIN`, default `/sbin/openros-romon-rx`)
- **CLI**:
  - `openros-romon-rx <iface>`: Binds an `AF_PACKET`/`SOCK_RAW` socket on `EtherType 0x88BF`, joins RoMON multicast MAC `01:80:C2:00:88:BF`, and streams received frames to `stdout` using `[u16_be len][raw_frame]` framing.
  - `openros-romon-rx --help` / `-h`: Prints usage and exits `0`.
- **Shutdown**: Uses `sigaction` (`sa_flags = 0`) for `SIGINT`/`SIGTERM` so blocking `recv` exits cleanly on `EINTR`.

### 3.3 `openros-torch-cap` — Default `/tool/torch` Packet Capture Backend

- **Source**: [`native/openros-torch-cap.c`](../native/openros-torch-cap.c) (built with `-O3`)
- **Rust caller**: [`crates/openros-daemons/src/torch.rs`](../crates/openros-daemons/src/torch.rs) (`LiveTorchHandle::start` via `select_capture_backend()`)
- **Backend selection**:
  1. `openros-torch-cap` is the **default** backend, searched in order: `OPENROS_TORCH_CAP_BIN` → `/sbin/openros-torch-cap` → `/usr/sbin/openros-torch-cap`, invoked as `<bin> <interface> 128`.
  2. Automatic fallback to `tcpdump` (`/usr/bin/tcpdump` → `/usr/sbin/tcpdump` → `tcpdump`) occurs only when `openros-torch-cap` is absent or fails to spawn.
- **CLI**:
  - `openros-torch-cap <iface|any> [snaplen]`: Captures packets via `AF_PACKET`/`SOCK_RAW` (`ETH_P_ALL`), default `snaplen` `128` (clamped to `64..65535`). Emits a standard little-endian PCAP v2.4 stream (`0xa1b2c3d4`) with `LINKTYPE_ETHERNET=1` (or `LINKTYPE_RAW=101` on L3 tunnels, `LINKTYPE_LINUX_SLL=113` on `any`) and uses `MSG_TRUNC` to report true wire `orig_len`.
  - `openros-torch-cap --self-test [count] [snaplen]`: Unprivileged self-test & benchmark mode (defaults: `count=1000`, `snaplen=128`, no `CAP_NET_RAW` required) emitting valid little-endian PCAP Ethernet/IPv4/TCP records (`24 + count * 80` bytes for default 64 B frames) directly consumable by `torch.rs::read_pcap_stream`.

### 3.4 `openros-rawio` — Multi-Call L2/L3 Raw-Socket & EoIP TAP Helper

- **Source**: [`native/openros-rawio.c`](../native/openros-rawio.c) (built with `-O3`)
- **Subcommands**:
  - `openros-rawio vrrp <iface>`: Raw IP protocol `112` (VRRP) bound to multicast `224.0.0.18` (TTL `255`, `IP_MULTICAST_LOOP=0`), stripping the IPv4 header on RX and relaying bidirectional `[u16_be len][vrrp_payload]` records over `stdin`/`stdout` via `poll()`.
  - `openros-rawio l2 <iface> <ethertype_hex> [mcast_mac]`: Generic `AF_PACKET` bidirectional `[u16_be len][frame]` bridge via `poll()` for L2 control protocols such as RSTP (`0000` + `01:80:C2:00:00:00`) and MVRP (`88F5` + `01:80:C2:00:00:21`). Passing `0000` binds `ETH_P_ALL` filtered to IEEE 802.3 LLC frames (and optional `mcast_mac`).
  - `openros-rawio eoip <tap_name> <remote_ipv4> <tunnel_id> [local_ipv4]`: Direct C hot-path `/dev/net/tun` (`IFF_TAP | IFF_NO_PI`) ↔ IP protocol `47` EoIPv4 (`[0x20, 0x01, 0x64, 0x00, len_be16, tid_le16]`) forwarder using `poll()`.
  - `openros-rawio --bench-eoip [count]`: Unprivileged EoIPv4 encap+decap micro-benchmark (default `count=1000000`) printing frame count, bytes, elapsed nanoseconds, Mfps, Gbps, and a deterministic payload checksum (`csum=0x...`).

### 3.5 CI, Security Hardening & Image Integration

- **Image builds ([`image/build.sh`](../image/build.sh) & [`image/build-m90n-iot.sh`](../image/build-m90n-iot.sh))**: Both builders (targeting upstream `v0.8.11` / fork release `0.8.11-WO-next-20261229`) invoke `bash "$ROOT/native/build-ftlc.sh" "$ROOTFS_DIR/sbin"` so all four FTLC-built static helpers are bundled into `/sbin/` of every ISO, USB `.img`, `.qcow2`, and `.orospkg` image (falling back cleanly if `ftlc` is not installed on the build host).
- **Compiler & C Helper Hardening (`59c3156`)**:
  - When falling back to `gcc` / `clang` / `musl-gcc`, `native/build-ftlc.sh` automatically appends `-fstack-protector-strong -D_FORTIFY_SOURCE=2 -Wl,-z,relro,-z,now,-z,noexecstack` (plus `-fPIE -pie` for non-static builds).
  - `openros-torch-cap.c` zero-initializes `sockaddr_ll` & `timeval`, validates `fromlen` & `gettimeofday()`, clamps `orig_len <= UINT32_MAX - 16`, and caps `--self-test` count at `10_000_000`.
  - `openros-rawio.c` breaks cleanly on `POLLERR | POLLHUP | POLLNVAL` across `vrrp`/`l2`/`eoip` (preventing busy-loops on interface removal), validates `strlen(iface) < IFNAMSIZ` & `SO_BINDTODEVICE` return in `cmd_vrrp`, zero-initializes & validates `fromlen` in `cmd_eoip`, and guards `uint64_t` overflow in `cmd_bench_eoip`.
  - `openros-romon-rx.c` aligns `ROMON_MAX_FRAME` to `2048` and passes `MSG_TRUNC` to detect truncated frames.
- **GitHub Actions CI ([`.github/workflows/ci.yml`](../.github/workflows/ci.yml))**:
  - Enforces top-level `permissions: contents: read`.
  - `lint-and-test` syntax-checks `native/build-ftlc.sh` and `native/bench-ftlc.sh` with `bash -n` alongside `cargo fmt`, `cargo clippy`, and `cargo test --workspace`.
  - `native-helpers-ftlc` downloads the pinned `rysana-os/ftlc` **`v0.5.10`** `ftlc-x64-linux` release verified against hardcoded SHA-256 `855dd1b0cedc05b9b3780219dd28a95a7ead1ddfec97196647e11a4c7832ebc0`, runs `bash native/build-ftlc.sh build/native`, asserts that all four binaries are `ELF 64-bit LSB executable, x86-64` and `statically linked`, and executes `openros-torch-cap --self-test 1000` and `openros-rawio --bench-eoip 100000`.

---

## 4. Verified Benchmarks

All figures below were measured directly using [`native/bench-ftlc.sh`](../native/bench-ftlc.sh) and archived in JSON (`build/ftlc-bench.json`, `2026-12-31T17:57:55Z`).

### Test Environment & Reproduction

- **Machine**: `Intel(R) Xeon(R) CPU @ 2.30GHz` (4 cores)
- **OS / Kernel**: `Ubuntu 24.04.5 LTS` (`Linux 6.18.65 x86_64`)
- **FTLC (default)**: `ftlc 0.5.10 (x64-linux)`
- **GCC**: `gcc (Ubuntu 13.3.0-6ubuntu2~24.04.1) 13.3.0`
- **Clang**: `Ubuntu clang version 18.1.3 (1ubuntu1)`
- **Determinism Verification**: EoIPv4 checksum `0x00000000350ac140` matched identically across all four toolchains; all helpers also passed `ftlc -O0 -fsanitize=undefined`.

Reproduce on your own x86-64 Linux host:

```bash
bash native/bench-ftlc.sh
# Outputs Markdown tables to stdout and structured results to build/ftlc-bench.json
```

### 4.1 Compile Time (All 4 Native Helpers, Median of 3 Runs)

| Toolchain | Linkage | Total Compile Time (ms) | Speedup vs GCC Dynamic |
| --- | --- | ---: | ---: |
| **FTLC (default, cold)** | static (zero-dep) | **112.21** | **7.69x** |
| **FTLC (default, `FTLC_CACHE=1`)** | static (zero-dep) | **16.44** | **52.46x** |
| GCC (`-Os`/`-O3`) | dynamic (glibc) | 862.42 | 1.00x |
| GCC (`-static`) | static (glibc) | 1086.49 | 0.79x |
| Clang (`-Os`/`-O3`) | dynamic (glibc) | 1017.47 | 0.85x |

### 4.2 Binary Sizes (Stripped, All 4 Helpers)

| Toolchain | Linkage | `romon-tx` | `romon-rx` | `torch-cap` | `rawio` | Total |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| **FTLC (default)** | static (zero-dep) | **4.2 KiB** (4,352 B) | **4.4 KiB** (4,544 B) | **15.8 KiB** (16,192 B) | **28.3 KiB** (28,992 B) | **52.8 KiB** (54,080 B) |
| GCC (stripped) | dynamic (glibc) | 14.1 KiB | 14.1 KiB | 14.1 KiB | 18.1 KiB | 60.5 KiB (61,984 B) |
| GCC `-static` (stripped) | static (glibc) | 710.0 KiB | 710.0 KiB | 714.0 KiB | 718.0 KiB | 2852.1 KiB (2,920,528 B; 54.0x larger) |
| Clang (stripped) | dynamic (glibc) | 14.2 KiB | 14.3 KiB | 14.3 KiB | 18.4 KiB | 61.2 KiB (62,696 B) |

> **Note on `tcpdump`**: Host `tcpdump` was not installed on the benchmark VM, so no host `tcpdump` size row is reported above. On the router rootfs, the **15.8 KiB** zero-dependency static `openros-torch-cap` binary replaces `tcpdump` + `libpcap` + `libcrypto`/glibc as the default `/tool/torch` capture backend. When `tcpdump` is installed on a host, `bash native/bench-ftlc.sh` automatically appends a comparison row measuring `tcpdump` and its linked shared libraries.

### 4.3 Startup Latency (`openros-romon-tx --help` × 200, Median of 3 Trials)

| Toolchain | Linkage | Total (ms) | Avg / Invocation (ms) | Speedup vs GCC Dynamic |
| --- | --- | ---: | ---: | ---: |
| **FTLC (default)** | static (zero-dep) | **179.01** | **0.895** | **2.81x** |
| GCC | dynamic (glibc) | 503.39 | 2.517 | 1.00x |
| GCC `-static` | static (glibc) | 423.92 | 2.120 | 1.19x |
| Clang | dynamic (glibc) | 527.21 | 2.636 | 0.95x |

FTLC startup is **2.81x faster** per invocation than dynamic GCC and **2.37x faster** than static GCC. In addition, `romon.rs` now defaults to `openros-romon-tx --stream <iface>`, eliminating per-packet process spawning altogether during steady-state RoMON operation.

### 4.4 Torch PCAP Stream Framing (`openros-torch-cap --self-test 200000` → `/dev/null`, 16,000,024 B)

| Toolchain | Elapsed (ms) | Rate (Mfps) | Throughput (MiB/s) |
| --- | ---: | ---: | ---: |
| **FTLC (default)** | **7.00** | **28.57** | **2179.5** |
| GCC | 11.22 | 17.82 | 1359.6 |
| GCC `-static` | 10.51 | 19.03 | 1451.8 |
| Clang | 8.95 | 22.36 | 1705.7 |

### 4.5 EoIPv4 Encap + Decap Hot Path (`openros-rawio --bench-eoip 2000000`, 64 B frames, 128 MB)

| Toolchain | Elapsed (ms) | Rate (Mfps) | Wire Throughput (Gbps) |
| --- | ---: | ---: | ---: |
| **FTLC (default)** | **27.35** | **73.13** | **37.44** |
| GCC | 24.80 | 80.65 | 41.29 |
| GCC `-static` | 25.39 | 78.77 | 40.33 |
| Clang | 28.93 | 69.14 | 35.40 |

*(All four toolchains verified identical `csum=0x00000000350ac140`.)*

---

## 5. Compiler Scope: What Uses FTLC vs `rustc` / GCC / Clang

FTLC is intentionally scoped to OpenROS-Karatan's standalone C23 kernel-boundary helpers. Other subsystems remain on the toolchains best suited to their build systems and ABI requirements:

| Component | Default Toolchain | Rationale |
| --- | --- | --- |
| `native/openros-{romon-tx,romon-rx,torch-cap,rawio}.c` | **FTLC** (fallback: `musl-gcc` → `gcc` → `clang`) | Small standalone C23 raw-socket/TAP helpers; zero-dependency static x86-64 ELFs, 52.8 KiB total, sub-120 ms cold builds. |
| `openrosd` & workspace crates (`crates/*`, `bin/openrosd`, `v0.8.11`) | **`rustc` / Cargo** (`musl` static release targets) | Core RouterOS-compatible control plane, WinBox 4, REST/WebFig, CLI, firewall, daemons (`#![forbid(unsafe_code)]`, Rust edition 2024). |
| `ring` (TLS/crypto dependency in `rustls`) | **GCC / Clang** (via Cargo `cc` build script) | Contains hand-tuned assembly and BoringSSL-derived C primitives managed by Cargo's build script. |
| Linux `next-20261229` (`linux-next`) kernel & `.ko` NIC modules | **GCC** (Linux Kbuild) | Kernel Kbuild, eBPF/XDP infrastructure, and enterprise NIC drivers require the supported kernel C toolchain. |
| Third-party C/C++ daemons (`accel-ppp`, BIRD 3, FRR, strongSwan, BusyBox, Dropbear, `crun`) | **GCC / Clang** (upstream/distro builds) | Large autotools/CMake upstream projects targeting full glibc/POSIX/dynamic plugin ABIs. |

---

## Related Documentation

- [README.md](../README.md) — OpenROS-Karatan fork overview, workspace layout, and `0.8.11-WO-next-20261229` build instructions
- [docs/LENOVO_M90N_IOT.md](LENOVO_M90N_IOT.md) — Lenovo ThinkCentre M90n-1 Nano IoT bare-metal profile, BIOS, WWAN & NVMe installer guide
- [docs/USER_GUIDE.md](USER_GUIDE.md) — Panduan pengguna lengkap OpenROS-Rust (Bahasa Indonesia)
