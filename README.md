![OpenROS-Karatan](Banner-OpenROS-Rust.png)

# OpenROS-Karatan

[![Fork Release](https://img.shields.io/badge/Latest%20Release-v0.8.1--WO--next--20261229-F27A35?style=for-the-badge)](https://github.com/wenasong/OpenROS-Karatan/releases/tag/v0.8.1-WO-next-20261229)
[![Upstream Sync](https://img.shields.io/badge/Upstream-v0.8.11-2E7D32?style=for-the-badge)](https://github.com/dionipe/OpenROS-Rust/releases/latest)
[![Kernel](https://img.shields.io/badge/Kernel-Linux%20next--20261229%20(7.4.0)-1565C0?style=for-the-badge)](https://git.kernel.org/pub/scm/linux/kernel/git/next/linux-next.git/tag/?h=next-20261229)
[![Website](https://img.shields.io/badge/Upstream%20Website-dionipe.github.io%2FOpenROS--Rust-546E7A?style=for-the-badge)](https://dionipe.github.io/OpenROS-Rust)
[![Documentation](https://img.shields.io/badge/Upstream%20Docs-docs.html-1F1917?style=for-the-badge)](https://dionipe.github.io/OpenROS-Rust/docs.html)

**OpenROS-Karatan** is a hardware-focused fork of **[`dionipe/OpenROS-Rust`](https://github.com/dionipe/OpenROS-Rust)** (synced to upstream **`v0.8.11`**, `5d4b815` — which merged our FTLC, I2C/SMBus, 4G/5G WWAN &amp; Lenovo M90n-1 IoT work in [PR #28](https://github.com/dionipe/OpenROS-Rust/pull/28)) written in memory-safe **Rust** (`#![forbid(unsafe_code)]`) targeting **Linux `next-20261229` (`7.4.0-next-20261229`)**. It provides **FTLC `0.5.10`** default static native helpers, **pure-Rust I2C/SMBus tooling &amp; M.2 WWAN slot power control**, **4G/5G cellular WWAN modem support** (`Sierra Wireless EM7430`, `Dell DW5821e`, 5G PCIe MHI/USB), a dedicated bare-metal **Lenovo ThinkCentre M90n-1 Nano IoT** profile, and `-WO-[KERNEL]` `linux-next` release builds while preserving full RouterOS-compatible UX, WinBox 4, WebFig/REST, upstream security hardening ([SECURITY.md](SECURITY.md)), and MIT attribution ([LICENSE](LICENSE), [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)).

> **Quick Links**
> - **OpenROS-Karatan Releases (`-WO-[KERNEL]` ISO / USB IMG / `.orospkg`)**: https://github.com/wenasong/OpenROS-Karatan/releases/latest
> - **Tailscale Connector (Exit Node + Funnel + WinBox 4 GUI) Guide**: [docs/TAILSCALE.md](docs/TAILSCALE.md)
> - **MikroTik RouterBOARD mAP 2nD (`RBmAP2nD`, MIPSBE 16 MB SPI) Guide**: [docs/MIKROTIK_RBMAP2ND.md](docs/MIKROTIK_RBMAP2ND.md)
> - **Lenovo ThinkCentre M90n-1 Nano IoT Guide**: [docs/LENOVO_M90N_IOT.md](docs/LENOVO_M90N_IOT.md)
> - **FTLC Native Helpers & Benchmarks**: [docs/FTLC.md](docs/FTLC.md)
> - **User Guide (Markdown)**: [docs/USER_GUIDE.md](docs/USER_GUIDE.md)
> - **Security Policy**: [SECURITY.md](SECURITY.md)
> - **OpenROS Desk (Upstream Pure-Rust GUI Client)**: https://github.com/dionipe/OpenROS-Desk
> - **Upstream Project & Website**: https://github.com/dionipe/OpenROS-Rust / https://dionipe.github.io/OpenROS-Rust

## Goals

- **Low Footprint**: Single multi-call static Rust binary (`openrosd`) + zero-dependency FTLC native helpers + minimal Linux `next-20261229` rootfs (targeting < 128 MB RAM on x86_64 and 64 MB RAM / 16 MB SPI NOR on MIPSBE RouterBOARD).
- **RouterOS-Compatible UX**: Hierarchical command menus (`/ip address`, `/interface`, `/interface lte`, `/interface bridge`, `/interface vlan`, `/ip route`, `/ip firewall`, `/routing bgp`, `/mpls ldp`, `/system i2c`, `/system routerboard`, `/system identity`, etc.), prefix abbreviation (`/ip add pr`), `[find ...]` queries, Safe Mode with transactional rollback, undo/redo history, WinBox 4 (`8291`), WebFig + HTTPS REST API, and RouterOS binary sentence API (`8728`/`8729`).
- **Modern Linux `next-20261229` Data Plane & Bare-Metal Hardware**: Native Netlink (`rtnetlink`), `nftables`, WireGuard, **Hybrid Routing (BIRD 3 + FRR MPLS/LDP/OSPF)**, strongSwan IPsec, deterministic `ether1`/`ether2` port naming, **eBPF/XDP** FastTrack, pure-Rust I2C/SMBus M.2 power control, built-in 4G/5G WWAN drivers, and MIPSBE MikroTik RouterBOARD support.

---

## Fork Changes vs Upstream (`dionipe/OpenROS-Rust` `v0.8.11`)

Core FTLC, pure-Rust I2C/SMBus M.2 power, 4G/5G WWAN, Lenovo M90n-1 IoT, and rootless SBOM cache features were **merged upstream into `dionipe/OpenROS-Rust` `v0.8.11`** (`5d4b815`, [PR #28](https://github.com/dionipe/OpenROS-Rust/pull/28) by `@wenasong`). **OpenROS-Karatan** builds on upstream **`v0.8.11`** with **`linux-next` (`next-20261229`)** as default kernel, `-WO-[KERNEL]` release builds, CI FTLC verification, **MikroTik RouterBOARD mAP 2nD (`RBmAP2nD`) MIPSBE 16 MB SPI NOR** support, and dedicated fork documentation while keeping `[workspace.lints.rust] unsafe_code = "forbid"` intact across all 18 Rust workspace crates:

### A. FTLC `0.5.10` Default Native Helpers & Benchmarks (`1b083ca`, merged upstream in PR #28)

Because the Rust workspace enforces `#![forbid(unsafe_code)]`, the 4 kernel-boundary raw-socket and TAP helpers live in `native/` (`openros-romon-tx` incl. persistent `RomonTxPool` `--stream` worker mode in `crates/openros-daemons/src/romon.rs`, `openros-romon-rx`, `openros-torch-cap` as the default `/tool/torch` PCAP capture backend with automatic `tcpdump` fallback in `crates/openros-daemons/src/torch.rs`, and `openros-rawio` for VRRP/L2/EoIP) and are compiled by default with **[FTLC](https://github.com/rysana-os/ftlc)** via `native/build-ftlc.sh` (auto-fallback: `OPENROS_CC` → `ftlc` → `musl-gcc` → `gcc` → `clang`), with a dedicated `native-helpers-ftlc` job in `.github/workflows/ci.yml`.

Verified measurements from `bash native/bench-ftlc.sh` (`build/ftlc-bench.json`, `2026-12-31T17:57:55Z`) on `Intel(R) Xeon(R) CPU @ 2.30GHz` (4 cores), `Ubuntu 24.04.5 LTS` (`Linux 6.18.65 x86_64`) comparing `ftlc 0.5.10`, `gcc 13.3.0`, and `clang 18.1.3`:

| Metric | FTLC (default, static) | GCC (dynamic) | GCC (`-static`) | Clang (dynamic) | FTLC Highlight |
| --- | ---: | ---: | ---: | ---: | --- |
| **Cold compile (all 4 helpers)** | **112.21 ms** | 862.42 ms | 1086.49 ms | 1017.47 ms | **7.69x faster** vs GCC dynamic |
| **Cached compile (`FTLC_CACHE=1`)** | **16.44 ms** | — | — | — | **52.46x faster** vs GCC dynamic |
| **Total binary size (all 4, stripped)** | **52.8 KiB** | 60.5 KiB | 2852.1 KiB | 61.2 KiB | **54.0x smaller** than GCC `-static`, zero `.so` deps |
| **Startup latency (`--help` × 200)** | **0.895 ms/exec** | 2.517 ms/exec | 2.120 ms/exec | 2.636 ms/exec | **2.81x faster** vs GCC dynamic, **2.37x** vs GCC `-static` |
| **Torch PCAP (`--self-test 200000`)** | **28.57 Mfps** (2179.5 MiB/s) | 17.82 Mfps (1359.6 MiB/s) | 19.03 Mfps (1451.8 MiB/s) | 22.36 Mfps (1705.7 MiB/s) | **15.8 KiB** static helper, fastest PCAP framing |
| **EoIPv4 encap+decap (`2M` × 64 B)** | **73.13 Mfps** (37.44 Gbps) | 80.65 Mfps (41.29 Gbps) | 78.77 Mfps (40.33 Gbps) | 69.14 Mfps (35.40 Gbps) | Deterministic `csum=0x00000000350ac140` across all 4 |

See **[docs/FTLC.md](docs/FTLC.md)** for full tables, CLI contracts, CI integration, compiler scope, and FTLC installation steps.

### B. Pure-Rust Linux I2C/SMBus Tooling & M.2 WWAN Slot Power Control (`187a3d6`, merged upstream in PR #28)

- **Pure-Rust `i2cdev 0.6` (`crates/openros-sys/src/i2c.rs`)**: Zero `unsafe` in the workspace (`#![forbid(unsafe_code)]`), providing `i2cdetect`/`i2cget`/`i2cset`/`i2cdump` equivalents plus M.2 GPIO expander power control via `/system i2c print|scan|get|set|dump|m2-power`.
- **RBAC & REST**: Action-aware RBAC keeps `print`/`scan`/`get`/`dump`/`m2-power action=discover|status` read-only while requiring `Policy::Write` for `set` and mutating `m2-power` actions (`on`/`off`/`save`/`persist=yes`). Exposed via REST (`GET /rest/system/i2c`, `POST /rest/system/i2c/set`, `GET /rest/system/health`, `POST /rest/exec`, with `v0.8.8` HTTP `GET` read-only enforcement).
- **Deduplicated SMBus `/system health`**: Enriches `/system health print` with SMBus-attached `hwmon` sensors (skipping already-seen `/sys/class/hwmon/*` nodes to prevent duplicates) plus safe read-only JEDEC JC42.4 thermal probing (`0x18..=0x1F`, tagged `source=i2c-<bus>@0x<addr>`).
- **Non-Destructive Expander Discovery & Boot-Time Replay**: Scans `0x20..=0x27` and `0x38..=0x3F` read-only (`action=discover`), supports `pca9534`/`tca9534`/`pca9535`/`tca9535`/`pcf8574`/`custom` profiles with optional reset pulse (`reset-pulse-ms`) and `/sys/bus/pci/rescan`, and replays persisted enabled profiles automatically via `apply_boot_m2_power_from_tables()` at the start of `openrosd boot-init` (`bin/openrosd/src/main.rs`) **before** interface naming so M.2 modems enumerate first.
- **Kernel Config**: `CONFIG_I2C_CHARDEV=y`, `CONFIG_I2C_SMBUS=y`, `CONFIG_I2C_I801=y`, `CONFIG_I2C_DESIGNWARE_*=y`, `CONFIG_GPIOLIB=y`, `CONFIG_GPIO_CDEV=y`, `CONFIG_GPIO_PCA953X=y`, and `CONFIG_GPIO_PCF857X=y` are enabled built-in (`=y`) in both `image/kernel.config` and `image/m90n-iot/kernel.config`.

```text
# Inspect buses & non-destructively discover I2C GPIO expanders (0x20..=0x27, 0x38..=0x3f)
/system i2c print
/system i2c m2-power action=discover

# Power on M.2 slot via PCA9534/TCA9534/PCA9535/TCA9535/PCF8574 & persist for boot-init
/system i2c m2-power action=on profile=pca9534 bus=0 address=0x20 mask=0x01 reset-pulse-ms=100 settle-ms=1500 pci-rescan=yes persist=yes

# Or write a custom raw I2C register directly (masked read-modify-write when mask != 0)
/system i2c m2-power action=on profile=custom bus=0 address=0x20 output-reg=0x01 mask=0x04 value=0x04 pci-rescan=yes persist=yes
```

### C. 4G/5G Cellular WWAN Support & Drivers (`187a3d6`, `311d5a3`, merged upstream in PR #28)

- **Pure-Rust WWAN Engine (`crates/openros-sys/src/wwan.rs`)**: Discovers USB & PCIe modems across sysfs, exposes `/interface lte print|monitor|set|enable|disable|fcc-unlock|m2-power-on` and `/interface lte apn print|add|set|remove` (with protected built-in `default` APN profile, secret-field redaction on APN `password`, and `405` HTTP `GET` guards on `fcc-unlock`/`m2-power-on`), and stages `qmicli`, `mbimcli`, `usb_modeswitch`, and `qmi-proxy`/`mbim-proxy` automatically into the rootfs in `image/build.sh` and `image/build-m90n-iot.sh`.
- **Built-in (`=y`) Linux `next-20261229` Modem Coverage**:
  - **Sierra Wireless EM7430** (`1199:9071/9079/907B/9070`, Cat-6 LTE-A): `qmi_wwan`, `cdc_mbim`, `qcserial`, Sierra QMI DMS FCC unlock (`--dms-set-fcc-authentication`).
  - **Dell Wireless DW5821e / Foxconn T77W968** (`413c:81d7/81e0`, `0489:e0b4`, Cat-16 SDX20): `cdc_mbim`, `qmi_wwan`, `cdc_ncm`, `option`, `qcaux`, Foxconn QMI-over-MBIM FCC unlock (`--device-open-mbim --dms-foxconn-set-fcc-authentication=0`).
  - **5G & Generic 4G/LTE USB + PCIe Modems**: **Fibocom L850-GL / L860-GL / FM350-GL** (`iosm`, `mtk_t7xx`), **Quectel EC25 / EM12-G / EM160R / RM500Q / RM520N-GL**, **Sierra EM7455 / EM7565 / EM9190 / EM9291**, and **Dell DW5930e / Foxconn T99W175** (`mhi_pci_generic`, `mhi_net`, `mhi_wwan_ctrl`, `mhi_wwan_mbim`, `rmnet`, `wwan`, `sierra_net`, `cdc_acm`, `cdc_eem`, `huawei_cdc_ncm`, `rfkill`).

```text
# Verify modem detection, unlock FCC low-power mode, configure APN, enable & monitor
/interface lte print
/interface lte fcc-unlock lte1
/interface lte apn add name=carrier apn=internet ip-type=ipv4v6 use-peer-dns=yes add-default-route=yes
/interface lte set lte1 apn-profile=carrier auto-fcc-unlock=yes
/interface lte enable lte1
/interface lte monitor lte1
```

### D. Lenovo ThinkCentre M90n-1 Nano IoT Bare-Metal Profile (`311d5a3`, merged upstream in PR #28)

- Dedicated build pipeline (`image/build-m90n-iot.sh`, `image/m90n-iot/*`) targeting fanless Whiskey Lake-U **Lenovo ThinkCentre M90n-1 Nano IoT** (`11AH`/`11AJ`/`11AM`/`11AS`) with a monolithic **`CONFIG_MODULES=n`** kernel (`7.4.0-next-20261229-openros-m90n-iot`).
- Built-in drivers for **Intel I219-LM** (`e1000e`), **Realtek RTL8111H & RTL8125B** (`r8169` + `rtl_nic` firmware), **SE30 IO Box 2× RTL8153B** (`r8152`), dual **M.2 NVMe** (`nvme` + `nvme_hwmon`), dual front **RS-232** (`ttyS0`/`ttyS1`), fanless thermal (`coretemp`/`int340x_thermal`), Intel TCO watchdog, discrete TPM 2.0, I2C/SMBus GPIO expanders, and 4G/5G WWAN modems.
- Produces Hybrid BIOS/UEFI **ISO**, direct-flash GPT UEFI **USB `.img` / `.img.xz`**, and **`.orospkg`**, plus interactive NVMe installer `/sbin/openros-m90n-install`, `v0.8.0` adaptive `tmpfs`/`zram` sizing, `v0.8.5` console login (`openrosd cli --login`), and PR #27 persistent Dropbear SSH host keys (`/rw/etc/dropbear`).
- **M90n-1 BIOS Notes**: Set `Secure Boot = Disabled`, `Windows Modern Standby = Disabled`, and `LTE Support = For Linux` — see **[docs/LENOVO_M90N_IOT.md](docs/LENOVO_M90N_IOT.md)**.

### E. `linux-next` (`next-20261229`) Kernel & `-WO-[KERNEL]` Release Numbering (`311d5a3`)

- Tracks upstream `Cargo.toml` version (`0.8.11`) and stamps release artifacts using `RELEASE_SUFFIX=WO` + `KERNEL_VERSION=next-20261229` → **`0.8.11-WO-next-20261229`** on fresh builds (embedded in `/etc/openros/release` and `.orospkg` `manifest.env`), while preserving numeric `KERNEL_VERSION=<X.Y.Z>` overrides (`cdn.kernel.org`) and rootless SBOM generation in `scripts/cve_kev_audit.py` (`OPENROS_RUST_CACHE` fallback).
- Latest published & verified prebuilt release artifacts (**[`v0.8.1-WO-next-20261229`](https://github.com/wenasong/OpenROS-Karatan/releases/tag/v0.8.1-WO-next-20261229)**, `build/SHA256SUMS` & `build/SHA256SUMS.m90n-iot`):

| Profile | Artifact | Size | SHA-256 |
| --- | --- | ---: | --- |
| **Generic x86_64** (`7.4.0-next-20261229-openros-rust`) | `openros-rust-0.8.1-WO-next-20261229-x86_64.iso` | 57 MiB | `618cd0e553840e194e5652f695986dd77f8d080010f09e953acac7634727699b` |
| **Generic x86_64** | `openros-rust-0.8.1-WO-next-20261229-x86_64.orospkg` | 48 MiB | `49adac2e71b607033af473a0b692e798982d7a825b225e32c80dca1a8cd60ced` |
| **Lenovo M90n-1 IoT** (`7.4.0-next-20261229-openros-m90n-iot`) | `openros-karatan-m90n-iot-0.8.1-WO-next-20261229-x86_64.iso` | 51 MiB | `43a9a9cb649c080e0f58a0130b287c72229f898afd03e0ece84130ca07d4af7d` |
| **Lenovo M90n-1 IoT** | `openros-karatan-m90n-iot-0.8.1-WO-next-20261229-x86_64-usb.img` | 128 MiB | `80d68d34d9c263528bd60ee28bfd3fa581dbb28329d1ecfff3972157e8d61838` |
| **Lenovo M90n-1 IoT** | `openros-karatan-m90n-iot-0.8.1-WO-next-20261229-x86_64-usb.img.xz` | 39 MiB | `84572e594d6112474a0b31ed8357e3dcfad11e89e0f9f380ac8652b669af3b74` |
| **Lenovo M90n-1 IoT** | `openros-karatan-m90n-iot-0.8.1-WO-next-20261229-x86_64.orospkg` | 42 MiB | `429e297611e8483136065748d3402fe8e20b2579c836c806a7c7b2b7ab36c07f` |

### F. MikroTik RouterBOARD mAP 2nD (`RBmAP2nD`) MIPSBE 16 MB SPI NOR Support (`9176eef`)

- **Compact Embedded Build (`[profile.release-embedded]` + `--no-default-features`)**: Drops `rustls`/`ring` cleanly on 32-bit soft-float MIPSBE (`mips-unknown-linux-musl`) while keeping default x86_64 `tls` builds unchanged; adds a 1-worker Tokio runtime (`OPENROS_LOW_MEM=1`) and a 64 MB RAM conntrack tier (`<= 96 MiB` → `4,096` entries / `1,024` buckets).
- **Pure-Rust RouterBOARD & MTD Module (`crates/openros-sys/src/routerboard.rs`)**: Exposes `/system routerboard print|poe-out|usb-power-reset` (read-only `print`, `Policy::Write` + HTTP `GET` `405` guard on `poe-out` & bounded `100..=10000` ms `usb-power-reset`).
- **MIPSBE Cross-Builder & Safe Flash Installer (`image/build-rbmap2nd.sh`, `image/rbmap2nd/*`)**: Authentic QCA9533/QCA9531 16 MB SPI DTS (`74HC595` CS1, `ath9k`, `switch-phy-swap`, `gpio 14` PoE-Out, `gpio_ext 5` USB power), BOOTP/TFTP helper (`image/rbmap2nd/netboot-server.sh`), and `/sbin/openros-rbmap2nd-install` enforcing `<= 15,232 KiB` (`>= 1 MiB` JFFS2 reserve) while never touching `routerboot`/`hard_config`/`soft_config`.
- See **[docs/MIKROTIK_RBMAP2ND.md](docs/MIKROTIK_RBMAP2ND.md)** for full hardware matrix, cross-build prerequisites, BOOTP/TFTP netboot steps, and MikroTik Netinstall recovery.

### G. Tailscale Connector (Exit Node, Funnel, Subnet Router & Headscale) + Native WinBox 4 GUI (`ea59a69`, upstream PR branch `feat/tailscale-connector-winbox`)

- **Pure-Rust Controller (`crates/openros-vpn/src/tailscale.rs`)**: Supports 4 modes (`connector`, `exit-node`, `funnel`, `exit-node+funnel`), Subnet Router (`advertise-routes=`), Exit Node client (`use-exit-node=`), Headscale (`login-server=https://...`), public Funnel (`443`/`8443`/`10000`) & tailnet-only Serve rules, `0700` state dir, bounded 15s timeouts, and `TS_AUTHKEY` env passing (zero `auth-key` leakage in `argv`, `print`, `/export`, REST, WinBox, or `/log`).
- **Native WinBox 4 GUI (`gui/tailscale.jg.gz`, `[148, 1..=3]`)**: Adds a top-level **Tailscale** menu with **Connector** settings/status/action buttons (`Connect`, `Disconnect`, `Logout`), **Funnel / Serve** CRUD table, and auto-refreshing **Peers** tab, plus `boot-init` auto-reconnect (`apply_boot_tailscale_from_tables()`).
- See **[docs/TAILSCALE.md](docs/TAILSCALE.md)** for full WinBox 4 GUI, CLI, REST, Funnel/Serve, and Headscale usage.

### H. 31-Finding Security Audit Remediation (`59c3156`, upstream PR branch `fix/security-audit-remediation`)

Full remediation of all **31 verified security findings** (**2 Critical, 11 High, 14 Medium, 4 Low**) across Rust, native C helpers, initramfs/installers, kernel configs, CI, and website:

- **Critical (`CRIT-01`–`CRIT-02`)**: Stamped real WinBox `session.username` as `owner` on Traffic Monitor (`[20, 49]`) + canonical `Engine::with_event_script_guard()` blocking `/user` & `/user/group` mutations across prefix abbreviations, context switches, and nested scripts; hardened live package updater with strict flat `.orospkg` filename validation, HTTPS GitHub host allowlist, `curl --`, fail-closed `SHA256SUMS`, and cancellable `check_for_updates`.
- **High (`HIGH-01`–`HIGH-11`)**: Replaced raw `exec $2` in `openrosd-ssh-shell` with a strict allowlisted `scp` `/rw/files` sandbox; pre-validated PID 1 `.orospkg` `tar -tvf` + mandatory `SHA256SUMS` + `[ ! -L ... ]` guards; normalized REST trailing slashes & gated `generic/container/*`, `system/package/update/*`, and WinBox `[146]`/`[146, 1..=5]` with `Policy::Policy`; hashed passwords in `set_generic_singleton`, rejected `POST /rest/generic/user`, and centralized self-group change lock (`set_generic_entry_as`); redacted all `is_secret_param_key` fields in `/export` unless `show-sensitive` with `Policy::Sensitive`; blocked REST/ROSAPI CLI token injection; validated WWAN APN/port/netdev + scrubbed errors; capped M.2 `reset-pulse-ms <= 5000` / `settle-ms <= 15000` + blocked raw generic writes; replaced hardcoded RADIUS secret with per-device CSPRNG `/rw/etc/openros/.radius-local-secret` (`0600`) & fail-closed remote NAS; pinned FTLC `v0.5.10` SHA-256 (`855dd1b0...ebc0`) + `permissions: contents: read` in CI; enabled 15 kernel exploit mitigations (`FORTIFY_SOURCE`, `HARDENED_USERCOPY`, `SLAB_FREELIST_HARDENED`, `BPF_JIT_HARDEN`, `IO_STRICT_DEVMEM`, `SECURITY_YAMA`/`LOCKDOWN`/`DMESG_RESTRICT`, `MODULE_SIG`, etc.) and disabled `MAGIC_SYSRQ`/`KEXEC`/`PROC_KCORE`/`IA32_EMULATION`.
- **Medium & Low (`MED-01`–`MED-14`, `LOW-01`–`LOW-04`)**: Bounded 15s WWAN command timeouts; DIMM SPD (`0x50..=0x57`) I2C write denylist + read-only M.2 discovery; C helper bounds/zero-init/`POLLERR|POLLHUP|POLLNVAL`/`MSG_TRUNC` + GCC/Clang hardening flags (`-fstack-protector-strong`, `_FORTIFY_SOURCE=2`, `RELRO`/`NOW`/`NX`); NVMe live boot-disk regex fix in `openros-m90n-install`; `0700` `/rw/etc/{openros,dropbear}`, `0750` `/rw/files`, and M90n-1 `set_oom_adj`; ROSAPI & `/userman/api/customer` per-IP lockout + constant-time check; PBKDF2 (`<= 2M`) / SHA-crypt (`<= 1M`) verify caps + CSPRNG salts; `TorchAggregator` 4,096-flow cap & RoMON ifname validation; expanded REST HTTP `GET` `405` guard + synchronized cancel; fail-closed `cve_kev_audit.py` without `[:120]` cap; website CSP/`referrer`/`safeGitHubUrl()`/`rel="noopener noreferrer"` and concise `v0.8.11` `security-status.json`.

---

## Upstream Changelog (`dionipe/OpenROS-Rust` `v0.6.x`–`v0.8.11`)

- **FTLC Native Helpers, Pure-Rust I2C/SMBus & M.2 Power, 4G/5G WWAN & Lenovo M90n-1 IoT Profile (`v0.8.11`, Package-Only — PR [#28](https://github.com/dionipe/OpenROS-Rust/pull/28), by @wenasong)**:
  - **FTLC Default Native Helper Pipeline**: Added `native/build-ftlc.sh` / `bench-ftlc.sh` (fallback `ftlc` → `musl-gcc` → `gcc` → `clang`) compiling `openros-romon-tx`, `openros-romon-rx`, `openros-torch-cap`, and `openros-rawio` into static ELF binaries with zero external dependencies.
  - **Pure-Rust I2C/SMBus & M.2 Power Control**: Added `openros-sys::i2c` (`i2cdev 0.6`, zero `unsafe`), `/system i2c print|scan|get|set|dump|m2-power`, SMBus/hwmon/JC42 sensors in `/system health print`, and boot-time M.2 slot power recovery in `openrosd boot-init`.
  - **4G/5G WWAN Support**: Added `openros-sys::wwan` + `/interface lte` & `/interface lte apn` (including Sierra EM7430 and Dell DW5821e / Foxconn T77W968), HTTP `GET` guards for `fcc-unlock`/`m2-power-on`, APN `password` redaction, kernel driver config, and optional `qmicli`/`mbimcli`/`usb_modeswitch` bundling.
  - **Lenovo ThinkCentre M90n-1 Nano IoT Bare-Metal Profile**: Added `image/build-m90n-iot.sh` and `image/m90n-iot/*` (monolithic kernel, Hybrid BIOS/UEFI ISO, USB installer, `.orospkg`).
  - **Rootless Audit Cache Fallback**: Fixed `OPENROS_RUST_CACHE` fallback in `scripts/cve_kev_audit.py`.

- **Live Package Update Progress & Cancel (`v0.8.10`, Package-Only)**:
  - **Engine (`openros-engine::packages`)**: Non-blocking `curl` polling with `Content-Length`, bytes downloaded, percentage, speed (`MiB/s`), archive/SHA256 verification states, and global active-job cancellation (`Cancel` / `Ctrl+C`).
  - **WinBox (`[24, 24]`)**: Check For Updates, Download, and Download & Install run in a background thread without blocking the session loop, pushing live `status`/`state` updates to subscribed windows; `Cancel` stops the active `curl` download immediately.
  - **WebFig & REST**: Added `System -> Packages -> Check For Updates` tab with channel selector, live progress bar, changelog, and Check/Download/Download & Install/Cancel buttons backed by `GET /rest/system/package/update/status` and `POST /rest/system/package/update/action`.
  - **SSH / Console / WinBox & Web Terminals**: Live streaming progress output for `/system package update check-for-updates`, `download`, and `install` (`\r` updates on interactive TTYs, streaming HTTP chunks on `/rest/exec/stream`).

- **Event-Script User-Mgmt Lock, Log Masking, Self-Group Lock & Persistent SSH Host Keys (`v0.8.9`, Package-Only — PR [#27](https://github.com/dionipe/OpenROS-Rust/pull/27))**:
  - **Block `/user` Management in Event Scripts**: `scheduler`, `netwatch`, and `traffic-monitor` now block any statement modifying `/user` or `/user/group` (even when owned by a `full` user) and log a warning. User management is restricted to GUI (WebFig/WinBox), REST API (mutating methods + auth), and interactive terminal.
  - **Mask Embedded Script Secrets in `/log`**: `redact_command_secrets()` now masks secrets inside quoted script parameters (e.g. `on-event="/user add ... password=***"`) so plaintext passwords never appear in `/log`.
  - **Prevent Self-Group Downgrade**: Logged-in users cannot change their own `group` (enforced across CLI/WinBox/ROSAPI and REST `PATCH` `403 Forbidden`) and the `group` selector + `Remove` button are locked in WebFig when editing your own account.
  - **Persistent SSH Host Keys (PR [#27](https://github.com/dionipe/OpenROS-Rust/pull/27), by @idpanyoet)**: Bind-mounts `/rw/etc/dropbear` to `/etc/dropbear` at boot so Dropbear SSH host keys survive reboots.

- **REST API `GET` Read-Only Enforcement (`v0.8.8`, Package-Only)**:
  - **Prevent CLI Mutations via HTTP `GET`**: Rejected any `/rest/...` `GET` path containing `=` or mutating/action verb segments (`add`, `set`, `unset`, `remove`, `delete`, `enable`, `disable`, `move`, `comment`, `reset`, `reboot`, `shutdown`, etc.) with `405 Method Not Allowed`. Mutations must use `PUT` (create), `POST`/`PATCH` (update), or `DELETE` (remove), closing CSRF/method-safety bypasses via browser URL navigation.

- **Critical Privilege-Escalation Fix in `traffic-monitor` & `netwatch`, plus WinBox `[65]` Log Cleanup (`v0.8.7`, Package-Only)**:
  - **`traffic-monitor` & `netwatch` `owner` Enforcement**: Fixed a critical privilege escalation where `/tool/traffic-monitor` executed `on-event` hardcoded as `"admin"` (and `/tool/netwatch` ran scripts as `"netwatch"`), allowing a `write`-group user to create a `full`-admin account. Both daemon workers now execute strictly as the entry's real `owner` (fail-closed if empty). CLI generic `add`/`set` and REST `PUT`/`POST`/`PATCH` always overwrite `owner = actor` across `system/scheduler`, `tool/traffic-monitor`, and `tool/netwatch`.
  - **WinBox 4 Log Spam Fix**: Handled `([65], STD_LIST)` silently to eliminate `winbox: unhandled list to=[65]` spam in `/log`.

- **SSH `pbkdf2_sha256` Double-Hash Fix, WinBox Diagnostic & Log Spam Cleanup (`v0.8.6`, Package-Only)**:
  - **SSH `/etc/passwd` Sync Fix (`sync_ssh_passwd`)**: Fixed a `v0.8.2` regression where `pbkdf2_sha256$...` password hashes were double-hashed into `/etc/passwd`, causing Dropbear SSH login failures while WebFig succeeded. `protect_user_credentials()` and WebFig/REST login now store an irreversible Linux `$6$` SHA-512 crypt hash in `ssh-hash` (redacted across `/user print`, `/export`, REST `GET`, and ROSAPI) alongside `password` (`pbkdf2_sha256$...`) and `winbox-verifier` — zero plaintext at rest. If `ssh-hash` is missing, SSH is locked with `!` instead of double-hashing.
  - **WinBox Login Diagnostics & Log Spam Fix**: Updated WinBox failed-login detection from `is_crypt_hash` to `is_stored_password_hash` so users with PBKDF2 hashes missing a `winbox-verifier` get a clear recovery message, and silenced unhandled WinBox 4 probes (`([24, 1], STD_LIST)` and `([65], STD_ITEM_GET | STD_GET)`).

- **Full Security Hardening Release: Scheduler Privilege Fix, Console Login Prompt, ROSAPI Secret Redaction & Policy RBAC (`v0.8.5` — PR [#23](https://github.com/dionipe/OpenROS-Rust/pull/23) + Hardening Audit)**:
  - **Scheduler `owner` Privilege-Escalation Fix (PR [#23](https://github.com/dionipe/OpenROS-Rust/pull/23), by @AASHS25 + REST follow-up)**: Removed `"scheduler"` from the unconditional bypass list in `actor_has_policy()`, stamped/re-stamped `owner = actor` across CLI `add`/`set` **and** REST `PUT`/`POST`/`PATCH /rest/generic/system/scheduler`, and executed scheduled jobs in the daemon strictly under their real `owner`.
  - **Console Login Required (`openrosd cli --login`)**: Physical (`/dev/tty1`) and serial (`/dev/ttyS0`) consoles now require authenticating with a real `/user` account (no auto-login, hidden password echo, and dedicated `local-console` brute-force lockout).
  - **ROSAPI Secret Redaction (`8728`/`8729`)**: Filtered `openros_engine::is_secret_param_key()` and `winbox-verifier` from all `!re` replies in `openros-proto-rosapi`.
  - **`Policy::Policy` Gate for Raw Configs & Containers**: `POST /rest/routing/bird/custom-config`, `POST /rest/tool/proxy-lb/raw-config`, and `POST /rest/container/action` now require `Policy::Policy` (matching `/user` and `/user/group`).
  - **Security Disclosure Policy**: Added [SECURITY.md](SECURITY.md) pointing reporters to GitHub Private Vulnerability Reporting.

- **Container `root-dir` Sandbox, Generic REST Secret Redaction & Strict Password-Hash Validation (`v0.8.4`, Package-Only — PR [#20](https://github.com/dionipe/OpenROS-Rust/pull/20), [#21](https://github.com/dionipe/OpenROS-Rust/pull/21) & [#22](https://github.com/dionipe/OpenROS-Rust/pull/22), by @AASHS25)**:
  - **Container `root-dir` Recursive-Delete Fix (PR [#22](https://github.com/dionipe/OpenROS-Rust/pull/22))**: `resolve_root_dir()` now confines container bundles strictly inside `CONTAINERS_DIR` using only `Path::file_name()`, preventing `DELETE /rest/generic/container/list/*id` from recursively deleting arbitrary paths such as `/` or `/rw/etc/openros`.
  - **Generic REST `GET` Secret-Field Redaction (PR [#21](https://github.com/dionipe/OpenROS-Rust/pull/21))**: Made `openros_engine::is_secret_param_key()` public and applied it to every table in `GET /rest/generic/<table>` so WireGuard `private-key`, RADIUS `shared-secret`, and similar credentials are never echoed on read.
  - **Strict Password-Hash Structure Validation (PR [#20](https://github.com/dionipe/OpenROS-Rust/pull/20))**: `is_stored_password_hash()` and `is_crypt_hash()` now validate the full format of `pbkdf2_sha256$...`, glibc `$6$`/`$5$`/`$1$`, bcrypt `$2a$`/`$2b$`/`$2y$`, and yescrypt `$y$` so plaintext passwords starting with hash prefixes are still hashed.

- **Web XSS/CRLF Hardening, UserMan Reload Fix & `Files` Sandbox (`v0.8.3`, Package-Only — PR [#18](https://github.com/dionipe/OpenROS-Rust/pull/18) & PR [#19](https://github.com/dionipe/OpenROS-Rust/pull/19))**:
  - **Stored/DOM XSS & UserMan Portal Fix (PR [#18](https://github.com/dionipe/OpenROS-Rust/pull/18), by @bembenk18)**: Escaped all dynamic fields in `/userman` (`esc()` + `textContent`), switched inline `onclick` handlers in `/userman` and WebFig (`deleteFromModal`, `saveFormModal`, BIRD 3 actions, Accel-PPP `Kick`) to `data-*` attributes, added `safeHttpUrl()` for CVE advisory links, fixed `/userman` **Apply & Reload FreeRADIUS** (`POST /rest/user-manager/reload`), added empty-name guard & input reset, stripped `\r`/`\n`/`\0` from HTTP headers & redirects, percent-encoded Hotspot `?dst=` with validated `Host`, added `X-Content-Type-Options: nosniff` / `X-Frame-Options: SAMEORIGIN` / `Referrer-Policy: same-origin`, and validated `name` on `PUT`/`PATCH` `/rest/generic/user-manager/*`.
  - **`resolve_file_path` Sandbox Escape Fix (PR [#19](https://github.com/dionipe/OpenROS-Rust/pull/19), by @AASHS25)**: Restricted user-supplied filenames in `/tool fetch`, `/system backup`, `/system sup-output`, and `/tool sniffer` to `Path::file_name()` inside `files_dir` (blocking absolute paths and `../` traversals with `Policy::Write`).

- **No Plaintext Passwords At-Rest & Honest `/system/license` (`v0.8.2`, Package-Only — Issue [#17](https://github.com/dionipe/OpenROS-Rust/issues/17))**:
  - **PBKDF2 + EC-SRP5 Verifier**: `/user add`, `/user set`, Cloud-Init, WinBox, and startup migration now persist only salted `pbkdf2_sha256$...` hashes (or preserve `$6$` Cloud-Init crypt hashes verbatim) plus an irreversible `winbox-verifier` (`<salt_hex>:<x_gamma_hex>`) for WinBox 3/4 EC-SRP5 login — **zero plaintext passwords on disk**.
  - **No `$6$` Downgrade on WebFig/REST Login**: First WebFig/REST login of a Cloud-Init `$6$` user now writes only `winbox-verifier` while leaving the `$6$` hash intact (both `password` and `winbox-verifier` are omitted from `/user print`, `/export`, and REST responses).
  - **`/system/license` (CLI, REST & WebFig)**: Honest MIT License & attribution view with a persistent unique installation `software-id` (`OROS-XXXX-XXXX` stored in `/rw/etc/openros/software-id`).
  - Temporary `winbox: unhandled` trace logging in `openros-proto-winbox` to capture the exact `SYS_TO` path for WinBox 4's `License` dialog.

- **License Compliance & TLS Dependency Cleanup (`v0.8.1`)**:
  - **MIT Notices Bundled in Release Images (Issue [#16](https://github.com/dionipe/OpenROS-Rust/issues/16))**: Added root [LICENSE](LICENSE) and [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) (preserving `PawanOsman/OpenROS` MIT copyright & attribution), restored upstream header in `tools/create-data-disk.sh`, clarified `schema.rs` attribution, and bundled both notices into `/usr/share/doc/openros/` inside every `ISO`, `.qcow2`, and `.orospkg`.
  - **Migrated off `rustls-pemfile` (PR [#15](https://github.com/dionipe/OpenROS-Rust/pull/15), by @AASHS25)**: Switched ROSAPI TLS cert/key loading to `rustls::pki_types::pem::PemObject` (resolves `RUSTSEC-2025-0134`), improved empty-cert error messages, and added 5 TLS unit tests.

- **Adaptive Memory Management & OOM Protection (`v0.8.0`)**:
  - **128 MB Conntrack Tier & Bucket Scaling**: Added `≤ 192 MiB → 16,384` entries (~5 MiB slab) and clamped `nf_conntrack_buckets` (`max / 4`) to `[4,096 .. 1,048,576]`.
  - **Adaptive `tmpfs` Sizing (`image/initramfs-init`)**: Dynamically scales `/run` (10%, `16–256M`), `/tmp` (15%, `32–512M`), `/mnt/overlay` (15%, `32–256M`), and fallback `/rw` (15%, `32–256M`) based on host `MemTotal`.
  - **Extended `zram` & Swappiness**: Activates compressed `zram` swap up to `< 512 MiB` RAM (50% for `< 256 MiB`, 25% for `256–512 MiB`) with `vm.swappiness=60`.
  - **`oom_score_adj` & Low-Memory Warnings**: Protects `openrosd` and `dropbear` (`-500`), `BIRD 3`, `FRR`, and `charon` (`-200`) from being OOM-killed first, and emits rate-limited `system,warning` logs when `MemAvailable < max(16 MiB, 10% RAM)`.
  - Also includes Clippy cleanup PR [#14](https://github.com/dionipe/OpenROS-Rust/pull/14) (`tick.is_multiple_of(8)` by @AASHS25).

- **SFP/SFP+/SFP28 DDM Diagnostics (`v0.7.23`, Package-Only — PR [#13](https://github.com/dionipe/OpenROS-Rust/pull/13), by @AASHS25)**: Adds `/interface ethernet monitor` with RouterOS-compatible `sfp-*` fields (identity, vendor, link lengths, DDM temperature/voltage/bias/Tx/Rx power, `sfp-rx-loss`, `sfp-tx-fault`, and `eeprom-checksum`) via pure safe Rust `ethtool` generic-netlink (`ETHTOOL_MSG_MODULE_EEPROM_GET`, SFF-8472 decoder).

- **WebFig UI Fixes (`v0.7.22`, Package-Only — PR [#12](https://github.com/dionipe/OpenROS-Rust/pull/12), by @idpanyoet)**: Prevents the login screen flash when resuming a saved WebFig session, routes `live_ifaces` through `renderLiveIfacesTable()` so Interface table columns stay visible on checkbox/sort/filter interactions, and syncs the select-all header checkbox state.

- **Firewall Boot Resilience (`v0.7.21` — Issue [#9](https://github.com/dionipe/OpenROS-Rust/issues/9))**: Automatically migrates legacy `place-before` parameters on `config.json` load and backup restore (IPv4 & IPv6), applies nftables rulesets resiliently (`render_nftables_resilient` / `apply_nftables_resilient`) so a single invalid rule never disables the entire firewall, and logs all warnings/failures to `stderr` and `/log` (`firewall,warning` / `firewall,error`).

- **100% Audit Remediation Complete (`v0.7.0`–`v0.7.20` — 253 / 253 Findings Resolved) + Community PRs [#8](https://github.com/dionipe/OpenROS-Rust/pull/8) & [#11](https://github.com/dionipe/OpenROS-Rust/pull/11)**:
  - **All 8 Critical (8/8), 127 High (127/127), and 118 Medium (118/118) audit findings resolved**, across Batches 1–12 and Medium Batches 1–10.
  - **Hotspot `inet` Table & Kernel FIB Support (PR [#8](https://github.com/dionipe/OpenROS-Rust/pull/8), by @iluser)**: Moved Hotspot enforcement to `table inet openros_hotspot` (dropping legacy `ip` table), replaced `fib daddr type != local` with explicit `meta nfproto ipv4 ip daddr != <hotspot-address>`, pinned IPv4 guards so IPv6 forwarding is preserved, and enabled `CONFIG_NFT_FIB_INET/IPV4/IPV6=y` in `image/kernel.config`.
  - **MikroTik Android App Compatibility (PR [#11](https://github.com/dionipe/OpenROS-Rust/pull/11), by @idpanyoet)**: Reported bare numeric RouterOS version `"7.3"` in `[24, 1]` (moved OpenROS version string to Model `[24, 2]`), implemented `STD_GET_COUNT` (`0xFE0015`) on `[63, 13]` for active Hotspot count, and returned RouterOS defaults (`INTERFACE_LIST_NONE`) for Detect Internet `[132, 1]`.
  - **Medium Batches 3–10 (`v0.7.13`–`v0.7.20`)**:
    - **Routing & VPN**: BGP export redistribute filtering (`RTS_STATIC`/`RTS_DEVICE`), RouterOS v7 BGP/OSPF aliases, live BGP session & OSPF neighbor status (`BIRD 3`/`FRR`), BGP `connection add` AS validation, `vxlan`/`bonding`/`macvlan` recreate on immutable changes + live Ethernet MAC set, SSTP disconnect cleanup, `accel-ppp` static profile IPv4 `chap-secrets`, OpenVPN `/ppp active` session reader, PPPoE `use-peer-dns` (`ip-up`/`ip-down`) & `rp_pppoe_service`, IPsec `active-peers` parsing, WinBox IPsec Keys `STD_ADD`, RADIUS live reload & strict non-empty secret for DAE/CoA (`UDP:3799`), and fail-closed refusals for unsupported IKEv1/custom port, `one-session-per-host` per-username clash, Traffic Flow `interfaces!=all`, `veth` netns, SNMP `trap-target`, PPPoE Scan, and BTest Server.
    - **DHCP, DNS, Hotspot & User Manager**: Atomic DHCPv4 lease persistence (`/rw/etc/openros/dhcp-leases.tsv`), ignore foreign `server-id`, `DHCPDECLINE` 10m quarantine, custom DHCP options (`parse_dhcp_option_value`), compound duration parser (`1h30m`, `1w`), async DNS TCP:53 + min-RR TTL + `SERVFAIL` + non-blocking upstream tasks, DHCPv6 per-DUID `IA_PD` + `REBIND`/`RELEASE`/`INFORMATION-REQUEST`, Hotspot root redirect / `openros_hs` cookie / MAC login / boot active-session cleanup / `walled-garden` host refusal, and FreeRADIUS `radutmp` for User Manager live Sessions.
    - **Tools, Scripting, Container, WebFig & Installer**: IPFIX `version=10`, per-interface MNDP respecting `discover-interface-list` & real MAC, scheduler script resolution / multi-statement `ScriptVm::eval` / `start-time=startup`, `/export` dynamic filter, `/system history print` + clear after backup load, left-associative script math / negative `:for step=` / `:len` / `:typeof` / `:pick`, `print where` filtering, strict unknown-property rejection on `/ip address` & `/ip route`, `certificate sign` persistence & `export-certificate` validation, interface-bound `/tool wol`, rule-filtered remote syslog, `/tool ip-scan` 256 cap warning, `/tool sniffer` PID liveness check, `/tool fetch` timeouts, container config regen / delete cleanup / env+mount isolation / unified CLI `container/list`, Cloud-Init static-to-DHCP cleanup, bridge MTU boot restore, WebFig DNS/OSPF/IPv6/comment/`data-id`/UTF-8/`401` stop-polling fixes, `CVE/KEV` `SCAN_FAILED` guard, SCP `-O`/`-p`/multi-file + read-only upload denial, atomic upgrade rollback & matched `.bak` set, BIOS Live ISO menu entry, and `< 180 MiB` install guard.
- **Complete Critical & High Audit Remediation + Medium Batches 1–2 (`v0.7.6`–`v0.7.12`)**:
  - **100% of Critical (8/8) & High (127/127) audit findings resolved**, plus **25 Medium findings** resolved across Batches 1–2 (`A-08/09`, `B-04/05`, `C-07/11/12/13/14/16/17`, `D-04/05/07/08/09/10/14/15/18/19/20`, `E-04/06/09`).
  - **Low-Memory 128 MB Boot Fix (PR [#6](https://github.com/dionipe/OpenROS-Rust/pull/6), by @AgungBahtiarr)**: Reduced initramfs LZMA2 dictionary (`preset=9,dict=1MiB`, decompression RAM 65 MiB → ~2 MiB), enabled automatic `zram` swap below 256 MB RAM, and raised IPC socket wait to 30s.
  - **Codebase Formatting (PR [#4](https://github.com/dionipe/OpenROS-Rust/pull/4), co-authored by @AgungBahtiarr)**: Applied `cargo fmt --all` cleanly across the entire workspace.
  - **WinBox, REST, API, IPsec, RADIUS, QoS, CGNAT & Boot Restore**: WinBox CRUD completion + UTF-8/32 KB chunked terminal + `reject-with`; REST `*id` / query filters / `.proplist`; API RPN query operators (`?#&`, `?#|`, `?#!`) + `/getall`; IPsec Mode Config pools & fail-closed auth; Accel-PPP `use-radius` & `nas-ip-address` fixes; Email TLS/STARTTLS parity; `initramfs` `/dev/fd` symlinks; full boot/restore replay (MTU, VRF, IPv6, static ARP, policy routing, `radvd`); Hotspot session/uptime/rate-limit enforcement; User Manager `enabled`/ports; CAPsMAN Config/State replies & interface ACLs; pre-NAT Simple Queue upload marking + Queue Tree HTB hierarchy + `/queue simple move`; CGNAT typed pool lookup & overlap validation; traffic-monitor `on-event` execution; IPv4 route rollback & IPv6 route `distance`/disable; fail-closed unimplemented data planes (EoIP, VRRP, SSTP, DHCPv6 client, RSTP/MSTP, PCQ/burst).
- **Comprehensive Security & Stability Hardening (`v0.7.0`–`v0.7.5` — Batches 1–7, 8 Critical + 66 High Audit Findings Resolved)**:
  - **RBAC & Management Plane**: Enforced per-command `Policy::Write` / `Policy::Policy` across CLI/SSH/IPC, WinBox 4, WebFig/REST, and RouterOS Binary API (strict read-only allowlist); redacted passwords/secrets/PSKs from `/log`; locked `config.json` to `0600`; fixed `:` passwords in `AuthStore`; dynamic `/ip service` listener lifecycle (`winbox`, `www`, `www-ssl`, `api`, `api-ssl`, `ssh`) with unified `address=` CIDR ACL enforcement across all management listeners; fixed `scp -O` relative paths into `/rw/files` and pure-Rust `sha2::Sha256` verification on package downloads.
  - **WinBox 4 & WebFig Reliability**: Eliminated `IP → Addresses` deadlock (`[B-01]`), added multi-chunk streaming & cursor paging for 512+ WinBox rows (`[B-02]`), aligned WinBox IPv4/IPv6 firewall action codes (`0..=42`) & rejected unsupported matchers (Layer7, etc.), fixed WebFig user edit password wipe (`[P-01]`), diff-only WebFig modal saves (`[P-03]`), DNS Settings & Routes forms (`[P-04]`/`[P-05]`), and non-blocking `/ping` & `/traceroute` (`[H-15]`).
  - **Firewall, Routing & Persistence**: Strict firewall parameter allowlist (`[D-02]`), `disabled=yes` respected across firewall/NAT/ARP/IPv6/DHCP-client/DNS-static/interfaces on add & reboot, `place-before=` support, IPv6 empty table flush (`[D-11]`), `next_id` preservation on reboot (`[K-06]`), interface rename persistence & Netlink boot replay (`[E-10]`), blackhole/ECMP routes, policy routing `lookup-only-in-table`, BIRD 3 filter/AS-prepend, OSPF/LDP teardown, and data-only `.orospkg` `manifest.env` parsing in PID 1 (`[Q-01]`).
  - **VPN, PPP, DNS, SNMP, Container & Cloud-Init**: IPsec initiator/responder PSK IDs (`[F-01]`), full ESP proposal mapping & boot auto-load (`[F-02]`/`[F-03]`), WireGuard disjoint `allowed-address` & `listen-port` validation + `XmYs` keepalive parser, diff-based PPP/VPN reloads (zero active session drops on `/ppp secret add`), OpenVPN `push "topology subnet"`, `accel-ppp` `A.B.C.D-H` pool formatting & `accel-cmd -H 127.0.0.1`, DHCP client `use-peer-dns` live sync, DHCPv6 `ff02::1:2` multicast join, per-community SNMP `addresses=` ACL, `crun` PID isolation & WebFig container env/mounts, sequential Cloud-Init NIC mapping & password rotation, unified `/rw/files/certs` lookup, and `/ip settings` + `/ipv6 settings` boot replay.
- **Native 2-Way L2 RoMON (`v0.6.0`–`v0.6.5`)**:
  - Added full **RoMON** (`EtherType 0x88BF`) discovery & ping interoperable with MikroTik RouterOS (WinBox 4 `[127, 1/2/4]`, WebFig **Tools → RoMON**, REST `/rest/tool/romon/discover`, CLI `/tool romon`) backed by static musl raw-frame helpers (`/sbin/openros-romon-tx` & `/sbin/openros-romon-rx`).

## Earlier Milestones (`v0.5.x`)

- **Full WinBox 4 & WebFig IPsec, Layer7, Discovery Settings, Live DNS Cache, Fast Log & SSH SFTP/SCP (`v0.5.12`–`v0.5.19`)**:
  - Added full **IP → IPsec** support across all 12 WinBox 4 `[85, *]` tabs (`Policies`, `Peers`, `Identities`, `Profiles`, `Proposals`, `Groups`, `Mode Configs`, `Active Peers`, `Installed SAs`, `Keys`, `Settings`, `Statistics`) and 10 WebFig tabs, with strongSwan `swanctl` sync and shared RouterOS built-in presets (`IPsec`, `Hotspot`, `Logging`) synced across WinBox, WebFig, REST, and CLI.
  - Added **IP → Firewall → Layer7 Protocols (`[20, 45]`)** CRUD in WinBox 4, WebFig, REST, and CLI, and **IP → Neighbors → Discovery Settings (`[20, 17]`)** with built-in `all`/`none` interface lists (`[20, 90]`).
  - Routed local router `/etc/resolv.conf` through the built-in caching DNS proxy (`127.0.0.1:53`) so **IP → DNS → Cache (`[14, 1]`)** populates live on every lookup.
  - Optimized WinBox 4 & WebFig **Log** with O(1) tail reading (`read_log_tail`), chunked 1,000-entry streaming, deduplication, router timezone timestamp sync (`Asia/Jakarta`, etc.), static `0="all"` topic map (zero `EnumConvertor` crashes), and refined NTP stepping (`150ms`).
  - Enabled secure **SSH SFTP/SCP** file uploads (`scp file.orospkg admin@router:/files/` or `/rw/files/`) in `/bin/openrosd-ssh-shell`.
- **WinBox 4 Log Crash Fix (`v0.5.11`)**:
  - Fixed `EnumConvertor::toString(void*)` null-pointer crash (`SIGSEGV` at `0x0`) in WinBox 4.5 when opening/rendering **Log (`[3, 4]`)** and **System → Logging → Rules (`[3, 2]`)** by replacing dynamic `[3, 3]` topic enum lookups in `roteros.jg.gz` with a synchronous static RouterOS topic map (matching `ROUTEROS_LOG_TOPICS`), and added `0x01` alongside `STD_NAME` on `[3, 3]`.
- **DHCP Client Default Route Fix (`v0.5.10` — fixes [#2](https://github.com/dionipe/OpenROS-Rust/issues/2))**:
  - Fixed `/sbin/openros-dhcp-hook` (and `openros-sys` fallback hook + `stop_udhcpc`) failing silently under BusyBox `sh` (`FEATURE_SH_STANDALONE` built-in `ip` applet rejected named `proto dhcp`) so DHCP Client with `add-default-route=yes` (default) now reliably installs `0.0.0.0/0` (`proto 16` / `RTPROT_DHCP`, `D` dynamic) into `/ip route` and cleans it up cleanly on release/remove.
- **REST Security Patch (`v0.5.9` — fixes [#1](https://github.com/dionipe/OpenROS-Rust/issues/1))**:
  - Unified all `/rest/*` and `POST /rest/exec/stream` security checks behind a single `authorize_rest_request` guard so brute-force lockout (`429 Too Many Requests`, shared across all REST endpoints) and `/ip service` CIDR whitelists can never be bypassed via streaming exec.
  - Enforced per-service CIDR whitelisting (`www` vs `www-ssl`) so restricting `/ip service set www address=...` is never bypassed by the default `0.0.0.0/0` on `www-ssl`.
- **Cloud Image (`.qcow2`), Native Cloud-Init & Deterministic CGNAT PBA (`v0.5.1`–`v0.5.8`)**:
  - **Hybrid BIOS + UEFI Cloud Image (`openros-rust-0.5.8-x86_64.qcow2`)** with bundled **QEMU Guest Agent (`qemu-ga`)** and automatic `/rw` disk expansion (`resize2fs`) for Proxmox VE, IDVE, KVM/QEMU, OpenStack, and CloudStack.
  - **Native Python-less Cloud-Init (NoCloud / ConfigDrive)**: applies hostname, users (`passwd` SHA-512 `$6$` & `plain_text_passwd`), SSH `authorized_keys` (including line-wrapped multi-line RSA/ED25519 keys), static IPv4 / gateway / DNS (v1 & v2 Netplan), and default DHCP Client ON on `ether1`.
  - **Per-User Dropbear SSH & WinBox 4 EC-SRP5 Unlock**: non-zero UID SSH accounts (`admin`=1000, Cloud-Init users=1001+) with per-user `authorized_keys` while keeping `root` locked; seamless WinBox 4 EC-SRP5 unlock from one-way Cloud-Init `$6$` hashes via WebFig login or `/user set <user> password=...` (and `set name=<item> ...` selector support across all CLI menus).
  - **Deterministic CGNAT PBA (RFC 6431)**: hierarchical `nftables` (`table ip openros_cgnat_pba`) deterministic Port Block Allocation, O(1) Reverse Lookup (`public_ip + port -> private_ip`), CSV export, and WebFig **IP → CGNAT (PBA)** dashboard.
- **Public-IP Security Hardening (`v0.5.0`)**:
  - Locked `root` SSH login permanently (`root:!:...:/sbin/nologin` + Dropbear `-w`); blank-password SSH (`-B`) is automatically disabled as soon as `admin` sets a password.
  - Disabled arbitrary Linux shell escape (`!cmd` / `sh`) by default (opt-in only via `/rw/etc/openros/allow-shell-escape`), added validated native **`/tool iperf3`** (zero `sh -c`), and strict host token validation on `/ping` & `/traceroute`.
  - Added **brute-force login lockout** (5 consecutive failures → 300s ban / HTTP 429), enforced **`/ip service` (`www`/`www-ssl`) `address` CIDR whitelists** and **`/graphs/` `allow-address` CIDRs**, and enabled automatic **kernel hardening sysctls** (`tcp_syncookies=1`, `accept_redirects=0`, `send_redirects=0`, `accept_source_route=0`, BGP-safe `rp_filter=2`).
- **MRTG / Graphing Daemon, WinBox 4 Graphing (`[25, *]`) & Consistent Web Portals (`v0.4.13`–`v0.4.18`)**:
  - Background 5s time-series collector (`/run/openros-graphing.json` + `/rw/etc/openros/graphing-db.json`) with fixed-384 planar WinBox 4 graphs and accurate Daily/Weekly/Monthly/Yearly averages across all 7 `[25, *]` paths.
  - Built-in WebFig-themed **`/graphs/` (`/graph`, `/mrtg`)** SVG MRTG portal and **`/userman` (`/um`)** Admin + Customer Self-Service portal with unified Light/Dark theme, Top Bar, and Sidebar navigation.
- **Real-Time PTY Terminal Streaming & Traffic Flow NDR Fix (`v0.4.12`–`v0.4.14`)**:
  - Real Linux PTY (`/usr/bin/script -qef`) live line-by-line streaming across **CLI/SSH**, **WinBox 4 New Terminal**, and **WebFig Terminal** (`/rest/exec/stream` + `Stop ^C`).
  - **IP → Traffic Flow** (NetFlow v5/v9/IPFIX): auto-installs lightweight `nftables` `openros_tflow` conntrack hook, exports active flow deltas every ≤ 5s for live NDR/collector feeds, refreshes v9/IPFIX templates every ≤ 30s, and filters collector self-loops.
- **Embedded CycloneDX SBOM, Live CVE / CISA KEV Correlator & Fast-Rebuild Pipeline (`v0.4.11`)**:
  - `image/build.sh` embeds a full **CycloneDX 1.5 SBOM** (`/etc/openros/sbom.json`) tracking all Rust crates (`Cargo.lock`), bundled system daemons & shared libraries, and the Linux 7.3 LTS kernel.
  - Added **WebFig → System → Security & CVE/KEV** + REST endpoints (`/rest/system/security/sbom`, `/rest/system/security/cve-kev`, `POST /rest/system/security/cve-kev/scan`) to correlate installed dependencies live against **OSV.dev** and the official **CISA KEV** catalog, export SBOM JSON, and show targeted remediation commands.
  - Added `scripts/cve_kev_audit.py`, `scripts/fast-security-rebuild.sh` (`--rust-only`, `--libs-only`, `--kernel`), daily GitHub Actions watch (`.github/workflows/security-cve-kev.yml`), and live security status on the project website (`website/assets/security-status.json`).
- **Safe Async Loadable Enterprise NIC Modules & Safe Mode Boot (`v0.4.10`)**:
  - Enabled `CONFIG_MODULES=y` + `CONFIG_MODULE_UNLOAD=y` on Linux 7.3 LTS and converted complex enterprise SFP/QSFP NIC drivers (**Chelsio `cxgb`/`cxgb3`/`cxgb4`/`cxgb4vf`**, **Intel `i40e`/`ice`/`iavf`**, **Mellanox `mlx4`/`mlx5`**, **Broadcom `bnx2`/`bnx2x`/`bnxt_en`**, **Solarflare `sfc`**, **QLogic `qede`/`qlcnic`**, **Emulex `be2net`**, **Aquantia `atlantic`**, **Myricom `myri10ge`**) into loadable `.ko` modules while keeping universal core NICs (`virtio_net`, `vmxnet3`, `e1000`, `e1000e`, `igb`, `igc`, `ixgbe`, `r8169`, `tg3`, `sky2`, USB Ethernet) built-in.
  - Added an **async PCI NIC module autoloader with bounded timeout** in `/sbin/init` (`/run/openros-pci-probe.log`, persistent blacklist at `/rw/etc/openros/modprobe-blacklist.conf`) plus a **Safe Mode (`nomodprobe=1`)** GRUB/ISOLINUX boot entry so a hanging PCI device (such as Chelsio `0000:05:00.0`) can never freeze early kernel boot.
- **WinBox 4 Tunnel, MACVLAN & MACsec Fixes (`v0.4.9`)**:
  - Fixed WinBox 4 **GRE Tunnel** (`type 55`), **IP Tunnel / IPIP** (`type 21`), and **EoIP** (`type 17`) creation (switched to `ip link add ... type gre|ipip` with proper `remote-address`/`local-address` field mapping and `0.0.0.0` local fallback so `gre0`/`tunl0` collisions never occur).
  - Added full WinBox 4 CRUD support for **MACVLAN** (`type 75`), **MACsec** (`type 65`), and **MACsec MKA Profiles** (`[130, 6]`).
- **Accel-PPP Carrier-Grade BRAS PPPoE Server (`v0.4.8`)**:
  - Bundled `accel-pppd`, `accel-cmd`, full plugin suite (`libpppoe`, `libshaper`, `libradius`, `libippool`, `libchap-secrets`, `libvlan-mon`, `libconnlimit`), and `dictionary.mikrotik`.
  - Auto-generates `/etc/accel-ppp.conf` and `/etc/ppp/accel-chap-secrets` from WinBox 4, WebFig, and CLI (`/interface/pppoe-server/server`, `/ppp/profile`, `/ppp/secret`, `/ppp/aaa`, `/radius`, `/ip/pool`) with graceful `accel-cmd reload`, RADIUS CoA/DM (UDP 3799), Kernel HTB + Police + FQ-CoDel shaping (`Mikrotik-Rate-Limit`), live `PPP → Active` + Kick, and the WebFig **PPP → Accel-PPP (BRAS)** dashboard.
- **Enterprise SFP / SFP+ / SFP28 / QSFP & Multi-Gigabit NIC Drivers + Firmware (`v0.4.7`)**:
  - Built-in Linux 7.3 LTS drivers & official `linux-firmware` blobs (bundled in initramfs + rootfs) for **Chelsio T1/T3/T4/T5/T6 (`0x1425`)**, **Intel (`igc`, `ixgbe`, `i40e`, `ice`)**, **Mellanox/NVIDIA ConnectX (`mlx4_en`, `mlx5_core_en`)**, **Broadcom (`tg3`, `bnx2`, `bnx2x`, `bnxt_en`)**, **Realtek (`r8169`)**, **Solarflare (`sfc`)**, **QLogic (`qede`, `qlcnic`)**, **Emulex (`be2net`)**, **Aquantia (`aqtion`)**, **VMware (`vmxnet3`)**, USB Ethernet, plus `CONFIG_SFP` & `CONFIG_PHYLINK`.
- **CAPsMAN Wireless Controller (`v0.4.6`, CAPWAP Discovery/Join/Config/State/Echo)**:
  - Async RFC 5415 CAPWAP/CAPsMAN control/data listener on UDP `5246`/`5247` with interface ACLs, WinBox 4 Classic CAPsMAN (`[88, *]`), CAP Interface (`[20, 0]` type `61`), WiFi Wave2 CAPsMAN (`[138, 16..=19]`), and WebFig **CAPsMAN** UI (full wireless radio provisioning & DTLS remain experimental).
- **Full IP → DHCP Relay (RFC 2131 / RFC 3046 Option 82) (`v0.4.5`)**:
  - Native DHCPv4 Relay Agent coexisting with DHCP Server on UDP 67 with multi-server forwarding, `Delay Threshold`, `Local Address as Source IP`, Option 82 Circuit-ID/Remote-ID inject & reply stripping, live `Requests`/`Responses` counters, WinBox 4 `[23, 4]`, and WebFig UI.
- **Full IP → Hotspot Captive Portal & DHCP Client Static-IP Fix (`v0.4.4`)**:
  - Embedded Captive Portal (`/hotspot/login`, `/hotspot/status`, `/hotspot/logout`) with OS CNA auto-redirects, live `nftables` enforcement (`table ip openros_hotspot`, `@hs_authorized`, Walled Garden IP, IP Bindings), optional RADIUS User Manager auth, 9-step WinBox 4 **Hotspot Setup Wizard** + all 11 tabs, and 9-tab WebFig **IP → Hotspot**.
  - Fixed DHCP Client (`udhcpc deconfig`) to preserve existing static IP addresses on the interface.
- **WebFig User Manager, Live Check For Updates, RAM-Aware Conntrack & CGNAT (`v0.4.3`)**:
  - Shared FreeRADIUS engine + 11-tab WebFig **User Manager** with live `radtest`, `radwho`, and logs; instant WinBox 4 **Check For Updates** refresh; RAM-aware `nf_conntrack` auto-tuning + CGNAT (`netmap`, `same`, `masquerade to-ports`).
- **Hybrid Dynamic Routing — BIRD 3 Stable (BGP) + FRR (MPLS/LDP & OSPF) (`v0.4.1`)**:
  - **BIRD 3.1.8 (Multithreaded)** powers **BGP** (IPv4 & IPv6, Route Reflector, Multihop, Passive, Next-Hop-Self, TCP MD5, BFD, static/connected redistribution), **Routing Filters** (`local-pref`, `med`, `as-path-prepend`, `community`, explicit deny-all on missing chains), and **RPKI ROA** (`roa4`/`roa6`) with automatic `bird -p` syntax validation before `birdc configure`.
  - **FRR (`mgmtd`, `zebra`, `ospfd`, `bfdd`, `ldpd`, `vtysh`)** handles **MPLS LDP**, **OSPF**, and IGP **BFD** paired with Linux kernel MPLS dataplane sysctls (`net.mpls.platform_labels`, per-interface `input`).
  - Automatic boot replay of saved BIRD 3, FRR, and MPLS configurations during `openrosd boot-init`.
- **Full WinBox 4 BGP, MPLS/LDP & Routing Filter Support**:
  - Complete CRUD & live telemetry for BGP **Instances**, **Templates**, **Connections**, **Sessions** (live from BIRD 3 `birdc show protocols all`), **VPN**, **Routing Filter Rules**, and all **MPLS / LDP** tabs (**LDP Instance**, **LDP Interface**, **LDP Neighbor**, **Accept/Advertise Filters**, **MPLS Interface**, **Local/Remote Mapping**, **Forwarding Table**, **MPLS Mangle**).
- **Comprehensive WebFig Routing UI & REST APIs**:
  - **Routing → Overview (BIRD 3 + FRR)** live dashboard, **Routing → BGP (BIRD 3)** (7 tabs including Live Sessions with per-peer Reload/Restart/Routes, BIRD 3 Routes, and `/rw/etc/bird-custom.conf` editor with `bird -p` validation + rollback), **Routing → MPLS / LDP (FRR)** (8 tabs including live LDP Neighbors, Kernel MPLS Forwarding Table, and live LDP Bindings), **Routing → OSPF (FRR)** (live OSPF Neighbors), **Filters (BIRD 3)**, and **BFD & RPKI**.
  - Dedicated REST endpoints: `/rest/routing/bird/status`, `/rest/routing/bird/routes`, `/rest/routing/bird/action`, `/rest/routing/bird/custom-config`, `/rest/routing/frr/status`, and `/rest/routing/frr/action`.

## What's New (v0.3.x)

- **In-Place System Package Updater (`.orospkg`) & Automatic Rollback**:
  - Upgrade installed routers without re-flashing the ISO while preserving 100% of persistent `/rw` configuration, keys, certificates, and files.
  - **Online updates** via GitHub Releases (`dionipe/OpenROS-Rust`, with custom mirror override via `OPENROS_UPDATE_URL`) from CLI (`/system package update check-for-updates | download | install`) and **WinBox 4** (**System → Packages** & **Check For Updates**).
  - **Offline updates** by uploading `.orospkg` (or raw `system.sqfs`) into `/rw/files/` via WinBox Files, SCP, or `/tool fetch`, then clicking **Apply Changes** (or `/system reboot`).
  - SHA-256 verification before atomic swap on boot, automatic rollback to `system.sqfs.bak` if a new image fails to mount, and one-click **Downgrade** (`/system package downgrade`).
- **Modular Optional Extra Packages (OverlayFS Multi-Lowerdir)**:
  - Install, enable, disable, or uninstall optional `.orospkg` packages independently on top of the read-only base `system.sqfs`, with automatic startup hooks in `/etc/openros/packages.d/`.
  - **8 official modular extra packages** (built via `image/build-all-extra-pkgs.sh`, or installable online via `/system package update download package=<name>`):
    - `extra-tools` — `iperf3`, `mtr`, `ethtool`, `socat`, `conntrack`, `lsof`, `dig`
    - `iot` — Mosquitto MQTT broker (TCP 1883) & `mosquitto_pub`/`mosquitto_sub`
    - `ups` — NUT UPS monitoring daemon (`upsd`, `upsc`, `upsdrvctl`, USB HID / serial drivers)
    - `gps` — `gpsd`, `gpspipe`, `gpsctl` NMEA GPS daemon
    - `container` — Lightweight OCI container runtime (`crun`) + `openros-container` CLI (`/rw/containers/`)
    - `user-manager` — FreeRADIUS 3.x AAA server (UDP 1812/1813) with MikroTik vendor dictionary
    - `ipv6-ra` — `radvd` / `radvdump` IPv6 Router Advertisement (SLAAC) daemon
    - `proxy-lb` — HAProxy 3.x L4/L7 reverse proxy & load balancer
- **DHCP Server & WinBox 4 DHCP Setup Wizard**:
  - Native DHCPv4 server with full CRUD across all WinBox 4 DHCP Server tabs (**DHCP**, **Networks**, **Leases**, **Options**, **Option Sets**, **Option Matcher**, **Alerts**, **Config**), live dynamic leases, and the interactive 8-step **DHCP Setup** wizard.
- **Full SNMPv1/v2c Monitoring (Cacti, LibreNMS, Zabbix)**:
  - Live `IF-MIB` & `ifXTable` (64-bit `Counter64` traffic counters, live `ifAdminStatus`/`ifOperStatus`), `HOST-RESOURCES-MIB` (per-core CPU load, memory, and storage utilization), `UCD-SNMP-MIB`, `IP-MIB`, `MIKROTIK-MIB`, `sysORTable`, and RFC 3416 `GetBulk`.
- **VPN/PPP Suite, Live Torch & Self-Booting Disk Install**:
  - Built-in PPPoE, PPTP, L2TP, SSTP, OpenVPN, WireGuard, and strongSwan IPsec IKEv2 with deterministic `<protocol>-<username>` VPN interfaces, Live Torch, and self-booting BIOS + UEFI `/system install`.

## Workspace Layout

```text
OpenROS-Karatan/
├── Cargo.toml                    # Cargo workspace (v0.8.11, unsafe_code = "forbid")
├── crates/
│   ├── openros-model/            # Typed RouterOS values, menu registry (incl. system/i2c, interface/lte), 7.24.8 schema loader
│   ├── openros-sys/              # OS backend trait & native Linux next-20261229 Netlink/sysfs/i2cdev/WWAN/RouterBOARD backend
│   │   └── src/{i2c.rs,wwan.rs,routerboard.rs}  # Pure-Rust I2C/SMBus M.2 power, 4G/5G WWAN & RouterBOARD SPI/GPIO helpers
│   ├── openros-store/            # Atomic JSON config persistence (/rw/etc/openros) & undo/redo
│   ├── openros-firewall/         # RouterOS firewall to nftables translator & atomic applier (incl. 64 MB embedded conntrack tier)
│   ├── openros-daemons/          # Async Rust daemons (SNMP, DHCPv4, DNS, EoIP, RSTP/MSTP, MNDP, RoMON, Torch, scheduler)
│   ├── openros-auth/             # RBAC /user management, password hashing & certificates
│   ├── openros-routing/          # Hybrid routing orchestration (BIRD 3 BGP/Filters/RPKI + FRR MPLS/LDP/OSPF)
│   ├── openros-vpn/              # WireGuard, strongSwan IPsec, PPP/VPN servers & Tailscale Connector (Exit Node + Funnel)
│   ├── openros-qos/              # Linux tc traffic shaping (HTB, CAKE, FQ-CoDel, SFQ, PCQ)
│   ├── openros-ebpf/             # eBPF/XDP FastTrack & live flow telemetry
│   ├── openros-script/           # RouterOS scripting lexer/parser/VM & /import engine
│   ├── openros-backup/           # AEAD encrypted binary backup save/verify/load
│   ├── openros-engine/           # Command engine (/system i2c, /system routerboard, /interface lte, /interface tailscale, Safe Mode)
│   ├── openros-proto-rosapi/     # RouterOS binary sentence API async TCP/TLS server (8728/8729, optional `tls` feature)
│   ├── openros-proto-rest/       # HTTPS REST API & WebFig server (optional `tls` feature)
│   ├── openros-proto-winbox/     # WinBox 4 protocol server (EC-SRP5 + M2 TLV, port 8291, incl. native `tailscale.jg.gz` GUI)
│   └── openros-cli/              # Interactive RouterOS-style console (Tab, F1/?, Ctrl+X Safe Mode)
├── bin/
│   └── openrosd/                 # Single multi-call binary (boot-init + M.2 I2C & Tailscale replay, cli, exec, rosapi, rest, winbox)
├── native/
│   ├── openros-romon-tx.c        # Static L2 RoMON raw-frame transmitter (one-shot + persistent --stream)
│   ├── openros-romon-rx.c        # Static L2 RoMON raw-frame receiver (EtherType 0x88BF)
│   ├── openros-torch-cap.c       # Default /tool/torch static PCAP capture helper (+ --self-test)
│   ├── openros-rawio.c           # Static multi-call raw-socket/TAP helper (vrrp, l2, eoip, --bench-eoip)
│   ├── build-ftlc.sh             # Default FTLC static helper builder (auto-fallback: musl-gcc -> gcc -> clang)
│   └── bench-ftlc.sh             # Reproducible FTLC vs GCC/Clang benchmark suite (Markdown + JSON)
├── docs/
│   ├── FTLC.md                   # FTLC native helper architecture, CI & verified benchmark tables
│   ├── LENOVO_M90N_IOT.md        # Lenovo ThinkCentre M90n-1 Nano IoT hardware matrix, BIOS, WWAN & NVMe install guide
│   ├── MIKROTIK_RBMAP2ND.md      # MikroTik RouterBOARD mAP 2nD (MIPSBE 16 MB SPI / 64 MB RAM) cross-build & flash guide
│   ├── TAILSCALE.md              # Tailscale Connector (Exit Node, Funnel, Subnet Router, Headscale) & WinBox 4 GUI guide
│   ├── USER_GUIDE.md             # Panduan pengguna lengkap (Bahasa Indonesia)
│   └── PLAN.md                   # Upstream development plan (Fase 0 – Fase 6)
└── image/
    ├── kernel.config             # Linux next-20261229 (linux-next) router kernel fragment (eBPF/XDP + 4G/5G WWAN + I2C/GPIO)
    ├── initramfs-init            # BusyBox initramfs: atomic .orospkg upgrade/rollback + adaptive tmpfs/zram + OverlayFS
    ├── isolinux.cfg              # BIOS bootloader configuration
    ├── grub.cfg                  # UEFI bootloader configuration
    ├── build.sh                  # Generic hybrid BIOS/UEFI ISO + base .orospkg builder (0.8.11-WO-next-20261229)
    ├── build-m90n-iot.sh         # Dedicated Lenovo ThinkCentre M90n-1 Nano IoT ISO + USB .img builder
    ├── m90n-iot/                 # M90n-1 IoT monolithic kernel config, GRUB/ISOLINUX, initramfs & NVMe installer
    ├── build-rbmap2nd.sh         # MikroTik RBmAP2nD MIPSBE 16 MB SPI NOR initramfs ELF + sysupgrade.bin cross-builder
    ├── rbmap2nd/                 # RBmAP2nD QCA9533 DTS, kernel config, initramfs, BOOTP/TFTP helper & SPI flash installer
    ├── build-extra-pkg.sh        # Reusable single extra package (.orospkg) builder
    └── build-all-extra-pkgs.sh   # Official 8-package extra suite + combined bundle builder
```

## Quick Start

Run tests across the entire workspace:

```bash
cargo test
```

Launch the interactive RouterOS-style console on Linux (native `rtnetlink` backend):

```bash
cargo run -p openrosd -- cli
```

Run a single command non-interactively:

```bash
cargo run -p openrosd -- exec "/system identity print"
cargo run -p openrosd -- exec "/ip address add interface=ether1 address=192.168.88.1/24"
```

Start the RouterOS Binary API server on loopback (default `127.0.0.1:8728`):

```bash
cargo run -p openrosd -- rosapi --listen 127.0.0.1:8728
```

## Building a Linux `next-20261229` Image & Packages (`0.8.11-WO-next-20261229`)

`image/build.sh` and `image/build-m90n-iot.sh` follow upstream `Cargo.toml` versioning (`0.8.11`) with the release suffix **`-WO-<KERNEL_VERSION>`** (`RELEASE_SUFFIX=WO`, `KERNEL_VERSION=next-20261229` → **`0.8.11-WO-next-20261229`**). By default both scripts fetch `linux-next` (`https://git.kernel.org/pub/scm/linux/kernel/git/next/linux-next.git/snapshot/linux-next-next-20261229.tar.gz`, building kernel `7.4.0-next-20261229`); pass `KERNEL_VERSION=<X.Y.Z>` (e.g., `KERNEL_VERSION=7.3.1`) to override with a numeric `cdn.kernel.org` release tarball.

`image/build.sh` automatically compiles the four native static helpers in `native/` into `/sbin/` via `native/build-ftlc.sh`, using **FTLC** by default (`OPENROS_CC` → `ftlc` → `$HOME/.ftlc/bin/ftlc` → `$HOME/.local/bin/ftlc` → `musl-gcc` → `gcc` → `clang`). If `ftlc` is not installed on the build host, it falls back cleanly to `musl-gcc`, `gcc`, or `clang` (see [docs/FTLC.md](docs/FTLC.md) for FTLC installation and compiler options).

Build or benchmark the native helpers standalone (no root required):

```bash
# Build all 4 native static helpers into build/native/ (FTLC default; set FTLC_CACHE=1 to cache)
bash native/build-ftlc.sh

# Reproduce the FTLC vs GCC/Clang benchmark suite (writes build/ftlc-bench.json)
bash native/bench-ftlc.sh
```

On a Linux x86_64 host (or WSL2):

```bash
# Build generic hybrid BIOS/UEFI ISO + core .orospkg with Linux next-20261229 (0.8.11-WO-next-20261229)
sudo bash image/build.sh

# Build dedicated Lenovo ThinkCentre M90n-1 Nano IoT ISO + direct-flash USB .img/.img.xz + .orospkg
# (See docs/LENOVO_M90N_IOT.md for hardware matrix, BIOS settings, checksums & NVMe install steps)
bash image/build-m90n-iot.sh

# Cross-build MikroTik RouterBOARD mAP 2nD (RBmAP2nD) MIPSBE 16 MB SPI initramfs ELF + sysupgrade.bin
# (Requires Rust nightly + rust-src + mips-linux-musl-gcc; see docs/MIKROTIK_RBMAP2ND.md)
bash image/build-rbmap2nd.sh

# Override default linux-next kernel with a numeric cdn.kernel.org release (optional)
KERNEL_VERSION=7.3.1 sudo -E bash image/build.sh

# Build ISO + core .orospkg + all 8 modular extra packages + combined bundle
sudo BUILD_EXTRA_PKGS=1 bash image/build.sh

# Or build only the extra packages (all or specific names)
sudo bash image/build-all-extra-pkgs.sh
sudo bash image/build-all-extra-pkgs.sh extra-tools iot user-manager
```

Outputs are written to `build/` with verified checksums in `build/SHA256SUMS`, `build/SHA256SUMS.m90n-iot`, and `build/SHA256SUMS.rbmap2nd` (where `<release>` defaults to `0.8.11-WO-next-20261229`):
- `build/openros-rust-<release>-x86_64.iso` — Bootable generic hybrid BIOS/UEFI ISO
- `build/openros-rust-<release>-x86_64.orospkg` — Generic base system in-place upgrade archive
- `build/openros-karatan-m90n-iot-<release>-x86_64.iso` — Lenovo ThinkCentre M90n-1 Nano IoT hybrid BIOS/UEFI ISO
- `build/openros-karatan-m90n-iot-<release>-x86_64-usb.img` (`.img.xz`) — Lenovo M90n-1 direct-flash UEFI USB installer image
- `build/openros-karatan-m90n-iot-<release>-x86_64.orospkg` — Lenovo M90n-1 in-place upgrade archive
- `build/sbom-<release>.cdx.json` — CycloneDX 1.5 SBOM
- `build/<extra>-<version>-x86_64.orospkg` & `build/all-extra-packages-<version>-x86_64.tar.gz` — Modular extra packages

## Sponsors

Thank you to our sponsors for supporting the development of **OpenROS-Rust**:

<table>
  <tr>
    <td align="center" width="25%">
      <a href="https://idve.cloud" target="_blank" rel="noopener noreferrer">
        <img src="sponsor/idve.png" alt="IDVE Cloud" height="60" />
      </a>
      <br />
      <strong>IDVE</strong><br />
      <a href="https://idve.cloud">idve.cloud</a>
    </td>
    <td align="center" width="25%">
      <a href="https://idbsd.com" target="_blank" rel="noopener noreferrer">
        <img src="sponsor/indobsd.png" alt="IndoBSD" height="60" />
      </a>
      <br />
      <strong>IndoBSD</strong><br />
      <a href="https://idbsd.com">idbsd.com</a> &middot; <a href="https://indobsd.id">indobsd.id</a>
    </td>
    <td align="center" width="25%">
      <a href="https://nocs-system.com" target="_blank" rel="noopener noreferrer">
        <img src="sponsor/noc-system.png" alt="NOCS System" height="72" />
      </a>
      <br />
      <strong>NOCS</strong><br />
      <a href="https://nocs-system.com">nocs-system.com</a>
    </td>
    <td align="center" width="25%">
      <img src="sponsor/x86.png" alt="X86 True Performance" height="60" />
      <br />
      <strong>X86</strong><br />
      True Performance
    </td>
  </tr>
  <tr>
    <td align="center" width="25%">
      <a href="https://leleradius.com/" target="_blank" rel="noopener noreferrer">
        <img src="sponsor/leleradius.png" alt="LeleRadius" height="50" />
      </a>
      <br />
      <strong>LeleRadius</strong><br />
      <a href="https://leleradius.com/">leleradius.com</a>
    </td>
    <td align="center" width="25%">
      <a href="https://netadmin.jasafix.com/" target="_blank" rel="noopener noreferrer">
        <img src="sponsor/netadmin-jasafix.png" alt="NetAdmin by JasaFix" height="60" />
      </a>
      <br />
      <strong>NetAdmin by JasaFix</strong><br />
      <a href="https://netadmin.jasafix.com/">netadmin.jasafix.com</a>
    </td>
    <td align="center" width="25%">
      <a href="https://maxcloud.id" target="_blank" rel="noopener noreferrer">
        <img src="sponsor/maxcloud.png" alt="Maxcloud" height="44" />
      </a>
      <br />
      <strong>Maxcloud</strong><br />
      <a href="https://maxcloud.id">maxcloud.id</a>
    </td>
    <td align="center" width="25%">
      <a href="https://gugik.id" target="_blank" rel="noopener noreferrer">
        <img src="sponsor/gugik.png" alt="Gugik" height="44" />
      </a>
      <br />
      <strong>Gugik</strong><br />
      <a href="https://gugik.id">gugik.id</a>
    </td>
  </tr>
  <tr>
    <td align="center" width="25%">
      <a href="https://kasuari.net" target="_blank" rel="noopener noreferrer">
        <img src="sponsor/kasuari.png" alt="Kasuari Network" height="54" />
      </a>
      <br />
      <strong>Kasuari Network</strong><br />
      <a href="https://kasuari.net">kasuari.net</a>
    </td>
    <td align="center" width="25%">
      <a href="https://pulgam.biz.id" target="_blank" rel="noopener noreferrer">
        <img src="sponsor/pulgam.png" alt="Pulgam" height="60" />
      </a>
      <br />
      <strong>Pulgam</strong><br />
      <a href="https://pulgam.biz.id">pulgam.biz.id</a>
    </td>
    <td align="center" width="25%">
      <a href="https://datavia.id" target="_blank" rel="noopener noreferrer">
        <img src="sponsor/datavia.png" alt="Datavia" height="60" />
      </a>
      <br />
      <strong>Datavia</strong><br />
      <a href="https://datavia.id">datavia.id</a>
    </td>
    <td align="center" width="25%">
      <a href="https://onebilling.cloud" target="_blank" rel="noopener noreferrer">
        <img src="sponsor/onebilling.png" alt="OneBilling" height="60" />
      </a>
      <br />
      <strong>OneBilling</strong><br />
      <a href="https://onebilling.cloud">onebilling.cloud</a>
    </td>
  </tr>
  <tr>
    <td align="center" width="25%">
      <a href="https://portal.uwais.net.id" target="_blank" rel="noopener noreferrer">
        <img src="sponsor/uwais.png" alt="Uwais SuperApps" height="60" />
      </a>
      <br />
      <strong>Uwais SuperApps</strong><br />
      <a href="https://portal.uwais.net.id">portal.uwais.net.id</a>
    </td>
    <td align="center" width="25%">
      <a href="https://mikhmon.link" target="_blank" rel="noopener noreferrer">
        <img src="sponsor/mikhmon.png" alt="Mikhmon Online" height="60" />
      </a>
      <br />
      <strong>Mikhmon Online</strong><br />
      <a href="https://mikhmon.link">mikhmon.link</a>
    </td>
    <td align="center" width="25%">
      <a href="https://gesitnet.id" target="_blank" rel="noopener noreferrer">
        <img src="sponsor/gesitnet.png" alt="GeSITNET" height="60" />
      </a>
      <br />
      <strong>GeSITNET</strong><br />
      <a href="https://gesitnet.id">gesitnet.id</a>
    </td>
    <td align="center" width="25%">
      <a href="https://zetset.id" target="_blank" rel="noopener noreferrer">
        <img src="sponsor/zetset.png" alt="Zetset" height="60" />
      </a>
      <br />
      <strong>Zetset</strong><br />
      <a href="https://zetset.id">zetset.id</a>
    </td>
  </tr>
  <tr>
    <td align="center" width="25%">
      <a href="https://boxphone.io" target="_blank" rel="noopener noreferrer">
        <img src="sponsor/boxphone.png" alt="BoxPhone" height="60" />
      </a>
      <br />
      <strong>BoxPhone</strong><br />
      <a href="https://boxphone.io">boxphone.io</a>
    </td>
    <td align="center" width="25%">
      <a href="https://sumopod.com" target="_blank" rel="noopener noreferrer">
        <img src="sponsor/sumopod.png" alt="SumoPod" height="60" />
      </a>
      <br />
      <strong>SumoPod</strong><br />
      <a href="https://sumopod.com">sumopod.com</a>
    </td>
    <td align="center" width="25%">
      <a href="https://maintek.net.id" target="_blank" rel="noopener noreferrer">
        <img src="sponsor/maintek.png" alt="MAJUIN - PT Maintek Juara Intisolusi" height="60" />
      </a>
      <br />
      <strong>MAJUIN</strong><br />
      <a href="https://maintek.net.id">maintek.net.id</a>
    </td>
    <td align="center" width="25%">
      <a href="https://hosmon.net" target="_blank" rel="noopener noreferrer">
        <img src="sponsor/hosmon.png" alt="HOSMON.NET" height="60" />
      </a>
      <br />
      <strong>HOSMON.NET</strong><br />
      <a href="https://hosmon.net">hosmon.net</a>
    </td>
  </tr>
  <tr>
    <td align="center" width="25%">
      <a href="https://www.kencengsolusindo.co.id" target="_blank" rel="noopener noreferrer">
        <img src="sponsor/kencengsolusindo.png" alt="Kenceng Solusindo" height="60" />
      </a>
      <br />
      <strong>Kenceng Solusindo</strong><br />
      <a href="https://www.kencengsolusindo.co.id">kencengsolusindo.co.id</a>
    </td>
    <td align="center" width="25%">
      <a href="https://winartha.net.id" target="_blank" rel="noopener noreferrer">
        <img src="sponsor/winartha.png" alt="WinArtha" height="60" />
      </a>
      <br />
      <strong>WinArtha</strong><br />
      <a href="https://winartha.net.id">winartha.net.id</a>
    </td>
    <td align="center" width="25%">
      <a href="https://cloudolt.id" target="_blank" rel="noopener noreferrer">
        <img src="sponsor/cloudolt.png" alt="CloudOLT" height="60" />
      </a>
      <br />
      <strong>CloudOLT</strong><br />
      <a href="https://cloudolt.id">cloudolt.id</a>
    </td>
    <td width="25%"></td>
  </tr>
</table>

## Contributors

Thank you to everyone who has contributed to **OpenROS-Rust**!

- **[@AgungBahtiarr](https://github.com/AgungBahtiarr)** (Agung Bahtiar) — Low-memory 128 MB boot fix (initramfs LZMA2 dict & zram swap, [#5](https://github.com/dionipe/OpenROS-Rust/issues/5), [#6](https://github.com/dionipe/OpenROS-Rust/pull/6))
- **[@iluser](https://github.com/iluser)** (ILWAN) — Hotspot `table inet openros_hotspot`, removal of `fib daddr`, and `CONFIG_NFT_FIB_*` kernel support ([#8](https://github.com/dionipe/OpenROS-Rust/pull/8))
- **[@idpanyoet](https://github.com/idpanyoet)** (PanyOet) — MikroTik Android app compatibility (bare `7.3` version, Hotspot active count, Detect Internet defaults, [#11](https://github.com/dionipe/OpenROS-Rust/pull/11)), WebFig login-flash & live Interfaces table fixes ([#12](https://github.com/dionipe/OpenROS-Rust/pull/12)), detailed firewall boot validation report ([#9](https://github.com/dionipe/OpenROS-Rust/issues/9)), and persistent Dropbear SSH host keys across reboots ([#27](https://github.com/dionipe/OpenROS-Rust/pull/27))
- **[@AASHS25](https://github.com/AASHS25)** — `/interface ethernet monitor` SFP/SFP+/SFP28 DDM diagnostics (SFF-8472 decoder & `ethtool` generic-netlink reader, [#13](https://github.com/dionipe/OpenROS-Rust/pull/13)), Clippy `is_multiple_of` cleanup ([#14](https://github.com/dionipe/OpenROS-Rust/pull/14)), `rustls-pemfile` → `rustls-pki-types` TLS migration ([#15](https://github.com/dionipe/OpenROS-Rust/pull/15)), `resolve_file_path` `Files` directory sandbox fix ([#19](https://github.com/dionipe/OpenROS-Rust/pull/19)), strict structural password-hash validation ([#20](https://github.com/dionipe/OpenROS-Rust/pull/20)), generic REST `GET` secret-field redaction ([#21](https://github.com/dionipe/OpenROS-Rust/pull/21)), container `root-dir` recursive-delete sandbox fix ([#22](https://github.com/dionipe/OpenROS-Rust/pull/22)), and scheduler `owner` privilege-escalation fix ([#23](https://github.com/dionipe/OpenROS-Rust/pull/23))
- **[@bembenk18](https://github.com/bembenk18)** (Bay) — Web XSS/CRLF/security-header hardening across `/userman`, WebFig & Hotspot redirects, plus `/rest/user-manager/reload` endpoint & input validation fixes ([#18](https://github.com/dionipe/OpenROS-Rust/pull/18))

[![Contributors](https://contrib.rocks/image?repo=dionipe/OpenROS-Rust)](https://github.com/dionipe/OpenROS-Rust/graphs/contributors)


See [image/build.sh](image/build.sh), [image/build-m90n-iot.sh](image/build-m90n-iot.sh), [native/build-ftlc.sh](native/build-ftlc.sh), [image/build-all-extra-pkgs.sh](image/build-all-extra-pkgs.sh), and [image/kernel.config](image/kernel.config) for build options.

## License & Attribution

**OpenROS-Karatan** is a fork of **[dionipe/OpenROS-Rust](https://github.com/dionipe/OpenROS-Rust)** and is distributed under the **MIT License** — see [LICENSE](LICENSE).

Portions of this repository (including `tools/create-data-disk.sh` and the compacted schema files in `crates/openros-model/src/data/`) are adapted from [PawanOsman/OpenROS](https://github.com/PawanOsman/OpenROS) (`Copyright (c) 2026 OpenROS contributors`, MIT License), and several Rust modules reference its Python implementations for behavioral and wire-format compatibility. Full copyright notices and third-party attributions are documented in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) and bundled inside every release image at `/usr/share/doc/openros/`.

## Documentation & User Guide

- **OpenROS-Karatan Releases (`-WO-[KERNEL]` ISO / USB IMG / `.orospkg`)**: https://github.com/wenasong/OpenROS-Karatan/releases/latest
- **Tailscale Connector (Exit Node + Funnel + WinBox 4 GUI) Guide**: [docs/TAILSCALE.md](docs/TAILSCALE.md)
- **MikroTik RouterBOARD mAP 2nD (`RBmAP2nD`, MIPSBE 16 MB SPI) Guide**: [docs/MIKROTIK_RBMAP2ND.md](docs/MIKROTIK_RBMAP2ND.md)
- **Lenovo ThinkCentre M90n-1 Nano IoT Guide**: [docs/LENOVO_M90N_IOT.md](docs/LENOVO_M90N_IOT.md)
- **FTLC Native Helpers & Benchmarks**: [docs/FTLC.md](docs/FTLC.md)
- **User Guide (Markdown)**: [docs/USER_GUIDE.md](docs/USER_GUIDE.md)
- **Security Policy**: [SECURITY.md](SECURITY.md)
- **Development Plan**: [docs/PLAN.md](docs/PLAN.md) (Fase 0 – Fase 6)
- **OpenROS Desk (Upstream Pure-Rust GUI Client)**: https://github.com/dionipe/OpenROS-Desk
- **Upstream Project & Website**: https://github.com/dionipe/OpenROS-Rust / https://dionipe.github.io/OpenROS-Rust
- **Upstream User Guide (Web)**: https://dionipe.github.io/OpenROS-Rust/docs.html

