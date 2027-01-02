![OpenROS-Rust](Banner-OpenROS-Rust.png)

# OpenROS-Rust

[![Website](https://img.shields.io/badge/Website-dionipe.github.io%2FOpenROS--Rust-F27A35?style=for-the-badge)](https://dionipe.github.io/OpenROS-Rust)
[![Documentation](https://img.shields.io/badge/Dokumentasi%20%2F%20User%20Guide-docs.html-1F1917?style=for-the-badge)](https://dionipe.github.io/OpenROS-Rust/docs.html)
[![Release](https://img.shields.io/badge/Release-v0.9.0-F27A35?style=for-the-badge)](https://github.com/dionipe/OpenROS-Rust/releases/latest)

**OpenROS-Rust** is a high-performance, memory-safe RouterOS-compatible network operating system written in **Rust**, targeting **Linux 7.3 LTS** (with an OS-abstraction layer in `openros-sys` so alternative backends such as FreeBSD can be added cleanly). It is inspired by and compatible with [PawanOsman/OpenROS](https://github.com/PawanOsman/OpenROS), and includes adapted schema data and a disk-creation script under the MIT License (see [LICENSE](LICENSE) and [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)).

> **Website, Dokumentasi & Companion App**
> - **Website**: https://dionipe.github.io/OpenROS-Rust
> - **Dokumentasi / User Guide (Online)**: https://dionipe.github.io/OpenROS-Rust/docs.html
> - **User Guide (Markdown)**: [docs/USER_GUIDE.md](docs/USER_GUIDE.md)
> - **OpenROS Desk (Pure Rust GUI Client)**: https://github.com/dionipe/OpenROS-Desk
> - **Releases (ISO, `.qcow2` & `.orospkg`)**: https://github.com/dionipe/OpenROS-Rust/releases/latest

> **OpenROS-Karatan Fork Branch Layout (`wenasong/OpenROS-Karatan`)**
> - **`main` (Upstream-Clean, Linux `7.3.11` LTS)**: Synced directly with upstream `dionipe/OpenROS-Rust` (`v0.9.1`, Linux `7.3.11`) and carries **only generic, conflict-free features & fixes** ready for upstream PRs — currently **Tailscale Connector (Exit Node, Funnel, Subnet Router & Headscale) + Native WinBox 4 GUI (`[148, 1..=3]`)** (on top of upstream's merged PR #28: FTLC native helpers, pure-Rust I2C/SMBus & M.2 power, and 4G/5G WWAN).
> - **[`hw/linux-next-m90n-map2nd`](https://github.com/wenasong/OpenROS-Karatan/tree/hw/linux-next-m90n-map2nd) (Hardware & `linux-next` Builds)**: Carries hardware-specific & custom-kernel builds — **`linux-next` (`next-20261229`)**, **`-WO-[KERNEL]`** release numbering, **Lenovo ThinkCentre M90n-1 Nano IoT** custom profile, and **MikroTik RouterBOARD mAP 2nD (`RBmAP2nD`) MIPSBE 16 MB SPI NOR** support — kept off `main` so upstream PRs stay pure and conflict-free.

## Goals

- **Low Footprint**: Single multi-call static Rust binary (`openrosd`) + minimal Linux 7.3 LTS rootfs (targeting < 128 MB RAM, instant CLI/daemon startup).
- **RouterOS-Compatible UX**: Hierarchical command menus (`/ip address`, `/interface`, `/interface bridge`, `/interface vlan`, `/ip route`, `/ip firewall`, `/routing bgp`, `/mpls ldp`, `/system identity`, etc.), prefix abbreviation (`/ip add pr`), `[find ...]` queries, Safe Mode with transactional rollback, undo/redo history, WinBox 4 (`8291`), WebFig + HTTPS REST API, and RouterOS binary sentence API (`8728`/`8729`).
- **Modern Linux 7.3 LTS Data Plane**: Native Netlink (`rtnetlink`), `nftables`, WireGuard, **Hybrid Routing (BIRD 3 + FRR MPLS/LDP/OSPF)**, strongSwan IPsec, deterministic `ether1`/`ether2` port naming, and **eBPF/XDP** fast-path forwarding (FastTrack).

## What's New (`v0.6.x`–`v0.9.0` + `v0.9.1-rc.2` Testing)

- **Testing Channel Release Candidate (`v0.9.1-rc.2` on `release/0.9` + `main` — PR [#100](https://github.com/dionipe/OpenROS-Rust/pull/100)–[#186](https://github.com/dionipe/OpenROS-Rust/pull/186))**:
  - **Linux `7.3.11` LTS Kernel & Cloud/Hypervisor NICs (PR [#158](https://github.com/dionipe/OpenROS-Rust/pull/158), [#167](https://github.com/dionipe/OpenROS-Rust/pull/167), [#169](https://github.com/dionipe/OpenROS-Rust/issues/169), [#173](https://github.com/dionipe/OpenROS-Rust/pull/173))**: Kernel upgraded to Linux `7.3.11` LTS with pinned SHA-256 verification and automatic one-time post-upgrade kernel reboot & rollback restore; built-in **AWS EC2 Nitro ENA** (`CONFIG_ENA_ETHERNET=y`) + NVMe EBS with CI/AMI guide, and **VirtualBox PCnet32** support (by `@rizkamf91`).
  - **Armbian (`arm64`) Native `.deb` Testing Preview ([image/build-armbian-deb.sh](image/build-armbian-deb.sh))**: Universal `openros-rust_0.9.1~rc2_arm64.deb` (5.8 MB static musl `aarch64` + `systemd` unit + `openros` CLI wrapper) ready to test natively on any Armbian `arm64` SBC/STB (Orange Pi, NanoPi, Raspberry Pi, Amlogic/Rockchip) without touching host OpenSSH.
  - **CGNAT PBA Foundation (P0) & Routed Public Pool (P1a, DANOS-Style)**: Atomic auto-apply & rollback on profile mutation, typed `/ip pool` boot replay, strict validation, router-IP exclusion, explicit overflow drop + `ct state established,related` preservation, `public-pool-mode=routed|on-link` with `proxy-arp` guard, graceful `drain-public-ips` + `POST /rest/ip/cgnat/drain`, live pool health/utilization, and `/ip firewall cgnat-pba` CLI.
  - **Routing, HotSpot, Diagnostics & WinBox Parity (PR [#110](https://github.com/dionipe/OpenROS-Rust/pull/110), [#122](https://github.com/dionipe/OpenROS-Rust/pull/122), [#131](https://github.com/dionipe/OpenROS-Rust/pull/131), [#153](https://github.com/dionipe/OpenROS-Rust/pull/153)–[#155](https://github.com/dionipe/OpenROS-Rust/pull/155), [#159](https://github.com/dionipe/OpenROS-Rust/pull/159), [#161](https://github.com/dionipe/OpenROS-Rust/pull/161)–[#164](https://github.com/dionipe/OpenROS-Rust/pull/164), [#166](https://github.com/dionipe/OpenROS-Rust/pull/166), [#170](https://github.com/dionipe/OpenROS-Rust/pull/170), [#174](https://github.com/dionipe/OpenROS-Rust/pull/174), [#178](https://github.com/dionipe/OpenROS-Rust/pull/178), [#179](https://github.com/dionipe/OpenROS-Rust/pull/179), [#182](https://github.com/dionipe/OpenROS-Rust/pull/182)–[#186](https://github.com/dionipe/OpenROS-Rust/pull/186))**: ECMP multipath + recursive `scope`/`target-scope` + `check-gateway=ping|arp`, ASN fetch (`RIPEstat`/`ipctl`/`asn.ipinfo.app`) & Torch ASN enrichment, cross-service IP pool inventory, HotSpot dynamic `address-list` (+ `Mikrotik-Address-List`) & `mac-cookie` auto-login, DNS multi-record `86400s` TTL, IPv6 mangle marks, VRF unique table IDs, mangle `passthrough=no`/`change-ttl`, QSFP/SFP EEPROM guards, QoS HTB fix, in-place `address-list` edit, WinBox DHCP Config list, and hyphenated script bare-word fix.
  - **Defense-in-Depth Hardening & Release Policy (PR [#100](https://github.com/dionipe/OpenROS-Rust/pull/100)–[#150](https://github.com/dionipe/OpenROS-Rust/pull/150), [#156](https://github.com/dionipe/OpenROS-Rust/pull/156), [#157](https://github.com/dionipe/OpenROS-Rust/pull/157), [#160](https://github.com/dionipe/OpenROS-Rust/pull/160), [#165](https://github.com/dionipe/OpenROS-Rust/pull/165), [#168](https://github.com/dionipe/OpenROS-Rust/pull/168), [#171](https://github.com/dionipe/OpenROS-Rust/pull/171), [#172](https://github.com/dionipe/OpenROS-Rust/pull/172), [#176](https://github.com/dionipe/OpenROS-Rust/pull/176), [#177](https://github.com/dionipe/OpenROS-Rust/pull/177), [#180](https://github.com/dionipe/OpenROS-Rust/pull/180), [#181](https://github.com/dionipe/OpenROS-Rust/pull/181))**: Atomic `0600` secret & shadow files, generic REST table allowlist, SSTP empty-password guard & brute-force lockout, explicit empty RBAC group policy preservation, `curl (23)` temp-header fix for `0700 /rw/upgrade`, Docker multi-arch (`amd64`/`arm64`) hardening, per-router HTTPS keys, WAN IPv6/VLAN/PPPoE drop, and official [RELEASE_POLICY.md](RELEASE_POLICY.md) (`development` / `testing` / `stable` / `long-term`).

- **Security Baseline & Major Feature Update (`v0.9.0` — 80/80 Security Audit Remediation + Community PRs [#38](https://github.com/dionipe/OpenROS-Rust/pull/38)–[#152](https://github.com/dionipe/OpenROS-Rust/pull/152))**:
  - **Ed25519 Signed Packages & Plaintext LAN Gate (PR [#54](https://github.com/dionipe/OpenROS-Rust/pull/54) & [#81](https://github.com/dionipe/OpenROS-Rust/pull/81), by @betmenxsec & @dulcode)**: Added `openros-pkgsig` + static `openros-verify` binary; core and extra `.orospkg` archives carry Ed25519 `SHA256SUMS.sig` verified fail-closed in initramfs, plus a first-boot plaintext LAN provisioning gate for `www`/`api`/`winbox`.
  - **Authentication, RBAC & Management Plane Hardening (Stages 1–3 + GHSA-2v52-v4c2-932j + PR [#55](https://github.com/dionipe/OpenROS-Rust/pull/55), [#61](https://github.com/dionipe/OpenROS-Rust/pull/61), [#63](https://github.com/dionipe/OpenROS-Rust/pull/63), [#64](https://github.com/dionipe/OpenROS-Rust/pull/64), [#70](https://github.com/dionipe/OpenROS-Rust/pull/70), [#75](https://github.com/dionipe/OpenROS-Rust/pull/75))**: Blank passwords rejected across all network services (console-only), stable non-reused SSH UIDs & disabled legacy `scp` in container shell, `Policy::Sensitive` redaction across CLI/REST/ROSAPI/export, per-device random `.device-backup.key`, `SO_PEERCRED` IPC auth, centralized input/path/URL validation, generic REST username validation preventing `/etc/passwd` injection, and HAProxy `proxy-lb` host:port allowlisting.
  - **Fail-Closed Firewall, IPv6 & Network Services Hardening (Stages 4–6, 9 + PR [#56](https://github.com/dionipe/OpenROS-Rust/pull/56), [#60](https://github.com/dionipe/OpenROS-Rust/pull/60), [#62](https://github.com/dionipe/OpenROS-Rust/pull/62), [#67](https://github.com/dionipe/OpenROS-Rust/pull/67), [#71](https://github.com/dionipe/OpenROS-Rust/pull/71), [#77](https://github.com/dionipe/OpenROS-Rust/pull/77), [#78](https://github.com/dionipe/OpenROS-Rust/pull/78), [#82](https://github.com/dionipe/OpenROS-Rust/pull/82))**: `nft -c` pre-validation with last-known-good & emergency fail-closed ruleset, default WAN input firewall scoped to new/reset multi-port routers, full IPv6 `mangle`/`raw` chain rendering & all 8 `reject-with` variants, DNS upstream TXID/question/peer validation + `QR=1` loop guard, DHCPv4 `DECLINE`/`RELEASE`/static-lease checks & cross-interface relay fix, SNTP connected-socket + originate nonce check, RoMON/MNDP/CAPsMAN table caps & debounced disk flushes, non-root hardened containers with upgrade migration (PR [#59](https://github.com/dionipe/OpenROS-Rust/pull/59)), and strict `pppd`/`swanctl.conf`/`frr.conf`/`accel-chap-secrets` injection validation (PR [#43](https://github.com/dionipe/OpenROS-Rust/pull/43), [#58](https://github.com/dionipe/OpenROS-Rust/pull/58), [#71](https://github.com/dionipe/OpenROS-Rust/pull/71), [#78](https://github.com/dionipe/OpenROS-Rust/pull/78)).
  - **Performance, QoS Burst & Live Stats, BGP Clock & WinBox Fixes (Stages 7–8 + PR [#38](https://github.com/dionipe/OpenROS-Rust/pull/38), [#53](https://github.com/dionipe/OpenROS-Rust/pull/53), [#57](https://github.com/dionipe/OpenROS-Rust/pull/57), [#65](https://github.com/dionipe/OpenROS-Rust/pull/65), [#66](https://github.com/dionipe/OpenROS-Rust/pull/66), [#68](https://github.com/dionipe/OpenROS-Rust/pull/68), [#72](https://github.com/dionipe/OpenROS-Rust/pull/72)–[#74](https://github.com/dionipe/OpenROS-Rust/pull/74), [#76](https://github.com/dionipe/OpenROS-Rust/pull/76), [#79](https://github.com/dionipe/OpenROS-Rust/pull/79), [#83](https://github.com/dionipe/OpenROS-Rust/pull/83))**: PBKDF2/EC-SRP5 verification moved outside global auth locks, 32 MiB memory-capped undo history, per-session Safe Mode with disconnect rollback, atomic `/import` & file uploads, stable WinBox interface IDs & `*FFFFFFFF` first-object fix, full Queue `burst-limit`/`burst-threshold`/`burst-time` shaping + live `print stats` counters + `fq_codel` default leaf qdisc, WinBox Firewall Connections per-tuple bytes/packets/rate counters, BGP session uptime/clock sync & `/routing/bgp/session` commands, and RouterOS script `:find` with `nil` + left-associative `* / %`.

- **WinBox 4 Interface List Members, `/ip service` Available From & Address-List CIDR Display (`v0.8.15`, Package-Only — PR [#33](https://github.com/dionipe/OpenROS-Rust/pull/33), [#34](https://github.com/dionipe/OpenROS-Rust/pull/34) & [#35](https://github.com/dionipe/OpenROS-Rust/pull/35), by @rizkybs70)**:
  - **Interface List Members (`[20, 91]`, PR [#33](https://github.com/dionipe/OpenROS-Rust/pull/33))**: Added WinBox `list`/`add`/`remove`/`move` handlers with 1-based enum IDs and stable fallback IDs for legacy `*FFFFFFFF`/`0` sentinel rows, plus WebFig Interface List edit & Member tabs.
  - **`/ip service` Available From (`[68, 1]`, PR [#34](https://github.com/dionipe/OpenROS-Rust/pull/34))**: Encoded/decoded `M6` IPv4 CIDR, IPv6 prefix, and bare host lists including the cleared-field marker (`0x00FF_0014`).
  - **Firewall Address-List CIDR Display (PR [#35](https://github.com/dionipe/OpenROS-Rust/pull/35))**: Sent entries via the `s8` string branch so WinBox 4 displays CIDRs verbatim (`172.18.0.0/24`) instead of mask ranges.

- **RouterOS-Style Terminal Pager (`v0.8.14`, Package-Only — PR [#32](https://github.com/dionipe/OpenROS-Rust/pull/32), by @arunnurhuda)**:
  - **Interactive Pager (`-- [Q quit|D dump|up|down]`)**: Added a unified pager across **CLI/SSH**, **WinBox Terminal**, and **WebFig Terminal** supporting `Space`/`PgDn`, `Enter`/`Down`, `Up`, `PgUp`/`b`, `D`, `Q`/`Esc`/`Ctrl+C`, wrapped/ANSI-aware line counting, and the `without-paging` flag.
  - **Live Stream Bypass & SSH PTY Sizing**: Added `X-OpenROS-Live: 1` on `/rest/exec/stream` so live commands (`ping`, `torch`, downloads) keep scrolling without paging, plus `24x80` / cursor-query fallback when SSH PTY reports `0x0`.

- **BGP Dynamic Route Flags, Filter Dropdowns, Session Filters & RTBH Blackhole (`v0.8.13`, Package-Only — PR [#31](https://github.com/dionipe/OpenROS-Rust/pull/31), by @arunnurhuda)**:
  - **Accurate WinBox Route Protocol Flags (`0x112`)**: Added `protocol` to `RouteRecord` (`#[serde(default)]`), `classify_route_protocol()`, and `route_kind_code()` so BIRD/BGP routes display as **`DAb`** (dynamic BGP) instead of `AS` (static).
  - **RTBH Blackhole Rendering**: `accept` rules with `set blackhole yes`/`=yes`/`true` in the `then` branch now render `dest = RTD_BLACKHOLE;` in BIRD 3.
  - **Humanized BGP Session Filters & WinBox Chain Dropdown (`[44, 80]`)**: Mapped internal `oros_chain_*` identifiers back to configured chain names in WinBox & WebFig BGP Sessions, hid BIRD defaults (`REJECT`/`ACCEPT`), and added `handle_routing_filter_chains` to populate WinBox Input/Output Filter dropdowns.

- **WinBox Traffic Monitor `owner` Hardening & Unique IPv4 Address IDs (`v0.8.12`, Package-Only — PR [#29](https://github.com/dionipe/OpenROS-Rust/pull/29) & PR [#30](https://github.com/dionipe/OpenROS-Rust/pull/30))**:
  - **WinBox `Traffic Monitor` & CLI `enable` `owner` Enforcement (PR [#29](https://github.com/dionipe/OpenROS-Rust/pull/29), by @bembenk18)**: Stamped `owner = session.username` on WinBox `Traffic Monitor` (`[20, 49]`) `STD_ADD`/`STD_SET` and updated `owner = actor` on CLI `enable` across `system/scheduler`, `tool/traffic-monitor`, and `tool/netwatch`.
  - **Unique Linux IPv4 Address IDs for WinBox (PR [#30](https://github.com/dionipe/OpenROS-Rust/pull/30), by @arunnurhuda)**: Extracted `merge_ipv4_records()` in `openros-sys::linux` to guarantee unique `*D<n>` IDs so `/32` addresses (including P2P `network=` peers) never collide or disappear in WinBox.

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
  - **Offline updates** by uploading `.orospkg` into `/rw/files/` via WinBox Files, SCP, or `/tool fetch`, then clicking **Apply Changes** (or `/system package apply-changes`). Uploaded packages must carry a valid release signature.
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
OpenROS-Rust/
├── Cargo.toml                    # Cargo workspace (v0.9.0)
├── crates/
│   ├── openros-model/            # Typed RouterOS values, menu registry, 7.24.8 schema loader
│   ├── openros-sys/              # OS backend trait & native Linux 7.3 LTS Netlink/sysfs backend
│   ├── openros-store/            # Atomic JSON config persistence (/rw/etc/openros) & undo/redo
│   ├── openros-firewall/         # RouterOS firewall to nftables translator & atomic applier
│   ├── openros-daemons/          # Async Rust daemons (SNMP, DHCPv4, DNS, EoIP, RSTP/MSTP, MNDP, scheduler)
│   ├── openros-auth/             # RBAC /user management, password hashing & certificates
│   ├── openros-routing/          # Hybrid routing orchestration (BIRD 3 BGP/Filters/RPKI + FRR MPLS/LDP/OSPF)
│   ├── openros-vpn/              # WireGuard, strongSwan IPsec & PPP/VPN servers
│   ├── openros-qos/              # Linux tc traffic shaping (HTB, CAKE, FQ-CoDel, SFQ, PCQ)
│   ├── openros-ebpf/             # eBPF/XDP FastTrack & live flow telemetry
│   ├── openros-script/           # RouterOS scripting lexer/parser/VM & /import engine
│   ├── openros-backup/           # AEAD encrypted binary backup save/verify/load
│   ├── openros-engine/           # Command engine, package updater, prefix resolution, Safe Mode, export
│   ├── openros-proto-rosapi/     # RouterOS binary sentence API async TCP/TLS server (8728/8729)
│   ├── openros-proto-rest/       # HTTPS REST API & WebFig server
│   ├── openros-proto-winbox/     # WinBox 4 protocol server (EC-SRP5 + M2 TLV, port 8291)
│   └── openros-cli/              # Interactive RouterOS-style console (Tab, F1/?, Ctrl+X Safe Mode)
├── bin/
│   └── openrosd/                 # Single multi-call binary (boot-init, cli, exec, rosapi, rest, winbox, ...)
└── image/
    ├── kernel.config             # Linux 7.3 LTS minimal router kernel fragment (eBPF/XDP + DRM fbcon)
    ├── initramfs-init            # BusyBox initramfs: atomic .orospkg upgrade/rollback + OverlayFS stacking
    ├── isolinux.cfg              # BIOS bootloader configuration
    ├── grub.cfg                  # UEFI bootloader configuration
    ├── build.sh                  # Hybrid BIOS/UEFI ISO + base .orospkg builder for Linux 7.3 LTS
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

## Building a Linux 7.3 LTS Image & Packages

On a Linux x86_64 host (or WSL2) with root privileges:

```bash
# Build hybrid BIOS/UEFI ISO + core in-place upgrade package (.orospkg)
sudo bash image/build.sh

# Build ISO + core .orospkg + all 8 modular extra packages + combined bundle
sudo BUILD_EXTRA_PKGS=1 bash image/build.sh

# Or build only the extra packages (all or specific names)
sudo bash image/build-all-extra-pkgs.sh
sudo bash image/build-all-extra-pkgs.sh extra-tools iot user-manager
```

Outputs are written to `build/` with verified checksums in `build/SHA256SUMS`:
- `build/openros-rust-<version>-x86_64.iso` — Bootable hybrid BIOS/UEFI ISO
- `build/openros-rust-<version>-x86_64.orospkg` — Base system in-place upgrade archive
- `build/<extra>-<version>-x86_64.orospkg` — Individual modular extra packages
- `build/all-extra-packages-<version>-x86_64.tar.gz` — Combined extra packages bundle

## Sponsors

Thank you to our sponsors for supporting the development of **OpenROS-Rust**:

<table>
  <tr>
    <td align="center" width="25%">
      <a href="https://idve.cloud" target="_blank">
        <img src="sponsor/idve.png" alt="IDVE Cloud" height="60" />
      </a>
      <br />
      <strong>IDVE</strong><br />
      <a href="https://idve.cloud">idve.cloud</a>
    </td>
    <td align="center" width="25%">
      <a href="https://idbsd.com" target="_blank">
        <img src="sponsor/indobsd.png" alt="IndoBSD" height="60" />
      </a>
      <br />
      <strong>IndoBSD</strong><br />
      <a href="https://idbsd.com">idbsd.com</a> &middot; <a href="https://indobsd.id">indobsd.id</a>
    </td>
    <td align="center" width="25%">
      <a href="https://nocs-system.com" target="_blank">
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
      <a href="https://leleradius.com/" target="_blank">
        <img src="sponsor/leleradius.png" alt="LeleRadius" height="50" />
      </a>
      <br />
      <strong>LeleRadius</strong><br />
      <a href="https://leleradius.com/">leleradius.com</a>
    </td>
    <td align="center" width="25%">
      <a href="https://netadmin.jasafix.com/" target="_blank">
        <img src="sponsor/netadmin-jasafix.png" alt="NetAdmin by JasaFix" height="60" />
      </a>
      <br />
      <strong>NetAdmin by JasaFix</strong><br />
      <a href="https://netadmin.jasafix.com/">netadmin.jasafix.com</a>
    </td>
    <td align="center" width="25%">
      <a href="https://maxcloud.id" target="_blank">
        <img src="sponsor/maxcloud.png" alt="Maxcloud" height="44" />
      </a>
      <br />
      <strong>Maxcloud</strong><br />
      <a href="https://maxcloud.id">maxcloud.id</a>
    </td>
    <td align="center" width="25%">
      <a href="https://gugik.id" target="_blank">
        <img src="sponsor/gugik.png" alt="Gugik" height="44" />
      </a>
      <br />
      <strong>Gugik</strong><br />
      <a href="https://gugik.id">gugik.id</a>
    </td>
  </tr>
  <tr>
    <td align="center" width="25%">
      <a href="https://kasuari.net" target="_blank">
        <img src="sponsor/kasuari.png" alt="Kasuari Network" height="54" />
      </a>
      <br />
      <strong>Kasuari Network</strong><br />
      <a href="https://kasuari.net">kasuari.net</a>
    </td>
    <td align="center" width="25%">
      <a href="https://pulgam.biz.id" target="_blank">
        <img src="sponsor/pulgam.png" alt="Pulgam" height="60" />
      </a>
      <br />
      <strong>Pulgam</strong><br />
      <a href="https://pulgam.biz.id">pulgam.biz.id</a>
    </td>
    <td align="center" width="25%">
      <a href="https://datavia.id" target="_blank">
        <img src="sponsor/datavia.png" alt="Datavia" height="60" />
      </a>
      <br />
      <strong>Datavia</strong><br />
      <a href="https://datavia.id">datavia.id</a>
    </td>
    <td align="center" width="25%">
      <a href="https://onebilling.cloud" target="_blank">
        <img src="sponsor/onebilling.png" alt="OneBilling" height="60" />
      </a>
      <br />
      <strong>OneBilling</strong><br />
      <a href="https://onebilling.cloud">onebilling.cloud</a>
    </td>
  </tr>
  <tr>
    <td align="center" width="25%">
      <a href="https://portal.uwais.net.id" target="_blank">
        <img src="sponsor/uwais.png" alt="Uwais SuperApps" height="60" />
      </a>
      <br />
      <strong>Uwais SuperApps</strong><br />
      <a href="https://portal.uwais.net.id">portal.uwais.net.id</a>
    </td>
    <td align="center" width="25%">
      <a href="https://mikhmon.link" target="_blank">
        <img src="sponsor/mikhmon.png" alt="Mikhmon Online" height="60" />
      </a>
      <br />
      <strong>Mikhmon Online</strong><br />
      <a href="https://mikhmon.link">mikhmon.link</a>
    </td>
    <td align="center" width="25%">
      <a href="https://gesitnet.id" target="_blank">
        <img src="sponsor/gesitnet.png" alt="GeSITNET" height="60" />
      </a>
      <br />
      <strong>GeSITNET</strong><br />
      <a href="https://gesitnet.id">gesitnet.id</a>
    </td>
    <td align="center" width="25%">
      <a href="https://zetset.id" target="_blank">
        <img src="sponsor/zetset.png" alt="Zetset" height="60" />
      </a>
      <br />
      <strong>Zetset</strong><br />
      <a href="https://zetset.id">zetset.id</a>
    </td>
  </tr>
  <tr>
    <td align="center" width="25%">
      <a href="https://boxphone.io" target="_blank">
        <img src="sponsor/boxphone.png" alt="BoxPhone" height="60" />
      </a>
      <br />
      <strong>BoxPhone</strong><br />
      <a href="https://boxphone.io">boxphone.io</a>
    </td>
    <td align="center" width="25%">
      <a href="https://sumopod.com" target="_blank">
        <img src="sponsor/sumopod.png" alt="SumoPod" height="60" />
      </a>
      <br />
      <strong>SumoPod</strong><br />
      <a href="https://sumopod.com">sumopod.com</a>
    </td>
    <td align="center" width="25%">
      <a href="https://maintek.net.id" target="_blank">
        <img src="sponsor/maintek.png" alt="MAJUIN - PT Maintek Juara Intisolusi" height="60" />
      </a>
      <br />
      <strong>MAJUIN</strong><br />
      <a href="https://maintek.net.id">maintek.net.id</a>
    </td>
    <td align="center" width="25%">
      <a href="https://hosmon.net" target="_blank">
        <img src="sponsor/hosmon.png" alt="HOSMON.NET" height="60" />
      </a>
      <br />
      <strong>HOSMON.NET</strong><br />
      <a href="https://hosmon.net">hosmon.net</a>
    </td>
  </tr>
  <tr>
    <td align="center" width="25%">
      <a href="https://www.kencengsolusindo.co.id" target="_blank">
        <img src="sponsor/kencengsolusindo.png" alt="Kenceng Solusindo" height="60" />
      </a>
      <br />
      <strong>Kenceng Solusindo</strong><br />
      <a href="https://www.kencengsolusindo.co.id">kencengsolusindo.co.id</a>
    </td>
    <td align="center" width="25%">
      <a href="https://winartha.net.id" target="_blank">
        <img src="sponsor/winartha.png" alt="WinArtha" height="60" />
      </a>
      <br />
      <strong>WinArtha</strong><br />
      <a href="https://winartha.net.id">winartha.net.id</a>
    </td>
    <td align="center" width="25%">
      <a href="https://cloudolt.id" target="_blank">
        <img src="sponsor/cloudolt.png" alt="CloudOLT" height="60" />
      </a>
      <br />
      <strong>CloudOLT</strong><br />
      <a href="https://cloudolt.id">cloudolt.id</a>
    </td>
    <td align="center" width="25%">
      <a href="https://armeda.id" target="_blank">
        <img src="sponsor/armeda.png" alt="ARMEDA - PT. Arus Media Data" height="60" />
      </a>
      <br />
      <strong>ARMEDA</strong><br />
      <a href="https://armeda.id">armeda.id</a>
    </td>
  </tr>
  <tr>
    <td align="center" width="25%">
      <a href="https://roostercorp.id" target="_blank">
        <img src="sponsor/roostercorp.png" alt="RoosterCorp - RST IT Solutions" height="60" />
      </a>
      <br />
      <strong>RoosterCorp</strong><br />
      <a href="https://roostercorp.id">roostercorp.id</a>
    </td>
    <td align="center" width="25%">
      <a href="https://pakaicloud.com" target="_blank">
        <img src="sponsor/pakaicloud.png" alt="Pakaicloud" height="60" />
      </a>
      <br />
      <strong>Pakaicloud</strong><br />
      <a href="https://pakaicloud.com">pakaicloud.com</a>
    </td>
    <td align="center" width="25%">
      <a href="https://lexxadata.net.id" target="_blank">
        <img src="sponsor/lexxadata.png" alt="Lexxa Data" height="60" />
      </a>
      <br />
      <strong>Lexxa Data</strong><br />
      <a href="https://lexxadata.net.id">lexxadata.net.id</a>
    </td>
    <td align="center" width="25%">
      <a href="https://paymenku.com" target="_blank">
        <img src="sponsor/paymenku.png" alt="Paymenku" height="60" />
      </a>
      <br />
      <strong>Paymenku</strong><br />
      <a href="https://paymenku.com">paymenku.com</a>
    </td>
  </tr>
  <tr>
    <td align="center" width="25%">
      <a href="https://ljn.net.id" target="_blank">
        <img src="sponsor/ljn.png" alt="PT. Lintas Jaringan Nusantara (LJN)" height="60" />
      </a>
      <br />
      <strong>Lintas Jaringan Nusantara</strong><br />
      <a href="https://ljn.net.id">ljn.net.id</a>
    </td>
    <td align="center" width="25%">
      <a href="https://www.arvocloud.net" target="_blank">
        <img src="sponsor/arvocloud.png" alt="ArvoCloud" height="60" />
      </a>
      <br />
      <strong>ArvoCloud</strong><br />
      <a href="https://www.arvocloud.net">arvocloud.net</a>
    </td>
    <td align="center" width="25%">
      <a href="https://vtnet.id" target="_blank">
        <img src="sponsor/vtnet.png" alt="VTNet Access" height="60" />
      </a>
      <br />
      <strong>VTNet Access</strong><br />
      <a href="https://vtnet.id">vtnet.id</a>
    </td>
    <td align="center" width="25%">
      <a href="https://kilat.net.id" target="_blank">
        <img src="sponsor/kilat.png" alt="Kilat Net" height="60" />
      </a>
      <br />
      <strong>Kilat Net</strong><br />
      <a href="https://kilat.net.id">kilat.net.id</a>
    </td>
  </tr>
  <tr>
    <td align="center" width="25%">
      <a href="https://fisnet.id" target="_blank">
        <img src="sponsor/fisnet.png" alt="Fisnet" height="60" />
      </a>
      <br />
      <strong>Fisnet</strong><br />
      <a href="https://fisnet.id">fisnet.id</a>
    </td>
    <td align="center" width="25%">
      <a href="https://kerjainaja.id" target="_blank">
        <img src="sponsor/kerjainaja.png" alt="Kerjainaja — PT. Anagata Cipta Teknologi" height="60" />
      </a>
      <br />
      <strong>Kerjainaja</strong><br />
      <a href="https://kerjainaja.id">kerjainaja.id</a>
    </td>
    <td align="center" width="25%">
      <a href="https://srradius.app" target="_blank">
        <img src="sponsor/srradius.png" alt="SRRADIUS" height="60" />
      </a>
      <br />
      <strong>SRRADIUS</strong><br />
      <a href="https://srradius.app">srradius.app</a>
    </td>
    <td align="center" width="25%"></td>
  </tr>
</table>

## Contributors

Thank you to everyone who has contributed to **OpenROS-Rust**!

- **[@AgungBahtiarr](https://github.com/AgungBahtiarr)** (Agung Bahtiar) — Low-memory 128 MB boot fix (initramfs LZMA2 dict & zram swap, [#5](https://github.com/dionipe/OpenROS-Rust/issues/5), [#6](https://github.com/dionipe/OpenROS-Rust/pull/6))
- **[@iluser](https://github.com/iluser)** (ILWAN) — Hotspot `table inet openros_hotspot`, `fib daddr` & `CONFIG_NFT_FIB_*` ([#8](https://github.com/dionipe/OpenROS-Rust/pull/8)), Hotspot NAT/DNS/duplicate-user fixes ([#40](https://github.com/dionipe/OpenROS-Rust/pull/40), [#41](https://github.com/dionipe/OpenROS-Rust/pull/41), [#42](https://github.com/dionipe/OpenROS-Rust/pull/42), [#51](https://github.com/dionipe/OpenROS-Rust/pull/51)), RouterOS `:find` script builtin with `nil` ([#53](https://github.com/dionipe/OpenROS-Rust/pull/53)), live Queue stats counters in CLI/API/REST ([#65](https://github.com/dionipe/OpenROS-Rust/pull/65)), and Queue `burst-limit`/`burst-threshold`/`burst-time` shaping ([#66](https://github.com/dionipe/OpenROS-Rust/pull/66))
- **[@idpanyoet](https://github.com/idpanyoet)** (PanyOet) — MikroTik Android app compatibility ([#11](https://github.com/dionipe/OpenROS-Rust/pull/11)), WebFig login-flash & live Interfaces table fixes ([#12](https://github.com/dionipe/OpenROS-Rust/pull/12)), persistent Dropbear SSH host keys ([#27](https://github.com/dionipe/OpenROS-Rust/pull/27)), IPsec peer-without-policy & PSK escaping fix ([#43](https://github.com/dionipe/OpenROS-Rust/pull/43)), security advisory `GHSA-2v52-v4c2-932j`, and operational audit reports ([#9](https://github.com/dionipe/OpenROS-Rust/issues/9), [#46](https://github.com/dionipe/OpenROS-Rust/issues/46))
- **[@AASHS25](https://github.com/AASHS25)** — `/interface ethernet monitor` SFP/SFP+/SFP28 DDM diagnostics ([#13](https://github.com/dionipe/OpenROS-Rust/pull/13)), Clippy & `rustls-pki-types` migration ([#14](https://github.com/dionipe/OpenROS-Rust/pull/14), [#15](https://github.com/dionipe/OpenROS-Rust/pull/15)), `Files` sandbox, password-hash, generic REST redaction, container `root-dir`, and scheduler `owner` security fixes ([#19](https://github.com/dionipe/OpenROS-Rust/pull/19)–[#23](https://github.com/dionipe/OpenROS-Rust/pull/23)), generic REST `/etc/passwd` username injection fix ([#70](https://github.com/dionipe/OpenROS-Rust/pull/70)), FRR `frr.conf` injection validation ([#71](https://github.com/dionipe/OpenROS-Rust/pull/71)), `traffic-monitor` live edit & isolation ([#72](https://github.com/dionipe/OpenROS-Rust/pull/72)), duplicate `/ip route set` guard ([#73](https://github.com/dionipe/OpenROS-Rust/pull/73)), and `accel-chap-secrets` injection validation ([#78](https://github.com/dionipe/OpenROS-Rust/pull/78))
- **[@bembenk18](https://github.com/bembenk18)** (Bay) — Web XSS/CRLF/security-header hardening across `/userman`, WebFig & Hotspot redirects, plus `/rest/user-manager/reload` endpoint & input validation fixes ([#18](https://github.com/dionipe/OpenROS-Rust/pull/18)), and WinBox `Traffic Monitor` / CLI `enable` `owner` enforcement ([#29](https://github.com/dionipe/OpenROS-Rust/pull/29))
- **[@wenasong](https://github.com/wenasong)** — FTLC native helpers pipeline (`openros-romon-tx/rx`, `openros-torch-cap`, `openros-rawio`), pure-Rust I2C/SMBus & M.2 slot power control, 4G/5G WWAN support (`/interface lte`), and Lenovo ThinkCentre M90n-1 Nano IoT bare-metal profile ([#28](https://github.com/dionipe/OpenROS-Rust/pull/28))
- **[@arunnurhuda](https://github.com/arunnurhuda)** (Arun Nurhuda) — Unique `*D<n>` IPv4 IDs for WinBox ([#30](https://github.com/dionipe/OpenROS-Rust/pull/30)), BGP dynamic route flags (`DAb`), RTBH `RTD_BLACKHOLE`, session filters & WinBox `[44, 80]` chain dropdown ([#31](https://github.com/dionipe/OpenROS-Rust/pull/31)), interactive terminal pager ([#32](https://github.com/dionipe/OpenROS-Rust/pull/32)), WinBox `*FFFFFFFF` first-object visibility fix ([#79](https://github.com/dionipe/OpenROS-Rust/pull/79)), and BGP session real uptime/system-clock sync & `/routing/bgp/session` commands ([#83](https://github.com/dionipe/OpenROS-Rust/pull/83))
- **[@rizkybs70](https://github.com/rizkybs70)** (Rizky Bintang S) — WinBox Interface List Members (`[20, 91]`) & WebFig tabs ([#33](https://github.com/dionipe/OpenROS-Rust/pull/33)), `/ip service` Available From (`M6`) ([#34](https://github.com/dionipe/OpenROS-Rust/pull/34)), address-list CIDR display ([#35](https://github.com/dionipe/OpenROS-Rust/pull/35)), SSH `openrosd exec` IPC/ACL fail-closed fix ([#36](https://github.com/dionipe/OpenROS-Rust/pull/36)), firewall `time=` / `add-src-to-address-list` / `to-ports` ([#37](https://github.com/dionipe/OpenROS-Rust/pull/37)), Simple Queue upload `fwmark` alignment across NAT ([#38](https://github.com/dionipe/OpenROS-Rust/pull/38)), DNS `regexp=`/`FWD` static zones ([#39](https://github.com/dionipe/OpenROS-Rust/pull/39)), and WinBox Firewall Connections per-tuple bytes/packets/rate counters ([#74](https://github.com/dionipe/OpenROS-Rust/pull/74))
- **[@mandelaxx](https://github.com/mandelaxx)** (Muhammad Mandela) — Firewall/QoS/routing/DNS/VRF/script/DHCP/PPP validation & bugfixes: ARP/route/IPv6/PPP `set` service validation ([#44](https://github.com/dionipe/OpenROS-Rust/pull/44), [#48](https://github.com/dionipe/OpenROS-Rust/pull/48), [#49](https://github.com/dionipe/OpenROS-Rust/pull/49), [#50](https://github.com/dionipe/OpenROS-Rust/pull/50), [#52](https://github.com/dionipe/OpenROS-Rust/pull/52)), left-associative `* / %` script precedence ([#57](https://github.com/dionipe/OpenROS-Rust/pull/57)), DHCP static reservation MAC check ([#60](https://github.com/dionipe/OpenROS-Rust/pull/60)), IPv6 `mangle`/`raw` chain rendering & mark actions/matchers ([#67](https://github.com/dionipe/OpenROS-Rust/pull/67), [#154](https://github.com/dionipe/OpenROS-Rust/pull/154)), raw Queue `priority`/`kind` validation ([#68](https://github.com/dionipe/OpenROS-Rust/pull/68)), full RouterOS `reject-with` mapping ([#77](https://github.com/dionipe/OpenROS-Rust/pull/77)), modify-only routing filter fallthrough ([#152](https://github.com/dionipe/OpenROS-Rust/pull/152)), multi-record static DNS & 86400s TTL ([#153](https://github.com/dionipe/OpenROS-Rust/pull/153)), and distinct VRF routing table ID allocation ([#155](https://github.com/dionipe/OpenROS-Rust/pull/155))
- **[@betmenxsec](https://github.com/betmenxsec)** (betmenXsec) — Ed25519 `.orospkg` signing (`openros-pkgsig` crate + `openros-verify` static binary), plaintext LAN management gate, `create-data-disk.sh` & `qemu_smoke.sh` improvements ([#54](https://github.com/dionipe/OpenROS-Rust/pull/54))
- **[@dulcode](https://github.com/dulcode)** (dul) — Extensive security hardening across auth, management, firewall, VPN, PPP, containers, packages, cloud-init & REST ([#55](https://github.com/dionipe/OpenROS-Rust/pull/55), [#56](https://github.com/dionipe/OpenROS-Rust/pull/56), [#58](https://github.com/dionipe/OpenROS-Rust/pull/58), [#59](https://github.com/dionipe/OpenROS-Rust/pull/59), [#61](https://github.com/dionipe/OpenROS-Rust/pull/61)–[#64](https://github.com/dionipe/OpenROS-Rust/pull/64), [#75](https://github.com/dionipe/OpenROS-Rust/pull/75), [#76](https://github.com/dionipe/OpenROS-Rust/pull/76), [#81](https://github.com/dionipe/OpenROS-Rust/pull/81), [#82](https://github.com/dionipe/OpenROS-Rust/pull/82), [#84](https://github.com/dionipe/OpenROS-Rust/pull/84)–[#150](https://github.com/dionipe/OpenROS-Rust/pull/150)): Ed25519 extra-package signing, per-router HTTPS keys & encrypted management, connection limits & pre-login timeouts, streaming REST uploads, user-namespace containers, IPv6/VLAN/PPPoE WAN drop, resilient per-rule nftables, `Policy::Sensitive` redaction (L2TP/container/backup), unprivileged downloader, package `policy` right, and cloud-init/SSH/PPP/VPN/HAProxy input hardening

[![Contributors](https://contrib.rocks/image?repo=dionipe/OpenROS-Rust)](https://github.com/dionipe/OpenROS-Rust/graphs/contributors)


See [image/build.sh](image/build.sh), [image/build-all-extra-pkgs.sh](image/build-all-extra-pkgs.sh), and [image/kernel.config](image/kernel.config) for build options.

## License & Attribution

OpenROS-Rust source code and pure-Rust binaries (`openrosd`, `openros-verify`) are distributed under the **MIT License** — see [LICENSE](LICENSE).

Portions of this repository (including `tools/create-data-disk.sh` and the compacted schema files in `crates/openros-model/src/data/`) are adapted from [PawanOsman/OpenROS](https://github.com/PawanOsman/OpenROS) (`Copyright (c) 2026 OpenROS contributors`, MIT License), and several Rust modules reference its Python implementations for behavioral and wire-format compatibility. Binary appliance images (`ISO`, `.qcow2`, `.orospkg`) bundle independent third-party packages (including GPLv2/GPLv3 Linux/networking components and redistributable `linux-firmware` blobs) governed by their respective licenses. Full copyright notices, third-party attributions, and our **GPL Corresponding Source Offer** are documented in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) and bundled inside every release image at `/usr/share/doc/openros/`.

> **Trademark Notice:** `MikroTik`, `RouterOS`, `WinBox`, and `WebFig` are registered trademarks of **MikroTikls SIA**. OpenROS-Rust is an independent open-source project and is not affiliated with, endorsed by, or sponsored by MikroTikls SIA.

## Roadmap

See **[ROADMAP.md](ROADMAP.md)** for the full development roadmap from `v0.9.x` to **`v1.0.0`**, including the planned **`v1.0.0` root package tree rename (`routeros` → `openros`)** with backward-compatible upgrade aliasing, official `aarch64` appliance images, routing/eBPF maturity, and **OpenROS-Desk** / **OpenROS-NDR** companion ecosystem integration.

## Documentation & User Guide

- **Website**: https://dionipe.github.io/OpenROS-Rust
- **Dokumentasi / User Guide (Web)**: https://dionipe.github.io/OpenROS-Rust/docs.html
- **Roadmap**: [ROADMAP.md](ROADMAP.md) ([Web](https://dionipe.github.io/OpenROS-Rust/docs.html#roadmap))
- **Release, Channel & LTS Policy**: [RELEASE_POLICY.md](RELEASE_POLICY.md)
- **Security Policy**: [SECURITY.md](SECURITY.md)
- **User Guide (Markdown)**: [docs/USER_GUIDE.md](docs/USER_GUIDE.md)
- **Development Plan**: [docs/PLAN.md](docs/PLAN.md) (Fase 0 – Fase 6)

