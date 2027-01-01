# OpenROS-Rust — Rencana Pengembangan Bertahap (Development Plan)

Dokumen ini menjadi panduan arsitektur, pembagian fase, target *deliverable*, dan kriteria verifikasi (*Definition of Done*) untuk pengembangan **OpenROS-Rust** di atas **Linux 7.3 LTS**.

---

## Ringkasan Fase & Ketergantungan

```mermaid
flowchart LR
    F0["Fase 0: Fondasi MVP (Selesai)"] --> F1["Fase 1: Linux 7.3 Netlink & Firewall"]
    F1 --> F2["Fase 2: Data-Plane & Daemon L2/L3"]
    F1 --> F3["Fase 3: Protokol Manajemen (WinBox, REST, WebFig)"]
    F2 --> F4["Fase 4: Routing, VPN & eBPF FastTrack"]
    F3 --> F4
    F4 --> F5["Fase 5: Scripting Engine & Model Parity 7.24.8"]
    F5 --> F6["Fase 6: Hardening, ISO Bootable & Rilis v0.1"]
```

| Fase | Fokus Utama | Status | Target Deliverable |
|---|---|---|---|
| **Fase 0** | Fondasi Workspace & MVP Core | **Selesai** | Workspace Cargo, `openros-model`, `openros-sys`, `openros-engine`, `openros-proto-rosapi`, `openros-cli`, `openrosd`, `image/kernel.config` |
| **Fase 1** | Linux 7.3 LTS Native Backend & Firewall | **Selesai** | `LinuxBackend` via Netlink (`rtnetlink`), `nftables` translator, persistensi config `/rw/config`, DHCP client/server |
| **Fase 2** | Data-Plane & Daemon L2/L3 | **Selesai** | `openros-daemons`: EoIP/EoIPv6 (TAP), RSTP/MSTP, MVRP, MNDP, Scheduler, DNS proxy |
| **Fase 3** | Protokol Manajemen & UI | **Selesai** | WinBox 4 (`EC-SRP5` + `M2 TLV`), HTTPS REST API, WebFig UI, Auth/RBAC `/user` & TLS (`rustls`) |
| **Fase 4** | Routing, VPN & eBPF/XDP FastTrack | **Selesai** | WireGuard native, FRR (BGP/OSPF/BFD), strongSwan IPsec, VRF/VXLAN/MPLS, **eBPF FastTrack (`aya`)** |
| **Fase 5** | Scripting Engine & Parity 7.24.8 | **Selesai** | `openros-script` (lexer/parser/VM), impor skema `openros_model.json`, `/import` & `/export` penuh, backup terenkripsi |
| **Fase 6** | Bootable ISO, QA & Hardening | **Selesai** | Hybrid BIOS/UEFI ISO (Linux 7.3 LTS + musl + SquashFS/OverlayFS), QEMU automated test suite, target RAM ≤ 128 MB |

---

## Detail Rencana per Fase

### Fase 0 — Fondasi Workspace & MVP Core *(Selesai)*

**Tujuan:** Membuktikan arsitektur modular Rust tanpa ketergantungan Python dan dapat diuji cepat di macOS/Linux.

- [x] Workspace Cargo dengan `#![forbid(unsafe_code)]` dan Rust Edition 2024.
- [x] `crates/openros-model`: Tipe data RouterOS (`Value`, `Item`), registry menu inti, *unambiguous prefix resolution*.
- [x] `crates/openros-sys`: Trait `SystemBackend` + `LinuxBackend` + `StateSnapshot`.
- [x] `crates/openros-engine`: Command engine, navigasi konteks, **Safe Mode** (`take`/`release`/`rollback`), dan `/export`.
- [x] `crates/openros-proto-rosapi`: Codec & server RouterOS Binary API (TCP `8728`).
- [x] `crates/openros-cli` & `bin/openrosd`: Multi-call binary (`cli`, `exec`, `rosapi`, `version`).
- [x] `image/kernel.config` & `image/build.sh` untuk **Linux 7.3 LTS**.

---

### Fase 1 — Linux 7.3 LTS Native Backend & Firewall

**Tujuan:** Menghubungkan `openros-sys` ke kernel Linux 7.3 secara langsung sehingga `openrosd` bisa mengonfigurasi router Linux sungguhan di dalam QEMU/VM.

**Crate & Modul Baru / Diperbarui:**
- `crates/openros-sys` (modul `linux`):
  - Implementasi `LinuxBackend` menggunakan `rtnetlink` & `netlink-packet-route` untuk `/interface`, `/ip address`, `/ip route`, `/ipv6 address`, `/ipv6 route`, `/ip arp`, dan `/ip vrf`.
  - Membaca `/proc/meminfo`, `/proc/uptime`, `/sys/class/net/*` untuk `/system resource`.
  - Penamaan port deterministik (`ether1`, `ether2`, …).
- `crates/openros-firewall` *(baru)*:
  - Translasi aturan `/ip firewall filter`, `nat`, `mangle`, `raw`, `address-list` ke `nftables` (via `nftnl` netlink atau atomic `nft -j -f -`).
  - Dukungan connection tracking (`established,related,untracked,invalid`) dan interface lists (`include`/`exclude`).
- `crates/openros-store` *(baru)*:
  - Persistensi konfigurasi atomik di `/rw/etc/openros/config.json` (ext4 volume `OPENROS-DATA`), lock file, dan riwayat 100 perubahan terakhir (`undo`/`redo`).
- Layanan dasar IP:
  - Integrasi `/ip dhcp-client`, `/ip dhcp-server` (`dnsmasq`), `/ip pool`, dan `/ip dns`.

**Definition of Done (DoD):**
- VM QEMU dengan 2 NIC (`ether1` WAN, `ether2` LAN) bisa dikonfigurasi sepenuhnya lewat `openrosd cli` untuk melakukan DHCP, routing, firewall drop WAN, dan NAT masquerade.
- Safe Mode rollback mengembalikan state Netlink & `nftables` ke snapshot sebelum perubahan.

---

### Fase 2 — Data-Plane & Daemon L2/L3 Berperforma Tinggi

**Tujuan:** Mengganti seluruh daemon jaringan yang sebelumnya lambat/berat di Python dengan implementasi async Rust berbasis `tokio`.

**Crate Baru:**
- `crates/openros-daemons` *(baru)*:
  - **`eoip`**: Tunnel EoIP (IP proto 47) dan EoIPv6 (next header 97) di atas Linux TAP (`tokio-tun`) dengan keepalive & MTU otomatis.
  - **`rstpd` / `mstpd`**: Rapid Spanning Tree & Multiple Spanning Tree menggunakan `AF_PACKET` + `AF_NETLINK` tanpa GC pause.
  - **`mvrpd`**: Multiple VLAN Registration Protocol pada Linux bridge.
  - **`mndp`**: MikroTik Neighbor Discovery Protocol (UDP `5678`, opt-in per interface manajemen).
  - **`scheduler`**: Eksekutor terjadwal (`/system scheduler`) berbasis timer presisi.
  - **`dns-proxy`**: DNS caching forwarder + static records + adlist + DoH (`hickory-dns`).

**Definition of Done (DoD):**
- Throughput EoIP antar 2 VM QEMU meningkat signifikan dibanding implementasi Python, dengan pemakaian RAM per daemon < 10 MB.
- Uji lab bridge RSTP/MSTP di Linux network namespace (`netns`) lulus konvergensi failover < 1 detik.

---

### Fase 3 — Protokol Manajemen (WinBox, REST, WebFig) & Keamanan

**Tujuan:** Menyediakan akses manajemen penuh sesuai standar RouterOS dengan keamanan modern (`rustls`, RBAC `/user`).

**Crate Baru / Diperbarui:**
- `crates/openros-auth` *(baru)*:
  - Manajemen `/user`, `/user group`, policy RBAC (`read`, `write`, `api`, `winbox`, `web`, `rest-api`, `ssh`, `sensitive`), hash password Argon2/SCRAM, dan `/certificate` (local CA, ACME, SCEP).
- `crates/openros-proto-rosapi`:
  - Upgrade ke `tokio` async + dukungan TLS port `8729` (`rustls`), query filter (`?key=val`), `.proplist`, dan `/cancel`.
- `crates/openros-proto-rest` *(baru)*:
  - Server HTTP/HTTPS (`axum` + `rustls`, port `80`/`443`) untuk `/rest/*` dengan HTTP Basic Auth, header CSRF (`X-OpenROS-Request: 1`), dan penyajian aset statis WebFig.
- `crates/openros-proto-winbox` *(baru)*:
  - Implementasi server WinBox port `8291`: autentikasi **EC-SRP5** (Curve25519 Weierstrass *constant-time*), enkripsi transport AES-128-CBC + HMAC-SHA1, codec frame M2 TLV, dan terminal session.
- `crates/openros-cli`:
  - Upgrade konsol interaktif dengan `rustyline` untuk **Tab auto-completion**, **F1 / `?` inline help**, history pencarian, dan shortcut `Ctrl+X` (Safe Mode).

**Definition of Done (DoD):**
- Klien **WinBox 4** resmi dapat login ke `openrosd`, membuka menu utama (`/interface`, `/ip address`, `/ip firewall`), membuka **New Terminal**, dan menggunakan Safe Mode.
- Endpoint REST API & Binary API TLS (`8729`) lulus uji integrasi dengan klien eksternal.

---

### Fase 4 — Routing Dinamis, VPN & eBPF/XDP FastTrack

**Tujuan:** Menghadirkan kemampuan router kelas ISP/enterprise dan memanfaatkan keunggulan **Linux 7.3 LTS (eBPF/XDP)**.

**Crate Baru:**
- `crates/openros-routing` *(baru)*:
  - Orkestrasi **FRR** (`bgpd`, `ospfd`, `ospf6d`, `isisd`, `ripd`, `bfdd`, `ldpd`, `pimd`) untuk `/routing bgp`, `/routing ospf`, `/routing filter`, `/routing bfd`, `/routing rpki`, dan `/mpls`.
- `crates/openros-vpn` *(baru)*:
  - **WireGuard** native via Netlink (`genetlink`), lengkap dengan auto-keygen & peer management.
  - **IPsec** (`strongSwan`/`swanctl`), **PPPoE** server/client, **L2TP**, **OpenVPN**, **GRE/IPIP/VXLAN**.
- `crates/openros-qos` *(baru)*:
  - `/queue simple`, `/queue tree`, `/queue type` ke Linux `tc` (HTB, CAKE, FQ-CoDel, SFQ, PCQ).
- `crates/openros-ebpf` *(baru — menggunakan `aya`)*:
  - **FastTrack (`action=fasttrack-connection`)** berbasis XDP / TC BPF untuk *fast-path forwarding* koneksi *established*.
  - Hitungan trafik *live* berkecepatan tinggi untuk `/tool torch` dan `/tool traffic-monitor`.

**Definition of Done (DoD):**
- Peering BGP & OSPF antara 2 instance `OpenROS-Rust` bertukar rute dengan filter chain aktif.
- Tunnel WireGuard & IPsec berjalan stabil antar VM.
- Benchmark `iperf3` dengan eBPF FastTrack aktif menunjukkan penurunan beban CPU yang terukur dibanding jalur *slow-path*.

---

### Fase 5 — Scripting Engine & Parity Model RouterOS 7.24.8

**Tujuan:** Mendukung otomatisasi penuh lewat bahasa skrip RouterOS dan memperluas cakupan menu ke standar RouterOS 7.24.8.

**Crate Baru / Diperbarui:**
- `crates/openros-script` *(baru)*:
  - Lexer, parser AST, dan evaluator bahasa skrip RouterOS (`:local`, `:global`, `:set`, `:put`, `:if`, `:for`, `:foreach`, `:while`, `:do ... on-error`, fungsi `[find ...]`, ekspresi aritmetika/string/array).
  - Eksekusi `/system script run`, `/import file-name=... dry-run`, dan *event hooks* (DHCP lease, PPP up/down, Netwatch).
- `crates/openros-model`:
  - Loader skema penuh dari `openros_model.json` & `openros_refusals.json` (kompatibel dengan seluruh pohon menu RouterOS 7.24.8, menolak properti yang belum didukung secara eksplisit tanpa *silent ignore*).
- `crates/openros-backup` *(baru)*:
  - Format backup biner terenkripsi (AEAD `ChaCha20-Poly1305` / `AES-256-GCM`) untuk `/system backup save|load|verify` (device key & portable passphrase).

**Definition of Done (DoD):**
- Skrip RouterOS kompleks (loop, variabel, query `[find]`, hook DHCP/scheduler) berjalan identik dengan ekspektasi.
- `/export file=lab` diikuti `/import file-name=lab.rsc` pada VM baru menghasilkan konfigurasi identik.

---

### Fase 6 — Bootable ISO, Hardening & Rilis v1.0

**Tujuan:** Menghasilkan image produksi yang kecil, cepat boot, aman, dan teruji otomatis.

- **Image Builder (`image/build.sh`)**:
  - Membangun kernel **Linux 7.3 LTS** (single `bzImage`), `initramfs` minimal (BusyBox), rootfs `musl` berbasis SquashFS + OverlayFS (tanpa Ubuntu penuh), bootloader hybrid BIOS (`ISOLINUX`) + UEFI (`GRUB`).
  - Target ukuran ISO: **< 120 MB**; target boot-to-prompt di QEMU: **< 5 detik**; target RAM minimal operasional: **≤ 128 MB**.
- **Security Hardening**:
  - `seccomp` & Linux capabilities minimal (`CAP_NET_ADMIN`, `CAP_NET_RAW`) untuk tiap worker/daemon.
  - Default perimeter aman: semua listener manajemen hanya di loopback sampai TLS & `OPENROS_LISTEN` dikonfigurasi.
  - Fuzz testing (`cargo-fuzz`) untuk parser `openros-proto-winbox`, `openros-proto-rosapi`, `openros-script`, dan `openros-daemons` (BPDU/EoIP/MNDP).
- **Automated CI & QEMU Integration Suite**:
  - GitHub Actions: `cargo fmt --check`, `cargo clippy -- -D warnings`, `cargo test`, cross-build `x86_64-unknown-linux-musl` + `aarch64-unknown-linux-musl`, dan uji boot ISO QEMU otomatis.

---

## Rekomendasi Urutan Eksekusi Terdekat (Sprint 1–3)

1. **Sprint 1 (Fase 1a)**: Tambahkan dependensi `tokio`, `serde`, `serde_json`, `rtnetlink`, dan `rustyline` ke workspace; bangun `LinuxBackend` dasar (`interface`, `ip address`, `ip route`) + `openros-store` (persistensi JSON).
2. **Sprint 2 (Fase 1b)**: Bangun `openros-firewall` (`nftables` atomic apply + rollback Safe Mode) dan integrasi DHCP client/server (`dnsmasq`).
3. **Sprint 3 (Fase 2a + 3a)**: Implementasi daemon `eoip` & `mndp` + upgrade `openros-proto-rosapi` ke async `tokio` + TLS, lalu uji boot pertama dengan Linux 7.3 LTS di QEMU.


Reference
- Upstream OpenROS legacy reference (`OpenROS`)

