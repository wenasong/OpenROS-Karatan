# OpenROS-Rust Roadmap

This document tracks the high-level milestones and planned changes for **OpenROS-Rust** from the current `v0.9.x` security baseline series toward the **`v1.0.0`** production LTS milestone.

---

## `v0.9.x` — Security Baseline & Stabilization (Current Series)

- [x] **Security Baseline (`v0.9.0`)**: Ed25519 signed `.orospkg` packages (`openros-pkgsig` + `openros-verify`), fail-closed initramfs verification, plaintext LAN provisioning gate, full `Policy::Sensitive` redaction (`GHSA-2v52-v4c2-932j`), fail-closed `nftables` with `nft -c`, non-root user-namespace containers, and 80/80 audit remediation.
- [x] **Post-`v0.9.0` Hardening & Parity (`main` / upcoming `v0.9.1`)**:
  - Linux `7.3.11` LTS kernel with pinned SHA-256 verification and automatic one-time post-upgrade kernel reboot & rollback restore.
  - Multi-arch Docker (`amd64` / `arm64`) & hardened Compose defaults.
  - **Routing & Policy Parity**: ECMP multipath (`gateway=gw1,gw2`), recursive `scope`/`target-scope` lookup, `check-gateway=ping|arp` health probes (`#159`), ASN address-list fetch clients (`RIPEstat`, `ipctl`, `asn.ipinfo.app`, `#162`), modify-only routing filter fallthrough, and distinct VRF routing table ID allocation.
  - **Firewall & DNS Parity**: DNS static multi-record & `86400s` default TTL, IPv6 mangle mark actions/matchers, and firewall mangle `passthrough=no` & `change-ttl`.
  - **Cloud & Hypervisor NIC Drivers**: Built-in **AWS EC2 Nitro ENA** (`CONFIG_ENA_ETHERNET=y`, `#169`) and **VirtualBox PCnet32** (`#167`) kernel driver support.
  - Per-source connection limits, pre-login timeouts, streaming REST file uploads, per-router unique HTTPS keys, and IPv6/VLAN/PPPoE WAN drop hardening.
  - **CGNAT PBA Foundation (P0) & Routed Public-Pool (P1a)**: Honest auto-apply & rollback on profile mutation, typed `/ip pool` boot replay fix, strict validation, router-IP exclusion, explicit overflow drop + `ct state established,related` preservation, DANOS-style `public-pool-mode=routed|on-link` with `proxy-arp` guard, graceful `drain-public-ips` + `POST /rest/ip/cgnat/drain`, live pool utilization/health status, and `/ip firewall cgnat-pba` CLI menu.
- [ ] **Remaining `v0.9.x` Stabilization**: Close out pending community PRs, expand automated QEMU smoke tests, and cut stabilized `v0.9.x` maintenance releases.

---

## `v1.0.0` — Production LTS Milestone (Planned)

### 1. Package Tree & System Identity Rename (`routeros` → `openros`)
- [ ] Rename the root base system bundle in `System → Packages` (WinBox 4, WebFig, CLI `/system package`, REST API) and `manifest.env` (`NAME=openros`) from `routeros` to **`openros`** (`openros` → `dhcp`, `ppp`, `routing`, `security`, `snmp`, `system`) so there is no naming overlap with MikroTik RouterOS.
- [ ] Keep a backward-compatible alias for legacy `NAME=routeros` packages (`<= v0.9.x`) so in-place upgrades and downgrades remain seamless.

### 2. Multi-Architecture, Bare-Metal Hardware & Cloud-Native Images
- [ ] **Armbian Native `.deb` (`arm64`)**: Official universal Debian/Armbian `.deb` package (`openros-rust_arm64.deb` + `systemd` service) so OpenROS-Rust runs natively on any Armbian-supported SBC/STB (Orange Pi, NanoPi R2S/R4S/R5S, Raspberry Pi, Amlogic/Rockchip boards) without per-board U-Boot/DTB fragmentation.
- [ ] Official pre-built `aarch64` UEFI appliance images (ISO, `.qcow2`, signed `.orospkg`) alongside `x86_64`.
- [ ] **Cloud-Native Images**: Official **GPT + UEFI** cloud images (`.raw` / `.qcow2` / `.vhd`), **AWS IMDSv2 / `cloud-init`** first-boot provisioning, and built-in cloud NIC drivers (**AWS ENA**, **GCP gVNIC**, **Azure Hyper-V `hv_netvsc`**).
- [ ] Expanded hardware compatibility testing across 10G/25G SFP+/SFP28 NICs, 4G/5G WWAN modems, and fanless x86/ARM router boards.

### 3. Routing, CGNAT (DANOS-Model), VPN & Data-Plane Maturity
- [ ] **CGNAT Routed Public Pool & Dynamic PBA (P1–P2, DANOS-inspired)**:
  - Formalize routed public-pool topology (public pool defined only in CGNAT config, routed from border router without binding to uplink interfaces) with graceful address draining & live pool status.
  - Add optional **Dynamic Port Block Allocation** mode alongside Deterministic PBA: on-demand block expansion (`max-blocks-per-subscriber`), paired pooling, idle block release, per-subscriber session quotas & counters, `remove subscriber`, and structured alloc/release logging (syslog / rotating file / IPFIX IE 225–228).
  - Separate `address-group` / `public-pool` / `policy` objects with per-policy RFC 6888 session timeouts and full CLI diagnostics.
- [ ] **Carrier CGNAT Extensions (P3)**: PCP, ALGs, NAT64/DS-Lite/MAP-T, HA failover, and published bare-metal benchmarks (Gbps, Mpps, CPS, concurrent sessions).
- [ ] Full BIRD 3 BGP/OSPF/BFD and FRR MPLS/LDP/VRF operational parity with WinBox 4 and WebFig.
- [ ] Hardware-verified eBPF/XDP FastTrack benchmarks and zero-downtime reload improvements.
- [ ] Modern VPN ecosystem connectors (WireGuard, strongSwan IPsec, OpenVPN, and Tailscale integration).

### 4. Router High Availability (HA)
- [ ] **VRRP + Active/Standby Control-Plane Sync**: Automated configuration replication between primary and standby routers across interfaces, firewall rules, routing policies, and PPPoE/DHCP state.
- [ ] **Stateful Failover (`conntrack` Sync)**: Real-time NAT and firewall connection-tracking state synchronization so active TCP/UDP/VPN sessions survive node failover without interruption.

### 5. Observability, Telemetry & Companion Ecosystem
- [ ] **Native Observability & Telemetry**: Built-in **Prometheus / OpenMetrics** exporter (`/metrics`), encrypted remote **Syslog over TLS (RFC 5425)**, and **IPFIX post-NAT** export (IE 225–228) for Grafana, SIEM, and carrier compliance logging.
- [ ] Tighter integration with **[OpenROS-Desk](https://github.com/dionipe/OpenROS-Desk)** (pure-Rust desktop management client with MNDP discovery and TLS fingerprint pinning).
- [ ] Public release & native integration of **OpenROS-NDR** (standalone Rust NetFlow v5/v9/IPFIX threat detection, 1-click Firewall SOAR, and BIRD 3 BGP RTBH `/32`).

### 6. Automation & Infrastructure as Code (IaC)
- [ ] Publish an official **OpenAPI 3.1 / Swagger** specification for the OpenROS REST API (`/rest/...`) with versioned schemas and interactive documentation.
- [ ] Official compatibility testing & reference playbooks for **Ansible** and **Terraform** (`terraform-routeros` provider) for repeatable GitOps network provisioning.

### 7. `v1.0.0 LTS` Exit Criteria & Support Policy
- [ ] **Release Exit Criteria**:
  - Zero open **P0/P1** security or stability issues.
  - **72-hour bare-metal soak test** passing under sustained BGP full-table, PPPoE concentrator, and CGNAT workloads with zero memory leaks or daemon crashes.
  - Verified seamless in-place upgrade & rollback from `v0.9.x` (including `routeros` → `openros` package alias).
  - Published reproducible **bare-metal benchmarks** (throughput Gbps, Mpps, CPS, and concurrent NAT sessions).
- [ ] **Release Channels & LTS Policy**:
  - Formalize `long-term` (LTS), `stable`, `testing`, and `development` release channels and branch separation (`main`, `release/X.Y`, `lts/X.Y`) — see **[RELEASE_POLICY.md](RELEASE_POLICY.md)**.
  - Enforce the `v1.0.x` LTS security backport window (18 months Active + 6 months Security-Only), signed `channels.json` resolution in `/system package update`, automated QEMU & container CI regression suite, and continuous CycloneDX SBOM, CVE, and CISA KEV tracking on every release.

---

## Contributing

Want to help shape `v1.0.0`? Open an issue or pull request at https://github.com/dionipe/OpenROS-Rust.
