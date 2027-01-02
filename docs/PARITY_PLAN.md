# OpenROS-Rust Full Parity Plan (Tier 5 – Tier 10)

Rencana implementasi terstruktur untuk membawa **OpenROS-Rust** dari kondisi pasca **Tier 1–4** (`commit bfaa642`, ISO `45 MiB`, 519 menu schema + 72 core menu) menuju **paritas fungsional penuh** dengan upstream `OpenROS` legacy reference (`164` area fitur aktif di `config/features.conf`), sambil mempertahankan arsitektur **100% safe Rust**, performa tinggi, dan ISO yang ringan/modular.

---

## Ringkasan Fase & Target ISO

| Tier | Fokus Utama | Dampak Utama | Estimasi Ukuran ISO |
|---|---|---|---|
| **Tier 5** | **Kernel Parity, Live VPN (IPsec/PPPoE), Counters & Disk Installer** | Semua fitur Tier 1–4 yang masih parsial menjadi 100% live di kernel & persisten di disk | ~50 MiB |
| **Tier 6** | **IPv6 Penuh & L2 Switching Daemons Live** | Bridge VLAN/STP/MVRP, EoIP/GRE/IPIP/VRRP live, IPv6 RA/DHCPv6/Firewall, Neighbor Receiver | ~52 MiB |
| **Tier 7** | **Operational Tools, Certificates, Logging, Health & SNMP** | Netwatch, Packet Sniffer, Fetch, WoL/IP-Scan, Graphing, X.509 CA/ACME, Watchdog, SNMP | ~58 MiB |
| **Tier 8** | **Full ISP Routing, MPLS/VPLS & Advanced QoS** | Live BGP/OSPF/BFD tables, RIP/IS-IS/RPKI/PIM-SM, FRR `ldpd` MPLS/VPLS, QoS per-IP & IFB | ~65 MiB |
| **Tier 9** | **WinBox 4 Live Push, WebFig Auto-GUI & IP App Services** | Live WinBox subscribe/push, Quick Set, HotSpot, HTTP/SOCKS5/Reverse Proxy, NetFlow, UPnP, TFTP | ~75 MiB |
| **Tier 10** | **Enterprise & Optional Packages (Modular Add-on SquashFS)** | WiFi/CAPsMAN, OpenVPN/L2TP/SSTP, RADIUS/User Manager, Container, Dude, IoT, OpenFlow, Btrfs | Base ~75 MiB + paket opsional |

---

## Tier 5 — Kernel Parity, Live IPsec/PPPoE, Counters & Persistent Installer *(Prioritas #1)*

**Tujuan:** Menutup seluruh gap antara config-rendered dan eksekusi kernel nyata pada fitur Tier 1–4.

1. **Upgrade `image/kernel.config` (Linux 7.3.11)**
   - Aktifkan: `CONFIG_PPP=y`, `CONFIG_PPPOE=y`, `CONFIG_PPP_ASYNC=y`, `CONFIG_PPP_MPPE=y`, `CONFIG_NET_IPGRE=y`, `CONFIG_NET_IPGRE_DEMUX=y`, `CONFIG_NET_IPIP=y`, `CONFIG_INET_ESP=y`, `CONFIG_INET_AH=y`, `CONFIG_INET6_ESP=y`, `CONFIG_XFRM_INTERFACE=y`, `CONFIG_NF_FLOW_TABLE_INET=y`, `CONFIG_NF_CONNTRACK_PROCFS=y`, `CONFIG_IFB=y`, `CONFIG_NET_CLS_U32=y`, `CONFIG_NET_CLS_FW=y`, `CONFIG_NET_ACT_MIRRED=y`.
2. **IPsec Live (`strongSwan charon`) & PPPoE Live (`pppd`)**
   - Bundel `charon` (`strongswan-charon` + plugin minimal AES-GCM/SHA2/Curve25519/vici) dan jalankan di `/sbin/init`.
   - Implementasi `/ip/ipsec/active-peers print` & `/ip/ipsec/installed-sa print` (parse `swanctl --list-sas`).
   - Spawn `pppd call openros-<name>` saat `/interface/pppoe-client` aktif + baca `/ppp/active print`.
3. **Live Counters, Conntrack, Policy Routing & WireGuard Runtime Stats**
   - Firewall: baca live `packets`/`bytes` per rule dari `nft -j list ruleset`; tambah `jump`/`jump-target`, `mangle` (`mark-connection`, `mark-packet`, `mark-routing`, `change-dscp`), `address-list` `timeout` & DNS auto-resolve; implementasi `/ip/firewall/connection print` & `tracking`.
   - FastTrack: aktifkan `nftables` `flowtable f { hook ingress priority 0; devices = { ... }; }` dengan `flow offload @f` untuk `action=fasttrack-connection`.
   - WireGuard: baca `wg show all dump` untuk `latest-handshake`, `rx`, `tx`, `current-endpoint` di CLI & WinBox `[20, 110]`.
   - Routing: wire `/ip/route` custom `routing-table`, `check-gateway=ping|arp` daemon failover, `pref-src`, ECMP nexthop, dan `/routing/rule` (`ip rule`).
   - Interface: live RX/TX stats dari `/sys/class/net/<if>/statistics/*` dan `ethtool` speed/duplex/link-partner di `/interface/ethernet`.
4. **Persistent Storage Auto-Mount & Disk Installer**
   - Auto-detect partisi berlabel `OPENROS_DATA` di `initramfs-init` untuk mount `/rw` persisten + perintah `/system/install` untuk install ISO ke `/dev/sda` atau `/dev/vda`.
5. **Verifikasi Live QEMU**
   - Uji establish IPsec/PPPoE config + `charon` aktif, `nft` flowtable FastTrack + live packet counters, WireGuard runtime stats, custom routing table + `/routing/rule`, dan reboot persisten ke qcow2 disk.

---

## Tier 6 — IPv6 Penuh & L2 Switching / Tunnel Daemons Live

**Tujuan:** Mengaktifkan seluruh daemon L2/tunnel yang crate-nya sudah ada serta menyetarakan dukungan IPv6 dengan IPv4.

1. **Aktifkan Daemon Rust di `openrosd serve`**
   - **RSTP/MSTP** (`openros-daemons::rstpd`) pada bridge dengan `protocol-mode=rstp|mstp` (raw AF_PACKET BPDU TX/RX).
   - **MVRP** (`openros-daemons::mvrpd`) untuk registrasi VLAN dinamis antar bridge.
   - **EoIP & EoIPv6 Live Tunnel** (`openros-daemons::eoip`): buka `/dev/net/tun` (TAP) + raw IP proto `47`/IPv6 `97` dengan keepalive live.
   - **VRRP Protocol Engine**: implementasi RFC 5798 VRRPv2/v3 (IP proto 112 multicast `224.0.0.18` / `ff02::12`) untuk election MASTER/BACKUP, VIP failover otomatis, dan `on-master`/`on-backup` script hook.
2. **Bridge Advanced & L2 Firewall**
   - `/interface/bridge/vlan` (`bridge vlan add/del` Netlink), `/interface/bridge/host` (`bridge fdb show`), `/interface/bridge/mdb` (IGMP/MLD snooping), serta `/interface/bridge/filter` & `nat` (nftables `bridge` family).
   - Tunnel kernel: `/interface/gre`, `gre6`, `ipip`, `ipipv6`, `6to4`, `l2tp-ether` via `ip link/tunnel`.
3. **IPv6 Penuh**
   - `/ipv6/nd` & `/ipv6/nd/prefix` (Router Advertisement daemon native Rust ICMPv6 Type 134 — tanpa butuh `radvd`).
   - `/ipv6/dhcp-client` (IA_NA & IA_PD prefix delegation ke `/ipv6/pool`) & `/ipv6/dhcp-server` (native Rust UDP 546/547).
   - `/ipv6/neighbor print` (NDP Netlink) & `/ipv6/firewall/{filter,nat,mangle,raw,address-list}` (nftables `inet`/`ip6`).
4. **IP Settings & Neighbor Discovery Receiver**
   - `/ip/settings` & `/ipv6/settings` live `sysctl` (`/proc/sys/net/ipv4/*`, `ipv6/*`).
   - MNDP UDP 5678 **receiver** + LLDP receiver untuk mengisi `/ip/neighbor print` & WinBox Neighbors secara real-time.

---

## Tier 7 — Operational Tools, Certificates, Logging, Health & SNMP

**Tujuan:** Menyediakan seluruh perangkat diagnostik harian, PKI/TLS, observability, dan administrasi sistem.

1. **Tools Operasional (`/tool/*`)**
   - `/tool/netwatch`: async ICMP/TCP/HTTP/HTTPS/DNS probe dengan `up-script`/`down-script`.
   - `/tool/sniffer`: capture paket live ke `.pcap` (filter interface/IP/port/protocol) + view packet/host/connection.
   - `/tool/fetch`: HTTP/HTTPS/FTP/TFTP download/upload ke `/rw/files`.
   - `/tool/ip-scan`, `/tool/wol` (Wake-on-LAN magic packet), `/tool/bandwidth-test` (`iperf3` atau native Rust TCP/UDP speed test), `/tool/profile` (CPU usage per proses dari `/proc`), `/tool/graphing` (ring buffer 5m/1h/1d/1y + SVG di WebFig), `/tool/e-mail` (SMTP over TLS).
2. **Certificates & Security (`/certificate/*`, `/user/*`)**
   - Native Rust X.509 PKI (`rcgen`/`x509-parser`): `/certificate add`, `sign` (CA & leaf), `import`/`export` PEM/PKCS12, CRL, dan ACME (Let's Encrypt HTTP-01) untuk HTTPS WebFig & API-SSL.
   - `/user/ssh-keys` (sinkron ke `/root/.ssh/authorized_keys` Dropbear), `/user/active print` (sesi aktif CLI/SSH/WinBox/WebFig), `/ip/service` live reload & ACL `address=`, `telnetd` & `openros-ftp` (opt-in disabled by default).
3. **System Completeness & SNMP**
   - `/system/clock` (timezone IANA + manual time), `/system/ntp/server` (native Rust UDP 123 server), `/system/note` (editable login banner + MOTD), `/system/logging` & `logging/action` (memory, disk file, remote syslog UDP/TCP/TLS, script), `/system/watchdog` (ping-address auto-reboot + `/dev/watchdog`), `/system/health` (`hwmon`/thermal/SMART), `/system/resource/{cpu,pci,usb,irq}`, `/system/sup-output` (JSON support bundle).
   - **SNMP Agent** (`/snmp`, `/snmp/community`): agen SNMPv2c/v3 native Rust (UDP 161) melayani `IF-MIB`, `IP-MIB`, `HOST-RESOURCES-MIB`, `MIKROTIK-MIB`, dan trap.

---

## Tier 8 — Full ISP Routing, MPLS/VPLS & Advanced QoS

**Tujuan:** Paritas penuh fitur ISP & carrier routing dari upstream `OpenROS` legacy reference.

1. **Live FRR Operational Views & Protokol Lengkap**
   - Parse `vtysh -c '... json'` untuk mengisi: `/routing/bgp/session`, `/routing/bgp/advertisements`, `/routing/ospf/neighbor`, `/routing/ospf/lsa`, `/routing/bfd/session`, `/routing/rpki/session`.
   - Tambah protokol FRR: **RIP/RIPng** (`ripd`/`ripngd`), **IS-IS** (`isisd`), **PIM-SM** (`pimd`), **BGP VPNv4 & EVPN**, **RPKI**, serta **IGMP Proxy**.
2. **MPLS & VPLS**
   - Bundel FRR `ldpd` + aktifkan kernel `CONFIG_MPLS_ROUTING=y`, `CONFIG_MPLS_IPTUNNEL=y`.
   - Wire `/mpls/interface`, `/mpls/ldp/*`, `/mpls/forwarding-table` (`ip -f mpls route`), `/interface/vpls`, dan `/mpls/traffic-eng`.
3. **QoS Lengkap (`openros-qos` -> `tc`)**
   - Per-IP/subnet `queue/simple` dengan `tc filter` (`flower`/`u32`) + ingress `ifb0` redirect untuk upload & download shaping akurat.
   - `queue/tree` dengan `parent` & `packet-mark` (terhubung ke firewall `mangle` `mark-packet` -> `tc filter protocol ip fw`).
   - Burst limit/threshold/time, priority 1–8, time-of-day schedule, dan live rate/bytes/drops (`tc -s -j`).

---

## Tier 9 — WinBox 4 Full Push, WebFig Auto-GUI & IP Application Services

**Tujuan:** Pengalaman GUI WinBox 4 dan WebFig setara penuh dengan RouterOS / OpenROS + layanan aplikasi IP.

1. **WinBox 4 Live Push & 150+ Windows**
   - Implementasi subscription engine (`STD_SUBSCRIBE` / `STD_UNSUBSCRIBE`) yang mengirim event `ADD`/`CHANGE`/`DELETE` secara real-time ke semua sesi WinBox saat ada perubahan state atau counter (termasuk grafik TX/RX 1-detik di window Interface & Resources).
   - Lengkapi handler WinBox 4 untuk: Bridge VLAN/Host/Filter, Firewall Connections/Mangle/Raw, IPv6 semua tab, Routing BGP Sessions/OSPF Neighbors/RIP/IS-IS/MPLS, Certificates, Netwatch, Sniffer, IP-Scan, System Health/PCI/USB/Clock/Note/Logging, dan **Quick Set** (`[120, 1]`).
2. **WebFig Auto-GUI & File Manager**
   - Port/adaptasi arsitektur WebFig berbasis `.jg` agar seluruh window WinBox otomatis tampil di browser + live SVG traffic graph + upload/download file langsung di browser + Quick Set wizard.
3. **IP Application Services (Native Rust / Ringan)**
   - `/ip/hotspot`: Captive portal HTTPS login, walled-garden, ip-binding, user/profile/active + nftables redirect.
   - `/ip/dns`: cache print/flush, `adlist` auto-updater, `forwarders`, dan DoH client.
   - `/ip/dhcp-server`: `option`, `matcher`, `alert`, plus `/ip/dhcp-relay`.
   - `/ip/socks` (SOCKS5 native Rust), `/ip/proxy` (HTTP proxy + access rules), `/ip/tftp` (TFTP server native Rust), `/ip/upnp` (UPnP/NAT-PMP), `/ip/traffic-flow` (NetFlow v9/IPFIX exporter), `/ip/kid-control`.

---

## Tier 10 — Enterprise VPN, Wireless, Storage & Optional Modular Packages

**Tujuan:** Paritas 100% fitur opsional upstream `OpenROS` legacy reference tanpa membengkakkan ISO dasar (menggunakan modul `.sqfs` opsional atau build profile `--full`).

1. **Additional VPN Servers & Clients**
   - OpenVPN (`ovpn-client`/`ovpn-server`), L2TP/IPsec (`xl2tpd`), SSTP, PPPoE Server (`accel-ppp`/native), dan RADIUS client (`/radius`, `/ppp/aaa`).
2. **Wireless & Cellular**
   - `/interface/wifi/*` & `/interface/wireless/*` (`hostapd` + `wpa_supplicant` WPA2/WPA3/OWE/Enterprise), CAPsMAN over mTLS, dan `/interface/lte` (MBIM modem + SMS).
3. **Storage & Btrfs**
   - `/disk`, `/disk/raid` (`mdadm`), `/disk/btrfs` (subvolume/snapshot/scrub), `/ip/smb` (Samba/SMB).
4. **Optional Enterprise Packages** (aktif via `/system/package` atau add-on `.sqfs`)
   - **User Manager** (RADIUS subscriber profiles, vouchers, accounting), **Container / App** (OCI/Podman), **The Dude** (local network monitor/probes/maps), **OpenFlow** (OVS), **IoT** (MQTT broker/client, Modbus TCP-serial, Bluetooth scanner), **TR-069 CWMP**, **GPS**, **UPS**.

---

## Urutan Eksekusi yang Disarankan

1. Mulai dari **Tier 5** terlebih dahulu karena dampaknya langsung terasa pada router produksi: kernel PPP/GRE/ESP/Flowtable aktif, IPsec & PPPoE hidup nyata, live counters & conntrack tampil di CLI/WinBox, dan disk installer membuat konfigurasi permanen setelah reboot.
2. Dilanjutkan **Tier 6** (IPv6 penuh + RSTP/EoIP/VRRP live) dan **Tier 7** (Tools, Certificates, Syslog, SNMP) untuk melengkapi kebutuhan router enterprise harian.
3. Kemudian **Tier 8–9** untuk ISP routing/MPLS, QoS presisi, dan WinBox/WebFig real-time push.
4. Terakhir **Tier 10** sebagai paket opsional modular agar ISO inti tetap sangat ringan (~50–75 MiB vs >500 MiB di referensi).
