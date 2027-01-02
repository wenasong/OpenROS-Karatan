# Dokumentasi OpenROS-Rust

Panduan instalasi, konfigurasi, upgrade, dan paket ekstra untuk **OpenROS-Rust** (versi online interaktif tersedia di https://dionipe.github.io/OpenROS-Rust/docs.html).

---

## 1. Pengenalan & Port Default

**OpenROS-Rust** adalah sistem operasi router open-source yang ditulis dengan Rust di atas kernel **Linux `next-20261229`** (`linux-next`). Seluruh layanan manajemen dikemas dalam biner statis multi-call `openrosd` dengan konfigurasi persisten pada partisi `/rw`.

| Layanan | Port | Keterangan |
|---|---|---|
| **SSH & SFTP/SCP** | `22/tcp` | Console CLI interaktif + transfer file via SCP/SFTP (host keys Dropbear persisten di `/rw/etc/dropbear`) |
| **WebFig & REST API (HTTP)** | `80/tcp` | Antarmuka web (`/webfig/`) dan endpoint `/rest/*` |
| **WebFig & REST API (HTTPS)** | `443/tcp` | TLS self-signed otomatis + SSTP duplex tunnel |
| **WinBox 4** | `8291/tcp` | Protokol EC-SRP5 + M2 TLV kompatibel WinBox 4 |
| **RouterOS Binary API** | `8728/tcp`, `8729/tcp` | Sentence API plaintext & TLS |
| **SNMP Agent** | `161/udp` | SNMPv1/v2c (`IF-MIB`, `ifXTable`, `HOST-RESOURCES-MIB`, `MIKROTIK-MIB`) |
| **CAPsMAN (CAPWAP)** | `5246/udp`, `5247/udp` | Control & Data listener saat `CAPsMAN → Manager` aktif |
| **Accel-PPP CoA/DM** | `3799/udp` | RADIUS Disconnect-Message / Change-of-Authorization untuk BRAS PPPoE |

- **Login default & Console Auth**: username `admin`, password kosong. Mulai `v0.8.5`, konsol fisik (`/dev/tty1`) maupun serial (`/dev/ttyS0`) mewajibkan login lewat `openrosd cli --login` (dengan proteksi lockout brute-force lokal). Ubah password segera dengan:
  ```text
  /user set admin password="password-baru"
  ```

---

## 2. Instalasi ke Disk (BIOS & UEFI)

1. Unduh ISO terbaru dari https://github.com/wenasong/OpenROS-Karatan/releases/latest (atau upstream https://github.com/dionipe/OpenROS-Rust/releases/latest) dan boot VM/mesin fisik (mendukung Legacy BIOS & UEFI).
2. Cek perangkat disk dan jalankan installer:
   ```text
   /disk print
   /system install disk=/dev/vda
   ```
   *(Gunakan `/dev/sda` untuk SATA/SCSI atau `/dev/nvme0n1` untuk NVMe).*
3. Installer membuat partisi boot FAT32 (`OPENROSBOOT`) dan partisi data persisten ext4 (`OPENROSRW` → `/rw`).
4. Jalankan `/system shutdown`, lepas CD-ROM ISO, lalu boot ulang dari disk.

### Instalasi Cloud Image (`.qcow2` + Cloud-Init — Proxmox VE / IDVE / KVM)

OpenROS-Rust menyediakan image cloud siap pakai (`openros-rust-0.8.11-x86_64.qcow2` atau build fork `0.8.11-WO-next-20261229`, Hybrid BIOS + UEFI, dilengkapi **QEMU Guest Agent** dan auto-resize partisi `/rw`):

1. Unduh `openros-rust-0.8.11-x86_64.qcow2` dari halaman [GitHub Releases](https://github.com/dionipe/OpenROS-Rust/releases/latest) dan impor sebagai disk VM di **Proxmox VE**, **IDVE**, **KVM/QEMU**, atau **OpenStack**.
2. Pasang drive **Cloud-Init (`cidata` / `config-2`)** dan atur hostname, user, password, SSH public key, serta konfigurasi IP statis / DHCP (mendukung Cloud-Init v1 maupun Netplan v2). Jika tidak ada konfigurasi IP, DHCP Client otomatis aktif di `ether1`.
3. Boot VM — akses SSH (menggunakan password maupun SSH key) dan WebFig langsung aktif sesuai parameter Cloud-Init.
4. **Catatan Login WinBox 4 pada Cloud-Init (`$6$` hash)**:
   Hypervisor seperti Proxmox VE dan IDVE secara default mengirim password Cloud-Init dalam bentuk hash satu arah SHA-512 (`$6$...`). Karena protokol **WinBox 4 (EC-SRP5)** tidak dapat memverifikasi password dari hash satu arah, lakukan salah satu langkah berikut sekali saja setelah boot pertama untuk membuka WinBox 4 secara permanen:
   - Jalankan di CLI/SSH:
     ```text
     /user set <username> password=<password-anda>
     ```
     *(mendukung baik `/user set dionipe password=...` maupun `/user set name=dionipe password=...`)*, **atau**
   - Login 1× lewat **WebFig** (`http://<IP-Router>`) menggunakan username & password Cloud-Init Anda.
   - *(Opsional untuk template Cloud-Init kustom)*: jika template mengirimkan `plain_text_passwd`, WinBox 4 langsung dapat digunakan sejak boot pertama tanpa langkah tambahan.

---

## 3. Konfigurasi Jaringan Dasar

```text
# Identitas, IP, dan default gateway
/system identity set name="Router-Core"
/ip address add address=192.168.200.5/24 interface=ether1 comment="WAN"
/ip address add address=192.168.88.1/24 interface=ether2 comment="LAN"
/ip route add dst-address=0.0.0.0/0 gateway=192.168.200.254

# Bridge & VLAN
/interface bridge add name=bridge-lan vlan-filtering=yes
/interface bridge port add bridge=bridge-lan interface=ether2 pvid=10
/interface vlan add name=vlan10 vlan-id=10 interface=bridge-lan
/ip address add address=10.10.10.1/24 interface=vlan10
```

### Dukungan Hardware NIC SFP / 10G–100G & Anti-Stuck Boot (v0.4.10)
Mulai **v0.4.10**, kernel Linux 7.3 LTS mengaktifkan `CONFIG_MODULES=y`: driver inti (`virtio_net`, `vmxnet3`, `e1000`, `e1000e`, `igb`, `igc`, `ixgbe`, `r8169`, `tg3`, `sky2`, USB Ethernet) tetap **built-in**, sedangkan driver Enterprise SFP/QSFP dikompilasi sebagai **modul `.ko`** yang dimuat secara asinkron dengan batas waktu (`timeout 12s`) sehingga perangkat PCI bermasalah tidak pernah membuat boot macet:
- **Chelsio (`0x1425`)**: modul `cxgb`, `cxgb3`, `cxgb4`, `cxgb4vf` + firmware `t3fw`/`t4fw`/`t5fw`/`t6fw`
- **Intel**: built-in `e1000`, `e1000e`, `igb`, `igc` (2.5G), `ixgbe` (10G SFP+); modul `i40e` (X710/XL710), `iavf`, `ice` (E810 25G/100G)
- **Mellanox / NVIDIA**: modul ConnectX-3/4/5/6/7 (`mlx4_core`, `mlx4_en`, `mlx5_core`)
- **Broadcom, Solarflare, QLogic, Emulex, Aquantia, Myricom**: modul `bnx2`, `bnx2x`, `bnxt_en`, `sfc`, `sfc-falcon`, `qede`, `qlcnic`, `be2net`, `atlantic`, `myri10ge`, plus `CONFIG_SFP` & `CONFIG_PHYLINK`.
- **Blacklist & Safe Mode**: Tambahkan `blacklist <nama_modul>` di `/rw/etc/openros/modprobe-blacklist.conf`, periksa log probe di `/run/openros-pci-probe.log`, atau pilih **Safe Mode (`nomodprobe=1`)** pada menu boot GRUB/ISOLINUX.

### Tunnel, MACVLAN & MACsec (WinBox 4 & CLI)
Mendukung penuh pembuatan & pengelolaan **GRE Tunnel**, **IP Tunnel (IPIP)**, **EoIP**, **VXLAN**, **MACVLAN**, serta **MACsec** (+ **MKA Profiles**) langsung dari WinBox 4, WebFig, maupun CLI.

### Neighbor Discovery Settings (CDP / LLDP / MNDP)
Kelola protokol penemuan perangkat tetangga lewat **WinBox 4 → IP → Neighbors → Discovery Settings** atau CLI, lengkap dengan built-in interface list `all` dan `none`:
```text
/ip neighbor discovery-settings set discover-interface-list=all discover-interval=1m protocol=cdp,lldp,mndp mode=tx-and-rx
/ip neighbor print
```

---

## 4. DHCP Server, DHCP Relay, Hotspot & DNS

```text
# DHCP Client (WAN — otomatis mempertahankan IP statis pada interface yang sama)
/ip dhcp-client add interface=ether1 add-default-route=yes use-peer-dns=yes

# DHCP Server (LAN) — atau gunakan WinBox: IP -> DHCP Server -> DHCP Setup
/ip pool add name=lan-pool ranges=192.168.88.10-192.168.88.250
/ip dhcp-server network add address=192.168.88.0/24 gateway=192.168.88.1 dns-server=192.168.88.1,1.1.1.1
/ip dhcp-server add name=dhcp-lan interface=ether2 address-pool=lan-pool lease-time=10m

# DHCP Relay (RFC 2131 / RFC 3046 Option 82)
/ip dhcp-relay add name=relay1 interface=ether2 dhcp-server=10.10.0.2 local-address=192.168.50.1 add-relay-info=yes relay-info-remote-id=router-core-1

# DNS Resolver, Static Entry & Live Cache
# /etc/resolv.conf otomatis mengarah ke resolver lokal (127.0.0.1) terlebih dahulu dengan fallback upstream,
# sehingga setiap lookup router langsung tercatat live di IP -> DNS -> Cache (WinBox 4 & WebFig)
/ip dns set servers=1.1.1.1,8.8.8.8 allow-remote-requests=yes
/ip dns static add name=router.lan address=192.168.88.1
/ip dns cache print
/ip dns cache flush
```

### Hotspot (Captive Portal)
- **WinBox 4**: Gunakan **IP → Hotspot → Hotspot Setup** (wizard 9 langkah) serta seluruh 11 tab (`Servers`, `Server Profiles`, `Users`, `User Profiles`, `Active`, `Hosts`, `IP Bindings`, `Service Ports`, `Walled Garden`, `Walled Garden IP List`, `Cookies`).
- **WebFig**: Buka **IP → Hotspot → Hotspot Setup** untuk setup 1-klik. Halaman login tersedia di `/hotspot/login` dengan auto-redirect OS CNA (`/generate_204`, `/hotspot-detect.html`, `/connecttest.txt`, `/ncsi.txt`), enforcing `nftables` (`table inet openros_hotspot`), dan integrasi opsional ke **RADIUS User Manager**.

---

## 5. Firewall (nftables), Conntrack/CGNAT & Queues (QoS)

```text
# NAT Masquerade, CGNAT (netmap / same / masquerade to-ports) & Filter dasar
/ip firewall nat add chain=srcnat out-interface=ether1 action=masquerade
/ip firewall nat add chain=srcnat src-address=100.64.0.0/24 action=netmap to-addresses=203.0.113.0/24
/ip firewall filter add chain=input connection-state=established,related action=accept
/ip firewall filter add chain=forward action=fasttrack-connection connection-state=established,related

# Simple Queue & Queue Tree (Linux tc HTB)
/queue simple add name=client-10 target=192.168.88.10/32 max-limit=10M/20M
/queue type add name=cake-wan kind=cake
/queue tree add name=wan-down parent=global packet-mark=down-pkt queue=default-small max-limit=100M
```
- **RAM-aware Conntrack**: OpenROS-Rust otomatis menyetel `nf_conntrack_max` sesuai kapasitas RAM router dan dapat disesuaikan secara live lewat **IP → Firewall → Connections → Tracking** (WinBox 4 & WebFig).
- **Layer7 Protocols**: Mendukung CRUD penuh `/ip firewall layer7-protocol` di **WinBox 4** (`IP → Firewall → Layer7 Protocols`), **WebFig**, REST API, dan CLI:
  ```text
  /ip firewall layer7-protocol add name=youtube regexp="^.+(youtube.com|googlevideo.com).*$"
  /ip firewall layer7-protocol print
  ```

---

## 6. Routing Hybrid (BIRD 3 untuk BGP & FRR untuk MPLS/OSPF)

Mulai **v0.4.1**, OpenROS-Rust menjalankan arsitektur **Hybrid Routing**:
- **BIRD 3.1.8 (multithreaded)**: menangani **BGP** (IPv4/IPv6, Route Reflector, Multihop, Passive, TCP MD5, BFD), **Routing Filters**, dan **RPKI ROA** (`/etc/bird/bird.conf` + `/rw/etc/bird-custom.conf`, divalidasi dengan `bird -p` sebelum `birdc configure`).
- **FRR (`mgmtd`, `zebra`, `ospfd`, `bfdd`, `ldpd`)**: menangani **MPLS LDP**, **OSPF**, dan **BFD** + sysctl kernel MPLS (`net.mpls.platform_labels`).

```text
# BGP (otomatis dirender ke BIRD 3)
/routing bgp instance add name=core-bgp as=65001 router-id=10.255.0.1
/routing filter rule add chain=isp-in prefix=0.0.0.0/0 action=accept local-pref=200
/routing bgp connection add name=peer-isp instance=core-bgp remote.address=192.168.200.254 remote.as=65000 input-filter=isp-in

# MPLS LDP (FRR ldpd + kernel MPLS)
/mpls ldp add lsr-id=10.255.0.1 transport-addresses=10.255.0.1
/mpls ldp interface add interface=ether1
/mpls interface add interface=ether1 mpls-mtu=1508 input=yes

# OSPF v2 (FRR ospfd)
/routing ospf instance add name=default-v2 version=2 router-id=10.255.0.1
/routing ospf area add name=backbone area-id=0.0.0.0 instance=default-v2
/routing ospf interface-template add area=backbone interfaces=ether2 networks=192.168.88.0/24
```

Seluruh menu ini juga dapat dikelola dari **WinBox 4** (`Routing → BGP`, `Routing → Filters`, `MPLS`) maupun **WebFig** (`Routing → Overview (BIRD 3 + FRR)`, `Routing → BGP (BIRD 3)`, `Routing → MPLS / LDP (FRR)`, `Routing → OSPF (FRR)`, `Routing → Filters (BIRD 3)`, `Routing → BFD & RPKI`).

---

## 7. VPN, PPPoE & Certificates

```text
# WireGuard
/interface wireguard add name=wg0 listen-port=13231
/ip address add address=10.200.0.1/24 interface=wg0
/interface wireguard peers add interface=wg0 public-key="<CLIENT_PUBKEY>" allowed-address=10.200.0.2/32

# Certificates & OpenVPN Server (sertifikat bawaan 'openros-tls' juga langsung tersedia)
/certificate add name=vpn-cert common-name=vpn.domain.tld key-size=2048 days-valid=3650
/certificate sign vpn-cert
/interface ovpn-server server add name=ovpn1 port=1194 mode=ip protocol=tcp default-profile=default certificate=vpn-cert

# PPP & Accel-PPP BRAS PPPoE Server (accel-pppd + shaper HTB/Police/FQ-CoDel + RADIUS CoA/DM)
/ip pool add name=ppp-pool ranges=100.64.0.10-100.64.0.250
/ppp profile add name=paket-50m local-address=100.64.0.1 remote-address=ppp-pool dns-server=1.1.1.1,8.8.8.8 rate-limit=20M/50M
/ppp secret add name=cust01 password=rahasia service=pppoe profile=paket-50m
/interface pppoe-server server add service-name=isp-fiber interface=ether2 default-profile=paket-50m one-session-per-host=yes
```
Pantau sesi live, statistik `accel-cmd show stat`, preview `/etc/accel-ppp.conf`, serta tombol **Kick** melalui **WebFig → PPP → Accel-PPP (BRAS)** atau **WinBox 4 → PPP → Active**.

### IPsec (strongSwan IKEv2 — WinBox 4 & WebFig)
OpenROS-Rust mengintegrasikan **strongSwan (`swanctl`)** secara penuh di seluruh **12 tab WinBox 4** (`IP → IPsec`: *Policies, Peers, Identities, Profiles, Proposals, Groups, Mode Configs, Active Peers, Installed SAs, Keys, Settings, Statistics*) dan **10 tab WebFig** (*Settings* singleton tersinkronisasi), lengkap dengan preset bawaan `default` yang konsisten di WinBox, WebFig, REST, dan CLI:
```text
/ip ipsec profile add name=ike2-prof hash-algorithm=sha256 enc-algorithm=aes-256 dh-group=modp2048
/ip ipsec proposal add name=ike2-prop auth-algorithms=sha256 enc-algorithms=aes-256-cbc pfs-group=modp2048
/ip ipsec peer add name=site-b address=203.0.113.10/32 profile=ike2-prof exchange-mode=ike2
/ip ipsec identity add peer=site-b auth-method=pre-shared-key secret="rahasia-ipsec"
/ip ipsec policy add peer=site-b tunnel=yes src-address=192.168.88.0/24 dst-address=192.168.99.0/24 proposal=ike2-prop
```

### CAPsMAN Wireless Controller (UDP 5246/5247)
Aktifkan **CAPsMAN → Manager → Enabled = yes** di WinBox 4 atau WebFig untuk menjalankan listener CAPWAP UDP `5246`/`5247` serta mengelola seluruh profil **CAP Interface**, **Provisioning**, **Configurations**, **Channels**, **Datapaths**, **Security Cfg.**, **Access List**, **Rates**, **Remote CAP**, **Radio**, dan **Registration Table**.

---

## 8. Monitoring (SNMP & Traffic Flow)

```text
# SNMPv1/v2c
/snmp set enabled=yes contact="noc@domain.tld" location="DC-Jakarta"
/snmp community set public addresses=0.0.0.0/0 read-access=yes
```

- **Traffic Flow (NetFlow v5 / v9 / IPFIX)**: atur melalui WinBox **IP → Traffic Flow** atau WebFig **IP → Traffic Flow**.
- **Log Cepat O(1), Sinkronisasi Timezone & NTP**: pembacaan log di WinBox 4, WebFig, dan `/log print` menggunakan tailing cepat O(1) dengan deduplikasi serta timestamp yang otomatis mengikuti timezone router (`/system clock set time-zone-name=Asia/Jakarta`). Aturan filter log dikelola via **System → Logging → Rules** (`all`, `info`, `warning`, `error`, `critical`, dll.), sementara klien NTP menyinkronkan waktu secara halus (threshold step `150ms`).
- **Diagnostik**: `/ping`, `/tool traceroute`, `/tool torch`, Speed Test, Netwatch, Traffic Monitor, Packet Sniffer, Email SMTP, dan PPPoE AC Scan.

### I2C / SMBus & Sensor Kesehatan (`/system i2c` & `/system health`)

OpenROS-Rust menyediakan utilitas **I2C / SMBus murni Rust (`i2cdev`)** tanpa `unsafe` (`#![forbid(unsafe_code)]`) sebagai pengganti `i2cdetect`/`i2cget`/`i2cset`/`i2cdump`:

```text
# Daftar bus I2C/SMBus beserta perangkat yang terikat driver kernel
/system i2c print

# Pindai alamat 7-bit pada bus tertentu (otomatis melewati alamat UU/driver)
/system i2c scan bus=0 first=0x03 last=0x77

# Baca register SMBus (mode: b=byte [default], w=word 16-bit, c=byte tanpa register)
/system i2c get bus=0 address=0x48 register=0x00 mode=b

# Tulis register SMBus (dilindungi RBAC Policy::Write; ditolak untuk user read-only)
/system i2c set bus=0 address=0x48 register=0x01 value=0x00 mode=b

# Dump tabel heksadesimal + ASCII untuk rentang register
/system i2c dump bus=0 address=0x48 start=0x00 end=0xff

# Tampilkan sensor suhu/tegangan/kipas (thermal, hwmon, serta sensor SMBus tanpa duplikasi)
/system health print
```

- **Integrasi `/system health`**: membaca sensor `hwmon` yang terpasang di bus SMBus (tanpa duplikasi terhadap `/sys/class/hwmon`) serta memindai secara aman (*read-only*) sensor suhu **JEDEC JC42.4** (`0x18..=0x1F`), dengan kolom metadata `source` berformat `i2c-<bus>@0x<addr>`.
- **Prasyarat Kernel Linux**: membutuhkan `CONFIG_I2C_CHARDEV=y` (node `/dev/i2c-*` / modul `i2c-dev`) dan `CONFIG_I2C_SMBUS=y` (sudah aktif secara bawaan di `image/kernel.config` dan `image/m90n-iot/kernel.config`), beserta driver adapter SMBus perangkat keras (misalnya `i2c_i801` atau `i2c_piix4`).

### Modem 4G/5G WWAN (`/interface lte`) & Power-On Slot M.2 via I2C

Kernel **`linux-next` (`next-20261229`)** menyertakan driver 4G/5G bawaan (`=y`) untuk **Sierra Wireless EM7430** (Cat-6), **Dell Wireless DW5821e / Foxconn T77W968** (Cat-16), **Fibocom L850-GL / L860-GL / FM350-GL**, **Quectel RM520N / EM160R**, **Sierra EM7455 / EM7565 / EM9190 / EM9291**, dan **Dell DW5930e** (`qmi_wwan`, `cdc_mbim`, `cdc_ncm`, `sierra_net`, `qcserial`, `option`, `mhi_pci_generic`, `mhi_net`, `mhi_wwan_*`, `iosm`, `mtk_t7xx`, `rmnet`, `wwan`).

Untuk perangkat dengan slot M.2 WWAN yang dikontrol melalui GPIO expander I2C (PCA9534/TCA9534, PCA9535/TCA9535, PCF8574, atau register kustom — pada Lenovo M90n-1 IoT pastikan juga BIOS mengatur `Windows Modern Standby = Disabled` dan `LTE Support = For Linux`):

```text
# 1. Cari GPIO expander I2C secara non-destruktif (0x20..=0x27, 0x38..=0x3f)
/system i2c m2-power action=discover

# 2. Nyalakan slot M.2, rescan PCIe, dan simpan agar otomatis menyala saat boot-init
/system i2c m2-power action=on profile=pca9534 bus=0 address=0x20 mask=0x01 reset-pulse-ms=100 settle-ms=1500 pci-rescan=yes persist=yes

# 3. Cek modem terdeteksi (mis. Sierra Wireless EM7430 atau Dell DW5821e) & FCC unlock
/interface lte print
/interface lte fcc-unlock lte1

# 4. Atur profil APN, aktifkan koneksi LTE/5G, dan pantau status sinyal
/interface lte apn add name=isp-lte apn=internet ip-type=ipv4v6 use-peer-dns=yes add-default-route=yes
/interface lte set lte1 apn-profile=isp-lte auto-fcc-unlock=yes
/interface lte enable lte1
/interface lte monitor lte1
```

Profil M.2 yang disimpan (`persist=yes` atau `action=save`) otomatis dijalankan ulang oleh `openrosd boot-init` sebelum penamaan antarmuka sehingga modem 4G/5G langsung aktif saat router menyala.

**Hardening I2C/SMBus & WWAN**: `reset-pulse-ms` dibatasi ketat `<= 5000 ms` dan `settle-ms <= 15000 ms` (serta di-clamp defensif saat `boot-init`), `smbus_set` menolak alamat sensitif seperti DIMM SPD EEPROM (`0x50..=0x57`), discovery M.2 (`action=discover`) bersifat read-only murni (`smbus_read_byte` tanpa write-quick), dan seluruh pemanggilan `qmicli`/`mbimcli`/`ip` dibatasi timeout **15 detik** dengan validasi parameter ketat serta redaksi password dari pesan error.

---

## 9. Upgrade Sistem & Paket Ekstra Modular (`.orospkg`)

### Upgrade Online (Live Progress & Cancel `v0.8.10`), Offline (SCP/SFTP) & Rollback
Mulai **`v0.8.10`**, perintah `/system package update` menampilkan progres unduhan real-time (`Content-Length`, persentase, kecepatan `MiB/s`, status verifikasi SHA-256) di CLI/SSH/PTY, WinBox 4 (`[24, 24]`), dan WebFig (**System → Packages → Check For Updates**), serta mendukung pembatalan langsung (**Cancel** / `Ctrl+C` / `/system package update cancel`).

```text
# Upgrade online via GitHub Releases (dengan live progress & dukungan Cancel)
/system package update check-for-updates
/system package update install
/system package update cancel

# Upgrade offline: upload .orospkg via SCP/SFTP ke /files/ (atau WinBox/WebFig Files)
# scp openros-rust-0.8.11-WO-next-20261229-x86_64.orospkg admin@<IP-ROUTER>:/files/
/system package upgrade
/system reboot

# Rollback ke versi sebelumnya
/system package downgrade
```

### 8 Paket Ekstra Modular (OverlayFS)
Pasang online dengan `/system package update download package=<nama>` lalu `/system reboot`, atau upload file `.orospkg` ke **Files**:

| Paket | Deskripsi | Manajemen |
|---|---|---|
| `container` | OCI runtime `crun` + native pull Docker Hub/GHCR | WinBox & WebFig **Container** |
| `proxy-lb` | HAProxy 3.x L4/L7 reverse proxy & load balancer | CLI `/tool proxy-lb`, WebFig **Proxy-LB** |
| `user-manager` | FreeRADIUS 3.x AAA (UDP 1812/1813) | WinBox & WebFig **User Manager** |
| `iot` | Mosquitto MQTT broker (TCP 1883) | WinBox & WebFig **IoT (MQTT)** |
| `ups` | NUT UPS daemon (`upsd`, `upsc`) | WinBox & WebFig **System → UPS** |
| `gps` | `gpsd`, `gpspipe`, `gpsctl` | WinBox & WebFig **System → GPS** |
| `ipv6-ra` | `radvd` IPv6 Router Advertisement (SLAAC) | WinBox & WebFig **IPv6 → ND** |
| `extra-tools` | `iperf3`, `mtr`, `ethtool`, `socat`, `conntrack`, `lsof`, `dig` | SSH / Web Terminal |

### User Manager (FreeRADIUS 3.x) di WebFig & WinBox 4
1. Pasang paket ekstra `user-manager` lalu reboot:
   ```text
   /system package update download package=user-manager
   /system reboot
   ```
2. Buka menu **User Manager** di WebFig (`#user-manager`) atau WinBox 4:
   - **Limitations**: buat batas kecepatan & sesi (`rate-limit-rx`/`tx` → `Mikrotik-Rate-Limit`, `session-limit` → `Session-Timeout`, `ip-pool` → `Framed-Pool`).
   - **Profiles** & **Profile Limitations**: buat profil paket lalu hubungkan profil ke limitation.
   - **Routers (NAS)**: daftarkan IP router klien PPPoE/HotSpot beserta `shared-secret` (`127.0.0.1` otomatis tersedia).
   - **Users**: buat akun pelanggan dan pilih **Profile** (atau hubungkan lewat **User Profiles**).
3. Setiap perubahan otomatis menyinkronkan `/rw/etc/freeradius/{clients.conf,users}` dan me-reload FreeRADIUS. Uji login langsung lewat tab **Overview & Test (`radtest`)** atau pantau sesi aktif di **Sessions (Live)** dan log di **Config & Logs**.

Contoh **Proxy-LB (HAProxy)** via CLI:
```text
/tool proxy-lb backend add name=app_pool balance=roundrobin servers="s1=192.168.88.10:80,s2=192.168.88.11:80"
/tool proxy-lb frontend add name=http_in bind-address=* bind-port=8080 mode=http default-backend=app_pool
/tool proxy-lb set enabled=yes maxconn=4096
/tool proxy-lb apply
```

---

## 10. REST API

- **HTTP `GET` Read-Only Enforcement (`v0.8.8`)**: Segala permintaan `GET` pada `/rest/*` yang mengandung `=` atau segmen mutasi/aksi (`add`, `set`, `remove`, `enable`, `disable`, `reboot`, `fcc-unlock`, `m2-power-on`, dll.) otomatis ditolak dengan **`405 Method Not Allowed`**. Gunakan `PUT`/`POST`/`PATCH`/`DELETE` beserta header `X-OpenROS-Request: 1`.
- **Redaksi Field Rahasia (`v0.8.4+`)**: Field sensitif (`password`, `private-key`, `shared-secret`, `winbox-verifier`, `ssh-hash`, termasuk `password` pada `/interface lte apn`) tidak pernah dikembalikan pada respons baca REST `GET`, `/print`, `/export`, maupun ROSAPI.

```bash
# GET IP Addresses
curl -u admin: http://192.168.88.1/rest/ip/address

# PUT (add)
curl -X PUT -u admin: -H "X-OpenROS-Request: 1" -H "Content-Type: application/json" \
  -d '{"address":"10.0.0.1/24","interface":"ether2"}' \
  http://192.168.88.1/rest/ip/address

# PATCH (set)
curl -X PATCH -u admin: -H "X-OpenROS-Request: 1" -H "Content-Type: application/json" \
  -d '{"comment":"DMZ"}' \
  http://192.168.88.1/rest/ip/address/*1

# POST /rest/exec (CLI command)
curl -X POST -u admin: -H "X-OpenROS-Request: 1" -H "Content-Type: application/json" \
  -d '{"command":"/system resource print"}' \
  http://192.168.88.1/rest/exec

# Hybrid Routing, Accel-PPP BRAS, CAPsMAN, User Manager, Live Update & Security SBOM/CVE/KEV
curl -u admin: http://192.168.88.1/rest/routing/bird/status
curl -u admin: http://192.168.88.1/rest/routing/frr/status
curl -u admin: http://192.168.88.1/rest/ppp/accel/status
curl -u admin: http://192.168.88.1/rest/caps-man/status
curl -u admin: http://192.168.88.1/rest/user-manager/status
curl -u admin: http://192.168.88.1/rest/system/package/update/status
curl -u admin: http://192.168.88.1/rest/system/security/sbom
curl -u admin: http://192.168.88.1/rest/system/security/cve-kev
curl -X POST -u admin: -H "X-OpenROS-Request: 1" http://192.168.88.1/rest/system/security/cve-kev/scan

# I2C / SMBus, 4G/5G LTE & System Health (pure-Rust i2cdev & wwan)
curl -u admin: http://192.168.88.1/rest/system/i2c
curl -u admin: http://192.168.88.1/rest/system/health
curl -u admin: http://192.168.88.1/rest/interface/lte
curl -u admin: http://192.168.88.1/rest/interface/lte/apn
curl -X POST -u admin: -H "X-OpenROS-Request: 1" -H "Content-Type: application/json" \
  -d '{"bus":0,"address":"0x48","register":"0x01","value":"0x00","mode":"b"}' \
  http://192.168.88.1/rest/system/i2c/set
curl -X POST -u admin: -H "X-OpenROS-Request: 1" -H "Content-Type: application/json" \
  -d '{"command":"/system i2c scan bus=0"}' \
  http://192.168.88.1/rest/exec
```

---

## 11. Security Hardening, Adaptive Memory, RoMON, Embedded SBOM, CVE / CISA KEV & Portal Web (v0.8.11)

- **Security Audit Remediation — 31 Temuan Terverifikasi (`59c3156`, 2 Critical / 11 High / 14 Medium / 4 Low)**:
  - **Event Script, Package Updater & RBAC**: Stamping `owner` asli pada WinBox Traffic Monitor (`[20, 49]`) + `Engine::with_event_script_guard()` yang memblokir mutasi `/user`/`/user/group` lewat singkatan, pergantian konteks, maupun script bersarang; validasi nama file flat `.orospkg`, allowlist host HTTPS GitHub, `curl --`, verifikasi `SHA256SUMS` **fail-closed**, dan `check_for_updates` yang dapat dibatalkan; gerbang `Policy::Policy` terpusat pada REST `generic/container/*`, `system/package/update/*`, dan WinBox `[146]`/`[146, 1..=5]` (termasuk normalisasi trailing slash); larangan `POST /rest/generic/user`, hashing `set_generic_singleton`, dan penguncian self-group via `set_generic_entry_as`.
  - **Redaksi Rahasia, RADIUS CSPRNG & Lockout**: `/export` otomatis menyembunyikan seluruh field rahasia (`is_secret_param_key`, termasuk WireGuard `private-key`/`preshared-key`, LTE APN `password`, Tailscale `auth-key`) kecuali `/export show-sensitive` dengan `Policy::Sensitive`; rahasia RADIUS loopback diganti CSPRNG per-perangkat `/rw/etc/openros/.radius-local-secret` (`0600`) dengan fail-closed untuk NAS remote tanpa `shared-secret`; lockout per-IP brute-force & perbandingan constant-time diterapkan di ROSAPI `/login` dan `POST /userman/api/customer`; batas iterasi verifikasi PBKDF2 (`<= 2M`) / SHA-crypt (`<= 1M`) + salt CSPRNG.
  - **SSH `scp`, PID 1 `.orospkg`, Kernel & CVE Audit**: Parser `scp` allowlist ketat yang mengurung jalur ke `/rw/files` (`0750`), `/rw/etc/{openros,dropbear}` (`0700`); inspeksi `tar -tvf` + `SHA256SUMS` wajib + cek `[ ! -L ... ]` pada upgrade `.orospkg` PID 1; 15 mitigasi eksploit kernel (`FORTIFY_SOURCE`, `HARDENED_USERCOPY`, `SLAB_FREELIST_HARDENED`, `BPF_JIT_HARDEN`, `IO_STRICT_DEVMEM`, `SECURITY_YAMA`/`LOCKDOWN`/`DMESG_RESTRICT`, `MODULE_SIG`, dll.) dengan `MAGIC_SYSRQ`/`KEXEC`/`PROC_KCORE`/`IA32_EMULATION` dimatikan; serta `scripts/cve_kev_audit.py` **fail-closed** (`SCAN_FAILED` + exit non-zero) tanpa batas `[:120]`.

- **FTLC Native Helpers, Pure-Rust I2C/SMBus & M.2 Power, 4G/5G WWAN & Lenovo M90n-1 IoT Profile (`v0.8.11` — PR [#28](https://github.com/dionipe/OpenROS-Rust/pull/28), oleh @wenasong)**: Resmi tergabung ke upstream — mencakup pipeline default helper statis FTLC (`native/build-ftlc.sh` / `bench-ftlc.sh`), `openros-sys::i2c` (`/system i2c` + M.2 power replay saat `boot-init` + SMBus `/system health`), `openros-sys::wwan` (`/interface lte` & `apn`, EM7430/DW5821e/5G MHI, HTTP `GET` guard `fcc-unlock`/`m2-power-on`, redaksi `password` APN, staging `qmicli`/`mbimcli`/`usb_modeswitch`), profil bare-metal Lenovo ThinkCentre M90n-1 Nano IoT (`image/build-m90n-iot.sh`), dan perbaikan fallback cache rootless `OPENROS_RUST_CACHE` di `scripts/cve_kev_audit.py`.

- **Live Package Update Progress & Cancel (`v0.8.10`)**: Progres unduhan paket secara real-time (`Content-Length`, persentase, kecepatan `MiB/s`, verifikasi SHA-256) beserta tombol **Cancel** (`Ctrl+C`) pada CLI/SSH/PTY, WinBox 4 (`[24, 24]`), dan WebFig (`System → Packages → Check For Updates`, `/rest/system/package/update/{status,action}`).

- **Security Hardening `v0.8.2`–`v0.8.9` ([SECURITY.md](../SECURITY.md))**:
  - **Tanpa Password Plaintext di Disk (`v0.8.2`, `v0.8.6`)**: Penyimpanan hash `pbkdf2_sha256$...` + `winbox-verifier` EC-SRP5 + `ssh-hash` (`$6$` terpisah untuk Dropbear SSH), validasi struktur hash ketat (PR #20), serta `/system/license` MIT dengan `software-id` persisten.
  - **Proteksi XSS/CRLF, Sandbox & Redaksi Rahasia (`v0.8.3`–`v0.8.5`, `v0.8.8`)**: Escaping XSS & header keamanan di `/userman`/WebFig/Hotspot (PR #18), sandbox `resolve_file_path` ke `files_dir` (PR #19) & `resolve_root_dir` kontainer (PR #22), redaksi field rahasia di REST `GET` (PR #21) & ROSAPI, larangan mutasi via HTTP `GET` (`405 Method Not Allowed`), serta gerbang `Policy::Policy` untuk konfigurasi mentah & kontainer.
  - **Lockdown Event Script, Console Login & SSH Host Keys Persisten (`v0.8.5`, `v0.8.7`, `v0.8.9`)**: Eksekusi `scheduler` (PR #23), `traffic-monitor`, dan `netwatch` ketat sebagai `owner` asli dengan pemblokiran mutasi `/user` dari event script + masker rahasia di `/log` + larangan self-group downgrade, kewajiban login konsol fisik/serial (`openrosd cli --login`), dan persistensi SSH host keys Dropbear di `/rw/etc/dropbear` (PR #27, oleh @idpanyoet).

- **MIT License Notices & `rustls-pemfile` Removal (`v0.8.1`)**: Menambahkan `LICENSE` dan `THIRD_PARTY_NOTICES.md` (atribusi MIT `PawanOsman/OpenROS`, **Issue [#16](https://github.com/dionipe/OpenROS-Rust/issues/16)**) yang ikut dibundel ke `/usr/share/doc/openros/` pada setiap image rilis, serta menghapus dependency unmaintained `rustls-pemfile` (`RUSTSEC-2025-0134`) dengan migrasi ke `rustls::pki_types::pem::PemObject` (**PR [#15](https://github.com/dionipe/OpenROS-Rust/pull/15)**, oleh @AASHS25).

- **Adaptive Memory Management & OOM Protection (`v0.8.0`)**: Tier `conntrack` khusus RAM 128 MB (`≤ 192 MiB → 16.384` entri, `hashsize` `[4.096 .. 1.048.576]`), `tmpfs` adaptif berbasis persen `MemTotal` (`/run`, `/tmp`, `/mnt/overlay`, fallback `/rw`), perluasan `zram` swap hingga `< 512 MiB` RAM + `vm.swappiness=60`, proteksi `oom_score_adj` (`openrosd`/`dropbear` `-500`, `BIRD 3`/`FRR`/`charon` `-200`), peringatan dini `system,warning` ke `/log` bila `MemAvailable < max(16 MiB, 10% RAM)`, serta perapian Clippy `tick.is_multiple_of(8)` (PR [#14](https://github.com/dionipe/OpenROS-Rust/pull/14), oleh @AASHS25).

- **SFP/SFP+/SFP28 DDM Diagnostics (`v0.7.23` — PR [#13](https://github.com/dionipe/OpenROS-Rust/pull/13), oleh @AASHS25)**: Perintah `/interface ethernet monitor <iface>` kini menampilkan field `sfp-*` yang kompatibel dengan RouterOS (identitas modul, vendor, panjang link SM/OM1–OM3/copper, suhu, tegangan, bias Tx, daya Tx/Rx dBm, `sfp-rx-loss`, `sfp-tx-fault`, dan `eeprom-checksum`) melalui `ethtool` generic-netlink murni safe Rust (SFF-8472, `CONFIG_ETHTOOL_NETLINK=y`). Tersedia lewat CLI, REST, dan ROSAPI.

- **WebFig UI Fixes (`v0.7.22` — PR [#12](https://github.com/dionipe/OpenROS-Rust/pull/12), oleh @idpanyoet)**: Mencegah kedipan halaman login saat melanjutkan sesi WebFig tersimpan, memperbaiki hilangnya kolom tabel `Interfaces` saat dicentang/urut/filter (`renderLiveIfacesTable()`), serta menyinkronkan checkbox select-all di header tabel.

- **Firewall Boot Resilience (`v0.7.21` — Issue [#9](https://github.com/dionipe/OpenROS-Rust/issues/9))**: Migrasi otomatis parameter historis `place-before` saat memuat `config.json` maupun restore backup (IPv4 & IPv6), penerapan ruleset firewall secara resilient (`render_nftables_resilient` / `apply_nftables_resilient`) sehingga satu aturan invalid tidak mematikan seluruh firewall, serta pencatatan seluruh peringatan dan kegagalan `nft` ke konsol (`stderr`) dan `/log` (`firewall,warning` / `firewall,error`).

- **Audit Security & Stability Hardening (`v0.7.0`–`v0.7.20`)**:
  - **100% Audit Tuntas (253 / 253)**: **8/8 Critical**, **127/127 High**, dan **118/118 Medium** selesai (Batches 1–12 + Medium Batches 1–10), termasuk dukungan boot **128 MB RAM** (`zram` swap & initramfs LZMA2 `dict=1MiB`, PR #6), Hotspot **`table inet openros_hotspot`** & `CONFIG_NFT_FIB_*` (PR #8), dan kompatibilitas **aplikasi MikroTik Android** (PR #11).
  - **Medium Batches 3–10 (`v0.7.13`–`v0.7.20`)**: Persistensi lease DHCPv4, `DHCPDECLINE`, opsi kustom DHCP, durasi gabungan (`1h30m`, `1w`), DNS TCP:53 + TTL dinamis + `SERVFAIL` + lookup upstream async, DHCPv6 `IA_PD` unik + `REBIND`/`RELEASE`/`INFO`, BGP/OSPF live status & alias RouterOS v7, reload `vxlan`/`bonding`/`macvlan`, `radutmp` User Manager, isolasi env/mount container, rollback upgrade atomik + set `.bak` cocok, BIOS Live ISO (`liveiso=1`), validasi `< 180 MiB`, SCP `-O`/`-p`/read-only guard, perbaikan WebFig (`P-08`–`P-15`, `U-01`), IPFIX v10, MNDP per-interface, scheduler skrip/startup, `print where`, `:len`/`:typeof`/`:pick`, serta penolakan eksplisit fitur yang belum didukung.
  - **RBAC & Management Plane**: Penegakan `Policy::Write` dan `Policy::Policy` terpusat pada CLI/SSH/IPC, WinBox 4, WebFig/REST, dan RouterOS Binary API; penyamaran otomatis password/secret/PSK pada `/log`; hak akses `0600` untuk `config.json`; pengelolaan listener dinamis `/ip service` (`winbox`, `www`, `www-ssl`, `api`, `api-ssl`, `ssh`) beserta filter CIDR `address=` di semua layanan; verifikasi SHA-256 murni Rust untuk unduhan `.orospkg`; serta `scp -O` otomatis ke `/rw/files`.
  - **Firewall, Routing & VPN**: Allowlist ketat parameter firewall & dukungan `place-before=`, konsistensi `disabled=yes` pada seluruh tabel, rute blackhole & ECMP, policy routing `lookup-only-in-table`, perbaikan IPsec initiator/responder PSK + proposal + auto-load boot, validasi WireGuard `allowed-address`/`listen-port`, diff-based reload PPP/VPN tanpa memutus sesi aktif, OpenVPN `push "topology subnet"`, format pool `accel-ppp` (`A.B.C.D-H`) & `accel-cmd -H 127.0.0.1`, DHCPv6 multicast `ff02::1:2`, ACL `addresses=` per community SNMP, dan `/ping` non-blocking.
- **L2 RoMON (`v0.6.x`)**:
  - Mendukung **RoMON** (`EtherType 0x88BF`) dua arah untuk discovery & ping antar router MikroTik/OpenROS melalui WinBox 4 (**Tools → RoMON**), WebFig, REST (`/rest/tool/romon/discover`), dan CLI (`/tool romon set enabled=yes id=...`).
- **Public-IP Hardening (`v0.5.0`–`v0.5.9`)**:
  - Akun `root` SSH terkunci permanen (`/sbin/nologin` + Dropbear `-w`); blank password (`-B`) otomatis dimatikan begitu password `admin` diset.
  - Shell escape (`!cmd` / `sh`) dimatikan secara default (opt-in hanya via `/rw/etc/openros/allow-shell-escape`); gunakan perintah native live-stream PTY: `/ping`, `/traceroute`, `/tool iperf3 <host> [time=10] [parallel=4]`.
  - **Unified REST Security Guard (`v0.5.9`)**: brute-force lockout (5× gagal login → ban 300 detik / HTTP 429) dan CIDR whitelist enforcement `/ip service` diterapkan secara terpusat di seluruh endpoint `/rest/*` termasuk `POST /rest/exec/stream`, dengan pemisahan aturan per-service (`www` vs `www-ssl`) agar `0.0.0.0/0` pada `www-ssl` tidak meloloskan pembatasan `www` (serta `allow-address` pada `/graphs/`).
  - Kernel sysctl hardening otomatis saat boot (`tcp_syncookies=1`, `rp_filter=2`, no redirects/source-route).
- **Portal Web Terintegrasi (Top Bar & Sidebar WebFig)**:
  - **MRTG / Graphing**: `http://<router-ip>/graphs/` (alias `/graph`, `/mrtg`) & **Tools → Graphing (MRTG)** di WebFig / WinBox 4 (`[25, 1..=10]`).
  - **User Manager**: `http://<router-ip>/userman` (alias `/um`) untuk Admin Management & Customer Self-Service.
- **WebFig Security & CVE/KEV**: Buka **System → Security & CVE/KEV** untuk melihat inventaris **CycloneDX 1.5 SBOM** (`/etc/openros/sbom.json`), menjalankan **Scan Live CVE / KEV** (OSV.dev + katalog resmi CISA KEV), mengekspor SBOM JSON, dan melihat rekomendasi fast-rebuild.
- **CLI / Build Host**:
```bash
# Audit SBOM + OSV.dev + CISA KEV
python3 scripts/cve_kev_audit.py --generate-sbom --scan \
  --json-out website/assets/security-status.json \
  --md-out build/cve-kev-report.md

# Fast-Rebuild terarah (~1-2 menit untuk Rust/Libs tanpa compile ulang kernel)
sudo bash scripts/fast-security-rebuild.sh --rust-only <crate> --audit
sudo bash scripts/fast-security-rebuild.sh --libs-only openssl curl --audit
sudo bash scripts/fast-security-rebuild.sh --kernel next-20261229 --audit
```
- **GitHub Actions Harian**: `.github/workflows/security-cve-kev.yml` memindai dependensi setiap hari (02:00 UTC) dan menandai jika ada **CISA KEV** aktif.

---

## 12. Helper Biner Statis Native & Compiler Default FTLC

Seluruh crate Rust di OpenROS-Rust menerapkan `#![forbid(unsafe_code)]`. Untuk operasi raw-socket L2/L3 dan perangkat TAP `/dev/net/tun`, OpenROS-Rust menyertakan **4 helper biner statis x86-64** di `/sbin/` yang dikompilasi secara **default menggunakan [FTLC](https://github.com/rysana-os/ftlc)** menjadi biner ELF statis tanpa dependensi library eksternal (`.so`):

| Helper (`/sbin/`) | Fungsi | Catatan Integrasi |
| --- | --- | --- |
| `openros-romon-tx` | Pengirim frame L2 RoMON (`EtherType 0x88BF`) | Default di `romon.rs` memakai mode pipa persisten `--stream <iface>` (fallback otomatis ke mode one-shot) |
| `openros-romon-rx` | Penerima frame L2 RoMON (`01:80:C2:00:88:BF`) | Streaming `[u16_be len][raw_frame]` ke `stdout` |
| `openros-torch-cap` | Capture paket PCAP v2.4 untuk `/tool torch` | **Backend default** `/tool torch` (`15.8 KiB` statis), fallback otomatis ke `tcpdump` bila tidak terpasang |
| `openros-rawio` | Helper multi-call `vrrp`, `l2` (RSTP/MVRP), dan `eoip` | Jalur cepat `/dev/net/tun` TAP ↔ IP proto 47 EoIPv4 serta mode `--bench-eoip` |

### Kompilasi & Benchmark di Build Host

`image/build.sh` otomatis memanggil `native/build-ftlc.sh` untuk membangun dan memasang keempat helper ke `$ROOTFS_DIR/sbin`. Urutan deteksi compiler otomatis:

`OPENROS_CC` → `ftlc` (pada `PATH`) → `$HOME/.ftlc/bin/ftlc` → `$HOME/.local/bin/ftlc` → `musl-gcc` → `gcc` → `clang`.

```bash
# Bangun seluruh 4 helper statis ke build/native/ (default FTLC, fallback otomatis)
bash native/build-ftlc.sh

# Aktifkan cache kompilasi FTLC untuk rebuild < 20 ms
FTLC_CACHE=1 bash native/build-ftlc.sh

# Override compiler secara eksplisit (opsional)
OPENROS_CC=gcc bash native/build-ftlc.sh

# Jalankan benchmark terukur FTLC vs GCC/Clang (menyimpan JSON ke build/ftlc-bench.json)
bash native/bench-ftlc.sh
```

### Ringkasan Benchmark Terverifikasi

Diukur dengan `bash native/bench-ftlc.sh` (`build/ftlc-bench.json`, `2026-12-31T17:57:55Z`) pada `Intel(R) Xeon(R) CPU @ 2.30GHz` (4 core), `Ubuntu 24.04.5 LTS` (`Linux 6.18.65 x86_64`) menggunakan `ftlc 0.5.10`, `gcc 13.3.0`, dan `clang 18.1.3`:

| Metrik | FTLC (default, statis) | GCC (dinamis) | GCC (`-static`) | Clang (dinamis) |
| --- | ---: | ---: | ---: | ---: |
| **Waktu kompilasi cold (4 helper)** | **112.21 ms** (7.69x) | 862.42 ms | 1086.49 ms | 1017.47 ms |
| **Waktu kompilasi cache (`FTLC_CACHE=1`)** | **16.44 ms** (52.46x) | — | — | — |
| **Total ukuran biner (stripped)** | **52.8 KiB** | 60.5 KiB | 2852.1 KiB (54.0x lebih besar) | 61.2 KiB |
| **Latensi startup (`--help` × 200)** | **0.895 ms/exec** | 2.517 ms/exec | 2.120 ms/exec | 2.636 ms/exec |
| **Throughput PCAP Torch (`200k` frame)** | **28.57 Mfps** (2179.5 MiB/s) | 17.82 Mfps | 19.03 Mfps | 22.36 Mfps |
| **Throughput EoIPv4 (`2M` × 64 B)** | **73.13 Mfps** (37.44 Gbps) | 80.65 Mfps (41.29 Gbps) | 78.77 Mfps (40.33 Gbps) | 69.14 Mfps (35.40 Gbps) |

Untuk panduan instalasi FTLC, referensi lengkap CLI/flag, integrasi CI, tabel benchmark detail, dan pembagian cakupan compiler (`ftlc` vs `rustc`/GCC/Clang), lihat **[docs/FTLC.md](FTLC.md)**.

---

## 13. Image Khusus Lenovo ThinkCentre M90n-1 Nano IoT (ISO & USB Installer — `0.8.11-WO-next-20261229`)

Tersedia profil build bare-metal khusus **Lenovo ThinkCentre M90n-1 Nano IoT** (Whiskey Lake-U fanless) melalui `bash image/build-m90n-iot.sh` dengan penomoran rilis **`<upstream>-WO-<kernel>`** (build terbaru menghasilkan **`0.8.11-WO-next-20261229`**; rilis terpublikasi terakhir: `v0.8.1-WO-next-20261229`) yang menghasilkan Hybrid BIOS/UEFI **ISO**, image **Direct-Flash USB** GPT UEFI (`-usb.img` / `-usb.img.xz`), dan paket upgrade **`.orospkg`**:

- **Kernel Linux `7.4.0-next-20261229-openros-m90n-iot` (`linux-next`) monolitik (`CONFIG_MODULES=n`)**: diunduh otomatis dari snapshot `git.kernel.org` (`linux-next-next-20261229.tar.gz`; dapat di-override dengan `KERNEL_VERSION=<X.Y.Z>` untuk rilis numerik `cdn.kernel.org`), mencakup driver built-in Intel I219-LM (`e1000e`), Realtek RTL8111H + RTL8125B (`r8169` + firmware `rtl_nic`), SE30 IO Box 2× RTL8153B (`r8152`), M.2 NVMe (`nvme` + `nvme_hwmon`), USB 3.2 UAS, dual RS-232 (`ttyS0`/`ttyS1`), UEFI GOP, sensor termal fanless (`coretemp`, `int340x_thermal`), I2C/SMBus (`CONFIG_I2C_CHARDEV=y`, `CONFIG_I2C_SMBUS=y`, `i2c_i801`), modem 4G/5G WWAN (`EM7430`, `DW5821e`, PCIe MHI/IOSM/T7XX), Intel TCO watchdog, TPM 2.0, dan akselerasi kripto AES-NI/AVX2.
- **Installer NVMe Interaktif (`/sbin/openros-m90n-install`)**: memilih SSD M.2 internal (`/dev/nvme0n1` / `/dev/nvme1n1`) sambil melindungi flashdisk USB aktif dari penimpaan.
- Lihat panduan lengkap BIOS/UEFI, cara flash USB (`dd`/Rufus/BalenaEtcher), checksum rilis terverifikasi, dan instalasi NVMe di **[docs/LENOVO_M90N_IOT.md](LENOVO_M90N_IOT.md)**.

---

## 14. MikroTik RouterBOARD mAP 2nD (`RBmAP2nD`, MIPSBE 16 MB SPI NOR / 64 MB RAM)

OpenROS-Karatan juga mendukung cross-build untuk **MikroTik RouterBOARD mAP 2nD (`RBmAP2nD`)** (QCA9531/QCA9533 `ath79`, MIPS32r2 BE soft-float, 64 MB RAM, 16 MB SPI NOR Flash) melalui `bash image/build-rbmap2nd.sh`:

- **Profil Ringkas Tanpa `ring` (`[profile.release-embedded]` + `--no-default-features`)**: Menghilangkan dependensi `rustls`/`ring` pada target soft-float `mips-unknown-linux-musl` (sambil mempertahankan TLS penuh pada build x86_64 default), mengaktifkan Tokio runtime 1-worker (`OPENROS_LOW_MEM=1`) dan tier conntrack 64 MB (`<= 96 MiB` → `4.096` entri / `1.024` bucket).
- **Anggaran Flash SPI 16 MB Ketat**: Membatasi `sysupgrade.bin` `<= 15.232 KiB` (`>= 1 MiB` cadangan JFFS2 `rootfs_data`) dan **tidak pernah menyentuh** partisi `mtd0`/`routerboot`/`hard_config`/`soft_config` (MAC pabrik & kalibrasi Wi-Fi `ath9k` ART tetap aman).
- **Kontrol Hardware RouterBOARD (`/system routerboard`)**:
```text
/system routerboard print
/system routerboard poe-out enabled=yes
/system routerboard usb-power-reset duration-ms=2000
```
- **Instalasi & Recovery**: Netboot ELF lewat `ETH1` menggunakan `sudo bash image/rbmap2nd/netboot-server.sh <iface> <initramfs.elf>`, lalu flash persisten melalui `/sbin/openros-rbmap2nd-install <sysupgrade.bin> --backup-routerboot /tmp/rb-backup.bin`. Panduan lengkap tersedia di **[docs/MIKROTIK_RBMAP2ND.md](MIKROTIK_RBMAP2ND.md)**.

---

## 15. Tailscale Connector (Exit Node, Funnel, Subnet Router & WinBox 4 GUI)

OpenROS-Karatan menyediakan controller **Tailscale Connector** 100% safe Rust (`openros-vpn::tailscale`) beserta **GUI WinBox 4 native** (`gui/tailscale.jg.gz`, menu **Tailscale** di namespace `[148, 1..=3]`):

- **4 Mode Operasi**: `connector` (mesh + Subnet Router), `exit-node` (Exit Node + IP forwarding), `funnel` (ekspos layanan publik port `443`/`8443`/`10000` atau tailnet-only Serve), dan `exit-node+funnel`, termasuk dukungan **Headscale** (`login-server=https://...`).
- **Keamanan**: `auth-key` dikirim lewat environment variable `TS_AUTHKEY` (tidak pernah tampil di `argv`, `print`, `/export`, REST `GET`, WinBox `GET`, maupun `/log`), direktori state `/rw/etc/openros/tailscale` (`0700`), dan auto-start saat `boot-init` jika `enabled=yes`.
- **Contoh CLI**:
```text
/interface tailscale set enabled=yes mode=exit-node+funnel hostname=openros-edge advertise-routes=192.168.88.0/24 auth-key=tskey-auth-...
/interface tailscale funnel add name=web-pub funnel=yes protocol=https port=443 path=/ target=http://127.0.0.1:8080
/interface tailscale up
/interface tailscale monitor
```
- Lihat panduan lengkap WinBox 4 GUI, Exit Node, Funnel/Serve, dan Headscale di **[docs/TAILSCALE.md](TAILSCALE.md)**.

---

*OpenROS-Rust adalah proyek independen dan tidak berafiliasi dengan MikroTik. RouterOS dan WinBox adalah merek milik MikroTik.*
