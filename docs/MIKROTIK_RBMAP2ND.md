# OpenROS-Karatan on MikroTik RouterBOARD mAP 2nD (`RBmAP2nD`)

This guide covers building, netbooting, flashing, and operating **OpenROS-Karatan** (`0.8.11-WO-next-20261229`) on MIPSBE MikroTik RouterBOARD hardware with **16 MB SPI NOR Flash** and **64 MB RAM**, specifically the **[MikroTik RouterBOARD mAP 2nD (`RBmAP2nD`)](https://mikrotik.com/product/RBmAP2nD)**.

> [!CAUTION]
> **Never erase or overwrite `mtd0` (`routerboot`), `hard_config`, or `soft_config`.**
> RouterBOOT's `hard_config` stores the device's factory MAC base and 2.4 GHz `ath9k` Wi-Fi ART calibration (`wlan_data` at offset `0x1000`, length `0x440`). Always back up RouterBOOT before flashing (`--backup-routerboot`), and always flash through `/sbin/openros-rbmap2nd-install` which writes **only** to the `firmware` MTD partition.

---

## 1. Hardware Matrix (`RBmAP2nD`)

| Subsystem | Hardware Specification | OpenROS-Karatan Kernel / Profile Support |
| --- | --- | --- |
| **SoC / CPU** | Qualcomm Atheros **QCA9531 / QCA9533** (`ath79`, MIPS 24Kc, 1 core @ 650 MHz, MIPS32r2 BE **soft-float**, no FPU) | Monolithic (`CONFIG_MODULES=n`, `CONFIG_CC_OPTIMIZE_FOR_SIZE=y`) MIPSBE kernel (`image/rbmap2nd/kernel.config`) + `qca9533_mikrotik_routerboard-map-2nd.dts` |
| **Memory (RAM)** | **64 MB** DDR2 | `zram` 32 MiB swap, tight `tmpfs` (`/run` 4 MiB, `/tmp` 8 MiB), `OPENROS_LOW_MEM=1` 1-worker Tokio runtime (512 KiB stack), 64 MB conntrack tier (`<= 96 MiB` → `4,096` entries / `1,024` buckets) |
| **Flash Storage** | **16 MB** SPI NOR (`16,256 KiB` usable `firmware` MTD above RouterBOOT) | `CONFIG_MTD_SPI_NOR=y`, `CONFIG_MTD_ROUTERBOOT_PARTS=y`, `CONFIG_MIKROTIK_RB_SYSFS=y`, SquashFS XZ (`-b 256K -Xbcj mips`) + writable JFFS2 `rootfs_data` OverlayFS (`>= 1 MiB` reserve) |
| **Ethernet `ETH1`** | 10/100 Mbps (`eth1`, PoE-In 802.3af/at or Passive 12–57 V, RouterBOOT BOOTP/TFTP port) | Built-in `CONFIG_AG71XX=y` (`&eth1`) |
| **Ethernet `ETH2`** | 10/100 Mbps (`eth0` via embedded switch port 2, `switch-phy-swap = <1>`) + **Passive PoE-Out** (500 mA max) | Built-in `CONFIG_AG71XX=y` (`&eth0`) + SoC `gpio 14` (`ACTIVE_HIGH`, `/system routerboard poe-out enabled=yes\|no`) |
| **Wireless (2.4 GHz)** | 802.11b/g/n 2×2 MIMO (`ath9k`, MAC = `mac_base + 3`) | Built-in `CONFIG_ATH9K=y`, ART caldata extracted at boot from `/sys/firmware/mikrotik/hard_config/wlan_data` |
| **USB Port** | microUSB 2.0 (`usb0` / `ehci-platform`, OTG/host power switch) | `CONFIG_USB_EHCI_HCD_PLATFORM=y` + `74HC595` `gpio_ext 5` (`ACTIVE_LOW`, `/system routerboard usb-power-reset duration-ms=2000`) |
| **GPIO Expander & LEDs** | `74HC595` (`fairchild,74hc595`) on SPI CS1 + SoC `gpio 4` | `CONFIG_GPIO_74X164=y`: `green:power` (`gpio 4`), `green:eth_1` (`ext 0`), `green:eth_2` (`ext 1`), `red:poe_out` (`ext 2`), `green:user` (`ext 3`), `green:wlan` (`ext 4`), `usb-power` (`ext 5`), `green:ap_cap` (`ext 6`) |
| **Bootloader** | MikroTik RouterBOOT | BOOTP+TFTP ELF netboot over `ETH1`, then persistent SPI NOR flash via `/sbin/openros-rbmap2nd-install` |

---

## 2. 16 MB SPI NOR Flash Layout & Size Budget

RouterBOOT dynamically exposes the 16 MB SPI NOR layout via `mikrotik,routerboot-partitions` in `/proc/mtd`:

| Partition | Typical Size | Role | Writable by Installer? |
| --- | ---: | --- | --- |
| `routerboot` (`mtd0`) | `192 KiB`–`256 KiB` | Factory MikroTik RouterBOOT bootloader | **NEVER** (hard-blocked) |
| `hard_config` | `64 KiB` | Factory MAC base, serial, model, `ath9k` Wi-Fi ART calibration (`wlan_data`) | **NEVER** (read-only) |
| `soft_config` | `64 KiB` | RouterBOOT settings (boot device/protocol/delay) | **NEVER** |
| `firmware` (`mtd4` typical) | **`16,256 KiB`** (`16,646,144` B) | OpenROS-Karatan ELF kernel + SquashFS XZ rootfs + JFFS2 `rootfs_data` overlay | **YES** (validated) |

### Hard Size Budget Enforced by Build & Installer

- **Usable `firmware` MTD ceiling**: `16,256 KiB` (`16,646,144` bytes).
- **Mandatory writable JFFS2 `rootfs_data` reserve**: `>= 1,024 KiB` (`1,048,576` bytes = `1 MiB`) for `/rw/etc/openros/config.json`, `/rw/etc/dropbear`, and runtime state.
- **Maximum `sysupgrade.bin` size**: **`15,232 KiB`** (`15,597,568` bytes). Both `image/build-rbmap2nd.sh` and `openros-rbmap2nd-install` (plus `openros_sys::routerboard::validate_spi_flash_image()`) abort automatically if an image exceeds this ceiling.

---

## 3. Compact MIPSBE Build Architecture (No `ring`, 64 MB RAM)

Because 32-bit big-endian MIPS (`mips-unknown-linux-musl`) is **soft-float** and unsupported by `ring`:

1. **Compact Embedded Cargo Profile (`[profile.release-embedded]`)**:
   Defined in root `Cargo.toml` with `opt-level = "z"`, `lto = "fat"`, `codegen-units = 1`, `panic = "abort"`, and `strip = "symbols"`.
2. **Optional TLS (`--no-default-features`)**:
   `openros-proto-rest`, `openros-proto-rosapi`, and `openrosd` keep `default = ["tls"]` on x86_64, while `--no-default-features` removes `rustls` and `ring` completely (verified via `cargo tree --no-default-features -p openrosd`). Pure-Rust WinBox 4 EC-SRP5, PBKDF2-SHA256, and AEAD/AES backups remain 100% functional; HTTP WebFig/REST (`80/tcp`), WinBox 4 (`8291/tcp`), plain ROSAPI (`8728/tcp`), and Dropbear SSH (`22/tcp`) remain available, while HTTPS/TLS listeners cleanly report `"TLS (www-ssl/api-ssl) disabled in embedded/no-tls build"`.
3. **64 MB RAM Runtime Tuning**:
   - `bin/openrosd/src/main.rs`: `build_tokio_runtime()` automatically switches to 1 worker thread + 512 KiB stack when compiled for `target_arch = "mips"` or when `OPENROS_LOW_MEM=1` is set by `image/rbmap2nd/initramfs-init`.
   - `crates/openros-firewall/src/conntrack.rs`: detects `<= 96 MiB` RAM and applies the 64 MB embedded conntrack tier (`4,096` entries, `1,024` hash buckets, ~1.2 MiB kernel slab).
   - `image/rbmap2nd/initramfs-init`: sets up 32 MiB `zram` swap, caps `/run` (4 MiB) and `/tmp` (8 MiB), binds persistent Dropbear SSH host keys under `/rw/etc/dropbear` (`0700`) and `/rw/etc/openros` (`0700`), and enforces console authentication (`openrosd cli --login`).
   - `image/rbmap2nd/kernel.config`: disables `MAGIC_SYSRQ`, `KEXEC`, and `DEVMEM` by default for physical-access hardening.

---

## 4. Cross-Building the `RBmAP2nD` Images (`0.8.11-WO-next-20261229`)

### Host Prerequisites (Linux x86_64)

```bash
# 1. Rust nightly + rust-src (needed for tier-3 mips-unknown-linux-musl with -Z build-std)
rustup toolchain install nightly --component rust-src

# 2. MIPSBE musl soft-float cross-compiler (e.g. mips-linux-musl-cross from musl.cc)
#    Ensure `mips-linux-musl-gcc` and `mips-linux-musl-strip` are on PATH (or set CROSS_COMPILE=...)

# 3. Kernel, DTB & SquashFS build tools
sudo apt-get install -y device-tree-compiler squashfs-tools flex bison bc xz-utils cpio curl dnsmasq
```

### Build Command

```bash
# Full cross-build (outputs to build/ with SHA256SUMS.rbmap2nd)
bash image/build-rbmap2nd.sh

# Optional: bundle a static MIPSBE BusyBox binary
MIPSBE_BUSYBOX=/path/to/busybox-mipsbe bash image/build-rbmap2nd.sh

# Optional: override Linux kernel version (default: next-20261229)
KERNEL_VERSION=7.3.1 bash image/build-rbmap2nd.sh
```

Build outputs (where `<release>` defaults to `0.8.11-WO-next-20261229`):
- `build/openros-karatan-rbmap2nd-<release>-mipsbe-initramfs.elf` — RAM-bootable BOOTP/TFTP netboot ELF image
- `build/openros-karatan-rbmap2nd-<release>-mipsbe-sysupgrade.bin` — Persistent 16 MB SPI NOR sysupgrade image (`<= 15,232 KiB`)
- `build/SHA256SUMS.rbmap2nd` — SHA-256 checksums for both images

---

## 5. Installation Procedure (BOOTP/TFTP Netboot → SPI NOR Flash)

### Step 1 — Netboot the Initramfs ELF over `ETH1`

1. Connect your Linux host Ethernet port directly to **`ETH1`** (the PoE-In / Boot port on the `RBmAP2nD`).
2. Start the included BOOTP + TFTP helper on your Linux host:
   ```bash
   sudo bash image/rbmap2nd/netboot-server.sh eth0 \
     build/openros-karatan-rbmap2nd-0.8.11-WO-next-20261229-mipsbe-initramfs.elf
   ```
   *(Assigns `192.168.88.2/24` on `eth0` and serves `openros-rbmap2nd.elf` via `dnsmasq` BOOTP+TFTP.)*
3. Hold the **`RESET`** button on the `RBmAP2nD` while connecting power.
4. Keep holding **`RESET`** (~15 seconds) until the `USR` LED stops flashing and turns off, then release — RouterBOOT enters Etherboot mode, downloads the ELF into RAM, and boots OpenROS-Karatan at `192.168.88.1`.

### Step 2 — Upload Sysupgrade Image & Back Up RouterBOOT

From your host, copy the sysupgrade image and checksum file to `/rw/files/` (or `/tmp/` while running from RAM):

```bash
scp build/openros-karatan-rbmap2nd-0.8.11-WO-next-20261229-mipsbe-sysupgrade.bin \
    build/SHA256SUMS.rbmap2nd \
    admin@192.168.88.1:/files/
```

### Step 3 — Dry-Run, Back Up `routerboot` + `hard_config`, and Flash

Log in to the netbooted `RBmAP2nD` and verify everything with `--dry-run` before touching SPI flash:

```bash
# 1. Verify ELF magic, SquashFS magic, SHA-256, and 16 MB SPI budget without flashing
/sbin/openros-rbmap2nd-install \
  /rw/files/openros-karatan-rbmap2nd-0.8.11-WO-next-20261229-mipsbe-sysupgrade.bin \
  --sha256-file /rw/files/SHA256SUMS.rbmap2nd \
  --dry-run

# 2. Back up factory routerboot + hard_config, then flash ONLY the 'firmware' MTD partition
/sbin/openros-rbmap2nd-install \
  /rw/files/openros-karatan-rbmap2nd-0.8.11-WO-next-20261229-mipsbe-sysupgrade.bin \
  --sha256-file /rw/files/SHA256SUMS.rbmap2nd \
  --backup-routerboot /tmp/rbmap2nd-routerboot-backup.bin
```

> [!IMPORTANT]
> Copy `/tmp/rbmap2nd-routerboot-backup.bin` off the router to safe storage on your host **before** rebooting so you always retain a copy of factory `hard_config` / `ath9k` calibration data.

After flashing completes, the `RBmAP2nD` reboots directly from SPI NOR flash into OpenROS-Karatan with persistent JFFS2 `/rw` storage!

---

## 6. RouterBOARD CLI & Hardware Controls (`/system routerboard`)

OpenROS-Karatan exposes RouterBOARD inspection and RBmAP2nD GPIO controls under `/system routerboard` (read-only `print`; `Policy::Write` required for `poe-out` and `usb-power-reset`; protected against HTTP `GET` mutation with `405 Method Not Allowed`):

```text
# Inspect board model, serial, MAC base, RouterBOOT version, flash/firmware size, PoE-Out, USB power & /proc/mtd
/system routerboard print

# Toggle Passive PoE-Out on ETH2 (SoC gpio 14, max 500 mA)
/system routerboard poe-out enabled=yes
/system routerboard poe-out enabled=no

# Power-cycle microUSB port (74HC595 gpio_ext 5, active-low; bounded 100..=10000 ms, default 2000 ms)
/system routerboard usb-power-reset duration-ms=2000
```

REST API (`GET /rest/system/routerboard` for read-only inspection; `POST /rest/exec` with `X-OpenROS-Request: 1` for `poe-out` / `usb-power-reset`):

```bash
curl -u admin: http://192.168.88.1/rest/system/routerboard
```

---

## 7. Recovery to Factory RouterOS (MikroTik Netinstall)

Because `openros-rbmap2nd-install` **never modifies `routerboot` (`mtd0`) or `hard_config`**, you can return the `RBmAP2nD` to official MikroTik RouterOS at any time:

1. Download **MikroTik Netinstall** and the official `routeros-<ver>-mipsbe.npk` package from [mikrotik.com/download](https://mikrotik.com/download).
2. Connect your host to **`ETH1`**, start Netinstall (`Net booting` enabled with client IP `192.168.88.10`), and hold **`RESET`** while powering on (~15s until the `USR` LED turns off).
3. Select the detected `RBmAP2nD` in Netinstall, choose the `mipsbe` `.npk` package, and click **Install**.

---

## Related Documentation

- [README.md](../README.md) — OpenROS-Karatan fork overview and build instructions
- [docs/LENOVO_M90N_IOT.md](LENOVO_M90N_IOT.md) — Lenovo ThinkCentre M90n-1 Nano IoT bare-metal profile
- [docs/USER_GUIDE.md](USER_GUIDE.md) — Panduan pengguna lengkap OpenROS-Rust (Bahasa Indonesia)
