# OpenROS-Karatan Custom Image for Lenovo ThinkCentre M90n-1 Nano IoT

Dedicated bare-metal **Hybrid BIOS/UEFI ISO** and **Direct-Flash USB Installer Image** tuned specifically for the fanless **Lenovo ThinkCentre M90n-1 Nano IoT** (Machine Types `11AH`, `11AJ`, `11AM`, `11AS`).

---

## Hardware Support Matrix (Lenovo ThinkCentre M90n-1 Nano IoT)

| Subsystem | M90n-1 IoT Hardware | Kernel / Image Support |
| --- | --- | --- |
| **CPU / SoC** | Intel 8th-Gen Whiskey Lake-U (`Celeron 4205U/4305UE`, `Core i3-8145U/8145UE`, `Core i5-8365U`) | Monolithic **Linux `next-20261229`** (`linux-next`, `CONFIG_MODULES=n`), Intel-only CPU microarchitecture, `intel_pstate=active` (`schedutil` + `balance_performance` EPP) |
| **Onboard Ethernet** | **Intel I219-LM** (1GbE) + **Realtek RTL8111H** (1GbE) | Built-in `e1000e` + `r8169` with `rtl_nic/rtl8168h-2.fw` & `rtl8168h-1.fw` |
| **SE30 / Nano IoT IO Box** | 2× **Realtek RTL8153B** USB 3.0 GbE + 2× RS-232/422/485 | Built-in `r8152` + `xhci_pci` + 8-port `8250` UART |
| **Optional M.2 NIC Expansion** | M.2 2230 / 2280 Intel I225/I226-V (2.5GbE), I210/I211, Realtek RTL8125B (2.5GbE) | Built-in `igc`, `igb`, `r8169` (`rtl8125b-2.fw`, `rtl8125a-3.fw`) |
| **4G/5G M.2 WWAN** | **Sierra Wireless EM7430** (Cat-6), **Dell DW5821e / Foxconn T77W968** (Cat-16), Fibocom L850-GL/L860-GL/FM350-GL, Quectel RM520N/EM160R, Sierra EM7455/EM7565/EM9190/EM9291, Dell DW5930e | Built-in (`=y`) `qmi_wwan`, `cdc_mbim`, `cdc_ncm`, `sierra_net`, `qcserial`, `option`, `qcaux`, `mhi_pci_generic`, `mhi_net`, `mhi_wwan_ctrl`, `mhi_wwan_mbim`, `iosm`, `mtk_t7xx`, `rmnet`, `wwan`, `rfkill` + pure-Rust I2C M.2 slot power control (`/system i2c m2-power`) |
| **USB / LTE Dongles** | USB-C 3.2 Gen 2 & USB-A 3.2 Gen 2 ports | Built-in `r8152`, `ax88179_178a`, `cdc_ether`, `rndis_host`, `cdc_acm`, `cdc_eem`, `huawei_cdc_ncm` |
| **Storage** | 2× M.2 PCIe NVMe / SATA SSD slots + USB 3.2 Gen 2 | Built-in `nvme` + `nvme_hwmon`, `ahci`, `usb-storage`, **`uas`**, NVMe-first boot discovery (`nvme0n1` / `nvme1n1`) |
| **Serial Console** | 2× Front DB9 RS-232 ports (`ttyS0`, `ttyS1`) | Dual console active (`console=ttyS0,115200n8 console=tty0`), plus FTDI/CP210x/CH341/PL2303 USB-serial |
| **Display Console** | DisplayPort / HDMI (`8145UE`) / USB-C Alt-Mode | UEFI GOP framebuffer (`fb_efi` + `simpledrm`) + USB HID keyboard |
| **Fanless Thermal, SMBus & Watchdog** | Passive chassis heatsink + Intel SMBus (`i801`) + I2C GPIO expanders + Intel TCO + Discrete TPM 2.0 | Built-in `coretemp`, `x86_pkg_temp_thermal`, `intel_pch_thermal`, `int340x_thermal`, `intel_powerclamp`, `CONFIG_I2C_CHARDEV=y`, `CONFIG_I2C_SMBUS=y`, `i2c_i801`, `i2c_designware_*`, `gpio_pca953x`, `gpio_pcf857x`, `iTCO_wdt`, `tpm_tis`/`tpm_crb` |
| **Crypto Acceleration** | Whiskey Lake AES-NI, CLMUL, AVX2 | Built-in `aesni_intel`, `ghash_clmulni_intel`, `sha256_ssse3`, `chacha20_x86_64`, `poly1305_x86_64`, `curve25519_x86_64` |
| **Native Static Helpers** | `/sbin/openros-{romon-tx,romon-rx,torch-cap,rawio}` | Compiled by default with **FTLC** (zero-dependency static x86-64 ELFs, ~53 KiB total) |

All non-M90n-1 server/hypervisor drivers (VirtIO, VMware, Chelsio, Mellanox, Broadcom, QLogic, Solarflare, Emulex, MegaRAID, MPT3SAS, GPU/audio) are stripped for faster boot, smaller image size, and zero PCI module probe stalls.

---

## Flashing to a USB Drive

Two ready-to-use images are produced under `build/`:

1. **Direct-Flash USB Image (Recommended for Lenovo UEFI)**: `openros-karatan-m90n-iot-<ver>-x86_64-usb.img` (compressed as `.img.xz`)
2. **Hybrid BIOS + UEFI ISO (Ventoy / Rufus / Optical)**: `openros-karatan-m90n-iot-<ver>-x86_64.iso`

### Linux / macOS (`dd`)
```bash
# Unpack and flash the direct USB image (replace /dev/sdX with your USB drive!)
xz -dc build/openros-karatan-m90n-iot-*-x86_64-usb.img.xz | sudo dd of=/dev/sdX bs=4M status=progress conv=fsync
```
*(Or flash the `.iso` directly with `dd`, BalenaEtcher, Ventoy, or Rufus in DD mode.)*

### Windows (Rufus / BalenaEtcher)
- **BalenaEtcher**: Select `openros-karatan-m90n-iot-<ver>-x86_64-usb.img.xz` directly → select USB drive → Flash.
- **Rufus**: Select the `.img` or `.iso` → Partition scheme **GPT (UEFI)** (or DD image mode) → Start.

---

## Lenovo M90n-1 IoT BIOS/UEFI Settings

Press **F1** at boot to enter Lenovo ThinkCentre BIOS Setup:

1. **Security → Secure Boot**: Set to **Disabled** (required for unsigned custom Linux kernel).
2. **Startup → UEFI/Legacy Boot**: **UEFI Only** (default & recommended) or **Both (UEFI First)**.
3. **Devices → Serial Port Setup**: Enable `Serial Port 1` (`COM1` / `ttyS0`) if using front RS-232 console (`115200 8N1`).
4. **Power → Windows Modern Standby**: Set to **Disabled** (prevents S0ix firmware suspend from cutting power to M.2 WWAN slots).
5. **Devices → Network Setup / WWAN → LTE Support**: Set to **For Linux** (or **Enabled**), ensuring M.2 Key-B WWAN USB/PCIe lanes are routed to Linux.
6. **Power → After Power Loss**: Set to **Power On** (recommended for 24/7 unmanned router appliances).
7. Save (**F10**), then press **F12** at boot to select the USB drive.

---

## 4G/5G M.2 WWAN Setup & Pure-Rust I2C Slot Power-On

On boards/carriers whose M.2 Key-B WWAN slot power rail or `FULL_CARD_POWER_OFF#` / `W_DISABLE#` pin is gated behind an I2C/SMBus GPIO expander (PCA9534/TCA9534, PCA9535/TCA9535, PCF8574, or custom register), OpenROS-Karatan uses pure-Rust `i2cdev` (`#![forbid(unsafe_code)]`) to power on the slot and automatically replays it during early `openrosd boot-init` before interface naming:

```text
# 1. Inspect I2C/SMBus controllers and scan a bus safely
/system i2c print
/system i2c scan bus=0

# 2. Non-destructively discover I2C GPIO expanders (0x20..=0x27, 0x38..=0x3f)
/system i2c m2-power action=discover

# 3. Power on the M.2 slot, rescan PCIe, and persist for automatic boot-time power-on
/system i2c m2-power action=on profile=pca9534 bus=0 address=0x20 mask=0x01 active-low=no reset-pulse-ms=100 settle-ms=1500 pci-rescan=yes persist=yes

# 4. Verify modem enumeration (e.g. Sierra Wireless EM7430 or Dell DW5821e)
/interface lte print

# 5. Unlock FCC low-power mode (EM7430 QMI DMS / DW5821e Foxconn QMI-over-MBIM)
/interface lte fcc-unlock lte1

# 6. Configure APN profile, attach it to lte1, enable, and monitor signal/registration
/interface lte apn add name=carrier apn=internet ip-type=ipv4v6 use-peer-dns=yes add-default-route=yes
/interface lte set lte1 apn-profile=carrier auto-fcc-unlock=yes
/interface lte enable lte1
/interface lte monitor lte1
```

*(You can also trigger the persisted M.2 slot power-on sequence directly from the LTE menu with `/interface lte m2-power-on`.)*

---

## Installing to Internal M.2 NVMe SSD

1. Boot from the USB drive and select **Entry 2** in GRUB:
   > **`Install OpenROS-Karatan to Lenovo M90n-1 Internal NVMe SSD`**
2. The interactive installer (`/sbin/openros-m90n-install`) automatically lists internal M.2 NVMe/SATA drives (`/dev/nvme0n1`, `/dev/nvme1n1`) while resolving real block-device paths (`readlink -f`, conditional `nvme*p*`/`mmcblk*p*` partition stripping, and `/proc/mounts` cross-checks) so the live NVMe or USB boot disk can never be listed or overwritten.
3. Confirm with `YES` to create:
   - **Partition 1 (`OPENROSBOOT`)**: 256 MiB FAT32 UEFI EFI System Partition (`/EFI/BOOT/BOOTX64.EFI`, `/boot/vmlinuz`, `/boot/initramfs.cpio.xz`, `/boot/system.sqfs`, `/boot/grub/grub.cfg`)
   - **Partition 2 (`OPENROS-DATA`)**: Remainder of the NVMe SSD as `ext4` persistent storage mounted on `/rw`
4. Remove the USB drive and reboot.

You can also run the installer manually at any time from a live boot shell or CLI:
```sh
/sbin/openros-m90n-install --disk /dev/nvme0n1 --yes
# Or for Legacy BIOS / CSM MBR boot:
/sbin/openros-m90n-install --disk /dev/nvme0n1 --legacy-bios --yes
```

---

## Security Hardening & Optional Tailscale Staging

The Lenovo M90n-1 IoT profile includes the full 31-finding security hardening baseline:
- **Hardened Monolithic Kernel (`image/m90n-iot/kernel.config`)**: Enables `CONFIG_FORTIFY_SOURCE=y`, `CONFIG_HARDENED_USERCOPY=y`, `CONFIG_SLAB_FREELIST_HARDENED=y`, `CONFIG_SLAB_FREELIST_RANDOM=y`, `CONFIG_LIST_HARDENED=y`, `CONFIG_BUG_ON_DATA_CORRUPTION=y`, `CONFIG_INIT_ON_ALLOC_DEFAULT_ON=y`, `CONFIG_SHUFFLE_PAGE_ALLOCATOR=y`, `CONFIG_RANDOMIZE_KSTACK_OFFSET_DEFAULT=y`, `CONFIG_BPF_JIT_HARDEN=y`, `CONFIG_SECURITY_YAMA=y`, `CONFIG_SECURITY_LOCKDOWN_LSM=y`, `CONFIG_SECURITY_DMESG_RESTRICT=y`, `CONFIG_IO_STRICT_DEVMEM=y`, and `CONFIG_LEGACY_VSYSCALL_NONE=y`, while disabling `CONFIG_MAGIC_SYSRQ`, `CONFIG_KEXEC`, `CONFIG_PROC_KCORE`, `CONFIG_IA32_EMULATION`, `CONFIG_MODIFY_LDT_SYSCALL`, and `CONFIG_BINFMT_MISC`.
- **Init, Permissions & OOM Protection**: Mirrors `set_oom_adj` (`-500` for `openrosd`/`dropbear`, `-200` for `bird`/`frr`/`charon`), sets `/rw/etc/openros` and `/rw/etc/dropbear` to `0700` and `/rw/files` to `0750`, enforces a strict allowlisted `scp` `/rw/files` sandbox in `openrosd-ssh-shell`, and validates PID 1 `.orospkg` archives via `tar -tvf` + mandatory `SHA256SUMS` + `[ ! -L ... ]` checks before upgrading.
- **Optional Tailscale Staging**: Automatically stages host `tailscale` / `tailscaled` into `/usr/sbin/` when installed on the build host (`CONFIG_TUN=y` built-in); see [docs/TAILSCALE.md](TAILSCALE.md).

---

## Rebuilding the Custom M90n-1 IoT Image (`0.8.11-WO-next-20261229`)

```bash
# Full build (static musl openrosd v0.8.11 + FTLC native helpers + monolithic Linux 7.4.0-next-20261229 kernel + ISO + USB .img/.img.xz + .orospkg)
bash image/build-m90n-iot.sh

# Fast rebuild skipping Rust recompile (reuses cached kernel)
SKIP_RUST_BUILD=1 bash image/build-m90n-iot.sh

# Force kernel recompile after editing image/m90n-iot/kernel.config
FORCE_KERNEL_REBUILD=1 bash image/build-m90n-iot.sh

# Override kernel version (another linux-next tag or numeric cdn.kernel.org release)
KERNEL_VERSION=7.3.1 bash image/build-m90n-iot.sh
```

Fresh builds follow **`<upstream>-<RELEASE_SUFFIX>-<KERNEL_VERSION>`** (default `Cargo.toml` `0.8.11`, `RELEASE_SUFFIX=WO`, `KERNEL_VERSION=next-20261229` → **`0.8.11-WO-next-20261229`**, monolithic kernel `7.4.0-next-20261229-openros-m90n-iot`, including `v0.8.5` console login `openrosd cli --login`, PR #27 persistent Dropbear SSH host keys under `/rw/etc/dropbear`, upstream PR #28 FTLC/I2C/WWAN/M90n-1 integration, and the 31-finding security hardening wave). By default `image/build-m90n-iot.sh` fetches `https://git.kernel.org/pub/scm/linux/kernel/git/next/linux-next.git/snapshot/linux-next-next-20261229.tar.gz` into `$CACHE/linux-next-20261229`; numeric `KERNEL_VERSION=X.Y.Z` overrides automatically fetch from `https://cdn.kernel.org/pub/linux/kernel/v<major>.x/linux-<ver>.tar.xz`.

Latest published & verified prebuilt release outputs (**`v0.8.1-WO-next-20261229`**, checksums in `build/SHA256SUMS.m90n-iot`):

| Artifact | Size | SHA-256 |
| --- | ---: | --- |
| `openros-karatan-m90n-iot-0.8.1-WO-next-20261229-x86_64.iso` | 51 MiB | `43a9a9cb649c080e0f58a0130b287c72229f898afd03e0ece84130ca07d4af7d` |
| `openros-karatan-m90n-iot-0.8.1-WO-next-20261229-x86_64-usb.img` | 128 MiB | `80d68d34d9c263528bd60ee28bfd3fa581dbb28329d1ecfff3972157e8d61838` |
| `openros-karatan-m90n-iot-0.8.1-WO-next-20261229-x86_64-usb.img.xz` | 39 MiB | `84572e594d6112474a0b31ed8357e3dcfad11e89e0f9f380ac8652b669af3b74` |
| `openros-karatan-m90n-iot-0.8.1-WO-next-20261229-x86_64.orospkg` | 42 MiB | `429e297611e8483136065748d3402fe8e20b2579c836c806a7c7b2b7ab36c07f` |
