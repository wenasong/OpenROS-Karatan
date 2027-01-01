#!/usr/bin/env bash
# OpenROS-Karatan Custom Image Builder for Lenovo ThinkCentre M90n-1 Nano IoT
# Produces:
#   1. Hybrid BIOS+UEFI ISO      : build/openros-karatan-m90n-iot-<ver>-x86_64.iso
#   2. Direct-Flash USB Installer: build/openros-karatan-m90n-iot-<ver>-x86_64-usb.img (.img.xz)
#   3. In-place Upgrade Package  : build/openros-karatan-m90n-iot-<ver>-x86_64.orospkg
#
# Hardware profile (Lenovo ThinkCentre M90n-1 Nano IoT, fanless Whiskey Lake-U):
#   - Monolithic Linux next-20261229 (linux-next) kernel (CONFIG_MODULES=n, zero enterprise PCI probe stalls)
#   - Built-in NICs: Intel I219-LM (e1000e), Realtek RTL8111H (r8169 + rtl8168h-2.fw),
#     SE30 IO Box 2x RTL8153B (r8152), optional M.2 Intel I225/I226-V (igc) & RTL8125B
#   - Dual M.2 NVMe / SATA AHCI, USB 3.2 Gen 2 (xHCI + UAS), dual front RS-232 + UEFI GOP
#   - Fanless thermal (Intel P-State, Coretemp, INT340x/PCH), Intel TCO watchdog, TPM 2.0
#   - FTLC default static C23 native helpers (openros-romon-tx/rx, openros-torch-cap, openros-rawio)

set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/.." && pwd)"
PROFILE_DIR="$HERE/m90n-iot"

KERNEL_VERSION="${KERNEL_VERSION:-next-20261229}"
case "$KERNEL_VERSION" in
    next-*)
        KERNEL_URL="${KERNEL_URL:-https://git.kernel.org/pub/scm/linux/kernel/git/next/linux-next.git/snapshot/linux-next-${KERNEL_VERSION}.tar.gz}"
        KERNEL_TARBALL_NAME="linux-next-${KERNEL_VERSION}.tar.gz"
        ;;
    *)
        KERNEL_MAJOR="${KERNEL_VERSION%%.*}"
        KERNEL_URL="${KERNEL_URL:-https://cdn.kernel.org/pub/linux/kernel/v${KERNEL_MAJOR}.x/linux-${KERNEL_VERSION}.tar.xz}"
        KERNEL_TARBALL_NAME="linux-${KERNEL_VERSION}.tar.xz"
        ;;
esac
CACHE="${OPENROS_RUST_CACHE:-$HOME/.cache/openros-rust}"
OUT="${ROOT}/build"
NPROC="${NPROC:-$(nproc 2>/dev/null || echo 4)}"
RUST_TARGET="${RUST_TARGET:-x86_64-unknown-linux-musl}"
PKG_VERSION="${PKG_VERSION:-$(awk -F'"' '/^version = / { print $2; exit }' "$ROOT/Cargo.toml")}"
PKG_VERSION="${PKG_VERSION:-0.8.11}"
RELEASE_SUFFIX="${RELEASE_SUFFIX:-WO}"
RELEASE_VERSION="${RELEASE_VERSION:-${PKG_VERSION}${RELEASE_SUFFIX:+-${RELEASE_SUFFIX}}-${KERNEL_VERSION}}"

ISO_NAME="${ISO_NAME:-openros-karatan-m90n-iot-${RELEASE_VERSION}-x86_64.iso}"
USB_IMG_NAME="${USB_IMG_NAME:-openros-karatan-m90n-iot-${RELEASE_VERSION}-x86_64-usb.img}"
PKG_NAME="${PKG_NAME:-openros-karatan-m90n-iot-${RELEASE_VERSION}-x86_64.orospkg}"

log() { printf '\033[1;36m==>\033[0m %s\n' "$*"; }
die() { printf '\033[1;31mERROR:\033[0m %s\n' "$*" >&2; exit 1; }

[ "$(uname -s)" = "Linux" ] || die "image/build-m90n-iot.sh must be run on Linux."
[ -d "$PROFILE_DIR" ] || die "Missing profile directory: $PROFILE_DIR"

missing=()
for cmd in cargo rustup curl tar make gcc flex bison bc xz cpio mksquashfs xorriso busybox sfdisk mkfs.vfat mmd mcopy grub-mkstandalone; do
    command -v "$cmd" >/dev/null 2>&1 || missing+=("$cmd")
done
if [ "${#missing[@]}" -gt 0 ]; then
    die "Missing host tools: ${missing[*]}. Install with: sudo apt-get install -y build-essential bc bison flex libelf-dev libssl-dev musl-tools busybox-static squashfs-tools xorriso isolinux syslinux-common grub-efi-amd64-bin grub-pc-bin mtools dosfstools fdisk e2fsprogs curl xz-utils cpio"
fi

mkdir -p "$CACHE" "$OUT"

if ! rustup target list --installed | grep -qx "$RUST_TARGET"; then
    log "Adding Rust target ${RUST_TARGET}..."
    rustup target add "$RUST_TARGET"
fi

BIN="$ROOT/target/${RUST_TARGET}/release/openrosd"
if [ "${SKIP_RUST_BUILD:-0}" = "1" ] && [ -x "$BIN" ]; then
    log "Skipping Rust build (SKIP_RUST_BUILD=1), reusing existing $BIN"
else
    log "Building static musl openrosd for ${RUST_TARGET}..."
    (cd "$ROOT" && cargo build --release --target "$RUST_TARGET" -p openrosd)
    [ -x "$BIN" ] || die "Expected binary not found at $BIN"
    strip "$BIN" 2>/dev/null || true
fi

log "Fetching Linux ${KERNEL_VERSION} source tarball from ${KERNEL_URL}..."
TARBALL="$CACHE/${KERNEL_TARBALL_NAME}"
if [ ! -f "$TARBALL" ]; then
    curl -fL "$KERNEL_URL" -o "${TARBALL}.tmp" \
        || { rm -f "${TARBALL}.tmp"; die "Failed to download ${KERNEL_URL}. Override with e.g. KERNEL_VERSION=next-20261229 (or a custom release version)"; }
    mv "${TARBALL}.tmp" "$TARBALL"
fi

KSRC="$CACHE/linux-${KERNEL_VERSION}"
if [ ! -f "$KSRC/Makefile" ]; then
    rm -rf "$KSRC" "${KSRC}.extract"
    mkdir -p "${KSRC}.extract"
    tar -xf "$TARBALL" --strip-components=1 -C "${KSRC}.extract"
    mv "${KSRC}.extract" "$KSRC"
fi

KBUILD="$CACHE/kbuild-m90n-iot-${KERNEL_VERSION}"
VMLINUZ="$OUT/vmlinuz-m90n-iot"
KCONF_STAMP="$KBUILD/.m90n-kconfig.sha256"
KCONF_HASH="$(sha256sum "$PROFILE_DIR/kernel.config" | awk '{print $1}')"

if [ -f "$KBUILD/arch/x86/boot/bzImage" ] && [ -f "$KCONF_STAMP" ] && [ "$(cat "$KCONF_STAMP")" = "$KCONF_HASH" ] && [ "${FORCE_KERNEL_REBUILD:-0}" != "1" ]; then
    log "Reusing up-to-date Lenovo M90n-1 IoT Linux ${KERNEL_VERSION} kernel ($VMLINUZ)"
    cp "$KBUILD/arch/x86/boot/bzImage" "$VMLINUZ"
else
    log "Configuring & compiling monolithic Linux ${KERNEL_VERSION} kernel for Lenovo M90n-1 IoT..."
    mkdir -p "$KBUILD"
    make -C "$KSRC" O="$KBUILD" x86_64_defconfig
    (cd "$KSRC" && KCONFIG_CONFIG="$KBUILD/.config" ./scripts/kconfig/merge_config.sh -m -O "$KBUILD" "$KBUILD/.config" "$PROFILE_DIR/kernel.config")
    make -C "$KSRC" O="$KBUILD" olddefconfig
    make -C "$KSRC" O="$KBUILD" -j"$NPROC" bzImage
    cp "$KBUILD/arch/x86/boot/bzImage" "$VMLINUZ"
    printf '%s\n' "$KCONF_HASH" > "$KCONF_STAMP"
fi
cp "$BIN" "$OUT/openrosd"

log "Fetching Realtek RTL8111H / RTL8125B NIC firmware blobs (M90n-1 IoT onboard + M.2)..."
FW_CACHE="$CACHE/firmware-m90n-iot"
mkdir -p "$FW_CACHE/rtl_nic"
FW_BASE="https://git.kernel.org/pub/scm/linux/kernel/git/firmware/linux-firmware.git/plain"
for f in rtl8168h-2.fw rtl8168h-1.fw rtl8125b-2.fw rtl8125a-3.fw; do
    dst="$FW_CACHE/rtl_nic/$f"
    if [ ! -s "$dst" ]; then
        curl -fsSL "$FW_BASE/rtl_nic/$f" -o "$dst" || rm -f "$dst"
    fi
done

log "Building Lenovo M90n-1 IoT BusyBox initramfs (NVMe-first + USB 3.2 UAS)..."
INITRD_DIR="$(mktemp -d)"
ROOTFS_DIR="$(mktemp -d)"
ISO_DIR="$(mktemp -d)"
trap 'rm -rf "$INITRD_DIR" "$ROOTFS_DIR" "$ISO_DIR"' EXIT

BUSYBOX="$(command -v busybox)"
mkdir -p "$INITRD_DIR"/{bin,sbin,proc,sys,dev,mnt,run,lib/firmware}
cp "$BUSYBOX" "$INITRD_DIR/bin/busybox"
chmod +x "$INITRD_DIR/bin/busybox"
for cmd in sh mount umount mkdir cat switch_root blkid sleep grep cut head tar sha256sum mv cp rm ls basename sync awk sed touch tr; do
    ln -sf busybox "$INITRD_DIR/bin/$cmd"
done
cp -r "$FW_CACHE/rtl_nic" "$INITRD_DIR/lib/firmware/" 2>/dev/null || true
cp "$PROFILE_DIR/initramfs-init" "$INITRD_DIR/init"
chmod +x "$INITRD_DIR/init"
(cd "$INITRD_DIR" && find . -print0 | cpio --null -ov --format=newc 2>/dev/null | xz --check=crc32 --lzma2=preset=9,dict=1MiB > "$OUT/initramfs-m90n-iot.cpio.xz")

log "Building Lenovo M90n-1 IoT minimal SquashFS rootfs..."
mkdir -p "$ROOTFS_DIR"/{bin,sbin,etc/openros,etc/dropbear,proc,sys,dev,run,rw,tmp,root,mnt/iso,lib/firmware}
cp -r "$FW_CACHE/rtl_nic" "$ROOTFS_DIR/lib/firmware/" 2>/dev/null || true
cp "$BIN" "$ROOTFS_DIR/bin/openrosd"
cp "$BUSYBOX" "$ROOTFS_DIR/bin/busybox"
chmod +x "$ROOTFS_DIR/bin/openrosd" "$ROOTFS_DIR/bin/busybox"
for cmd in sh setsid cttyhack sleep stty clear hostname date sync ip ping ping6 traceroute traceroute6 udhcpc sysctl brctl arp route mount umount mkdir cat ls ps dmesg kill killall awk sed tr chmod chown rm cp mv tail head grep cut blkid mkpasswd netstat reboot poweroff halt df dd stat blockdev fdisk syslogd timeout uname sha256sum tar; do
    ln -sf busybox "$ROOTFS_DIR/bin/$cmd"
done

bundle_bin_with_libs() {
    local bin_path="$1"
    local dst_path="$2"
    mkdir -p "$(dirname "$dst_path")"
    cp -L "$bin_path" "$dst_path"
    chmod +x "$dst_path"
    for lib in $({ ldd "$bin_path" 2>/dev/null || true; } | awk '{for(i=1;i<=NF;i++) if($i ~ /^\//) print $i}'); do
        if [ -f "$lib" ]; then
            mkdir -p "$ROOTFS_DIR$(dirname "$lib")"
            cp -L "$lib" "$ROOTFS_DIR$lib"
        fi
    done
    if [ -f /lib64/ld-linux-x86-64.so.2 ]; then
        mkdir -p "$ROOTFS_DIR/lib64"
        cp -L /lib64/ld-linux-x86-64.so.2 "$ROOTFS_DIR/lib64/ld-linux-x86-64.so.2"
    fi
}

# Bundle core router utilities and optional 4G/5G WWAN tools (QMI/MBIM/usb_modeswitch) from host
for pair in \
    "nft:/sbin/nft" \
    "ip:/sbin/ip" \
    "tc:/sbin/tc" \
    "bridge:/sbin/bridge" \
    "wg:/bin/wg" \
    "dropbear:/sbin/dropbear" \
    "dropbearkey:/bin/dropbearkey" \
    "sfdisk:/sbin/sfdisk" \
    "mkfs.ext4:/sbin/mkfs.ext4" \
    "mkfs.vfat:/sbin/mkfs.vfat" \
    "resize2fs:/sbin/resize2fs" \
    "resizepart:/sbin/resizepart" \
    "openssl:/usr/bin/openssl" \
    "curl:/usr/bin/curl" \
    "traceroute:/usr/bin/traceroute" \
    "tcpdump:/usr/bin/tcpdump" \
    "script:/usr/bin/script" \
    "qmicli:/usr/bin/qmicli" \
    "qmi-network:/usr/bin/qmi-network" \
    "mbimcli:/usr/bin/mbimcli" \
    "mbim-network:/usr/bin/mbim-network" \
    "usb_modeswitch:/usr/sbin/usb_modeswitch" \
    "tailscale:/usr/sbin/tailscale" \
    "tailscaled:/usr/sbin/tailscaled"; do
    cmd="${pair%%:*}"
    dst="${pair#*:}"
    if p="$(command -v "$cmd" 2>/dev/null || true)" && [ -n "$p" ] && [ -x "$p" ]; then
        bundle_bin_with_libs "$p" "$ROOTFS_DIR$dst"
        if [ "$cmd" = "ip" ]; then
            rm -f "$ROOTFS_DIR/bin/ip"
            ln -sf /sbin/ip "$ROOTFS_DIR/bin/ip"
        elif [ "$cmd" = "traceroute" ]; then
            rm -f "$ROOTFS_DIR/bin/traceroute"
            ln -sf /usr/bin/traceroute "$ROOTFS_DIR/bin/traceroute"
        fi
    fi
done
for proxy in /usr/libexec/qmi-proxy /usr/libexec/mbim-proxy /usr/lib/libqmi/qmi-proxy /usr/lib/libmbim/mbim-proxy; do
    if [ -x "$proxy" ]; then
        bundle_bin_with_libs "$proxy" "$ROOTFS_DIR$proxy"
    fi
done

[ -f /etc/mke2fs.conf ] && cp -L /etc/mke2fs.conf "$ROOTFS_DIR/etc/mke2fs.conf"
if [ -f /etc/ssl/certs/ca-certificates.crt ]; then
    mkdir -p "$ROOTFS_DIR/etc/ssl/certs"
    cp -L /etc/ssl/certs/ca-certificates.crt "$ROOTFS_DIR/etc/ssl/certs/ca-certificates.crt"
fi
for nsslib in /lib/x86_64-linux-gnu/libnss_dns.so.2 /lib/x86_64-linux-gnu/libnss_files.so.2 /lib/x86_64-linux-gnu/libresolv.so.2 \
              /usr/lib/x86_64-linux-gnu/libnss_dns.so.2 /usr/lib/x86_64-linux-gnu/libnss_files.so.2 /usr/lib/x86_64-linux-gnu/libresolv.so.2; do
    if [ -f "$nsslib" ] && [ ! -e "$ROOTFS_DIR$nsslib" ]; then
        mkdir -p "$ROOTFS_DIR$(dirname "$nsslib")"
        cp -L "$nsslib" "$ROOTFS_DIR$nsslib"
    fi
done

# Optional enterprise routing / VPN daemons if installed on build host
if [ -x /usr/sbin/bird ]; then
    mkdir -p "$ROOTFS_DIR/usr/sbin" "$ROOTFS_DIR/etc/bird" "$ROOTFS_DIR/run/bird"
    bundle_bin_with_libs /usr/sbin/bird "$ROOTFS_DIR/usr/sbin/bird"
    [ -x /usr/sbin/birdc ] && bundle_bin_with_libs /usr/sbin/birdc "$ROOTFS_DIR/usr/sbin/birdc"
    cat > "$ROOTFS_DIR/etc/bird/bird.conf" <<'EOF'
log "/run/openros-bird.log" { info, warning, error, fatal };
router id 10.255.0.1;
protocol device { scan time 10; }
protocol direct { ipv4; ipv6; }
protocol kernel { learn; ipv4 { import all; export all; }; }
protocol kernel { learn; ipv6 { import all; export all; }; }
include "/rw/etc/bird-custom.conf";
EOF
fi
if [ -x /usr/lib/frr/zebra ] && [ -x /usr/bin/vtysh ]; then
    mkdir -p "$ROOTFS_DIR/usr/lib/frr" "$ROOTFS_DIR/usr/bin" "$ROOTFS_DIR/etc/frr" "$ROOTFS_DIR/var/run/frr"
    for d in mgmtd zebra ospfd bfdd ldpd; do
        [ -x "/usr/lib/frr/$d" ] && bundle_bin_with_libs "/usr/lib/frr/$d" "$ROOTFS_DIR/usr/lib/frr/$d"
    done
    bundle_bin_with_libs /usr/bin/vtysh "$ROOTFS_DIR/usr/bin/vtysh"
    [ -d /usr/share/yang ] && mkdir -p "$ROOTFS_DIR/usr/share" && cp -a /usr/share/yang "$ROOTFS_DIR/usr/share/yang"
fi

# Build and install FTLC default static native helpers (openros-romon-tx/rx, openros-torch-cap, openros-rawio)
log "Building FTLC native static C23 helpers into rootfs /sbin..."
bash "$ROOT/native/build-ftlc.sh" "$ROOTFS_DIR/sbin"

# Install dedicated Lenovo M90n-1 IoT NVMe installer & boot assets
cp "$PROFILE_DIR/openros-m90n-install" "$ROOTFS_DIR/sbin/openros-m90n-install"
chmod +x "$ROOTFS_DIR/sbin/openros-m90n-install"

mkdir -p "$ROOTFS_DIR/usr/lib/openros-boot"
cp "$PROFILE_DIR/grub.cfg" "$ROOTFS_DIR/usr/lib/openros-boot/grub.cfg"
if [ -f /usr/lib/grub/i386-pc/boot.img ] && command -v grub-mkimage >/dev/null 2>&1; then
    cp /usr/lib/grub/i386-pc/boot.img "$ROOTFS_DIR/usr/lib/openros-boot/boot.img"
    grub-mkimage -O i386-pc -p "(hd0,msdos1)/boot/grub" \
        -o "$ROOTFS_DIR/usr/lib/openros-boot/core.img" \
        biosdisk part_msdos part_gpt fat ext2 iso9660 normal linux configfile search search_fs_file search_label test true
fi
grub-mkstandalone -O x86_64-efi \
    --locales="" --themes="" --fonts="" \
    --modules="part_msdos part_gpt fat iso9660 ext2 normal linux configfile search search_fs_file search_label test true all_video efi_gop efi_uga" \
    -o "$ROOTFS_DIR/usr/lib/openros-boot/BOOTX64.EFI" \
    "boot/grub/grub.cfg=$PROFILE_DIR/grub.cfg"

# Generate WebFig self-signed TLS cert
if command -v openssl >/dev/null 2>&1; then
    openssl req -x509 -newkey rsa:2048 -nodes \
        -keyout "$ROOTFS_DIR/etc/openros/webfig.key" \
        -out "$ROOTFS_DIR/etc/openros/webfig.crt" \
        -days 3650 -subj "/CN=OpenROS-M90n-IoT" 2>/dev/null
    chmod 600 "$ROOTFS_DIR/etc/openros/webfig.key"
fi

# Bundle LICENSE & THIRD_PARTY_NOTICES.md so binary distributions carry all required MIT notices
mkdir -p "$ROOTFS_DIR/usr/share/doc/openros"
[ -f "$ROOT/LICENSE" ] && cp "$ROOT/LICENSE" "$ROOTFS_DIR/usr/share/doc/openros/LICENSE"
[ -f "$ROOT/THIRD_PARTY_NOTICES.md" ] && cp "$ROOT/THIRD_PARTY_NOTICES.md" "$ROOTFS_DIR/usr/share/doc/openros/THIRD_PARTY_NOTICES.md"

cat > "$ROOTFS_DIR/etc/openros/release" <<EOF
RELEASE_VERSION=${RELEASE_VERSION}
UPSTREAM_VERSION=${PKG_VERSION}
RELEASE_SUFFIX=${RELEASE_SUFFIX}
KERNEL_VERSION=${KERNEL_VERSION}
BOARD=lenovo-m90n-1-iot
ARCH=x86_64
EOF
cat > "$ROOTFS_DIR/etc/openros/m90n-iot-profile" <<EOF
BOARD=lenovo-m90n-1-iot
RELEASE_VERSION=${RELEASE_VERSION}
UPSTREAM_VERSION=${PKG_VERSION}
KERNEL_VERSION=${KERNEL_VERSION}
EOF

# Embedded CycloneDX SBOM
if command -v python3 >/dev/null 2>&1 && [ -f "$ROOT/scripts/cve_kev_audit.py" ]; then
    python3 "$ROOT/scripts/cve_kev_audit.py" \
        --repo-root "$ROOT" \
        --generate-sbom \
        --sbom-out "$ROOTFS_DIR/etc/openros/sbom.json" || true
fi

# Minimal /etc files
cat > "$ROOTFS_DIR/etc/passwd" <<'EOF'
root:!:0:0:root:/root:/sbin/nologin
admin::1000:1000:OpenROS Administrator:/run/openros-ssh/admin:/bin/openrosd-ssh-shell
EOF
cat > "$ROOTFS_DIR/etc/group" <<'EOF'
root:x:0:
openros:x:1000:admin
EOF
cat > "$ROOTFS_DIR/etc/shells" <<'EOF'
/bin/sh
/bin/openrosd-ssh-shell
EOF
cat > "$ROOTFS_DIR/etc/nsswitch.conf" <<'EOF'
passwd: files
group: files
hosts: files dns
protocols: files
services: files
EOF
[ -f /etc/protocols ] && cp -L /etc/protocols "$ROOTFS_DIR/etc/protocols"
[ -f /etc/services ] && cp -L /etc/services "$ROOTFS_DIR/etc/services"

cat > "$ROOTFS_DIR/bin/openrosd-ssh-shell" <<'EOF'
#!/bin/sh
export PATH=/bin:/sbin:/usr/bin:/usr/sbin
export HOME="${HOME:-/tmp}"
export TERM="${TERM:-xterm-256color}"
export OPENROS_CONFIG=/rw/etc/openros/config.json
export OPENROS_IPC_SOCKET=/run/openrosd.sock
if [ "$1" = "-c" ] && [ -n "$2" ]; then
    case "$2" in
        /usr/libexec/sftp-server|/usr/lib/openssh/sftp-server|/usr/lib/sftp-server|internal-sftp)
            [ -x /usr/lib/sftp-server ] && exec /usr/lib/sftp-server -d /rw/files
            echo "error: sftp-server not installed" >&2
            exit 1
            ;;
        scp\ *|/usr/bin/scp\ *)
            case "$2" in
                *[\;\|\&\`\$\<\>\(\)\{\}\"\'\\]* )
                    echo "error: invalid characters in scp command" >&2
                    exit 1
                    ;;
            esac
            mkdir -p /rw/files && cd /rw/files || exit 1
            SCP_BIN="/usr/bin/scp"
            [ -x "$SCP_BIN" ] || SCP_BIN="$(command -v scp 2>/dev/null || true)"
            [ -x "$SCP_BIN" ] || { echo "error: scp not installed" >&2; exit 1; }
            SCP_UPLOAD=0
            FIRST=1
            set -f
            # shellcheck disable=SC2086
            set -- $2
            set +f
            CMD="$1"; shift
            [ "$CMD" = "scp" ] || [ "$CMD" = "/usr/bin/scp" ] || { echo "error: invalid scp command" >&2; exit 1; }
            ARGS_OK=1
            PATH_COUNT=0
            for tok in "$@"; do
                case "$tok" in
                    -f|-r|-p|-d|-O|-v) ;;
                    -t) SCP_UPLOAD=1 ;;
                    -*) echo "error: disallowed scp option '$tok'" >&2; exit 1 ;;
                    *)
                        PATH_COUNT=$((PATH_COUNT + 1))
                        case "$tok" in
                            *..*|-*) echo "error: path traversal not allowed" >&2; exit 1 ;;
                            /*)
                                case "$tok" in
                                    /rw/files|/rw/files/*) ;;
                                    *) echo "error: scp path must remain inside /rw/files" >&2; exit 1 ;;
                                esac
                                ;;
                        esac
                        REAL_P="$(readlink -f "$tok" 2>/dev/null || true)"
                        if [ -n "$REAL_P" ]; then
                            case "$REAL_P" in
                                /rw/files|/rw/files/*) ;;
                                *) echo "error: scp target escapes /rw/files" >&2; exit 1 ;;
                            esac
                        fi
                        ;;
                esac
            done
            [ "$PATH_COUNT" -ge 1 ] || { echo "error: missing scp target path" >&2; exit 1; }
            if [ "$SCP_UPLOAD" = "1" ]; then
                CUR_USER="$(id -un 2>/dev/null || echo '')"
                if [ -n "$CUR_USER" ] && [ "$CUR_USER" != "admin" ] && [ "$CUR_USER" != "root" ]; then
                    if /bin/openrosd exec "/user print" 2>/dev/null | grep -E " ${CUR_USER}[[:space:]]+read([[:space:]]|$)" >/dev/null 2>&1; then
                        echo "error: not enough permissions for upload" >&2
                        exit 1
                    fi
                fi
            fi
            exec "$SCP_BIN" "$@"
            ;;
    esac
    exec /bin/openrosd exec "$2"
fi
exec /bin/openrosd cli
EOF
chmod +x "$ROOTFS_DIR/bin/openrosd-ssh-shell"
ln -sf /rw/files "$ROOTFS_DIR/files"

# BusyBox udhcpc hook script
cat > "$ROOTFS_DIR/sbin/openros-dhcp-hook" <<'EOF'
#!/bin/sh
IP_BIN="/sbin/ip"
[ -x "$IP_BIN" ] || IP_BIN="ip"
CFG="/run/openros-dhcp-${interface}.cfg"
STATE="/run/openros-dhcp-${interface}.state"
ADD_DEFAULT_ROUTE=yes
USE_PEER_DNS=yes
STATIC_ADDRS=""
[ -f "$CFG" ] && . "$CFG"
OLD_ADDR=""
OLD_GW=""
if [ -f "$STATE" ]; then
    OLD_ADDR="$(sed -n 's/^address=//p' "$STATE" | head -n 1)"
    OLD_GW="$(sed -n 's/^gateway=//p' "$STATE" | head -n 1)"
fi
is_static_addr() {
    case " $STATIC_ADDRS " in *" $1 "*) return 0 ;; *) return 1 ;; esac
}
case "$1" in
    deconfig)
        [ -n "$OLD_ADDR" ] && ! is_static_addr "$OLD_ADDR" && "$IP_BIN" addr del "$OLD_ADDR" dev "$interface" 2>/dev/null || true
        [ -n "$OLD_GW" ] && "$IP_BIN" route del default via "$OLD_GW" dev "$interface" proto 16 2>/dev/null || true
        "$IP_BIN" link set "$interface" up 2>/dev/null || true
        printf 'status=searching\naddress=\ngateway=\n' > "$STATE"
        ;;
    bound|renew)
        MASK="${mask:-${subnet:-24}}"
        NEW_ADDR="${ip}/${MASK}"
        "$IP_BIN" link set "$interface" up 2>/dev/null || true
        [ -n "$OLD_ADDR" ] && [ "$OLD_ADDR" != "$NEW_ADDR" ] && ! is_static_addr "$OLD_ADDR" && "$IP_BIN" addr del "$OLD_ADDR" dev "$interface" 2>/dev/null || true
        "$IP_BIN" addr replace "$NEW_ADDR" dev "$interface" 2>/dev/null || true
        GW=""
        if [ -n "$router" ]; then
            GW="$(echo "$router" | awk '{print $1}')"
            if [ "$ADD_DEFAULT_ROUTE" = "yes" ]; then
                [ -n "$OLD_GW" ] && [ "$OLD_GW" != "$GW" ] && "$IP_BIN" route del default via "$OLD_GW" dev "$interface" proto 16 2>/dev/null || true
                "$IP_BIN" route replace default via "$GW" dev "$interface" proto 16 metric 1 2>/dev/null || \
                "$IP_BIN" route replace default via "$GW" dev "$interface" proto 16 metric 1 onlink 2>/dev/null || true
            fi
        fi
        if [ "$USE_PEER_DNS" = "yes" ] && [ -n "$dns" ]; then
            : > /etc/resolv.conf
            for d in $dns; do echo "nameserver $d" >> /etc/resolv.conf; done
        fi
        printf 'status=bound\naddress=%s\ngateway=%s\n' "$NEW_ADDR" "$GW" > "$STATE"
        ;;
esac
exit 0
EOF
chmod +x "$ROOTFS_DIR/sbin/openros-dhcp-hook"

# M90n-1 IoT PID 1 /sbin/init (fanless thermal/power governor, dual tty1+ttyS0, NVMe auto-installer hook)
cat > "$ROOTFS_DIR/sbin/init" <<'EOF'
#!/bin/sh
export PATH=/bin:/sbin:/usr/bin:/usr/sbin
export HOME=/root
export OPENROS_CONFIG=/rw/etc/openros/config.json
export OPENROS_IPC_SOCKET=/run/openrosd.sock

mkdir -p /dev/pts /rw/etc/openros /rw/etc/dropbear /rw/files /rw/packages /rw/upgrade /run/openros-ssh/admin/.ssh /etc/openros/packages.d /run/bird /etc/bird /run/frr /var/run/frr /etc/frr
# /etc is a tmpfs overlay: keep the SSH host keys on /rw so they survive a reboot
chmod 700 /rw/etc/openros /rw/etc/dropbear 2>/dev/null || true
mount -o bind /rw/etc/dropbear /etc/dropbear 2>/dev/null || true
chown 1000:1000 /rw/files 2>/dev/null || true
chmod 750 /rw/files 2>/dev/null || true
chown -R 1000:1000 /run/openros-ssh/admin 2>/dev/null || true
mount -t devpts devpts /dev/pts 2>/dev/null || true
hostname OpenROS-M90n-IoT 2>/dev/null || true
ip link set lo up 2>/dev/null || true
dmesg -n 1 2>/dev/null || true
syslogd -O /run/openros-syslog.log -s 256 2>/dev/null || true

set_oom_adj() {
    [ -w /proc/self/oom_score_adj ] && echo "$1" > /proc/self/oom_score_adj 2>/dev/null || true
}

echo "Booting OpenROS-Karatan for Lenovo ThinkCentre M90n-1 Nano IoT (Linux next-20261229)..."

# Fanless Whiskey Lake-U tuning: balanced schedutil/powersave P-State EPP to keep chassis cool 24/7
for epp in /sys/devices/system/cpu/cpufreq/policy*/energy_performance_preference; do
    [ -w "$epp" ] && echo "balance_performance" > "$epp" 2>/dev/null || true
done

# Enable MPLS & router hardening sysctls
[ -w /proc/sys/net/mpls/platform_labels ] && echo 1048575 > /proc/sys/net/mpls/platform_labels 2>/dev/null || true
for kv in \
    "net/ipv4/tcp_syncookies=1" \
    "net/ipv4/conf/all/accept_redirects=0" \
    "net/ipv4/conf/default/accept_redirects=0" \
    "net/ipv4/conf/all/send_redirects=0" \
    "net/ipv4/conf/default/send_redirects=0" \
    "net/ipv4/conf/all/accept_source_route=0" \
    "net/ipv4/conf/default/accept_source_route=0" \
    "net/ipv4/icmp_echo_ignore_broadcasts=1" \
    "net/ipv4/icmp_ignore_bogus_error_responses=1" \
    "net/ipv4/conf/all/rp_filter=2" \
    "net/ipv4/conf/default/rp_filter=2" \
    "net/ipv6/conf/all/accept_redirects=0" \
    "net/ipv6/conf/default/accept_redirects=0"; do
    k="${kv%%=*}"; v="${kv#*=}"
    [ -w "/proc/sys/$k" ] && echo "$v" > "/proc/sys/$k" 2>/dev/null || true
done

# If booted via GRUB "Install OpenROS-Karatan to Lenovo M90n-1 Internal NVMe SSD", run installer first
if [ -f /run/openros-auto-install-nvme ]; then
    echo ""
    echo ">>> Launching Lenovo M90n-1 IoT NVMe Installer..."
    /sbin/openros-m90n-install || true
    echo ">>> Installer finished. Starting OpenROS-Karatan runtime (run '/sbin/openros-m90n-install' or '/system reboot')..."
fi

/bin/openrosd boot-init || true

# Start Dropbear SSH server (TCP 22)
if [ -x /sbin/dropbear ]; then
    (
        set_oom_adj -500
        while true; do
            DB_FLAGS="-F -E -R -w -p 22"
            [ ! -f /rw/etc/openros/.admin-password-set ] && DB_FLAGS="$DB_FLAGS -B"
            /sbin/dropbear $DB_FLAGS >/run/openros-ssh.log 2>&1 || true
            sleep 2
        done
    ) &
fi

# Start BIRD 3 / FRR if bundled
[ -x /usr/sbin/bird ] && ( set_oom_adj -200; exec /usr/sbin/bird -c /etc/bird/bird.conf -s /run/bird/bird.ctl -P /run/bird/bird.pid >/dev/null 2>&1 ) || true
if [ -x /usr/lib/frr/zebra ]; then
    (
        set_oom_adj -200
        [ -x /usr/lib/frr/mgmtd ] && /usr/lib/frr/mgmtd -d -u root -g root -A 127.0.0.1 --log file:/run/openros-frr.log >/dev/null 2>&1 || true
        /usr/lib/frr/zebra -d -u root -g root -A 127.0.0.1 --log file:/run/openros-frr.log >/dev/null 2>&1 || true
        [ -x /usr/lib/frr/ospfd ] && /usr/lib/frr/ospfd -d -u root -g root -A 127.0.0.1 --log file:/run/openros-frr.log >/dev/null 2>&1 || true
    )
fi

# Start unified OpenROS daemon (WinBox 8291, WebFig/REST 80, API 8728, MNDP, DNS, DHCP, RoMON, Torch)
(
    export OPENROS_ALLOW_INSECURE_LAN=1
    set_oom_adj -500
    while true; do
        /bin/openrosd serve --socket /run/openrosd.sock >/run/openrosd.log 2>&1 || true
        sleep 2
    done
) &

i=0
while [ ! -S /run/openrosd.sock ] && [ "$i" -lt 30 ]; do
    sleep 1 2>/dev/null || true
    i=$((i + 1))
done

spawn_cli() {
    tty_dev="$1"
    term_type="$2"
    (
        export TERM="$term_type"
        while true; do
            setsid -c /bin/openrosd cli --login <"$tty_dev" >"$tty_dev" 2>&1 || true
            sleep 1
        done
    ) &
}

[ -c /dev/tty1 ] && spawn_cli /dev/tty1 linux
[ -c /dev/ttyS0 ] && stty -F /dev/ttyS0 >/dev/null 2>&1 && spawn_cli /dev/ttyS0 vt100

while true; do
    wait || sleep 5
done
EOF
chmod +x "$ROOTFS_DIR/sbin/init"

log "Compressing SquashFS rootfs (xz)..."
mksquashfs "$ROOTFS_DIR" "$OUT/system-m90n-iot.sqfs" -comp xz -noappend -quiet

# 1. Assemble Hybrid BIOS + UEFI ISO
log "Assembling Lenovo M90n-1 IoT Hybrid BIOS/UEFI ISO (${ISO_NAME})..."
mkdir -p "$ISO_DIR/boot/isolinux" "$ISO_DIR/boot/grub" "$ISO_DIR/EFI/BOOT"
cp "$VMLINUZ" "$ISO_DIR/boot/vmlinuz"
cp "$OUT/initramfs-m90n-iot.cpio.xz" "$ISO_DIR/boot/initramfs.cpio.xz"
cp "$OUT/system-m90n-iot.sqfs" "$ISO_DIR/boot/system.sqfs"
cp "$PROFILE_DIR/grub.cfg" "$ISO_DIR/boot/grub/grub.cfg"
cp "$PROFILE_DIR/isolinux.cfg" "$ISO_DIR/boot/isolinux/isolinux.cfg"
cp "$ROOTFS_DIR/usr/lib/openros-boot/BOOTX64.EFI" "$ISO_DIR/EFI/BOOT/BOOTX64.EFI"

ISOLINUX_BIN="/usr/lib/ISOLINUX/isolinux.bin"
LDLINUX_C32="/usr/lib/syslinux/modules/bios/ldlinux.c32"
[ -f "$ISOLINUX_BIN" ] || die "Missing $ISOLINUX_BIN"
[ -f "$LDLINUX_C32" ] || die "Missing $LDLINUX_C32"
cp "$ISOLINUX_BIN" "$LDLINUX_C32" "$ISO_DIR/boot/isolinux/"

EFI_BYTES="$(stat -c%s "$ISO_DIR/EFI/BOOT/BOOTX64.EFI")"
EFI_MB=$(( (EFI_BYTES / 1048576) + 4 ))
[ "$EFI_MB" -lt 8 ] && EFI_MB=8
truncate -s "${EFI_MB}M" "$ISO_DIR/boot/efiboot.img"
mkfs.vfat -n OPENROSEFI "$ISO_DIR/boot/efiboot.img" >/dev/null
mmd -i "$ISO_DIR/boot/efiboot.img" ::/EFI ::/EFI/BOOT
mcopy -i "$ISO_DIR/boot/efiboot.img" "$ISO_DIR/EFI/BOOT/BOOTX64.EFI" ::/EFI/BOOT/BOOTX64.EFI

ISOHDPFX="/usr/lib/ISOLINUX/isohdpfx.bin"
XORRISO_MBR_ARGS=()
[ -f "$ISOHDPFX" ] && XORRISO_MBR_ARGS=(-isohybrid-mbr "$ISOHDPFX")

xorriso -as mkisofs \
    -o "$OUT/$ISO_NAME" \
    "${XORRISO_MBR_ARGS[@]}" \
    -b boot/isolinux/isolinux.bin \
    -c boot/isolinux/boot.cat \
    -no-emul-boot -boot-load-size 4 -boot-info-table \
    -eltorito-alt-boot -e boot/efiboot.img -no-emul-boot -isohybrid-gpt-basdat \
    -R -J -V "OPENROS-M90N" \
    "$ISO_DIR"

# 2. Assemble Direct-Flash UEFI + BIOS USB Installer Image (.img + .img.xz)
log "Assembling Lenovo M90n-1 IoT Direct-Flash USB Installer Image (${USB_IMG_NAME})..."
USB_STAGE="$(mktemp -d)"
PAYLOAD_BYTES=$(( $(stat -c%s "$VMLINUZ") + $(stat -c%s "$OUT/initramfs-m90n-iot.cpio.xz") + $(stat -c%s "$OUT/system-m90n-iot.sqfs") + $(stat -c%s "$ISO_DIR/EFI/BOOT/BOOTX64.EFI") ))
USB_MB="${USB_IMG_SIZE_MB:-$(( (PAYLOAD_BYTES / 1048576) + 64 ))}"
[ "$USB_MB" -lt 128 ] && USB_MB=128

USB_RAW="$OUT/$USB_IMG_NAME"
P1_IMG="$USB_STAGE/p1.vfat"
P1_START=2048
TOTAL_SECTORS=$(( USB_MB * 2048 ))
P1_SECTORS=$(( TOTAL_SECTORS - P1_START - 64 )) # leave room for backup GPT header

rm -f "$USB_RAW" "${USB_RAW}.xz"
truncate -s "${USB_MB}M" "$USB_RAW"
# GPT with FAT32 EFI System Partition (UEFI native on ThinkCentre M90n-1 IoT)
sfdisk -q "$USB_RAW" <<EOF >/dev/null
label: gpt
start=${P1_START}, size=${P1_SECTORS}, type=U, name="OPENROSM90N"
EOF

truncate -s $(( P1_SECTORS * 512 )) "$P1_IMG"
mkfs.vfat -F 32 -n OPENROSM90N "$P1_IMG" >/dev/null
mmd -i "$P1_IMG" ::/boot ::/boot/grub ::/EFI ::/EFI/BOOT
mcopy -i "$P1_IMG" "$VMLINUZ" ::/boot/vmlinuz
mcopy -i "$P1_IMG" "$OUT/initramfs-m90n-iot.cpio.xz" ::/boot/initramfs.cpio.xz
mcopy -i "$P1_IMG" "$OUT/system-m90n-iot.sqfs" ::/boot/system.sqfs
mcopy -i "$P1_IMG" "$PROFILE_DIR/grub.cfg" ::/boot/grub/grub.cfg
mcopy -i "$P1_IMG" "$ISO_DIR/EFI/BOOT/BOOTX64.EFI" ::/EFI/BOOT/BOOTX64.EFI
dd if="$P1_IMG" of="$USB_RAW" bs=512 seek="$P1_START" conv=notrunc status=none
rm -rf "$USB_STAGE"

log "Compressing USB image (${USB_IMG_NAME}.xz)..."
xz -T0 -6 -k -f "$USB_RAW"

# 3. Assemble In-place Upgrade Package (.orospkg)
log "Building M90n-1 IoT upgrade package (${PKG_NAME})..."
PKG_STAGE="$(mktemp -d)"
cp "$OUT/system-m90n-iot.sqfs" "$PKG_STAGE/system.sqfs"
cp "$VMLINUZ" "$PKG_STAGE/vmlinuz"
cp "$OUT/initramfs-m90n-iot.cpio.xz" "$PKG_STAGE/initramfs.cpio.xz"
cp "$PROFILE_DIR/grub.cfg" "$PKG_STAGE/grub.cfg"
cp "$ISO_DIR/EFI/BOOT/BOOTX64.EFI" "$PKG_STAGE/BOOTX64.EFI"
cat > "$PKG_STAGE/manifest.env" <<EOF
KIND=system
NAME=routeros
VERSION=${RELEASE_VERSION}-m90n-iot
UPSTREAM_VERSION=${PKG_VERSION}
ARCH=x86_64
BOARD=lenovo-m90n-1-iot
BUILD_TIME=$(date -u +%s)
KERNEL_VERSION=${KERNEL_VERSION}
DESCRIPTION="OpenROS-Karatan Custom System for Lenovo ThinkCentre M90n-1 Nano IoT (${RELEASE_VERSION})"
EOF
(cd "$PKG_STAGE" && sha256sum system.sqfs vmlinuz initramfs.cpio.xz grub.cfg BOOTX64.EFI manifest.env > SHA256SUMS)
tar -cf "$OUT/$PKG_NAME" -C "$PKG_STAGE" manifest.env SHA256SUMS system.sqfs vmlinuz initramfs.cpio.xz grub.cfg BOOTX64.EFI
rm -rf "$PKG_STAGE"

(cd "$OUT" && sha256sum "$ISO_NAME" "$USB_IMG_NAME" "${USB_IMG_NAME}.xz" "$PKG_NAME" > SHA256SUMS.m90n-iot)
log "Lenovo ThinkCentre M90n-1 Nano IoT build complete!"
(cd "$OUT" && ls -lh "$ISO_NAME" "$USB_IMG_NAME" "${USB_IMG_NAME}.xz" "$PKG_NAME" SHA256SUMS.m90n-iot)
