#!/usr/bin/env bash
# OpenROS-Rust hybrid BIOS/UEFI ISO image builder
# Targets: Linux next-20261229 (linux-next, or custom KERNEL_VERSION override) + static musl openrosd + BusyBox initramfs + SquashFS/OverlayFS.
# Run on a Linux x86_64 host (Ubuntu/Debian/WSL2) as root.

set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/.." && pwd)"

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
ISO_NAME="${ISO_NAME:-openros-rust-${RELEASE_VERSION}-x86_64.iso}"

log() { printf '\033[1;32m==>\033[0m %s\n' "$*"; }
die() { printf '\033[1;31mERROR:\033[0m %s\n' "$*" >&2; exit 1; }

[ "$(uname -s)" = "Linux" ] || die "image/build.sh must be run on Linux (or WSL2)."

user_home="$(getent passwd "${SUDO_USER:-root}" | cut -d: -f6)"
if [ -x "$user_home/.cargo/bin/rustup" ]; then
    export PATH="$user_home/.cargo/bin:$PATH"
    export RUSTUP_HOME="${RUSTUP_HOME:-$user_home/.rustup}"
fi

missing=()
for cmd in cargo rustup curl tar make gcc flex bison bc xz cpio mksquashfs xorriso busybox openssl; do
    command -v "$cmd" >/dev/null 2>&1 || missing+=("$cmd")
done
if [ "${#missing[@]}" -gt 0 ]; then
    die "Missing host tools: ${missing[*]}. On Ubuntu/Debian run: sudo apt-get update && sudo apt-get install -y build-essential bc bison flex libelf-dev libssl-dev musl-tools busybox-static squashfs-tools xorriso isolinux syslinux-common grub-efi-amd64-bin mtools dosfstools curl xz-utils cpio"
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

log "Building static package signature verifier (openros-verify) for ${RUST_TARGET}..."
(cd "$ROOT" && cargo build --release --target "$RUST_TARGET" -p openros-verify)
VERIFY_BIN="$ROOT/target/${RUST_TARGET}/release/openros-verify"
[ -x "$VERIFY_BIN" ] || die "Expected verifier binary not found at $VERIFY_BIN"
strip "$VERIFY_BIN" 2>/dev/null || true

# Ed25519 package signing key: OPENROS_PKG_SIGN_KEY (release key) > cached key > new dev key.
PKG_SIGN_KEY="${OPENROS_PKG_SIGN_KEY:-$CACHE/pkg-signing.key}"
if [ ! -f "$PKG_SIGN_KEY" ]; then
    mkdir -p "$(dirname "$PKG_SIGN_KEY")"
    (umask 077; openssl genpkey -algorithm ED25519 -out "$PKG_SIGN_KEY") >/dev/null 2>&1 \
        || die "Failed to generate package signing key at $PKG_SIGN_KEY"
    log "Generated new Ed25519 package signing key: $PKG_SIGN_KEY (set OPENROS_PKG_SIGN_KEY for release builds)"
fi
PKG_PUBKEY_HEX="$(openssl pkey -in "$PKG_SIGN_KEY" -pubout -outform DER 2>/dev/null | tail -c 32 | od -An -tx1 | tr -d ' \n')"
[ "${#PKG_PUBKEY_HEX}" = "64" ] || die "Could not derive Ed25519 public key from $PKG_SIGN_KEY"
printf '%s\n' "$PKG_PUBKEY_HEX" > "$OUT/pkg-pubkey.hex"
log "Package signing public key: $PKG_PUBKEY_HEX"

log "Fetching Linux ${KERNEL_VERSION} from ${KERNEL_URL}..."
TARBALL="$CACHE/${KERNEL_TARBALL_NAME}"
if [ ! -f "$TARBALL" ]; then
    curl -fL "$KERNEL_URL" -o "${TARBALL}.tmp" \
        || { rm -f "${TARBALL}.tmp"; die "Failed to download ${KERNEL_URL}. Override with e.g. KERNEL_VERSION=next-20261229 (or a release version) sudo -E bash image/build.sh"; }
    mv "${TARBALL}.tmp" "$TARBALL"
fi

KSRC="$CACHE/linux-${KERNEL_VERSION}"
if [ ! -f "$KSRC/Makefile" ]; then
    rm -rf "$KSRC" "${KSRC}.extract"
    mkdir -p "${KSRC}.extract"
    tar -xf "$TARBALL" --strip-components=1 -C "${KSRC}.extract"
    mv "${KSRC}.extract" "$KSRC"
fi

VMLINUZ="$OUT/vmlinuz"
KMOD_CACHE="$CACHE/kmods-${KERNEL_VERSION}"
KCONF_STAMP="$KSRC/.openros-kconfig.sha256"
KCONF_HASH="$(cat "$HERE/kernel.config" "$HERE/build.sh" | sha256sum | awk '{print $1}')"
if [ -f "$VMLINUZ" ] && [ -d "$KMOD_CACHE/lib/modules" ] && [ -f "$KCONF_STAMP" ] && [ "$(cat "$KCONF_STAMP")" = "$KCONF_HASH" ] && [ "${FORCE_KERNEL_REBUILD:-0}" != "1" ]; then
    log "Reusing up-to-date Linux ${KERNEL_VERSION} kernel image & modules ($VMLINUZ)"
    cp "$KSRC/arch/x86/boot/bzImage" "$VMLINUZ"
else
    log "Configuring and compiling Linux ${KERNEL_VERSION} with image/kernel.config..."
    make -C "$KSRC" x86_64_defconfig
    (cd "$KSRC" && ./scripts/kconfig/merge_config.sh -m .config "$HERE/kernel.config")
    make -C "$KSRC" olddefconfig
    # AWS EC2 Nitro needs ENA networking and NVMe EBS in the kernel itself:
    # olddefconfig can silently drop a symbol whose dependencies are unmet,
    # which would produce an image that boots without its only NIC/root disk.
    for cfg in CONFIG_NET_VENDOR_AMAZON CONFIG_ENA_ETHERNET CONFIG_NVME_CORE CONFIG_BLK_DEV_NVME; do
        grep -qx "${cfg}=y" "$KSRC/.config" || die "Required built-in kernel option ${cfg}=y is missing after olddefconfig (AWS EC2 Nitro support)"
    done
    make -C "$KSRC" -j"$NPROC" bzImage modules
    cp "$KSRC/arch/x86/boot/bzImage" "$VMLINUZ"
    rm -rf "$KMOD_CACHE"
    mkdir -p "$KMOD_CACHE"
    make -C "$KSRC" INSTALL_MOD_PATH="$KMOD_CACHE" INSTALL_MOD_STRIP=1 modules_install
    KREL="$(make -s -C "$KSRC" kernelrelease)"
    if command -v depmod >/dev/null 2>&1; then
        depmod -b "$KMOD_CACHE" "$KREL"
    fi
    printf '%s\n' "$KCONF_HASH" > "$KCONF_STAMP"
fi
cp "$BIN" "$OUT/openrosd"

log "Fetching and caching enterprise NIC firmware blobs (Chelsio T3/T4/T5/T6, Realtek, Broadcom)..."
FW_CACHE="$CACHE/firmware"
mkdir -p "$FW_CACHE/cxgb3" "$FW_CACHE/cxgb4" "$FW_CACHE/rtl_nic" "$FW_CACHE/bnx2"
FW_BASE="https://git.kernel.org/pub/scm/linux/kernel/git/firmware/linux-firmware.git/plain"
fetch_fw() {
    local src="$1"
    local dst="$FW_CACHE/$2"
    if [ ! -s "$dst" ]; then
        mkdir -p "$(dirname "$dst")"
        curl -fsSL "$FW_BASE/$src" -o "$dst" || { rm -f "$dst"; log "Warning: firmware $src download failed (NIC may be unusable)"; }
    fi
}
# Chelsio T3 (cxgb3)
for f in t3fw-7.12.0.bin t3b_psram-1.1.0.bin t3c_psram-1.1.0.bin ael2005_opt_edc.bin ael2005_twx_edc.bin ael2020_twx_edc.bin; do
    fetch_fw "cxgb3/$f" "cxgb3/$f"
done
# Chelsio T4/T5/T6 (cxgb4)
fetch_fw "cxgb4/t4fw-1.27.5.0.bin" "cxgb4/t4fw.bin"
fetch_fw "cxgb4/t5fw-1.27.5.0.bin" "cxgb4/t5fw.bin"
fetch_fw "cxgb4/t6fw-1.27.5.0.bin" "cxgb4/t6fw.bin"
fetch_fw "cxgb4/configs/t4-config-default.txt" "cxgb4/t4-config.txt"
fetch_fw "cxgb4/configs/t5-config-default.txt" "cxgb4/t5-config.txt"
fetch_fw "cxgb4/configs/t6-config-default.txt" "cxgb4/t6-config.txt"
# Realtek 1G / 2.5G (r8169)
for f in rtl8125a-3.fw rtl8125b-2.fw rtl8168h-2.fw rtl8168g-2.fw rtl8168e-3.fw rtl8168f-1.fw rtl8168f-2.fw; do
    fetch_fw "rtl_nic/$f" "rtl_nic/$f"
done
# Broadcom NetXtreme II (bnx2)
for f in bnx2-mips-09-6.2.1b.fw bnx2-rv2p-09-6.0.17.fw bnx2-mips-06-6.2.3.fw bnx2-rv2p-06-6.0.15.fw; do
    fetch_fw "bnx2/$f" "bnx2/$f"
done

log "Building minimal BusyBox initramfs..."
INITRD_DIR="$(mktemp -d)"
ROOTFS_DIR="$(mktemp -d)"
ISO_DIR="$(mktemp -d)"
PKG_STAGE=""
QCOW2_STAGE=""
trap 'rm -rf "$INITRD_DIR" "$ROOTFS_DIR" "$ISO_DIR" "${PKG_STAGE:-}" "${QCOW2_STAGE:-}"' EXIT

BUSYBOX="$(command -v busybox)"
mkdir -p "$INITRD_DIR"/{bin,sbin,proc,sys,dev,mnt,run,lib/firmware}
cp "$BUSYBOX" "$INITRD_DIR/bin/busybox"
chmod +x "$INITRD_DIR/bin/busybox"
for cmd in sh mount umount mkdir cat switch_root blkid sleep grep cut head tar sha256sum mv cp rm ls basename sync awk sed touch tr ln; do
    ln -sf busybox "$INITRD_DIR/bin/$cmd"
done
# Only built-in r8169 firmware is needed during early initramfs; enterprise NIC modules load after switch_root
cp -r "$FW_CACHE/rtl_nic" "$INITRD_DIR/lib/firmware/" 2>/dev/null || true
cp "$VERIFY_BIN" "$INITRD_DIR/bin/openros-verify"
chmod +x "$INITRD_DIR/bin/openros-verify"
printf '%s\n' "$PKG_PUBKEY_HEX" > "$INITRD_DIR/pkg-pubkey"
cp "$HERE/initramfs-init" "$INITRD_DIR/init"
chmod +x "$INITRD_DIR/init"
(cd "$INITRD_DIR" && find . -print0 | cpio --null -ov --format=newc 2>/dev/null | xz --check=crc32 --lzma2=preset=9,dict=1MiB > "$OUT/initramfs.cpio.xz")

log "Building minimal musl SquashFS rootfs..."
mkdir -p "$ROOTFS_DIR"/{bin,sbin,etc/openros,etc/dropbear,etc/modprobe.d,proc,sys,dev,run,rw,tmp,root,mnt/iso,lib/firmware,lib/modules}
cp -r "$FW_CACHE"/* "$ROOTFS_DIR/lib/firmware/" 2>/dev/null || true
cp -a "$KMOD_CACHE/lib/modules"/* "$ROOTFS_DIR/lib/modules/" 2>/dev/null || true
ln -sf /rw/etc/openros/modprobe-blacklist.conf "$ROOTFS_DIR/etc/modprobe.d/openros-blacklist.conf"
cp "$BIN" "$ROOTFS_DIR/bin/openrosd"
cp "$VERIFY_BIN" "$ROOTFS_DIR/bin/openros-verify"
printf '%s\n' "$PKG_PUBKEY_HEX" > "$ROOTFS_DIR/etc/openros/pkg-pubkey"
cp "$BUSYBOX" "$ROOTFS_DIR/bin/busybox"
chmod +x "$ROOTFS_DIR/bin/openrosd" "$ROOTFS_DIR/bin/busybox"
for cmd in sh setsid cttyhack sleep stty clear hostname date sync ip ping ping6 traceroute traceroute6 udhcpc sysctl brctl arp route mount umount mkdir cat ls ps dmesg kill killall awk sed tr chmod chown rm cp mv tail head grep cut blkid mkpasswd netstat reboot poweroff halt df dd stat blockdev fdisk syslogd modprobe insmod rmmod lsmod timeout uname sha256sum tar nologin false true; do
    ln -sf busybox "$ROOTFS_DIR/bin/$cmd"
done
ln -sf ../bin/busybox "$ROOTFS_DIR/sbin/nologin"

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

# Optionally bundle 4G/5G WWAN modem control tools (QMI / MBIM / usb_modeswitch) if installed on build host
for pair in \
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
    fi
done
for proxy in /usr/libexec/qmi-proxy /usr/libexec/mbim-proxy /usr/lib/libqmi/qmi-proxy /usr/lib/libmbim/mbim-proxy; do
    if [ -x "$proxy" ]; then
        bundle_bin_with_libs "$proxy" "$ROOTFS_DIR$proxy"
    fi
done

# Bundle nftables (nft + required shared libraries) for live kernel firewall & NAT
if command -v nft >/dev/null 2>&1; then
    NFT_BIN="$(command -v nft)"
    log "Bundling nftables (${NFT_BIN}) into SquashFS rootfs..."
    bundle_bin_with_libs "$NFT_BIN" "$ROOTFS_DIR/sbin/nft"
else
    log "Warning: 'nft' not found on build host; firewall rules will remain config-only in ISO"
fi

# Bundle Dropbear SSH server (port 22) + OpenSSH sftp-server & scp for SFTP/SCP file transfer
if command -v dropbear >/dev/null 2>&1; then
    DROPBEAR_BIN="$(command -v dropbear)"
    log "Bundling Dropbear SSH (${DROPBEAR_BIN}) into SquashFS rootfs..."
    bundle_bin_with_libs "$DROPBEAR_BIN" "$ROOTFS_DIR/sbin/dropbear"
    if command -v dropbearkey >/dev/null 2>&1; then
        bundle_bin_with_libs "$(command -v dropbearkey)" "$ROOTFS_DIR/bin/dropbearkey"
    fi
    if [ -x /usr/lib/openssh/sftp-server ]; then
        log "Bundling OpenSSH sftp-server for SCP/SFTP uploads..."
        mkdir -p "$ROOTFS_DIR/usr/lib/openssh" "$ROOTFS_DIR/usr/libexec"
        bundle_bin_with_libs /usr/lib/openssh/sftp-server "$ROOTFS_DIR/usr/lib/sftp-server"
        ln -sf /usr/lib/sftp-server "$ROOTFS_DIR/usr/libexec/sftp-server"
        ln -sf /usr/lib/sftp-server "$ROOTFS_DIR/usr/lib/openssh/sftp-server"
    fi
    if [ -x /usr/bin/scp ]; then
        log "Bundling OpenSSH scp binary..."
        mkdir -p "$ROOTFS_DIR/usr/bin"
        bundle_bin_with_libs /usr/bin/scp "$ROOTFS_DIR/usr/bin/scp"
        ln -sf /usr/bin/scp "$ROOTFS_DIR/bin/scp"
    fi
    if [ -x /usr/bin/traceroute ]; then
        log "Bundling modern traceroute (ICMP + UDP support)..."
        mkdir -p "$ROOTFS_DIR/usr/bin"
        bundle_bin_with_libs /usr/bin/traceroute "$ROOTFS_DIR/usr/bin/traceroute"
        rm -f "$ROOTFS_DIR/bin/traceroute"
        ln -sf /usr/bin/traceroute "$ROOTFS_DIR/bin/traceroute"
    fi
else
    log "Warning: 'dropbear' not found on build host; SSH port 22 will not be available"
fi

# Bundle kmod modprobe (BusyBox modprobe ignores /etc/modprobe.d blacklist files)
if command -v modprobe >/dev/null 2>&1; then
    MODPROBE_BIN="$(command -v modprobe)"
    if ! "$MODPROBE_BIN" --help 2>&1 | grep -qi 'busybox'; then
        log "Bundling kmod modprobe (${MODPROBE_BIN}) into SquashFS rootfs..."
        bundle_bin_with_libs "$MODPROBE_BIN" "$ROOTFS_DIR/sbin/modprobe"
    fi
fi

# Bundle iproute2 (ip + tc) for live WireGuard, VXLAN, Bonding, MACVLAN, VETH, and QoS qdiscs
if command -v ip >/dev/null 2>&1; then
    IP_BIN="$(command -v ip)"
    log "Bundling iproute2 ip (${IP_BIN}) into SquashFS rootfs..."
    bundle_bin_with_libs "$IP_BIN" "$ROOTFS_DIR/sbin/ip"
    rm -f "$ROOTFS_DIR/bin/ip"
    ln -sf /sbin/ip "$ROOTFS_DIR/bin/ip"
fi
if command -v tc >/dev/null 2>&1; then
    TC_BIN="$(command -v tc)"
    log "Bundling iproute2 tc (${TC_BIN}) into SquashFS rootfs..."
    bundle_bin_with_libs "$TC_BIN" "$ROOTFS_DIR/sbin/tc"
fi
if command -v wg >/dev/null 2>&1; then
    WG_BIN="$(command -v wg)"
    log "Bundling wireguard-tools wg (${WG_BIN}) into SquashFS rootfs..."
    bundle_bin_with_libs "$WG_BIN" "$ROOTFS_DIR/bin/wg"
fi

# Bundle FRR dynamic routing daemons (mgmtd, zebra, ospfd, bfdd, ldpd, vtysh) + YANG models
# Note: BGP is handled by BIRD 3 (multithreaded) in OpenROS-Rust's Hybrid Routing architecture.
if [ -x /usr/lib/frr/zebra ] && [ -x /usr/bin/vtysh ]; then
    log "Bundling FRR routing daemons (mgmtd, zebra, ospfd, bfdd, ldpd, vtysh)..."
    mkdir -p "$ROOTFS_DIR/usr/lib/frr" "$ROOTFS_DIR/usr/bin" "$ROOTFS_DIR/etc/frr" "$ROOTFS_DIR/var/run/frr"
    for d in mgmtd zebra ospfd bfdd ldpd; do
        if [ -x "/usr/lib/frr/$d" ]; then
            bundle_bin_with_libs "/usr/lib/frr/$d" "$ROOTFS_DIR/usr/lib/frr/$d"
        fi
    done
    bundle_bin_with_libs /usr/bin/vtysh "$ROOTFS_DIR/usr/bin/vtysh"
    if [ -d /usr/share/yang ]; then
        mkdir -p "$ROOTFS_DIR/usr/share"
        cp -a /usr/share/yang "$ROOTFS_DIR/usr/share/yang"
    fi
    cat > "$ROOTFS_DIR/etc/frr/frr.conf" <<'EOF'
frr defaults traditional
hostname OpenROS
log file /run/openros-frr.log informational
! BEGIN OpenROS managed routing
! END OpenROS managed routing
EOF
    cat > "$ROOTFS_DIR/etc/frr/vtysh.conf" <<'EOF'
service integrated-vtysh-config
EOF
    mkdir -p "$ROOTFS_DIR/etc/pam.d" "$ROOTFS_DIR/lib/x86_64-linux-gnu/security" "$ROOTFS_DIR/usr/lib/x86_64-linux-gnu/security"
    cat > "$ROOTFS_DIR/etc/pam.d/frr" <<'EOF'
auth    sufficient pam_permit.so
account sufficient pam_permit.so
EOF
    if [ -f /lib/x86_64-linux-gnu/security/pam_permit.so ]; then
        cp -L /lib/x86_64-linux-gnu/security/pam_permit.so "$ROOTFS_DIR/lib/x86_64-linux-gnu/security/pam_permit.so"
        cp -L /lib/x86_64-linux-gnu/security/pam_permit.so "$ROOTFS_DIR/usr/lib/x86_64-linux-gnu/security/pam_permit.so"
    fi
fi

# Bundle BIRD 3 (Stable, multithreaded) for BGP, Routing Filters, RPKI, and BFD
if [ -x /usr/sbin/bird ]; then
    log "Bundling BIRD 3 BGP daemon (/usr/sbin/bird, birdc, birdcl) into SquashFS rootfs..."
    mkdir -p "$ROOTFS_DIR/usr/sbin" "$ROOTFS_DIR/etc/bird" "$ROOTFS_DIR/run/bird"
    bundle_bin_with_libs /usr/sbin/bird "$ROOTFS_DIR/usr/sbin/bird"
    [ -x /usr/sbin/birdc ] && bundle_bin_with_libs /usr/sbin/birdc "$ROOTFS_DIR/usr/sbin/birdc"
    [ -x /usr/sbin/birdcl ] && bundle_bin_with_libs /usr/sbin/birdcl "$ROOTFS_DIR/usr/sbin/birdcl"
    cat > "$ROOTFS_DIR/etc/bird/bird.conf" <<'EOF'
# Managed by OpenROS-Rust (BIRD 3 BGP Engine)
log "/run/openros-bird.log" { info, warning, error, fatal };
router id 10.255.0.1;

protocol device {
    scan time 10;
}

protocol direct {
    ipv4;
    ipv6;
}

protocol kernel {
    learn;
    ipv4 {
        import all;
        export all;
    };
}

protocol kernel {
    learn;
    ipv6 {
        import all;
        export all;
    };
}

include "/rw/etc/bird-custom.conf";
EOF
fi

# Bundle strongSwan swanctl, charon daemon & plugins, pppd, and mkfs.ext4
if [ -x /usr/sbin/swanctl ]; then
    log "Bundling strongSwan swanctl + charon daemon into SquashFS rootfs..."
    mkdir -p "$ROOTFS_DIR/usr/sbin" "$ROOTFS_DIR/usr/lib/ipsec/plugins" "$ROOTFS_DIR/etc/strongswan.d" \
        "$ROOTFS_DIR/etc/swanctl"/{conf.d,x509,x509ca,x509ocsp,x509aa,x509ac,x509crl,pubkey,private,rsa,ecdsa,pkcs8,pkcs12}
    bundle_bin_with_libs /usr/sbin/swanctl "$ROOTFS_DIR/usr/sbin/swanctl"
    if [ -f /lib/x86_64-linux-gnu/libgcc_s.so.1 ]; then
        mkdir -p "$ROOTFS_DIR/lib/x86_64-linux-gnu"
        cp -L /lib/x86_64-linux-gnu/libgcc_s.so.1 "$ROOTFS_DIR/lib/x86_64-linux-gnu/libgcc_s.so.1"
    fi
    if [ -x /usr/lib/ipsec/charon ]; then
        bundle_bin_with_libs /usr/lib/ipsec/charon "$ROOTFS_DIR/usr/lib/ipsec/charon"
        for p in /usr/lib/ipsec/plugins/libstrongswan-*.so; do
            [ -f "$p" ] && bundle_bin_with_libs "$p" "$ROOTFS_DIR$p"
        done
        cat > "$ROOTFS_DIR/etc/strongswan.conf" <<'EOF'
charon {
  load_modular = no
  load = random nonce openssl pem pkcs1 pkcs8 x509 revocation constraints pubkey socket-default kernel-netlink vici updown counters
  filelog {
    ipsec {
      path = /run/openros-ipsec.log
      default = 1
      flush_line = yes
    }
  }
}
swanctl {
  load = random nonce openssl pem pkcs1 pkcs8 x509 pubkey
}
EOF
        cat > "$ROOTFS_DIR/etc/swanctl/swanctl.conf" <<'EOF'
include conf.d/*.conf
EOF
    fi
fi
if [ -x /usr/sbin/mkfs.ext4 ]; then
    log "Bundling mkfs.ext4, mkfs.vfat, sfdisk & GRUB boot assets for self-booting /system/install..."
    bundle_bin_with_libs /usr/sbin/mkfs.ext4 "$ROOTFS_DIR/sbin/mkfs.ext4"
    [ -f /etc/mke2fs.conf ] && cp -L /etc/mke2fs.conf "$ROOTFS_DIR/etc/mke2fs.conf"
fi
if [ -x /sbin/mkfs.vfat ]; then
    bundle_bin_with_libs /sbin/mkfs.vfat "$ROOTFS_DIR/sbin/mkfs.vfat"
elif [ -x /usr/sbin/mkfs.vfat ]; then
    bundle_bin_with_libs /usr/sbin/mkfs.vfat "$ROOTFS_DIR/sbin/mkfs.vfat"
fi
if [ -x /sbin/sfdisk ]; then
    bundle_bin_with_libs /sbin/sfdisk "$ROOTFS_DIR/sbin/sfdisk"
elif [ -x /usr/sbin/sfdisk ]; then
    bundle_bin_with_libs /usr/sbin/sfdisk "$ROOTFS_DIR/sbin/sfdisk"
fi
mkdir -p "$ROOTFS_DIR/usr/lib/openros-boot"
cp "$HERE/grub.cfg" "$ROOTFS_DIR/usr/lib/openros-boot/grub.cfg"
if [ -f /usr/lib/grub/i386-pc/boot.img ] && command -v grub-mkimage >/dev/null 2>&1; then
    cp /usr/lib/grub/i386-pc/boot.img "$ROOTFS_DIR/usr/lib/openros-boot/boot.img"
    grub-mkimage -O i386-pc -p "(hd0,msdos1)/boot/grub" \
        -o "$ROOTFS_DIR/usr/lib/openros-boot/core.img" \
        biosdisk part_msdos part_gpt fat ext2 iso9660 normal linux configfile search search_fs_file search_label test true
fi
if command -v grub-mkstandalone >/dev/null 2>&1; then
    grub-mkstandalone -O x86_64-efi \
        --locales="" --themes="" --fonts="" \
        --modules="part_msdos part_gpt fat iso9660 ext2 normal linux configfile search search_fs_file search_label test true all_video efi_gop efi_uga" \
        -o "$ROOTFS_DIR/usr/lib/openros-boot/BOOTX64.EFI" \
        "boot/grub/grub.cfg=$HERE/grub.cfg"
fi
if [ -x /usr/sbin/bridge ]; then
    log "Bundling iproute2 bridge utility for VLAN filtering, FDB & MDB..."
    bundle_bin_with_libs /usr/sbin/bridge "$ROOTFS_DIR/sbin/bridge"
elif [ -x /sbin/bridge ]; then
    log "Bundling iproute2 bridge utility for VLAN filtering, FDB & MDB..."
    bundle_bin_with_libs /sbin/bridge "$ROOTFS_DIR/sbin/bridge"
fi
if [ -x /usr/sbin/pppd ]; then
    log "Bundling pppd + rp-pppoe plugin into SquashFS rootfs..."
    mkdir -p "$ROOTFS_DIR/usr/sbin" "$ROOTFS_DIR/etc/ppp/peers" "$ROOTFS_DIR/etc/xl2tpd" "$ROOTFS_DIR/var/run/xl2tpd"
    bundle_bin_with_libs /usr/sbin/pppd "$ROOTFS_DIR/usr/sbin/pppd"
    if [ -d /usr/lib/pppd ]; then
        mkdir -p "$ROOTFS_DIR/usr/lib"
        cp -a /usr/lib/pppd "$ROOTFS_DIR/usr/lib/pppd"
    fi
    cat > "$ROOTFS_DIR/etc/ppp/ip-pre-up" <<'EOF'
#!/bin/sh
export PATH=/bin:/sbin:/usr/bin:/usr/sbin
# pppd ip-pre-up hook: runs after auth, before interface is brought UP.
# Rename kernel pppN -> <protocol>-<username> (e.g. l2tp-dionipe) and preserve pppN as altname!
IFACE="$1"
SVC="${6:-ppp}"
USER="${PEERNAME:-}"
if [ -n "$USER" ]; then
    SAFE_USER="$(printf '%s' "$USER" | tr -cd 'a-zA-Z0-9._-')"
    [ -z "$SAFE_USER" ] && SAFE_USER="user"
    BASE="$(printf '%s-%s' "$SVC" "$SAFE_USER" | cut -c1-15)"
    NEWNAME="$BASE"
    N=2
    while [ -e "/sys/class/net/${NEWNAME}" ] && [ "$NEWNAME" != "$IFACE" ]; do
        SUFFIX="-${N}"
        PREFIX_LEN=$((15 - ${#SUFFIX}))
        NEWNAME="$(printf '%s' "$BASE" | cut -c1-"$PREFIX_LEN")${SUFFIX}"
        N=$((N + 1))
    done
    if [ "$NEWNAME" != "$IFACE" ]; then
        if /sbin/ip link set dev "$IFACE" name "$NEWNAME" 2>/dev/null; then
            /sbin/ip link property add dev "$NEWNAME" altname "$IFACE" 2>/dev/null || true
            mkdir -p /run/openros-ppp-names
            printf '%s\n' "$NEWNAME" > "/run/openros-ppp-names/${IFACE}"
        fi
    fi
fi
exit 0
EOF
    cat > "$ROOTFS_DIR/etc/ppp/ip-up" <<'EOF'
#!/bin/sh
export PATH=/bin:/sbin:/usr/bin:/usr/sbin
# pppd ip-up hook: interface=$1 tty=$2 speed=$3 local=$4 remote=$5 ipparam=$6
ORIG_IFACE="$1"
REAL_IFACE="$ORIG_IFACE"
if [ -f "/run/openros-ppp-names/${ORIG_IFACE}" ]; then
    REAL_IFACE="$(cat "/run/openros-ppp-names/${ORIG_IFACE}")"
fi
LOCAL="$4"
REMOTE="$5"
SVC="${6:-ppp}"
USER="${PEERNAME:-$REAL_IFACE}"
CALLER="${CALLER_ID:-}"
NOW="$(date +%s 2>/dev/null || echo 0)"
mkdir -p /run/openros-ppp-sessions
cat > "/run/openros-ppp-sessions/${REAL_IFACE}.env" <<EOV
ID=*PPP_${REAL_IFACE}
NAME=${USER}
SERVICE=${SVC}
LOCAL=${LOCAL}
REMOTE=${REMOTE}
IFACE=${REAL_IFACE}
CALLER=${CALLER}
STARTED=${NOW}
EOV
if [ -f "/run/openros-ppp-peerdns/${REAL_IFACE}" ] && [ -s /etc/ppp/resolv.conf ]; then
    TAG="# openros-pppoe:${REAL_IFACE}"
    TMP_RES="/etc/resolv.conf.openros-tmp"
    touch /etc/resolv.conf
    grep -v "${TAG}$" /etc/resolv.conf > "${TMP_RES}" 2>/dev/null || true
    while read -r kw addr _; do
        if [ "$kw" = "nameserver" ] && [ -n "$addr" ]; then
            echo "nameserver ${addr} ${TAG}" >> "${TMP_RES}"
        fi
    done < /etc/ppp/resolv.conf
    mv "${TMP_RES}" /etc/resolv.conf
fi
EOF
    cat > "$ROOTFS_DIR/etc/ppp/ip-down" <<'EOF'
#!/bin/sh
export PATH=/bin:/sbin:/usr/bin:/usr/sbin
ORIG_IFACE="$1"
REAL_IFACE="$ORIG_IFACE"
if [ -f "/run/openros-ppp-names/${ORIG_IFACE}" ]; then
    REAL_IFACE="$(cat "/run/openros-ppp-names/${ORIG_IFACE}")"
    rm -f "/run/openros-ppp-names/${ORIG_IFACE}"
fi
TAG="# openros-pppoe:${REAL_IFACE}"
if [ -f /etc/resolv.conf ]; then
    TMP_RES="/etc/resolv.conf.openros-tmp"
    grep -v "${TAG}$" /etc/resolv.conf > "${TMP_RES}" 2>/dev/null || true
    mv "${TMP_RES}" /etc/resolv.conf
fi
rm -f "/run/openros-ppp-sessions/${REAL_IFACE}.env" "/run/openros-ppp-sessions/${ORIG_IFACE}.env" "/run/openros-ppp-peerdns/${REAL_IFACE}"
EOF
    chmod +x "$ROOTFS_DIR/etc/ppp/ip-pre-up" "$ROOTFS_DIR/etc/ppp/ip-up" "$ROOTFS_DIR/etc/ppp/ip-down"
fi
if [ -x /usr/sbin/pptpd ]; then
    log "Bundling pptpd + pptpctrl (PPTP VPN server) into SquashFS rootfs..."
    mkdir -p "$ROOTFS_DIR/usr/sbin"
    bundle_bin_with_libs /usr/sbin/pptpd "$ROOTFS_DIR/usr/sbin/pptpd"
    [ -x /usr/sbin/pptpctrl ] && bundle_bin_with_libs /usr/sbin/pptpctrl "$ROOTFS_DIR/usr/sbin/pptpctrl"
fi
if [ -x /usr/sbin/xl2tpd ]; then
    log "Bundling xl2tpd (L2TP VPN server) into SquashFS rootfs..."
    mkdir -p "$ROOTFS_DIR/usr/sbin" "$ROOTFS_DIR/etc/xl2tpd" "$ROOTFS_DIR/var/run/xl2tpd"
    bundle_bin_with_libs /usr/sbin/xl2tpd "$ROOTFS_DIR/usr/sbin/xl2tpd"
fi
if [ -x /usr/sbin/openvpn ]; then
    log "Bundling openvpn (OpenVPN server/client) into SquashFS rootfs..."
    mkdir -p "$ROOTFS_DIR/usr/sbin"
    bundle_bin_with_libs /usr/sbin/openvpn "$ROOTFS_DIR/usr/sbin/openvpn"
fi
if [ -x /usr/sbin/pppoe-server ]; then
    log "Bundling rp-pppoe (pppoe-server + pppoe) into SquashFS rootfs..."
    mkdir -p "$ROOTFS_DIR/usr/sbin"
    bundle_bin_with_libs /usr/sbin/pppoe-server "$ROOTFS_DIR/usr/sbin/pppoe-server"
    [ -x /usr/sbin/pppoe ] && bundle_bin_with_libs /usr/sbin/pppoe "$ROOTFS_DIR/usr/sbin/pppoe"
fi
# Build (once, cached) and bundle Accel-PPP (accel-pppd + accel-cmd + plugins + RADIUS dictionaries)
ACCEL_STAGE="$CACHE/accel-ppp-stage"
ACCEL_PPP_REF="${ACCEL_PPP_REF:-}" # optional pin: export ACCEL_PPP_REF=<tag|commit>
if [ ! -x "$ACCEL_STAGE/usr/sbin/accel-pppd" ]; then
    if command -v cmake >/dev/null 2>&1 && command -v git >/dev/null 2>&1; then
        log "Building Accel-PPP (carrier-grade PPPoE BRAS daemon) from source..."
        ACCEL_SRC="$CACHE/accel-ppp-src"
        ACCEL_BLD="$CACHE/accel-ppp-build"
        if [ ! -d "$ACCEL_SRC/.git" ]; then
            git clone --depth 1 https://github.com/accel-ppp/accel-ppp.git "$ACCEL_SRC" || true
        fi
        if [ -d "$ACCEL_SRC/.git" ]; then
            if [ -n "$ACCEL_PPP_REF" ]; then
                (cd "$ACCEL_SRC" && git fetch --depth 1 origin "$ACCEL_PPP_REF" && git checkout -q FETCH_HEAD) || log "Warning: Accel-PPP ref ${ACCEL_PPP_REF} checkout failed; using cached tree"
            fi
            mkdir -p "$ACCEL_BLD"
            if ! (cd "$ACCEL_BLD" && cmake -DBUILD_IPOE_DRIVER=FALSE -DBUILD_VLAN_MON_DRIVER=FALSE -DRADIUS=TRUE -DSHAPER=TRUE -DLOG_PGSQL=FALSE -DNETSNMP=FALSE -DLUA=FALSE -DCMAKE_BUILD_TYPE=Release -DCMAKE_INSTALL_PREFIX=/usr "$ACCEL_SRC" && make -j"$NPROC" && make DESTDIR="$ACCEL_STAGE" install); then
                log "Warning: Accel-PPP build failed; continuing without PPPoE BRAS"
            fi
        fi
    else
        log "Warning: cmake/git not found; skipping optional Accel-PPP (PPPoE BRAS)"
    fi
fi
if [ -x "$ACCEL_STAGE/usr/sbin/accel-pppd" ]; then
    log "Bundling Accel-PPP (accel-pppd + accel-cmd + plugins + RADIUS dicts) into SquashFS rootfs..."
    mkdir -p "$ROOTFS_DIR/usr/sbin" "$ROOTFS_DIR/usr/bin" "$ROOTFS_DIR/usr/share/accel-ppp" "$ROOTFS_DIR/var/log/accel-ppp"
    bundle_bin_with_libs "$ACCEL_STAGE/usr/sbin/accel-pppd" "$ROOTFS_DIR/usr/sbin/accel-pppd"
    [ -x "$ACCEL_STAGE/usr/bin/accel-cmd" ] && bundle_bin_with_libs "$ACCEL_STAGE/usr/bin/accel-cmd" "$ROOTFS_DIR/usr/bin/accel-cmd"
    for so in $(find "$ACCEL_STAGE" -type f -name '*.so' -path '*accel-ppp*' 2>/dev/null); do
        rel="${so#"$ACCEL_STAGE"}"
        bundle_bin_with_libs "$so" "$ROOTFS_DIR$rel"
    done
    [ -d "$ACCEL_STAGE/usr/share/accel-ppp" ] && cp -a "$ACCEL_STAGE/usr/share/accel-ppp/." "$ROOTFS_DIR/usr/share/accel-ppp/"
fi
if [ -x /usr/bin/openssl ]; then
    log "Bundling openssl + OpenSSL 3 legacy provider (for pppd MS-CHAPv2/MPPE)..."
    mkdir -p "$ROOTFS_DIR/usr/bin" "$ROOTFS_DIR/etc/ssl" "$ROOTFS_DIR/usr/lib/ssl"
    bundle_bin_with_libs /usr/bin/openssl "$ROOTFS_DIR/usr/bin/openssl"
    if [ -d /usr/lib/x86_64-linux-gnu/ossl-modules ]; then
        mkdir -p "$ROOTFS_DIR/usr/lib/x86_64-linux-gnu/ossl-modules"
        for m in /usr/lib/x86_64-linux-gnu/ossl-modules/*.so; do
            [ -f "$m" ] && bundle_bin_with_libs "$m" "$ROOTFS_DIR$m"
        done
    fi
    if [ -f /etc/ssl/openssl.cnf ]; then
        cp -L /etc/ssl/openssl.cnf "$ROOTFS_DIR/etc/ssl/openssl.cnf"
        ln -sf /etc/ssl/openssl.cnf "$ROOTFS_DIR/usr/lib/ssl/openssl.cnf"
    fi
fi
if [ -x /usr/bin/curl ]; then
    log "Bundling curl + glibc NSS DNS libs for /tool/fetch, package updates, and container pulls..."
    mkdir -p "$ROOTFS_DIR/usr/bin"
    bundle_bin_with_libs /usr/bin/curl "$ROOTFS_DIR/usr/bin/curl"
    # glibc dynamically dlopen()s libnss_dns/libnss_files/libresolv at runtime (not shown by ldd)
    for nsslib in /lib/x86_64-linux-gnu/libnss_dns.so.2 /lib/x86_64-linux-gnu/libnss_files.so.2 /lib/x86_64-linux-gnu/libresolv.so.2 \
                  /usr/lib/x86_64-linux-gnu/libnss_dns.so.2 /usr/lib/x86_64-linux-gnu/libnss_files.so.2 /usr/lib/x86_64-linux-gnu/libresolv.so.2; do
        if [ -f "$nsslib" ] && [ ! -e "$ROOTFS_DIR$nsslib" ]; then
            mkdir -p "$ROOTFS_DIR/$(dirname "$nsslib")"
            cp -L "$nsslib" "$ROOTFS_DIR$nsslib"
        fi
    done
    if [ -f /etc/ssl/certs/ca-certificates.crt ]; then
        mkdir -p "$ROOTFS_DIR/etc/ssl/certs"
        cp -L /etc/ssl/certs/ca-certificates.crt "$ROOTFS_DIR/etc/ssl/certs/ca-certificates.crt"
    fi
fi
if [ -x /usr/bin/tcpdump ]; then
    log "Bundling tcpdump for /tool/sniffer live .pcap capture..."
    mkdir -p "$ROOTFS_DIR/usr/bin"
    bundle_bin_with_libs /usr/bin/tcpdump "$ROOTFS_DIR/usr/bin/tcpdump"
fi
if [ -x /usr/bin/script ]; then
    log "Bundling util-linux script for real PTY live-streaming in WinBox/WebFig terminals..."
    mkdir -p "$ROOTFS_DIR/usr/bin"
    bundle_bin_with_libs /usr/bin/script "$ROOTFS_DIR/usr/bin/script"
fi

# Bundle QEMU Guest Agent (qemu-ga) + shutdown wrapper for Proxmox VE, IDVE, KVM, OpenStack
if [ -x /usr/sbin/qemu-ga ]; then
    log "Bundling QEMU Guest Agent (/usr/sbin/qemu-ga) for Proxmox/IDVE/KVM integration..."
    mkdir -p "$ROOTFS_DIR/usr/sbin" "$ROOTFS_DIR/var/run" "$ROOTFS_DIR/etc/qemu"
    bundle_bin_with_libs /usr/sbin/qemu-ga "$ROOTFS_DIR/usr/sbin/qemu-ga"
    cat > "$ROOTFS_DIR/sbin/shutdown" <<'EOF'
#!/bin/sh
# Minimal shutdown wrapper for qemu-ga guest-shutdown (maps -r -> reboot, -h/-P -> poweroff)
ACTION="poweroff"
for arg in "$@"; do
    case "$arg" in
        -r|--reboot) ACTION="reboot" ;;
        -h|-P|--poweroff|--halt) ACTION="poweroff" ;;
    esac
done
sync
exec /bin/"$ACTION" -f
EOF
    chmod +x "$ROOTFS_DIR/sbin/shutdown"
fi

# Bundle resize2fs + resizepart for automatic /rw (OPENROS-DATA) expansion when qcow2 disk is resized
if [ -x /usr/sbin/resize2fs ]; then
    log "Bundling resize2fs for automatic /rw partition expansion..."
    bundle_bin_with_libs /usr/sbin/resize2fs "$ROOTFS_DIR/sbin/resize2fs"
elif [ -x /sbin/resize2fs ]; then
    log "Bundling resize2fs for automatic /rw partition expansion..."
    bundle_bin_with_libs /sbin/resize2fs "$ROOTFS_DIR/sbin/resize2fs"
fi
if [ -x /usr/sbin/resizepart ]; then
    bundle_bin_with_libs /usr/sbin/resizepart "$ROOTFS_DIR/sbin/resizepart"
elif [ -x /sbin/resizepart ]; then
    bundle_bin_with_libs /sbin/resizepart "$ROOTFS_DIR/sbin/resizepart"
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
ARCH=x86_64
EOF

# Generate embedded CycloneDX SBOM (/etc/openros/sbom.json) for WebFig System -> Security & CVE/KEV
if command -v python3 >/dev/null 2>&1 && [ -f "$ROOT/scripts/cve_kev_audit.py" ]; then
    log "Generating embedded CycloneDX SBOM (/etc/openros/sbom.json)..."
    python3 "$ROOT/scripts/cve_kev_audit.py" \
        --repo-root "$ROOT" \
        --generate-sbom \
        --sbom-out "$ROOTFS_DIR/etc/openros/sbom.json" || true
    cp "$ROOTFS_DIR/etc/openros/sbom.json" "$OUT/sbom-${RELEASE_VERSION}.cdx.json" 2>/dev/null || true
fi

# No TLS certificate goes into the image: openrosd makes a key for each router on first boot.

# Minimal /etc files for Dropbear SSH + BusyBox (root UID 0 locked; RouterOS users use UID 1000+)
cat > "$ROOTFS_DIR/etc/passwd" <<'EOF'
root:!:0:0:root:/root:/sbin/nologin
admin:*:1000:1000:OpenROS Administrator:/run/openros-ssh/admin:/bin/openrosd-ssh-shell
EOF
cat > "$ROOTFS_DIR/etc/group" <<'EOF'
root:x:0:
frr:x:100:root
frrvty:x:101:root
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
            # Accounts without the write policy get a read-only server. Any failure to ask the
            # daemon counts as no.
            if /bin/openrosd may-write </dev/null >/dev/null 2>&1; then
                exec /usr/lib/sftp-server -d /rw/files
            fi
            exec /usr/lib/sftp-server -R -d /rw/files
            ;;
        scp\ *|/usr/bin/scp\ *)
            # OR-02: Legacy scp passthrough is disabled to prevent `scp -S` / `scp -o` command execution.
            echo "error: legacy scp is disabled for security; use sftp, WinBox Files, or WebFig Files" >&2
            exit 1
            ;;
    esac
    exec /bin/openrosd exec "$2"
fi
exec /bin/openrosd cli
EOF
chmod +x "$ROOTFS_DIR/bin/openrosd-ssh-shell"

# Build static native L2/L3 raw-socket & packet-capture helpers into /sbin
# (openros-romon-tx, openros-romon-rx, openros-torch-cap, openros-rawio).
# Uses FTLC as default compiler with automatic fallback via native/build-ftlc.sh.
if [ -f "$ROOT/native/build-ftlc.sh" ]; then
    log "Building native static helpers into $ROOTFS_DIR/sbin via native/build-ftlc.sh..."
    bash "$ROOT/native/build-ftlc.sh" "$ROOTFS_DIR/sbin"
fi
ln -sf /rw/files "$ROOTFS_DIR/files"

# BusyBox udhcpc hook script for /ip/dhcp-client
# Never flush the interface (preserves all manually configured static IPv4/IPv6 addresses & routes).
# Note: BusyBox sh (FEATURE_SH_STANDALONE) invokes its built-in `ip` applet for unqualified `ip`,
# which rejects named `proto dhcp` ("invalid argument 'dhcp' to 'protocol'"). Always use numeric
# `proto 16` (RTPROT_DHCP) and prefer /sbin/ip (iproute2) when present.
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
    case " $STATIC_ADDRS " in
        *" $1 "*) return 0 ;;
        *) return 1 ;;
    esac
}

case "$1" in
    deconfig)
        # Only remove the previous DHCP-acquired address & DHCP route — never flush static IPs!
        if [ -n "$OLD_ADDR" ] && ! is_static_addr "$OLD_ADDR"; then
            "$IP_BIN" addr del "$OLD_ADDR" dev "$interface" 2>/dev/null || true
        fi
        if [ -n "$OLD_GW" ]; then
            "$IP_BIN" route del default via "$OLD_GW" dev "$interface" proto 16 2>/dev/null || \
            "$IP_BIN" route del default via "$OLD_GW" dev "$interface" metric 1 2>/dev/null || true
        fi
        "$IP_BIN" link set "$interface" up 2>/dev/null || true
        printf 'status=searching\naddress=\ngateway=\n' > "$STATE"
        ;;
    bound|renew)
        MASK="${mask:-${subnet:-24}}"
        NEW_ADDR="${ip}/${MASK}"
        "$IP_BIN" link set "$interface" up 2>/dev/null || true
        if [ -n "$OLD_ADDR" ] && [ "$OLD_ADDR" != "$NEW_ADDR" ] && ! is_static_addr "$OLD_ADDR"; then
            "$IP_BIN" addr del "$OLD_ADDR" dev "$interface" 2>/dev/null || true
        fi
        "$IP_BIN" addr replace "$NEW_ADDR" dev "$interface" 2>/dev/null || true
        GW=""
        if [ -n "$router" ]; then
            GW="$(echo "$router" | awk '{print $1}')"
            if [ "$ADD_DEFAULT_ROUTE" = "yes" ]; then
                if [ -n "$OLD_GW" ] && [ "$OLD_GW" != "$GW" ]; then
                    "$IP_BIN" route del default via "$OLD_GW" dev "$interface" proto 16 2>/dev/null || true
                fi
                "$IP_BIN" route replace default via "$GW" dev "$interface" proto 16 metric 1 2>/dev/null || \
                "$IP_BIN" route replace default via "$GW" dev "$interface" proto 16 metric 1 onlink 2>/dev/null || true
            fi
        fi
        if [ "$USE_PEER_DNS" = "yes" ] && [ -n "$dns" ]; then
            : > /etc/resolv.conf
            for d in $dns; do
                echo "nameserver $d" >> /etc/resolv.conf
            done
        fi
        printf 'status=bound\naddress=%s\ngateway=%s\n' "$NEW_ADDR" "$GW" > "$STATE"
        ;;
esac
exit 0
EOF
chmod +x "$ROOTFS_DIR/sbin/openros-dhcp-hook"

cat > "$ROOTFS_DIR/sbin/init" <<'EOF'
#!/bin/sh
export PATH=/bin:/sbin:/usr/bin:/usr/sbin
export HOME=/root
export OPENROS_CONFIG=/rw/etc/openros/config.json
export OPENROS_IPC_SOCKET=/run/openrosd.sock

mkdir -p /dev/pts /rw/etc/openros /rw/etc/dropbear /rw/files /rw/packages /rw/upgrade /run/openros-ssh/admin/.ssh /etc/openros/packages.d /run/bird /etc/bird /run/frr /var/run/frr /var/tmp/frr /var/lib/frr /etc/frr /etc/swanctl/conf.d /etc/ppp/peers
# /etc is a tmpfs overlay: keep the SSH host keys on /rw so they survive a reboot
chmod 700 /rw/etc/openros /rw/etc/dropbear 2>/dev/null || true
mount -o bind /rw/etc/dropbear /etc/dropbear 2>/dev/null || true
chmod 1777 /rw/files 2>/dev/null || true
# Upgrade/extra-package staging is applied as root at boot: keep it root-only
chmod 700 /rw/upgrade /rw/packages 2>/dev/null || true
# Plaintext-LAN management window: open only until a config has been saved (first-boot
# provisioning), closed on the next boot. Permanent opt-in: create
# /rw/etc/openros/allow-insecure-lan. TLS/SSH/api-ssl listeners are unaffected.
if [ -f /rw/etc/openros/config.json ]; then
    rm -f /rw/etc/openros/bootstrap-open 2>/dev/null || true
else
    : > /rw/etc/openros/bootstrap-open 2>/dev/null || true
fi
chown -R 1000:1000 /run/openros-ssh/admin 2>/dev/null || true
[ -f /etc/resolv.conf ] || : > /etc/resolv.conf 2>/dev/null || true
mount -t devpts devpts /dev/pts 2>/dev/null || true
hostname OpenROS 2>/dev/null || true
ip link set lo up 2>/dev/null || true
dmesg -n 1 2>/dev/null || true
[ -f /rw/etc/bird-custom.conf ] || printf '# OpenROS-Rust custom BIRD 3 configuration (preserved across reloads)\n' > /rw/etc/bird-custom.conf

# Start local syslogd so no daemon syslog() call ever falls back to /dev/console (tty1)
syslogd -O /run/openros-syslog.log -s 256 2>/dev/null || true

# A system upgrade replaces the kernel on the boot medium while the old one is still running,
# and the new system image only carries modules for the new kernel. Reboot once into it. The
# marker on /rw keeps this from repeating when the boot loader keeps starting another kernel.
boot_kernel_release() {
    off="$(busybox od -An -tu2 -j 526 -N 2 /mnt/iso/boot/vmlinuz 2>/dev/null | tr -d ' ')"
    [ "${off:-0}" -gt 0 ] || return 0
    dd if=/mnt/iso/boot/vmlinuz bs=1 skip=$((512 + off)) count=128 2>/dev/null | tr '\000' '\n' | head -n 1 | awk '{print $1}'
}
kernel_mark=/rw/upgrade/kernel-reboot
run_release="$(uname -r)"
disk_release="$(boot_kernel_release)"
if [ "$disk_release" = "$run_release" ]; then
    rm -f "$kernel_mark" 2>/dev/null || true
elif [ -n "$disk_release" ] && [ ! -d "/lib/modules/$run_release" ] \
    && [ -f /run/openros-persistent ] && [ ! -e /run/openros-rollback ] \
    && ! grep -qw 'liveiso=1' /proc/cmdline && ! grep -q ' /mnt/iso iso9660 ' /proc/mounts; then
    if [ "$(cat "$kernel_mark" 2>/dev/null)" != "$disk_release" ] \
        && echo "$disk_release" > "$kernel_mark" && sync \
        && [ "$(cat "$kernel_mark" 2>/dev/null)" = "$disk_release" ]; then
        echo "OpenROS-Rust: rebooting once to start kernel $disk_release (running $run_release)"
        busybox reboot -f
        sleep 60
    fi
fi
# Say so whenever the running kernel does not match what is installed.
if { [ -n "$disk_release" ] && [ "$disk_release" != "$run_release" ]; } \
    || { [ -e /proc/modules ] && [ ! -d "/lib/modules/$run_release" ]; }; then
    msg="WARNING: running kernel $run_release (boot medium: ${disk_release:-unknown}) does not match the installed system; drivers may be missing"
    echo "OpenROS-Rust: $msg"
    busybox logger -t openros "$msg" 2>/dev/null || true
    echo "$msg" > /rw/upgrade/last-status.txt 2>/dev/null || true
fi

echo "Booting OpenROS-Rust (Linux 7.3 LTS)..."

# Safely autoload loadable PCI network driver modules (Chelsio, Mellanox, Intel XL710/E810, Broadcom, etc.)
# Each driver probe runs asynchronously with a bounded wait so a faulty/hanging PCI NIC (e.g. firmware/mailbox hang)
# can NEVER freeze the router boot. Pass 'nomodprobe=1' on kernel cmdline to skip all optional PCI modules.
if ! grep -qw 'nomodprobe=1' /proc/cmdline 2>/dev/null && [ -d "/lib/modules/$(uname -r)" ]; then
    [ -f /rw/etc/openros/modprobe-blacklist.conf ] || printf '# OpenROS-Rust PCI module blacklist (e.g. blacklist cxgb4)\n' > /rw/etc/openros/modprobe-blacklist.conf
    : > /run/openros-pci-probe.log
    MODPROBE_BIN="/sbin/modprobe"
    [ -x "$MODPROBE_BIN" ] || MODPROBE_BIN="modprobe"
    PROBE_PIDS=""
    for devdir in /sys/bus/pci/devices/*; do
        [ -f "$devdir/class" ] || continue
        # Only autoload PCI Network Controllers (class 0x02xxxx) that do not already have a built-in driver bound
        case "$(cat "$devdir/class" 2>/dev/null)" in
            0x02*) ;;
            *) continue ;;
        esac
        [ -e "$devdir/driver" ] && continue
        [ -f "$devdir/modalias" ] || continue
        SLOT="$(basename "$devdir")"
        ALIAS="$(cat "$devdir/modalias" 2>/dev/null)"
        [ -n "$ALIAS" ] || continue
        (
            echo "[$(date +%H:%M:%S)] Probing PCI $SLOT ($ALIAS)..." >> /run/openros-pci-probe.log
            if timeout -k 3 12 "$MODPROBE_BIN" -q "$ALIAS" >> /run/openros-pci-probe.log 2>&1; then
                echo "[$(date +%H:%M:%S)] Loaded driver for PCI $SLOT" >> /run/openros-pci-probe.log
            else
                echo "[$(date +%H:%M:%S)] Warning: probe for PCI $SLOT did not complete within 12s (continuing boot)" >> /run/openros-pci-probe.log
            fi
        ) &
        PROBE_PIDS="$PROBE_PIDS $!"
    done
    # Wait up to 15 seconds (probe timeout is 12s) for SFP/enterprise NIC probes to finish
    # before openrosd enumerates interfaces and replays saved config.
    if [ -n "$PROBE_PIDS" ]; then
        w=0
        while [ "$w" -lt 15 ]; do
            STILL_RUNNING=0
            for p in $PROBE_PIDS; do
                kill -0 "$p" 2>/dev/null && STILL_RUNNING=1
            done
            [ "$STILL_RUNNING" = "0" ] && break
            sleep 1 2>/dev/null || true
            w=$((w + 1))
        done
    fi
fi

# Auto-expand persistent /rw (OPENROS-DATA) partition if virtual disk (qcow2) was grown
if [ -f /run/openros-persistent ] && [ -x /sbin/resize2fs ]; then
    DATA_DEV="$(cat /run/openros-persistent 2>/dev/null)"
    case "$DATA_DEV" in
        /dev/vd?2|/dev/sd?2)
            DISK_DEV="${DATA_DEV%2}"
            if [ -x /sbin/sfdisk ] && [ -x /sbin/resizepart ]; then
                echo ", +" | /sbin/sfdisk -N 2 --no-reread --force "$DISK_DEV" >/dev/null 2>&1 || true
                NEW_SZ="$(/sbin/sfdisk -l -o Device,Sectors "$DISK_DEV" 2>/dev/null | awk -v d="$DATA_DEV" '$1==d {print $2}')"
                if [ -n "$NEW_SZ" ]; then
                    /sbin/resizepart "$DISK_DEV" 2 "$NEW_SZ" >/dev/null 2>&1 || true
                fi
            fi
            /sbin/resize2fs "$DATA_DEV" >/run/openros-resize2fs.log 2>&1 || true
            ;;
        /dev/nvme*p2)
            DISK_DEV="${DATA_DEV%p2}"
            if [ -x /sbin/sfdisk ] && [ -x /sbin/resizepart ]; then
                echo ", +" | /sbin/sfdisk -N 2 --no-reread --force "$DISK_DEV" >/dev/null 2>&1 || true
                NEW_SZ="$(/sbin/sfdisk -l -o Device,Sectors "$DISK_DEV" 2>/dev/null | awk -v d="$DATA_DEV" '$1==d {print $2}')"
                if [ -n "$NEW_SZ" ]; then
                    /sbin/resizepart "$DISK_DEV" 2 "$NEW_SZ" >/dev/null 2>&1 || true
                fi
            fi
            /sbin/resize2fs "$DATA_DEV" >/run/openros-resize2fs.log 2>&1 || true
            ;;
    esac
fi

# Populate /dev/virtio-ports/* symlinks (no udev) and start QEMU Guest Agent if present
if [ -d /sys/class/virtio-ports ]; then
    mkdir -p /dev/virtio-ports
    for vp in /sys/class/virtio-ports/vport*; do
        [ -f "$vp/name" ] || continue
        VNAME="$(cat "$vp/name" 2>/dev/null | tr -d '\r\n')"
        VDEV="/dev/$(basename "$vp")"
        [ -n "$VNAME" ] && [ -c "$VDEV" ] && ln -sf "$VDEV" "/dev/virtio-ports/$VNAME"
    done
fi
if [ -x /usr/sbin/qemu-ga ] && [ -c /dev/virtio-ports/org.qemu.guest_agent.0 ]; then
    (
        while true; do
            /usr/sbin/qemu-ga -m virtio-serial -p /dev/virtio-ports/org.qemu.guest_agent.0 -l /run/openros-qemu-ga.log >/dev/null 2>&1 || true
            sleep 3
        done
    ) &
fi

/bin/openrosd boot-init || true

# Enable Linux kernel MPLS label table when kernel MPLS is compiled in
[ -w /proc/sys/net/mpls/platform_labels ] && echo 1048575 > /proc/sys/net/mpls/platform_labels 2>/dev/null || true

# Public-IP Kernel Network Hardening Sysctls (BGP-safe loose RPF, SYN cookies, no redirects/source-route)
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
    k="${kv%%=*}"
    v="${kv#*=}"
    [ -w "/proc/sys/$k" ] && echo "$v" > "/proc/sys/$k" 2>/dev/null || true
done

# Compressed swap in RAM for low-memory routers (< 512 MB): prevents daemon eviction/stalls
# on 128-512 MB VMs running openrosd + BIRD 3 + FRR + IPsec + RADIUS.
MEM_KB="$(awk '/^MemTotal:/ {print $2}' /proc/meminfo)"
if [ -b /dev/zram0 ] && [ "${MEM_KB:-0}" -lt 524288 ]; then
    if [ "${MEM_KB:-0}" -lt 262144 ]; then
        ZRAM_KB="$((MEM_KB / 2))"
    else
        ZRAM_KB="$((MEM_KB / 4))"
    fi
    if echo "${ZRAM_KB}K" > /sys/block/zram0/disksize 2>/dev/null \
        && /bin/busybox mkswap /dev/zram0 >/dev/null 2>&1 \
        && /bin/busybox swapon /dev/zram0 2>/dev/null; then
        [ -w /proc/sys/vm/swappiness ] && echo 60 > /proc/sys/vm/swappiness 2>/dev/null || true
    fi
fi

# Helper: protect critical control-plane and routing daemons from being killed first by OOM
set_oom_adj() {
    [ -w /proc/self/oom_score_adj ] && echo "$1" > /proc/self/oom_score_adj 2>/dev/null || true
}

# Start BIRD 3 (BGP, Routing Filters, RPKI, BFD)
if [ -x /usr/sbin/bird ]; then
    (
        set_oom_adj -200
        exec /usr/sbin/bird -c /etc/bird/bird.conf -s /run/bird/bird.ctl -P /run/bird/bird.pid >/dev/null 2>&1
    ) || true
fi

# Start FRR routing daemons (mgmtd, zebra, ospfd, bfdd, ldpd — BGP is owned by BIRD 3)
if [ -x /usr/lib/frr/zebra ]; then
    (
        set_oom_adj -200
        if [ -x /usr/lib/frr/mgmtd ]; then
            /usr/lib/frr/mgmtd -d -u root -g root -A 127.0.0.1 --log file:/run/openros-frr.log >/dev/null 2>&1 || true
            sleep 1 2>/dev/null || true
        fi
        /usr/lib/frr/zebra -d -u root -g root -A 127.0.0.1 --log file:/run/openros-frr.log >/dev/null 2>&1 || true
        [ -x /usr/lib/frr/ospfd ] && /usr/lib/frr/ospfd -d -u root -g root -A 127.0.0.1 --log file:/run/openros-frr.log >/dev/null 2>&1 || true
        [ -x /usr/lib/frr/bfdd ] && /usr/lib/frr/bfdd -d -u root -g root -A 127.0.0.1 --log file:/run/openros-frr.log >/dev/null 2>&1 || true
        [ -x /usr/lib/frr/ldpd ] && /usr/lib/frr/ldpd -d -u root -g root -A 127.0.0.1 --log file:/run/openros-frr.log >/dev/null 2>&1 || true
        [ -x /usr/bin/vtysh ] && /usr/bin/vtysh -b >/dev/null 2>&1 || true
    ) || true
fi

# Start strongSwan charon IPsec IKEv2 daemon if bundled
if [ -x /usr/lib/ipsec/charon ]; then
    (
        set_oom_adj -200
        while true; do
            /usr/lib/ipsec/charon >/run/openros-charon.log 2>&1 || true
            sleep 3
        done
    ) &
fi

# Start Dropbear SSH server (TCP 22): always disallow root login (-w) and never allow blank passwords
if [ -x /sbin/dropbear ]; then
    (
        set_oom_adj -500
        while true; do
            DB_FLAGS="-F -E -R -w -j -k -p 22"
            /sbin/dropbear $DB_FLAGS >/run/openros-ssh.log 2>&1 || true
            sleep 2
        done
    ) &
fi

# Start optional modular extra-package hooks (/etc/openros/packages.d/*.sh)
if [ -d /etc/openros/packages.d ]; then
    for pkg_hook in /etc/openros/packages.d/*.sh; do
        [ -x "$pkg_hook" ] || continue
        "$pkg_hook" >/run/openros-pkg-hooks.log 2>&1 &
    done
fi

# The directory with this router's keys is for root only.
mkdir -p /rw/etc/openros && chmod 700 /rw/etc/openros

# Start unified OpenROS runtime daemon:
# - Local CLI IPC (/run/openrosd.sock)
# - WinBox (TCP 8291)
# - WebFig & REST API (TCP 80)
# - RouterOS Binary API (TCP 8728)
# - MNDP Neighbor Discovery (UDP 5678)
# - DNS Caching Proxy (UDP 53)
# - Native DHCPv4 Server (UDP 67)
(
    set_oom_adj -500
    while true; do
        /bin/openrosd serve --socket /run/openrosd.sock >/run/openrosd.log 2>&1 || true
        sleep 2
    done
) &

# Wait briefly for unified daemon IPC socket before launching interactive consoles
i=0
while [ ! -S /run/openrosd.sock ] && [ "$i" -lt 30 ]; do
    sleep 1 2>/dev/null || true
    i=$((i + 1))
    [ -S /run/openrosd.sock ] && break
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

if [ -c /dev/tty1 ]; then
    spawn_cli /dev/tty1 linux
fi
if [ -c /dev/ttyS0 ] && stty -F /dev/ttyS0 >/dev/null 2>&1; then
    spawn_cli /dev/ttyS0 vt100
fi

# Fallback if neither tty1 nor ttyS0 was available
if [ ! -c /dev/tty1 ] && { [ ! -c /dev/ttyS0 ] || ! stty -F /dev/ttyS0 >/dev/null 2>&1; }; then
    while true; do
        /bin/openrosd cli --login || true
        sleep 1
    done
fi

# Keep PID 1 alive forever and reap children
while true; do
    wait || sleep 5
done
EOF
chmod +x "$ROOTFS_DIR/sbin/init"

mksquashfs "$ROOTFS_DIR" "$OUT/system.sqfs" -comp xz -noappend -quiet -reproducible

if [ "${SKIP_ISO:-0}" = "1" ]; then
    log "Skipping ISO assembly (SKIP_ISO=1); preparing UEFI loader for .orospkg..."
    mkdir -p "$ISO_DIR/EFI/BOOT"
    if command -v grub-mkstandalone >/dev/null 2>&1; then
        grub-mkstandalone -O x86_64-efi \
            --locales="" --themes="" --fonts="" \
            --modules="part_msdos part_gpt fat iso9660 ext2 normal linux configfile search search_fs_file search_label test true all_video efi_gop efi_uga" \
            -o "$ISO_DIR/EFI/BOOT/BOOTX64.EFI" \
            "boot/grub/grub.cfg=$HERE/grub.cfg"
    fi
else
    log "Assembling hybrid BIOS/UEFI ISO (${ISO_NAME})..."
    mkdir -p "$ISO_DIR/boot/isolinux" "$ISO_DIR/EFI/BOOT"
    cp "$VMLINUZ" "$ISO_DIR/boot/vmlinuz"
    cp "$OUT/initramfs.cpio.xz" "$ISO_DIR/boot/initramfs.cpio.xz"
    cp "$OUT/system.sqfs" "$ISO_DIR/boot/system.sqfs"
    cp "$HERE/isolinux.cfg" "$ISO_DIR/boot/isolinux/isolinux.cfg"

    ISOLINUX_BIN="/usr/lib/ISOLINUX/isolinux.bin"
    LDLINUX_C32="/usr/lib/syslinux/modules/bios/ldlinux.c32"
    [ -f "$ISOLINUX_BIN" ] || die "Missing $ISOLINUX_BIN (install isolinux)"
    [ -f "$LDLINUX_C32" ] || die "Missing $LDLINUX_C32 (install syslinux-common)"
    cp "$ISOLINUX_BIN" "$LDLINUX_C32" "$ISO_DIR/boot/isolinux/"

    XORRISO_EFI_ARGS=()
    if command -v grub-mkstandalone >/dev/null 2>&1 && command -v mkfs.vfat >/dev/null 2>&1 && command -v mcopy >/dev/null 2>&1; then
        grub-mkstandalone -O x86_64-efi \
            --locales="" --themes="" --fonts="" \
            --modules="part_msdos part_gpt fat iso9660 ext2 normal linux configfile search search_fs_file search_label test true all_video efi_gop efi_uga" \
            -o "$ISO_DIR/EFI/BOOT/BOOTX64.EFI" \
            "boot/grub/grub.cfg=$HERE/grub.cfg"
        EFI_BYTES="$(stat -c%s "$ISO_DIR/EFI/BOOT/BOOTX64.EFI")"
        EFI_MB=$(( (EFI_BYTES / 1048576) + 4 ))
        [ "$EFI_MB" -lt 8 ] && EFI_MB=8
        truncate -s "${EFI_MB}M" "$ISO_DIR/boot/efiboot.img"
        mkfs.vfat -n OPENROSEFI "$ISO_DIR/boot/efiboot.img" >/dev/null
        mmd -i "$ISO_DIR/boot/efiboot.img" ::/EFI ::/EFI/BOOT
        mcopy -i "$ISO_DIR/boot/efiboot.img" "$ISO_DIR/EFI/BOOT/BOOTX64.EFI" ::/EFI/BOOT/BOOTX64.EFI
        XORRISO_EFI_ARGS=(-eltorito-alt-boot -e boot/efiboot.img -no-emul-boot -isohybrid-gpt-basdat)
    fi

    ISOHDPFX="/usr/lib/ISOLINUX/isohdpfx.bin"
    XORRISO_MBR_ARGS=()
    [ -f "$ISOHDPFX" ] && XORRISO_MBR_ARGS=(-isohybrid-mbr "$ISOHDPFX")

    xorriso -as mkisofs \
        -o "$OUT/$ISO_NAME" \
        "${XORRISO_MBR_ARGS[@]}" \
        -b boot/isolinux/isolinux.bin \
        -c boot/isolinux/boot.cat \
        -no-emul-boot -boot-load-size 4 -boot-info-table \
        "${XORRISO_EFI_ARGS[@]}" \
        -R -J -V "OPENROS-RUST" \
        "$ISO_DIR"
fi

PKG_NAME="${PKG_NAME:-openros-rust-${RELEASE_VERSION}-x86_64.orospkg}"
log "Building in-place upgrade package (${PKG_NAME})..."
PKG_STAGE="$(mktemp -d)"
cp "$OUT/system.sqfs" "$PKG_STAGE/system.sqfs"
cp "$VMLINUZ" "$PKG_STAGE/vmlinuz"
cp "$OUT/initramfs.cpio.xz" "$PKG_STAGE/initramfs.cpio.xz"
cp "$HERE/grub.cfg" "$PKG_STAGE/grub.cfg"
PKG_FILES=(manifest.env SHA256SUMS system.sqfs vmlinuz initramfs.cpio.xz grub.cfg)
if [ -f "$ISO_DIR/EFI/BOOT/BOOTX64.EFI" ]; then
    cp "$ISO_DIR/EFI/BOOT/BOOTX64.EFI" "$PKG_STAGE/BOOTX64.EFI"
    PKG_FILES+=(BOOTX64.EFI)
fi
cat > "$PKG_STAGE/manifest.env" <<EOF
KIND=system
NAME=routeros
VERSION=${RELEASE_VERSION}
UPSTREAM_VERSION=${PKG_VERSION}
ARCH=x86_64
BUILD_TIME=$(date -u +%s)
KERNEL_VERSION=${KERNEL_VERSION}
DESCRIPTION="OpenROS-Rust Core System (${RELEASE_VERSION})"
EOF
(cd "$PKG_STAGE" && sha256sum "${PKG_FILES[@]:2}" manifest.env > SHA256SUMS)
openssl pkeyutl -sign -inkey "$PKG_SIGN_KEY" -rawin \
    -in "$PKG_STAGE/SHA256SUMS" -out "$PKG_STAGE/SHA256SUMS.sig" \
    || die "Failed to sign ${PKG_NAME} (key: $PKG_SIGN_KEY)"
PKG_FILES+=(SHA256SUMS.sig)
tar -cf "$OUT/$PKG_NAME" -C "$PKG_STAGE" "${PKG_FILES[@]}"
rm -rf "$PKG_STAGE"

QCOW2_NAME="${QCOW2_NAME:-openros-rust-${RELEASE_VERSION}-x86_64.qcow2}"
QCOW2_BUILT=0
QCOW2_MISSING=()
if [ "${SKIP_QCOW2:-0}" != "1" ]; then
    for c in qemu-img sfdisk mkfs.vfat mkfs.ext4 mcopy; do
        command -v "$c" >/dev/null 2>&1 || QCOW2_MISSING+=("$c")
    done
    [ "${#QCOW2_MISSING[@]}" -eq 0 ] || log "Warning: skipping qcow2 image build (missing tools: ${QCOW2_MISSING[*]})"
fi
if [ "${SKIP_QCOW2:-0}" != "1" ] && [ "${#QCOW2_MISSING[@]}" -eq 0 ]; then
    QCOW2_SIZE_MB="${QCOW2_SIZE_MB:-2048}"
    log "Building Hybrid BIOS+UEFI cloud disk image (${QCOW2_NAME}, virtual ${QCOW2_SIZE_MB} MiB)..."
    QCOW2_STAGE="$OUT/.qcow2-stage.$$"
    rm -rf "$QCOW2_STAGE"
    mkdir -p "$QCOW2_STAGE"
    RAW_IMG="$QCOW2_STAGE/disk.raw"
    P1_IMG="$QCOW2_STAGE/p1.vfat"
    P2_IMG="$QCOW2_STAGE/p2.ext4"
    P2_DIR="$QCOW2_STAGE/data"

    P1_START=2048
    P1_SECTORS=524288 # 256 MiB FAT32 OPENROSBOOT
    P2_START=$((P1_START + P1_SECTORS))
    TOTAL_SECTORS=$((QCOW2_SIZE_MB * 2048))
    P2_SECTORS=$((TOTAL_SECTORS - P2_START))

    truncate -s "${QCOW2_SIZE_MB}M" "$RAW_IMG"
    sfdisk -q "$RAW_IMG" <<EOF >/dev/null
label: dos
start=${P1_START}, size=${P1_SECTORS}, type=c, bootable
start=${P2_START}, size=${P2_SECTORS}, type=83
EOF

    # Partition 1: FAT32 OPENROSBOOT (BIOS GRUB + UEFI BOOTX64.EFI + kernel/initramfs/system.sqfs)
    truncate -s $((P1_SECTORS * 512)) "$P1_IMG"
    mkfs.vfat -F 32 -n OPENROSBOOT "$P1_IMG" >/dev/null
    mmd -i "$P1_IMG" ::/boot ::/boot/grub ::/EFI ::/EFI/BOOT
    mcopy -i "$P1_IMG" "$VMLINUZ" ::/boot/vmlinuz
    mcopy -i "$P1_IMG" "$OUT/initramfs.cpio.xz" ::/boot/initramfs.cpio.xz
    mcopy -i "$P1_IMG" "$OUT/system.sqfs" ::/boot/system.sqfs
    mcopy -i "$P1_IMG" "$HERE/grub.cfg" ::/boot/grub/grub.cfg
    if [ -f "$ISO_DIR/EFI/BOOT/BOOTX64.EFI" ]; then
        mcopy -i "$P1_IMG" "$ISO_DIR/EFI/BOOT/BOOTX64.EFI" ::/EFI/BOOT/BOOTX64.EFI
    fi

    # Partition 2: ext4 OPENROS-DATA (persistent /rw)
    mkdir -p "$P2_DIR/etc/openros" "$P2_DIR/files" "$P2_DIR/packages" "$P2_DIR/upgrade"
    printf 'openros-data\n' > "$P2_DIR/.openros-data"
    truncate -s $((P2_SECTORS * 512)) "$P2_IMG"
    mkfs.ext4 -F -q -L OPENROS-DATA -d "$P2_DIR" "$P2_IMG"

    # Splice partitions into raw disk image (sparse-aware so empty blocks consume zero space)
    dd if="$P1_IMG" of="$RAW_IMG" bs=512 seek="$P1_START" conv=notrunc,sparse status=none
    dd if="$P2_IMG" of="$RAW_IMG" bs=512 seek="$P2_START" conv=notrunc,sparse status=none

    # Install GRUB2 BIOS MBR (440 bytes, preserving partition table) + core.img (sector 1+)
    if [ -f "$ROOTFS_DIR/usr/lib/openros-boot/boot.img" ] && [ -f "$ROOTFS_DIR/usr/lib/openros-boot/core.img" ]; then
        dd if="$ROOTFS_DIR/usr/lib/openros-boot/boot.img" of="$RAW_IMG" bs=440 count=1 conv=notrunc status=none
        dd if="$ROOTFS_DIR/usr/lib/openros-boot/core.img" of="$RAW_IMG" bs=512 seek=1 conv=notrunc status=none
    fi

    qemu-img convert -f raw -O qcow2 -c -o compat=1.1 "$RAW_IMG" "$OUT/$QCOW2_NAME"
    rm -rf "$QCOW2_STAGE"
    QCOW2_BUILT=1
fi

PKG_MB="$(du -m "$OUT/$PKG_NAME" | awk '{print $1}')"
SHA_TARGETS=("$PKG_NAME")
[ "${SKIP_ISO:-0}" != "1" ] && [ -f "$OUT/$ISO_NAME" ] && SHA_TARGETS=("$ISO_NAME" "${SHA_TARGETS[@]}")
[ "$QCOW2_BUILT" = "1" ] && [ -f "$OUT/$QCOW2_NAME" ] && SHA_TARGETS+=("$QCOW2_NAME")
(cd "$OUT" && sha256sum "${SHA_TARGETS[@]}" > SHA256SUMS)

if [ "${SKIP_ISO:-0}" != "1" ] && [ -f "$OUT/$ISO_NAME" ]; then
    ISO_MB="$(du -m "$OUT/$ISO_NAME" | awk '{print $1}')"
    log "ISO built: $OUT/$ISO_NAME (${ISO_MB} MiB)"
fi
log "Upgrade package built: $OUT/$PKG_NAME (${PKG_MB} MiB)"
if [ "$QCOW2_BUILT" = "1" ] && [ -f "$OUT/$QCOW2_NAME" ]; then
    QCOW2_MB="$(du -m "$OUT/$QCOW2_NAME" | awk '{print $1}')"
    log "Cloud qcow2 image built: $OUT/$QCOW2_NAME (${QCOW2_MB} MiB)"
fi
(cd "$OUT" && ls -lh "${SHA_TARGETS[@]}" SHA256SUMS)

if [ "${BUILD_EXTRA_PKGS:-0}" = "1" ] && [ -x "$HERE/build-all-extra-pkgs.sh" ]; then
    log "Building modular extra packages (BUILD_EXTRA_PKGS=1)..."
    PKG_VERSION="$PKG_VERSION" bash "$HERE/build-all-extra-pkgs.sh"
fi
