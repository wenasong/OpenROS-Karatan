#!/usr/bin/env bash
# OpenROS-Karatan MIPSBE 16 MB SPI NOR Cross-Builder for MikroTik RouterBOARD mAP 2nD (RBmAP2nD)
#
# Target Hardware:
#   - MikroTik RouterBOARD mAP 2nD (QCA9531/QCA9533 ath79, MIPS32r2 BE soft-float, 64 MB RAM, 16 MB SPI)
#
# Produces:
#   1. BOOTP/TFTP Netboot ELF : build/openros-karatan-rbmap2nd-<rel>-mipsbe-initramfs.elf
#   2. 16 MB SPI Sysupgrade   : build/openros-karatan-rbmap2nd-<rel>-mipsbe-sysupgrade.bin
#   3. Checksums              : build/SHA256SUMS.rbmap2nd
#
# Cross-Compilation Requirements (Linux x86_64 host):
#   - Rust nightly toolchain with `rust-src` (`rustup toolchain install nightly --component rust-src`)
#   - MIPSBE musl GCC cross-compiler (`mips-linux-musl-gcc`, soft-float) + `dtc` + `mksquashfs`
#   - Host kernel build tools: `make`, `flex`, `bison`, `bc`, `xz`, `cpio`, `curl`
#   - Optional: MIPSBE BusyBox binary (`MIPSBE_BUSYBOX=/path/to/busybox-mipsbe`)
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/.." && pwd)"
PROFILE_DIR="$HERE/rbmap2nd"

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
RUST_TARGET="${RUST_TARGET:-mips-unknown-linux-musl}"
CROSS_COMPILE="${CROSS_COMPILE:-mips-linux-musl-}"
MIPS_CC="${CROSS_COMPILE}gcc"
MIPS_STRIP="${CROSS_COMPILE}strip"

PKG_VERSION="${PKG_VERSION:-$(awk -F'"' '/^version = / { print $2; exit }' "$ROOT/Cargo.toml")}"
PKG_VERSION="${PKG_VERSION:-0.8.11}"
RELEASE_SUFFIX="${RELEASE_SUFFIX:-WO}"
RELEASE_VERSION="${RELEASE_VERSION:-${PKG_VERSION}${RELEASE_SUFFIX:+-${RELEASE_SUFFIX}}-${KERNEL_VERSION}}"

INITRAMFS_ELF="openros-karatan-rbmap2nd-${RELEASE_VERSION}-mipsbe-initramfs.elf"
SYSUPGRADE_BIN="openros-karatan-rbmap2nd-${RELEASE_VERSION}-mipsbe-sysupgrade.bin"

# Strict 16 MB SPI NOR budget: firmware MTD = 16256 KiB, reserve >= 1024 KiB for JFFS2 overlay
FIRMWARE_MTD_BYTES=16646144
MIN_JFFS2_RESERVE_BYTES=1048576
MAX_SYSUPGRADE_BYTES=$((FIRMWARE_MTD_BYTES - MIN_JFFS2_RESERVE_BYTES)) # 15,597,568 bytes (15,232 KiB)

log() { printf '\033[1;35m==>\033[0m %s\n' "$*"; }
die() { printf '\033[1;31mERROR:\033[0m %s\n' "$*" >&2; exit 1; }

[ "$(uname -s)" = "Linux" ] || die "image/build-rbmap2nd.sh must be run on Linux."
[ -d "$PROFILE_DIR" ] || die "Missing RBmAP2nD profile directory: $PROFILE_DIR"

missing=()
for cmd in cargo rustup curl tar make flex bison bc xz cpio mksquashfs dtc "$MIPS_CC"; do
    command -v "$cmd" >/dev/null 2>&1 || missing+=("$cmd")
done
if [ "${#missing[@]}" -gt 0 ]; then
    die "Missing host/cross tools: ${missing[*]}. Install MIPSBE musl toolchain (e.g. mips-linux-musl-cross from musl.cc), device-tree-compiler, squashfs-tools, and Rust nightly + rust-src."
fi

mkdir -p "$CACHE" "$OUT"

# 1. Build zero-ring, size-optimized static MIPSBE openrosd (soft-float, --no-default-features)
BIN="$ROOT/target/${RUST_TARGET}/release-embedded/openrosd"
if [ "${SKIP_RUST_BUILD:-0}" = "1" ] && [ -x "$BIN" ]; then
    log "Skipping Rust MIPSBE build (SKIP_RUST_BUILD=1), reusing $BIN"
else
    log "Building compact zero-ring MIPSBE openrosd (${RUST_TARGET}, profile=release-embedded, --no-default-features)..."
    (
        cd "$ROOT"
        CARGO_TARGET_MIPS_UNKNOWN_LINUX_MUSL_LINKER="$MIPS_CC" \
        CC_mips_unknown_linux_musl="$MIPS_CC" \
        CFLAGS_mips_unknown_linux_musl="-msoft-float -Os" \
        RUSTFLAGS="-C target-feature=+crt-static,+soft-float -C link-arg=-msoft-float -C link-arg=-Wl,--gc-sections" \
        cargo +nightly build \
            --profile release-embedded \
            --no-default-features \
            --target "$RUST_TARGET" \
            -Z build-std=std,panic_abort \
            -p openrosd
    )
    [ -x "$BIN" ] || die "Expected MIPSBE openrosd binary not found at $BIN"
    "$MIPS_STRIP" --strip-all "$BIN" 2>/dev/null || true
    log "MIPSBE openrosd size: $(du -h "$BIN" | awk '{print $1}')"
fi

# 2. Fetch and extract Linux source tree
log "Fetching Linux ${KERNEL_VERSION} from ${KERNEL_URL}..."
TARBALL="$CACHE/${KERNEL_TARBALL_NAME}"
if [ ! -f "$TARBALL" ]; then
    curl -fL "$KERNEL_URL" -o "${TARBALL}.tmp" \
        || { rm -f "${TARBALL}.tmp"; die "Failed to download ${KERNEL_URL}"; }
    mv "${TARBALL}.tmp" "$TARBALL"
fi

KSRC="$CACHE/linux-${KERNEL_VERSION}"
if [ ! -d "$KSRC" ]; then
    log "Extracting ${KERNEL_TARBALL_NAME} into ${KSRC}..."
    mkdir -p "$KSRC"
    tar -xf "$TARBALL" -C "$KSRC" --strip-components=1
fi

# 3. Stage RBmAP2nD DTS files into arch/mips/boot/dts/qca/ and compile DTB
DTS_DIR="$KSRC/arch/mips/boot/dts/qca"
mkdir -p "$DTS_DIR"
cp "$PROFILE_DIR/qca9533_mikrotik_routerboard-16m.dtsi" "$DTS_DIR/"
cp "$PROFILE_DIR/qca9533_mikrotik_routerboard-map-2nd.dts" "$DTS_DIR/"

KBUILD="$CACHE/kbuild-rbmap2nd-${KERNEL_VERSION}"
mkdir -p "$KBUILD"

log "Configuring monolithic MIPSBE ath79 kernel for MikroTik RBmAP2nD..."
make -C "$KSRC" O="$KBUILD" ARCH=mips CROSS_COMPILE="$CROSS_COMPILE" ath79_defconfig
(cd "$KBUILD" && "$KSRC/scripts/kconfig/merge_config.sh" -m .config "$PROFILE_DIR/kernel.config")
make -C "$KSRC" O="$KBUILD" ARCH=mips CROSS_COMPILE="$CROSS_COMPILE" olddefconfig

# Compile RBmAP2nD DTB
DTB_OUT="$KBUILD/qca9533_mikrotik_routerboard-map-2nd.dtb"
log "Compiling RBmAP2nD Device Tree Blob..."
"${MIPS_CC}" -E -nostdinc -I"$KSRC/include" -I"$DTS_DIR" -undef -D__DTS__ -x assembler-with-cpp \
    "$DTS_DIR/qca9533_mikrotik_routerboard-map-2nd.dts" -o "$KBUILD/rbmap2nd.dts.tmp"
dtc -I dts -O dtb -o "$DTB_OUT" "$KBUILD/rbmap2nd.dts.tmp"

# 4. Build lean MIPSBE SquashFS rootfs
log "Staging lean MIPSBE SquashFS rootfs (64 MB RAM / 16 MB SPI budget)..."
ROOTFS_DIR="$(mktemp -d)"
INITRAMFS_DIR="$(mktemp -d)"
trap 'rm -rf "$ROOTFS_DIR" "$INITRAMFS_DIR"' EXIT

mkdir -p "$ROOTFS_DIR"/{bin,sbin,etc/openros,etc/dropbear,usr/bin,usr/sbin,usr/share/doc/openros,lib/firmware,proc,sys,dev,run,tmp,rw,var}
cp "$BIN" "$ROOTFS_DIR/bin/openrosd"
chmod 755 "$ROOTFS_DIR/bin/openrosd"

if [ -n "${MIPSBE_BUSYBOX:-}" ] && [ -x "$MIPSBE_BUSYBOX" ]; then
    cp "$MIPSBE_BUSYBOX" "$ROOTFS_DIR/bin/busybox"
    chmod 755 "$ROOTFS_DIR/bin/busybox"
    for applet in sh ash ls cp mv rm ln mkdir rmdir cat echo grep awk sed tr cut head tail wc od dd sync sleep mount umount switch_root ip hostname dmesg syslogd mkswap swapon reboot mtd; do
        ln -sf /bin/busybox "$ROOTFS_DIR/bin/$applet"
    done
fi

# Compile MIPSBE static soft-float native helpers into /sbin
log "Cross-compiling MIPSBE static native helpers (-msoft-float -Os -static)..."
for helper in openros-romon-tx openros-romon-rx openros-torch-cap openros-rawio; do
    "$MIPS_CC" -Os -msoft-float -static -Wall -Wextra -Werror \
        -fstack-protector-strong -D_FORTIFY_SOURCE=2 \
        "$ROOT/native/${helper}.c" -o "$ROOTFS_DIR/sbin/${helper}"
    "$MIPS_STRIP" --strip-all "$ROOTFS_DIR/sbin/${helper}" 2>/dev/null || true
    chmod 755 "$ROOTFS_DIR/sbin/${helper}"
done

cp "$PROFILE_DIR/openros-rbmap2nd-install" "$ROOTFS_DIR/sbin/openros-rbmap2nd-install"
chmod 755 "$ROOTFS_DIR/sbin/openros-rbmap2nd-install"
[ -f "$ROOT/LICENSE" ] && cp "$ROOT/LICENSE" "$ROOTFS_DIR/usr/share/doc/openros/LICENSE"
[ -f "$ROOT/THIRD_PARTY_NOTICES.md" ] && cp "$ROOT/THIRD_PARTY_NOTICES.md" "$ROOTFS_DIR/usr/share/doc/openros/THIRD_PARTY_NOTICES.md"

cat > "$ROOTFS_DIR/etc/openros/release" <<EOF
RELEASE_VERSION=${RELEASE_VERSION}
UPSTREAM_VERSION=${PKG_VERSION}
RELEASE_SUFFIX=${RELEASE_SUFFIX}
KERNEL_VERSION=${KERNEL_VERSION}
BOARD=mikrotik-rbmap2nd
ARCH=mips
EOF

cat > "$ROOTFS_DIR/etc/passwd" <<'EOF'
root:!:0:0:root:/root:/sbin/nologin
admin::1000:1000:OpenROS Administrator:/run/openros-ssh/admin:/bin/openrosd-ssh-shell
EOF
cat > "$ROOTFS_DIR/etc/group" <<'EOF'
root:x:0:
openros:x:1000:admin
EOF
cat > "$ROOTFS_DIR/bin/openrosd-ssh-shell" <<'EOF'
#!/bin/sh
export PATH=/bin:/sbin:/usr/bin:/usr/sbin
export HOME="${HOME:-/tmp}"
export TERM="${TERM:-xterm-256color}"
export OPENROS_CONFIG=/rw/etc/openros/config.json
export OPENROS_IPC_SOCKET=/run/openrosd.sock
export OPENROS_LOW_MEM=1
if [ "$1" = "-c" ] && [ -n "$2" ]; then
    exec /bin/openrosd exec "$2"
fi
exec /bin/openrosd cli
EOF
chmod 755 "$ROOTFS_DIR/bin/openrosd-ssh-shell"

cat > "$ROOTFS_DIR/sbin/init" <<'EOF'
#!/bin/sh
export PATH=/bin:/sbin:/usr/bin:/usr/sbin
export HOME=/root
export OPENROS_CONFIG=/rw/etc/openros/config.json
export OPENROS_IPC_SOCKET=/run/openrosd.sock
export OPENROS_LOW_MEM=1

mkdir -p /dev/pts /rw/etc/openros /rw/etc/dropbear /rw/files /rw/upgrade /run/openros-ssh/admin/.ssh
chmod 700 /rw/etc/openros /rw/etc/dropbear 2>/dev/null || true
mount -o bind /rw/etc/dropbear /etc/dropbear 2>/dev/null || true
mount -t devpts devpts /dev/pts 2>/dev/null || true
hostname OpenROS-RBmAP2nD 2>/dev/null || true
ip link set lo up 2>/dev/null || true

set_oom_adj() {
    [ -w /proc/self/oom_score_adj ] && echo "$1" > /proc/self/oom_score_adj 2>/dev/null || true
}

/bin/openrosd boot-init || true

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

(
    export OPENROS_ALLOW_INSECURE_LAN=1
    set_oom_adj -500
    while true; do
        /bin/openrosd serve --socket /run/openrosd.sock >/run/openrosd.log 2>&1 || true
        sleep 2
    done
) &

while true; do
    if [ -c /dev/ttyS0 ]; then
        setsid -c /bin/openrosd cli --login </dev/ttyS0 >/dev/ttyS0 2>&1 || true
    fi
    sleep 2
done
EOF
chmod 755 "$ROOTFS_DIR/sbin/init"

# Pack XZ-compressed SquashFS with MIPS BCJ filter for maximum 16 MB SPI compression
SQFS_OUT="$OUT/system-rbmap2nd.sqfs"
log "Compressing SquashFS rootfs (-comp xz -b 256K -Xbcj mips)..."
mksquashfs "$ROOTFS_DIR" "$SQFS_OUT" -comp xz -b 256K -Xbcj mips -no-xattrs -noappend -quiet

# 5. Build MIPSBE initramfs archive + netboot ELF (vmlinux with embedded initramfs & DTB)
log "Building RBmAP2nD initramfs CPIO archive for BOOTP/TFTP netboot..."
cp -a "$ROOTFS_DIR"/. "$INITRAMFS_DIR"/
cp "$PROFILE_DIR/initramfs-init" "$INITRAMFS_DIR/init"
chmod 755 "$INITRAMFS_DIR/init"
(cd "$INITRAMFS_DIR" && find . | cpio -H newc -o --quiet | xz --check=crc32 --lzma2=dict=1MiB -T0 > "$KBUILD/initramfs-rbmap2nd.cpio.xz")

log "Compiling MIPSBE ath79 kernel (vmlinux ELF + appended DTB)..."
make -C "$KSRC" O="$KBUILD" ARCH=mips CROSS_COMPILE="$CROSS_COMPILE" -j"$NPROC" vmlinux

# Emit netboot ELF (with appended DTB) and 16 MB SPI sysupgrade image (kernel ELF padded to 64 KiB + SquashFS)
cp "$KBUILD/vmlinux" "$OUT/$INITRAMFS_ELF"
cat "$DTB_OUT" >> "$OUT/$INITRAMFS_ELF"

# Assemble sysupgrade.bin: 64 KiB eraseblock-aligned kernel ELF + XZ SquashFS
log "Assembling 16 MB SPI NOR sysupgrade image (${SYSUPGRADE_BIN})..."
KERNEL_BYTES="$(stat -c %s "$OUT/$INITRAMFS_ELF")"
ERASE_BLOCK=65536
PADDED_KERNEL_BYTES=$(( ((KERNEL_BYTES + ERASE_BLOCK - 1) / ERASE_BLOCK) * ERASE_BLOCK ))
dd if=/dev/zero bs=1 count=0 seek="$PADDED_KERNEL_BYTES" of="$OUT/$SYSUPGRADE_BIN" 2>/dev/null
dd if="$OUT/$INITRAMFS_ELF" of="$OUT/$SYSUPGRADE_BIN" conv=notrunc status=none
cat "$SQFS_OUT" >> "$OUT/$SYSUPGRADE_BIN"

# 6. Strictly enforce 16 MB SPI NOR flash budget (<= 15,232 KiB, reserving >= 1 MiB for JFFS2)
SYSUPGRADE_BYTES="$(stat -c %s "$OUT/$SYSUPGRADE_BIN")"
if [ "$SYSUPGRADE_BYTES" -gt "$MAX_SYSUPGRADE_BYTES" ]; then
    rm -f "$OUT/$SYSUPGRADE_BIN"
    die "16 MB SPI flash budget EXCEEDED: ${SYSUPGRADE_BIN} is $((SYSUPGRADE_BYTES / 1024)) KiB (max ${MAX_SYSUPGRADE_BYTES} bytes / $((MAX_SYSUPGRADE_BYTES / 1024)) KiB with 1 MiB JFFS2 reserve)"
fi
JFFS2_FREE_KIB=$(( (FIRMWARE_MTD_BYTES - SYSUPGRADE_BYTES) / 1024 ))
log "16 MB SPI budget OK: $((SYSUPGRADE_BYTES / 1024)) KiB / $((FIRMWARE_MTD_BYTES / 1024)) KiB (JFFS2 overlay headroom: ${JFFS2_FREE_KIB} KiB)"

(cd "$OUT" && sha256sum "$INITRAMFS_ELF" "$SYSUPGRADE_BIN" > SHA256SUMS.rbmap2nd)
log "MikroTik RBmAP2nD MIPSBE build complete!"
(cd "$OUT" && ls -lh "$INITRAMFS_ELF" "$SYSUPGRADE_BIN" SHA256SUMS.rbmap2nd)
