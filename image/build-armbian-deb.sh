#!/usr/bin/env bash
# Build an Armbian / Debian universal arm64 .deb package for OpenROS-Rust.
#
# Output:
#   build/openros-rust_<VERSION>_arm64.deb
#
# Usage:
#   bash image/build-armbian-deb.sh
#   DEB_VERSION=0.9.1-rc.2 bash image/build-armbian-deb.sh
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/.." && pwd)"
OUT="$ROOT/build"
TARGET="${RUST_TARGET:-aarch64-unknown-linux-musl}"
DEB_ARCH="${DEB_ARCH:-arm64}"

PKG_VERSION="${DEB_VERSION:-$(awk -F'"' '/^version =/{print $2; exit}' "$ROOT/Cargo.toml")}"
[ -n "$PKG_VERSION" ] || { echo "ERROR: could not determine package version" >&2; exit 1; }

command -v cargo >/dev/null 2>&1 || { echo "ERROR: cargo not found" >&2; exit 1; }
command -v dpkg-deb >/dev/null 2>&1 || { echo "ERROR: dpkg-deb not found" >&2; exit 1; }
command -v aarch64-linux-gnu-gcc >/dev/null 2>&1 || {
    echo "ERROR: aarch64-linux-gnu-gcc not found (install gcc-aarch64-linux-gnu)" >&2
    exit 1
}

echo "==> Building static musl openrosd & openros-verify for ${TARGET} (v${PKG_VERSION})..."
CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER=aarch64-linux-gnu-gcc \
    cargo build --manifest-path "$ROOT/Cargo.toml" --locked --release \
    -j "${CARGO_BUILD_JOBS:-2}" \
    --target "$TARGET" -p openrosd -p openros-verify

OPENROSD_BIN="$ROOT/target/$TARGET/release/openrosd"
VERIFY_BIN="$ROOT/target/$TARGET/release/openros-verify"
[ -x "$OPENROSD_BIN" ] || { echo "ERROR: missing $OPENROSD_BIN" >&2; exit 1; }
[ -x "$VERIFY_BIN" ] || { echo "ERROR: missing $VERIFY_BIN" >&2; exit 1; }

STAGE="$(mktemp -d)"
trap 'rm -rf "$STAGE"' EXIT
chmod 0755 "$STAGE"

mkdir -p \
    "$STAGE/DEBIAN" \
    "$STAGE/usr/sbin" \
    "$STAGE/usr/bin" \
    "$STAGE/etc/default" \
    "$STAGE/etc/openros/packages.d" \
    "$STAGE/lib/systemd/system" \
    "$STAGE/usr/share/doc/openros-rust"

install -m 0755 "$OPENROSD_BIN" "$STAGE/usr/sbin/openrosd"
install -m 0755 "$VERIFY_BIN" "$STAGE/usr/sbin/openros-verify"
ln -s ../sbin/openrosd "$STAGE/usr/bin/openrosd"

# Convenience CLI wrapper so Armbian users can run `sudo openros` without touching host SSH
cat > "$STAGE/usr/bin/openros" <<'EOF'
#!/usr/bin/env sh
export OPENROS_CONFIG="${OPENROS_CONFIG:-/rw/etc/openros/config.json}"
export OPENROS_IPC_SOCKET="${OPENROS_IPC_SOCKET:-/run/openrosd.sock}"
if [ "$#" -eq 0 ]; then
    exec /usr/sbin/openrosd cli
fi
exec /usr/sbin/openrosd "$@"
EOF
chmod 0755 "$STAGE/usr/bin/openros"

# Default environment file (preserved across package upgrades via DEBIAN/conffiles)
cat > "$STAGE/etc/default/openrosd" <<'EOF'
# OpenROS-Rust daemon environment overrides for Armbian / Debian (arm64)
OPENROS_CONFIG=/rw/etc/openros/config.json
OPENROS_IPC_SOCKET=/run/openrosd.sock
# Uncomment only if you intentionally want plaintext HTTP/API on non-loopback LAN:
# OPENROS_ALLOW_INSECURE_LAN=1
EOF
chmod 0644 "$STAGE/etc/default/openrosd"

# Official Ed25519 release public key (if present in build/)
if [ -f "$OUT/pkg-pubkey.hex" ]; then
    install -m 0644 "$OUT/pkg-pubkey.hex" "$STAGE/etc/openros/pkg-pubkey"
fi

# Minimal documentation & attribution
install -m 0644 "$ROOT/LICENSE" "$STAGE/usr/share/doc/openros-rust/LICENSE"
install -m 0644 "$ROOT/THIRD_PARTY_NOTICES.md" "$STAGE/usr/share/doc/openros-rust/THIRD_PARTY_NOTICES.md"

# systemd unit file (safe on Armbian: does not replace host OpenSSH or NetworkManager)
cat > "$STAGE/lib/systemd/system/openrosd.service" <<'EOF'
[Unit]
Description=OpenROS-Rust RouterOS-Compatible Network OS Daemon
Documentation=https://dionipe.github.io/OpenROS-Rust/docs.html
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
EnvironmentFile=-/etc/default/openrosd
ExecStartPre=/bin/mkdir -p /rw/etc/openros /rw/files /rw/packages /rw/upgrade /etc/openros/packages.d
ExecStartPre=/bin/chmod 0700 /rw/packages /rw/upgrade
ExecStart=/usr/sbin/openrosd serve
Restart=on-failure
RestartSec=3
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
EOF
chmod 0644 "$STAGE/lib/systemd/system/openrosd.service"

cat > "$STAGE/DEBIAN/conffiles" <<'EOF'
/etc/default/openrosd
EOF

INSTALLED_KB="$(du -sk "$STAGE" | awk '{print $1}')"

cat > "$STAGE/DEBIAN/control" <<EOF
Package: openros-rust
Version: ${PKG_VERSION}
Section: net
Priority: optional
Architecture: ${DEB_ARCH}
Installed-Size: ${INSTALLED_KB}
Maintainer: OpenROS-Rust Maintainers <https://github.com/dionipe/OpenROS-Rust>
Homepage: https://dionipe.github.io/OpenROS-Rust
Depends: nftables, iproute2, curl, ca-certificates, openssl, iputils-ping, traceroute
Recommends: wireguard-tools, tcpdump, procps, psmisc
Description: OpenROS-Rust RouterOS-compatible network OS daemon for Armbian (arm64)
 OpenROS-Rust provides a pure-Rust RouterOS-compatible control plane (WinBox 4,
 WebFig, CLI, REST API, RouterOS API) over Linux nftables, rtnetlink, BIRD 3,
 FRR, WireGuard, PPPoE, Hotspot, and CGNAT PBA.
 .
 This universal arm64 package runs natively on top of Armbian via systemd
 across Orange Pi, NanoPi, Raspberry Pi, and Amlogic/Rockchip SBC/STB boards
 without per-board U-Boot or DTB fragmentation.
EOF

cat > "$STAGE/DEBIAN/postinst" <<'EOF'
#!/usr/bin/env sh
set -e
mkdir -p /rw/etc/openros /rw/files /rw/packages /rw/upgrade /etc/openros/packages.d
chmod 0700 /rw/packages /rw/upgrade
if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
    systemctl daemon-reload || true
    systemctl enable openrosd.service || true
    systemctl restart openrosd.service || true
fi
echo "OpenROS-Rust installed! Run 'sudo openros' for CLI, or connect via WinBox 4 (:8291) / WebFig (https://<IP>)."
EOF
chmod 0755 "$STAGE/DEBIAN/postinst"

cat > "$STAGE/DEBIAN/prerm" <<'EOF'
#!/usr/bin/env sh
set -e
if [ "$1" = "remove" ] || [ "$1" = "deconfigure" ]; then
    if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
        systemctl stop openrosd.service || true
        systemctl disable openrosd.service || true
    fi
fi
EOF
chmod 0755 "$STAGE/DEBIAN/prerm"

cat > "$STAGE/DEBIAN/postrm" <<'EOF'
#!/usr/bin/env sh
set -e
if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
    systemctl daemon-reload || true
fi
EOF
chmod 0755 "$STAGE/DEBIAN/postrm"

mkdir -p "$OUT"
DEB_FILE="$OUT/openros-rust_${PKG_VERSION}_${DEB_ARCH}.deb"
dpkg-deb --root-owner-group --build "$STAGE" "$DEB_FILE"
sha256sum "$DEB_FILE" > "${DEB_FILE}.sha256"
echo "==> Built Armbian arm64 package: $DEB_FILE"
ls -lh "$DEB_FILE" "${DEB_FILE}.sha256"
