#!/usr/bin/env bash
# Build the official OpenROS-Rust modular extra packages (.orospkg) suite.
# Each extra package is a self-contained SquashFS overlay (KIND=extra) installed into /rw/packages/
# and stacked onto the live rootfs via OverlayFS multi-lowerdir on boot.
#
# Usage:
#   bash image/build-all-extra-pkgs.sh                    # build all 8 extra packages
#   bash image/build-all-extra-pkgs.sh extra-tools iot    # build selected packages only

set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/.." && pwd)"
OUT="${ROOT}/build"
PKG_VERSION="${PKG_VERSION:-$(awk -F'"' '/^version = / { print $2; exit }' "$ROOT/Cargo.toml")}"
PKG_VERSION="${PKG_VERSION:-0.3.0}"

ALL_PKGS=(extra-tools iot ups gps container user-manager ipv6-ra proxy-lb)
if [ "$#" -gt 0 ]; then
    TARGETS=("$@")
else
    TARGETS=("${ALL_PKGS[@]}")
fi

log() { printf '\033[1;34m==>\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33mWARN:\033[0m %s\n' "$*" >&2; }

# Copy an ELF binary and all of its shared library dependencies into a package staging rootfs
bundle_elf() {
    local src="$1"
    local root="$2"
    local rel="${3:-$src}"
    [ -e "$src" ] || return 1
    mkdir -p "$root/$(dirname "$rel")"
    cp -L "$src" "$root/$rel"
    chmod +x "$root/$rel" 2>/dev/null || true
    ldd "$src" 2>/dev/null | awk '{
        if ($2 == "=>" && $3 ~ /^\//) print $3;
        else if ($1 ~ /^\//) print $1;
    }' | while read -r lib; do
        [ -f "$lib" ] || continue
        local dst="$root$lib"
        if [ ! -e "$dst" ]; then
            mkdir -p "$(dirname "$dst")"
            cp -L "$lib" "$dst"
        fi
    done
}

find_bin() {
    for c in "$@"; do
        if [ -x "$c" ]; then
            echo "$c"
            return 0
        fi
        local p
        p="$(command -v "$c" 2>/dev/null || true)"
        if [ -n "$p" ] && [ -x "$p" ]; then
            echo "$p"
            return 0
        fi
    done
    return 1
}

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
BUILT=()

build_extra_tools() {
    local d="$WORK/extra-tools"
    mkdir -p "$d/usr/bin" "$d/usr/sbin"
    local count=0
    for spec in \
        "iperf3:/usr/bin/iperf3" \
        "mtr:/usr/bin/mtr" \
        "ethtool:/usr/sbin/ethtool" \
        "socat:/usr/bin/socat" \
        "conntrack:/usr/sbin/conntrack" \
        "lsof:/usr/bin/lsof" \
        "dig:/usr/bin/dig"; do
        local name="${spec%%:*}"
        local dst="${spec#*:}"
        if bin="$(find_bin "$dst" "$name")"; then
            bundle_elf "$bin" "$d" "$dst"
            count=$((count + 1))
        fi
    done
    if [ "$count" -eq 0 ]; then
        warn "extra-tools: no host utilities found, skipping"
        return 1
    fi
    bash "$HERE/build-extra-pkg.sh" extra-tools "$PKG_VERSION" "$d" \
        "Network diagnostics & benchmarking (iperf3, mtr, ethtool, socat, conntrack, lsof, dig)"
    BUILT+=("extra-tools-${PKG_VERSION}-x86_64.orospkg")
}

build_iot() {
    local mosq
    mosq="$(find_bin /usr/sbin/mosquitto mosquitto)" || { warn "iot: mosquitto not found, skipping"; return 1; }
    local d="$WORK/iot"
    mkdir -p "$d/usr/sbin" "$d/usr/bin" "$d/etc/mosquitto" "$d/etc/openros/packages.d"
    bundle_elf "$mosq" "$d" "/usr/sbin/mosquitto"
    for tool in mosquitto_pub mosquitto_sub; do
        if b="$(find_bin "/usr/bin/$tool" "$tool")"; then
            bundle_elf "$b" "$d" "/usr/bin/$tool"
        fi
    done
    # OR-42: Bind MQTT broker to loopback and disable anonymous access by default
    cat > "$d/etc/mosquitto/mosquitto.conf.default" <<'EOF'
listener 1883 127.0.0.1
allow_anonymous false
persistence true
persistence_location /rw/var/lib/mosquitto/
log_dest file /run/openros-iot-mosquitto.log
EOF
    cat > "$d/etc/openros/packages.d/50-iot.sh" <<'EOF'
#!/bin/sh
export PATH=/bin:/sbin:/usr/bin:/usr/sbin
mkdir -p /rw/etc/mosquitto /rw/var/lib/mosquitto
if [ ! -f /rw/etc/mosquitto/mosquitto.conf ]; then
    cp /etc/mosquitto/mosquitto.conf.default /rw/etc/mosquitto/mosquitto.conf
fi
while true; do
    /usr/sbin/mosquitto -c /rw/etc/mosquitto/mosquitto.conf >/run/openros-iot-mosquitto.log 2>&1 || true
    sleep 3
done
EOF
    chmod +x "$d/etc/openros/packages.d/50-iot.sh"
    bash "$HERE/build-extra-pkg.sh" iot "$PKG_VERSION" "$d" \
        "IoT MQTT broker & CLI tools (Mosquitto 2.x on TCP 1883)"
    BUILT+=("iot-${PKG_VERSION}-x86_64.orospkg")
}

build_ups() {
    local upsd
    upsd="$(find_bin /usr/sbin/upsd /sbin/upsd upsd)" || { warn "ups: nut upsd not found, skipping"; return 1; }
    local d="$WORK/ups"
    mkdir -p "$d/usr/sbin" "$d/usr/bin" "$d/lib/nut" "$d/etc/nut-default" "$d/etc/openros/packages.d"
    bundle_elf "$upsd" "$d" "/usr/sbin/upsd"
    for b in /usr/bin/upsc /usr/sbin/upscmd /usr/sbin/upsrw /usr/sbin/upsdrvctl /sbin/upsdrvctl; do
        [ -x "$b" ] && bundle_elf "$b" "$d" "$b"
    done
    for drv in usbhid-ups nutdrv_qx apcsmart blazer_usb snmp-ups dummy-ups; do
        for dir in /lib/nut /usr/lib/nut; do
            if [ -x "$dir/$drv" ]; then
                bundle_elf "$dir/$drv" "$d" "/lib/nut/$drv"
                break
            fi
        done
    done
    cat > "$d/etc/nut-default/nut.conf" <<'EOF'
MODE=standalone
EOF
    cat > "$d/etc/nut-default/ups.conf" <<'EOF'
# Example USB HID UPS (uncomment and reboot or run upsdrvctl start):
# [ups]
#   driver = usbhid-ups
#   port = auto
#   desc = "Local USB UPS"
EOF
    cat > "$d/etc/nut-default/upsd.conf" <<'EOF'
LISTEN 127.0.0.1 3493
EOF
    cat > "$d/etc/openros/packages.d/50-ups.sh" <<'EOF'
#!/bin/sh
export PATH=/bin:/sbin:/usr/bin:/usr/sbin
mkdir -p /rw/etc/nut /etc/nut /var/run/nut /run/nut
for f in nut.conf ups.conf upsd.conf; do
    [ -f "/rw/etc/nut/$f" ] || cp "/etc/nut-default/$f" "/rw/etc/nut/$f"
    ln -sf "/rw/etc/nut/$f" "/etc/nut/$f"
done
if grep -q '^\[' /rw/etc/nut/ups.conf 2>/dev/null; then
    upsdrvctl -u root start >/run/openros-ups.log 2>&1 || true
    while true; do
        /usr/sbin/upsd -D -u root >>/run/openros-ups.log 2>&1 || true
        sleep 5
    done
fi
EOF
    chmod +x "$d/etc/openros/packages.d/50-ups.sh"
    bash "$HERE/build-extra-pkg.sh" ups "$PKG_VERSION" "$d" \
        "UPS power monitoring & NUT daemon (usbhid-ups, nutdrv_qx, apcsmart, upsc)"
    BUILT+=("ups-${PKG_VERSION}-x86_64.orospkg")
}

build_gps() {
    local gpsd
    gpsd="$(find_bin /usr/sbin/gpsd gpsd)" || { warn "gps: gpsd not found, skipping"; return 1; }
    local d="$WORK/gps"
    mkdir -p "$d/usr/sbin" "$d/usr/bin" "$d/etc/openros/packages.d"
    bundle_elf "$gpsd" "$d" "/usr/sbin/gpsd"
    for tool in gpspipe gpsctl gpsmon; do
        if b="$(find_bin "/usr/bin/$tool" "$tool")"; then
            bundle_elf "$b" "$d" "/usr/bin/$tool"
        fi
    done
    cat > "$d/etc/openros/packages.d/50-gps.sh" <<'EOF'
#!/bin/sh
export PATH=/bin:/sbin:/usr/bin:/usr/sbin
GPS_DEV=""
[ -f /rw/etc/gps.conf ] && . /rw/etc/gps.conf
if [ -z "$GPS_DEV" ]; then
    for cand in /dev/ttyACM0 /dev/ttyUSB0 /dev/ttyS1; do
        if [ -c "$cand" ]; then
            GPS_DEV="$cand"
            break
        fi
    done
fi
if [ -n "$GPS_DEV" ] && [ -c "$GPS_DEV" ]; then
    while true; do
        /usr/sbin/gpsd -N -n -G "$GPS_DEV" >/run/openros-gpsd.log 2>&1 || true
        sleep 5
    done
fi
EOF
    chmod +x "$d/etc/openros/packages.d/50-gps.sh"
    bash "$HERE/build-extra-pkg.sh" gps "$PKG_VERSION" "$d" \
        "GPS NMEA receiver daemon & CLI tools (gpsd, gpspipe, gpsctl)"
    BUILT+=("gps-${PKG_VERSION}-x86_64.orospkg")
}

build_container() {
    local crun
    crun="$(find_bin /usr/bin/crun crun)" || { warn "container: crun not found, skipping"; return 1; }
    local d="$WORK/container"
    mkdir -p "$d/usr/bin" "$d/usr/sbin" "$d/etc/openros/packages.d"
    bundle_elf "$crun" "$d" "/usr/bin/crun"
    cat > "$d/usr/sbin/openros-container" <<'EOF'
#!/bin/sh
# Lightweight OCI container helper for OpenROS-Rust (powered by crun)
set -e
BASE="/rw/containers"
mkdir -p "$BASE"
case "${1:-help}" in
    list|ps)
        exec /usr/bin/crun --root /run/crun list
        ;;
    spec)
        NAME="${2:?usage: openros-container spec <name>}"
        mkdir -p "$BASE/$NAME/rootfs"
        (cd "$BASE/$NAME" && /usr/bin/crun spec)
        echo "Created OCI bundle template in $BASE/$NAME (populate rootfs/ then run: openros-container start $NAME)"
        ;;
    start)
        NAME="${2:?usage: openros-container start <name>}"
        [ -f "$BASE/$NAME/config.json" ] || { echo "Missing $BASE/$NAME/config.json" >&2; exit 1; }
        exec /usr/bin/crun --root /run/crun run -d -b "$BASE/$NAME" "$NAME"
        ;;
    stop)
        NAME="${2:?usage: openros-container stop <name>}"
        /usr/bin/crun --root /run/crun kill "$NAME" TERM 2>/dev/null || true
        sleep 1
        /usr/bin/crun --root /run/crun delete -f "$NAME" 2>/dev/null || true
        ;;
    exec)
        NAME="${2:?usage: openros-container exec <name> <cmd...>}"
        shift 2
        exec /usr/bin/crun --root /run/crun exec -t "$NAME" "$@"
        ;;
    *)
        echo "Usage: openros-container {list|spec <name>|start <name>|stop <name>|exec <name> <cmd...>}"
        ;;
esac
EOF
    chmod +x "$d/usr/sbin/openros-container"
    cat > "$d/etc/openros/packages.d/50-container.sh" <<'EOF'
#!/bin/sh
export PATH=/bin:/sbin:/usr/bin:/usr/sbin
mkdir -p /sys/fs/cgroup /run/crun /rw/containers
mountpoint -q /sys/fs/cgroup 2>/dev/null || mount -t cgroup2 none /sys/fs/cgroup 2>/dev/null || true
for bundle in /rw/containers/*; do
    [ -f "$bundle/config.json" ] || continue
    [ -f "$bundle/autostart" ] || continue
    name="$(basename "$bundle")"
    /usr/bin/crun --root /run/crun run -d -b "$bundle" "$name" >>/run/openros-container.log 2>&1 || true
done
EOF
    chmod +x "$d/etc/openros/packages.d/50-container.sh"
    bash "$HERE/build-extra-pkg.sh" container "$PKG_VERSION" "$d" \
        "Lightweight OCI container runtime (crun + openros-container CLI)"
    BUILT+=("container-${PKG_VERSION}-x86_64.orospkg")
}

build_user_manager() {
    local fr
    fr="$(find_bin /usr/sbin/freeradius /usr/sbin/radiusd freeradius radiusd)" || { warn "user-manager: freeradius not found, skipping"; return 1; }
    local d="$WORK/user-manager"
    mkdir -p "$d/usr/sbin" "$d/usr/bin" "$d/usr/lib/freeradius" "$d/usr/share/freeradius" \
        "$d/etc/freeradius-default" "$d/etc/openros/packages.d"
    bundle_elf "$fr" "$d" "/usr/sbin/freeradius"
    ln -sf /usr/sbin/freeradius "$d/usr/sbin/radiusd"
    for tool in radtest radclient radwho; do
        if b="$(find_bin "/usr/bin/$tool" "$tool")"; then
            bundle_elf "$b" "$d" "/usr/bin/$tool"
        fi
    done
    # Bundle core FreeRADIUS shared libraries & essential rlm modules
    if [ -d /usr/lib/freeradius ]; then
        for so in /usr/lib/freeradius/libfreeradius-*.so \
                  /usr/lib/freeradius/proto_*.so \
                  /usr/lib/freeradius/rlm_always.so \
                  /usr/lib/freeradius/rlm_attr_filter.so \
                  /usr/lib/freeradius/rlm_chap.so \
                  /usr/lib/freeradius/rlm_detail.so \
                  /usr/lib/freeradius/rlm_digest.so \
                  /usr/lib/freeradius/rlm_eap*.so \
                  /usr/lib/freeradius/rlm_exec.so \
                  /usr/lib/freeradius/rlm_expiration.so \
                  /usr/lib/freeradius/rlm_expr.so \
                  /usr/lib/freeradius/rlm_files.so \
                  /usr/lib/freeradius/rlm_linelog.so \
                  /usr/lib/freeradius/rlm_logintime.so \
                  /usr/lib/freeradius/rlm_mschap.so \
                  /usr/lib/freeradius/rlm_pap.so \
                  /usr/lib/freeradius/rlm_preprocess.so \
                  /usr/lib/freeradius/rlm_radutmp.so \
                  /usr/lib/freeradius/rlm_realm.so \
                  /usr/lib/freeradius/rlm_unix.so \
                  /usr/lib/freeradius/rlm_utf8.so; do
            [ -f "$so" ] && bundle_elf "$so" "$d" "$so"
        done
    fi
    # Essential RADIUS dictionaries (RFC + MikroTik vendor dictionary!)
    if [ -d /usr/share/freeradius ]; then
        cp -L /usr/share/freeradius/dictionary* "$d/usr/share/freeradius/" 2>/dev/null || true
    fi
    # Minimal ready-to-run FreeRADIUS 3.x config supporting PPPoE/Hotspot/MikroTik attributes
    cat > "$d/etc/freeradius-default/radiusd.conf" <<'EOF'
prefix = /usr
exec_prefix = /usr
sysconfdir = /rw/etc
localstatedir = /var
sbindir = /usr/sbin
logdir = /run
raddbdir = /rw/etc/freeradius
radacctdir = /rw/var/log/freeradius/radacct
name = freeradius
confdir = ${raddbdir}
modconfdir = ${confdir}/mods-config
certdir = ${confdir}/certs
cadir = ${confdir}/certs
run_dir = /run/freeradius
db_dir = ${raddbdir}
libdir = /usr/lib/freeradius
pidfile = ${run_dir}/${name}.pid
max_request_time = 30
cleanup_delay = 5
max_requests = 4096

log {
    destination = files
    file = /run/openros-user-manager.log
    auth = yes
}

security {
    allow_core_dumps = no
    max_attributes = 200
    reject_delay = 1
    status_server = yes
}

$INCLUDE clients.conf

thread pool {
    start_servers = 2
    max_servers = 16
    min_spare_servers = 2
    max_spare_servers = 8
}

modules {
    pap { }
    chap { }
    mschap { }
    files {
        usersfile = ${confdir}/users
    }
    detail {
        filename = ${radacctdir}/%{%{Packet-Src-IP-Address}:-%{Packet-Src-IPv6-Address}}/detail-%Y%m%d
    }
    # [F-35] Enable radutmp so radwho / User Manager live Sessions populate on Accounting-Start
    radutmp {
        filename = /run/freeradius/radutmp
        username = %{User-Name}
        case_sensitive = yes
        check_with_nas = yes
        permissions = 0600
        caller_id = "yes"
    }
}

server default {
    listen {
        type = auth
        ipaddr = *
        port = 1812
    }
    listen {
        type = acct
        ipaddr = *
        port = 1813
    }
    authorize {
        chap
        mschap
        files
        pap
    }
    authenticate {
        Auth-Type PAP {
            pap
        }
        Auth-Type CHAP {
            chap
        }
        Auth-Type MS-CHAP {
            mschap
        }
    }
    accounting {
        detail
        radutmp
    }
}
EOF
    cat > "$d/etc/freeradius-default/clients.conf" <<'EOF'
# OpenROS User Manager RADIUS clients file (/rw/etc/freeradius/clients.conf)
# Populated at boot using the per-device CSPRNG secret in /rw/etc/openros/.radius-local-secret.
EOF
    cat > "$d/etc/freeradius-default/users" <<'EOF'
# OpenROS User Manager RADIUS users file (/rw/etc/freeradius/users)
# Example:
# demo Cleartext-Password := "demo123"
#     Mikrotik-Rate-Limit = "10M/10M"
EOF
    cat > "$d/etc/openros/packages.d/50-user-manager.sh" <<'EOF'
#!/bin/sh
export PATH=/bin:/sbin:/usr/bin:/usr/sbin
mkdir -p /rw/etc/openros /rw/etc/freeradius /rw/var/log/freeradius/radacct /run/freeradius
chmod 700 /rw/etc/openros /rw/etc/freeradius 2>/dev/null || true
for f in radiusd.conf users; do
    [ -f "/rw/etc/freeradius/$f" ] || cp "/etc/freeradius-default/$f" "/rw/etc/freeradius/$f"
done
SECRET_FILE="/rw/etc/openros/.radius-local-secret"
if [ ! -s "$SECRET_FILE" ]; then
    (
        umask 077
        od -An -tx1 -N 32 /dev/urandom 2>/dev/null | tr -d ' \n' > "${SECRET_FILE}.tmp"
        mv "${SECRET_FILE}.tmp" "$SECRET_FILE"
        chmod 600 "$SECRET_FILE"
    )
fi
LOCAL_SECRET="$(tr -d '\r\n' < "$SECRET_FILE" 2>/dev/null || true)"
if [ ! -f /rw/etc/freeradius/clients.conf ] && [ -n "$LOCAL_SECRET" ]; then
    (
        umask 077
        cat > /rw/etc/freeradius/clients.conf <<CLIEOF
client localhost {
    ipaddr = 127.0.0.1
    secret = ${LOCAL_SECRET}
    nas_type = mikrotik
}
CLIEOF
        chmod 600 /rw/etc/freeradius/clients.conf
    )
fi
while true; do
    if [ -f /rw/etc/freeradius/disabled ]; then
        sleep 5
        continue
    fi
    /usr/sbin/freeradius -f -d /rw/etc/freeradius >/run/openros-user-manager.log 2>&1 || true
    sleep 5
done
EOF
    chmod +x "$d/etc/openros/packages.d/50-user-manager.sh"
    bash "$HERE/build-extra-pkg.sh" user-manager "$PKG_VERSION" "$d" \
        "RADIUS AAA User Manager server (FreeRADIUS 3.x + MikroTik dictionary on UDP 1812/1813)"
    BUILT+=("user-manager-${PKG_VERSION}-x86_64.orospkg")
}

build_ipv6_ra() {
    local radvd
    radvd="$(find_bin /usr/sbin/radvd radvd)" || { warn "ipv6-ra: radvd not found, skipping"; return 1; }
    local d="$WORK/ipv6-ra"
    mkdir -p "$d/usr/sbin" "$d/etc/openros/packages.d"
    bundle_elf "$radvd" "$d" "/usr/sbin/radvd"
    if b="$(find_bin /usr/sbin/radvdump radvdump)"; then
        bundle_elf "$b" "$d" "/usr/sbin/radvdump"
    fi
    cat > "$d/etc/radvd.conf.default" <<'EOF'
# OpenROS IPv6 Router Advertisement config (/rw/etc/radvd.conf)
# Example:
# interface ether2 {
#     AdvSendAdvert on;
#     prefix 2001:db8:1::/64 {
#         AdvOnLink on;
#         AdvAutonomous on;
#     };
# };
EOF
    cat > "$d/etc/openros/packages.d/50-ipv6-ra.sh" <<'EOF'
#!/bin/sh
export PATH=/bin:/sbin:/usr/bin:/usr/sbin
mkdir -p /rw/etc
[ -f /rw/etc/radvd.conf ] || cp /etc/radvd.conf.default /rw/etc/radvd.conf
if grep -q '^[[:space:]]*interface[[:space:]]' /rw/etc/radvd.conf 2>/dev/null; then
    while true; do
        /usr/sbin/radvd -n -u root -C /rw/etc/radvd.conf >/run/openros-radvd.log 2>&1 || true
        sleep 5
    done
fi
EOF
    chmod +x "$d/etc/openros/packages.d/50-ipv6-ra.sh"
    bash "$HERE/build-extra-pkg.sh" ipv6-ra "$PKG_VERSION" "$d" \
        "IPv6 Router Advertisement / SLAAC daemon (radvd + radvdump)"
    BUILT+=("ipv6-ra-${PKG_VERSION}-x86_64.orospkg")
}

build_proxy_lb() {
    local hap
    hap="$(find_bin /usr/sbin/haproxy haproxy)" || { warn "proxy-lb: haproxy not found, skipping"; return 1; }
    local d="$WORK/proxy-lb"
    mkdir -p "$d/usr/sbin" "$d/etc/haproxy-default" "$d/etc/openros/packages.d"
    bundle_elf "$hap" "$d" "/usr/sbin/haproxy"
    cat > "$d/etc/haproxy-default/haproxy.cfg" <<'EOF'
# OpenROS L4/L7 Reverse Proxy & Load Balancer (/rw/etc/haproxy/haproxy.cfg)
# Uncomment frontend/backend below to activate HAProxy on reboot:
# global
#     maxconn 4096
# defaults
#     mode http
#     timeout connect 5s
#     timeout client  30s
#     timeout server  30s
# frontend http_in
#     bind *:8080
#     option disable-h2-upgrade
#     default_backend app_pool
# backend app_pool
#     balance roundrobin
#     server s1 192.168.88.10:80 check
EOF
    cat > "$d/etc/openros/packages.d/50-proxy-lb.sh" <<'EOF'
#!/bin/sh
export PATH=/bin:/sbin:/usr/bin:/usr/sbin
mkdir -p /rw/etc/haproxy
[ -f /rw/etc/haproxy/haproxy.cfg ] || cp /etc/haproxy-default/haproxy.cfg /rw/etc/haproxy/haproxy.cfg
# [F-26] Respect /rw/etc/haproxy/disabled marker written when /tool proxy-lb is disabled
if [ ! -f /rw/etc/haproxy/disabled ] && grep -q '^[[:space:]]*\(frontend\|listen\)[[:space:]]' /rw/etc/haproxy/haproxy.cfg 2>/dev/null; then
    while true; do
        if [ -f /rw/etc/haproxy/disabled ] || ! grep -q '^[[:space:]]*\(frontend\|listen\)[[:space:]]' /rw/etc/haproxy/haproxy.cfg 2>/dev/null; then
            sleep 5
            continue
        fi
        /usr/sbin/haproxy -db -f /rw/etc/haproxy/haproxy.cfg >/run/openros-haproxy.log 2>&1 || true
        sleep 5
    done
fi
EOF
    chmod +x "$d/etc/openros/packages.d/50-proxy-lb.sh"
    bash "$HERE/build-extra-pkg.sh" proxy-lb "$PKG_VERSION" "$d" \
        "L4/L7 Reverse Proxy & Load Balancer (HAProxy 3.x)"
    BUILT+=("proxy-lb-${PKG_VERSION}-x86_64.orospkg")
}

for pkg in "${TARGETS[@]}"; do
    log "Building extra package '${pkg}' (${PKG_VERSION})..."
    case "$pkg" in
        extra-tools)  build_extra_tools || true ;;
        iot)          build_iot || true ;;
        ups)          build_ups || true ;;
        gps)          build_gps || true ;;
        container)    build_container || true ;;
        user-manager) build_user_manager || true ;;
        ipv6-ra)      build_ipv6_ra || true ;;
        proxy-lb)     build_proxy_lb || true ;;
        *)            warn "Unknown extra package '$pkg' (supported: ${ALL_PKGS[*]})" ;;
    esac
done

if [ "${#BUILT[@]}" -gt 0 ]; then
    BUNDLE="all-extra-packages-${PKG_VERSION}-x86_64.tar.gz"
    log "Creating combined bundle archive ${BUNDLE}..."
    tar -czf "$OUT/$BUNDLE" -C "$OUT" "${BUILT[@]}"
    log "Updating $OUT/SHA256SUMS..."
    (
        cd "$OUT"
        shopt -s nullglob
        files=(openros-rust-*.iso *.orospkg all-extra-packages-*.tar.gz)
        if [ "${#files[@]}" -gt 0 ]; then
            sha256sum "${files[@]}" > SHA256SUMS
        fi
    )
    ls -lh "$OUT"/*.orospkg "$OUT/$BUNDLE" "$OUT/SHA256SUMS"
fi
