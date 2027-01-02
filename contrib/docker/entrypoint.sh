#!/bin/sh
set -eu

RW_DIR="/rw"

mkdir -p \
    "/run/openros-ssh/admin/.ssh" \
    "$RW_DIR/etc/openros" \
    "$RW_DIR/etc/dropbear" \
    "$RW_DIR/files" \
    "$RW_DIR/packages" \
    "$RW_DIR/upgrade"

mkdir -p "/etc/openros/packages.d" 2>/dev/null || true

# /etc is ephemeral in a container; keep Dropbear host keys on /rw. The image
# pre-creates this symlink so the container can run with a read-only rootfs.
if [ ! -L /etc/dropbear ]; then
    rm -rf /etc/dropbear 2>/dev/null || true
    ln -s "$RW_DIR/etc/dropbear" /etc/dropbear 2>/dev/null || true
fi

chmod 700 "$RW_DIR/etc/dropbear" 2>/dev/null || true
chmod 1777 "$RW_DIR/files" 2>/dev/null || true
chown -R 1000:1000 /run/openros-ssh/admin 2>/dev/null || true

if [ -f /etc/shells ] && ! grep -qx '/bin/openrosd-ssh-shell' /etc/shells; then
    printf '%s\n' '/bin/openrosd-ssh-shell' >> /etc/shells 2>/dev/null || true
fi

# Self-signed WebFig HTTPS certificate, persisted on /rw (openrosd reads /rw first).
if [ ! -s "$RW_DIR/etc/openros/webfig.crt" ] || [ ! -s "$RW_DIR/etc/openros/webfig.key" ]; then
    if command -v openssl >/dev/null 2>&1; then
        openssl req -x509 -newkey rsa:2048 -nodes -days 3650 \
            -subj "/CN=OpenROS-Rust" \
            -keyout "$RW_DIR/etc/openros/webfig.key" \
            -out "$RW_DIR/etc/openros/webfig.crt" >/dev/null 2>&1
        chmod 600 "$RW_DIR/etc/openros/webfig.key"
    fi
fi

# Generate the Dropbear host key even when SSH is disabled initially, so enabling
# it later from /ip service still gets a persistent identity.
SSH_KEY="$RW_DIR/etc/dropbear/dropbear_ed25519_host_key"
if [ ! -s "$SSH_KEY" ] && [ -x /usr/bin/dropbearkey ]; then
    dropbearkey -t ed25519 -f "$SSH_KEY" >/dev/null 2>&1 || true
    chmod 600 "$SSH_KEY" 2>/dev/null || true
fi

# Native Dropbear SSH. Root login and blank passwords are rejected.
# Set OPENROS_ENABLE_SSH=0 to run without SSH; /ip service ssh manages the port.
if [ "${OPENROS_ENABLE_SSH:-1}" = "1" ] && [ -x /sbin/dropbear ]; then
    /sbin/dropbear -F -E -R -w -p 22 >>/run/openros-ssh.log 2>&1 &

    # Setting the admin password makes openrosd kill Dropbear. Restart it once
    # with the current /ip service ssh port unless it is already listening
    # (or SSH was disabled in the service table).
    (
        while [ ! -f "$RW_DIR/etc/openros/.admin-password-set" ]; do
            sleep 2
        done
        sleep 2
        SVC="$(openrosd exec "/ip service print" 2>/dev/null || true)"
        PORT="$(printf '%s\n' "$SVC" | awk '$2=="ssh"{print $3; exit} $2=="X"&&$3=="ssh"{exit}')"
        if [ -n "$PORT" ] && ! ss -ltn 2>/dev/null | grep -q ":${PORT} "; then
            /sbin/dropbear -F -E -R -w -p "$PORT" >>/run/openros-ssh.log 2>&1 &
        fi
    ) &
fi

exec "$@"
