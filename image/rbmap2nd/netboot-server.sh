#!/usr/bin/env bash
# BOOTP + TFTP Netboot Server Helper for MikroTik RouterBOARD mAP 2nD (RBmAP2nD)
#
# Usage:
#   sudo bash image/rbmap2nd/netboot-server.sh <host-eth-iface> <initramfs.elf>
#
# Procedure on RBmAP2nD:
#   1. Connect host Ethernet directly to RBmAP2nD ETH1 (PoE-In / Boot port).
#   2. Run this script (sets host IP to 192.168.88.2/24 and serves BOOTP + TFTP).
#   3. Hold the RBmAP2nD Reset button while powering on; release after ~15s when
#      the USR LED stops flashing (RouterBOOT enters Etherboot BOOTP+TFTP mode).
#   4. RBmAP2nD downloads the initramfs ELF into RAM and boots at 192.168.88.1.
set -euo pipefail

if [ "$#" -ne 2 ]; then
    echo "Usage: sudo bash $0 <host-eth-iface> <path-to-initramfs.elf>" >&2
    exit 2
fi

IFACE="$1"
ELF_PATH="$2"
HOST_IP="${NETBOOT_HOST_IP:-192.168.88.2}"
CLIENT_IP="${NETBOOT_CLIENT_IP:-192.168.88.10}"

[ "$(id -u)" -eq 0 ] || { echo "ERROR: run as root (sudo) so dnsmasq can bind BOOTP/TFTP ports 67/69" >&2; exit 1; }
[ -d "/sys/class/net/$IFACE" ] || { echo "ERROR: network interface '$IFACE' not found" >&2; exit 1; }
[ -f "$ELF_PATH" ] || { echo "ERROR: ELF image '$ELF_PATH' not found" >&2; exit 1; }
command -v dnsmasq >/dev/null 2>&1 || { echo "ERROR: dnsmasq not installed (sudo apt-get install -y dnsmasq)" >&2; exit 1; }

ELF_MAGIC="$(dd if="$ELF_PATH" bs=4 count=1 2>/dev/null | od -An -tx1 | tr -d ' \n')"
[ "$ELF_MAGIC" = "7f454c46" ] || { echo "ERROR: '$ELF_PATH' is not a valid ELF kernel image" >&2; exit 1; }

TFTP_DIR="$(mktemp -d)"
trap 'rm -rf "$TFTP_DIR"' EXIT

BOOT_NAME="openros-rbmap2nd.elf"
cp "$ELF_PATH" "$TFTP_DIR/$BOOT_NAME"

ip link set dev "$IFACE" up
ip addr replace "${HOST_IP}/24" dev "$IFACE"

echo "========================================================================"
echo " OpenROS-Karatan RBmAP2nD BOOTP + TFTP Netboot Server"
echo "   Interface : $IFACE (${HOST_IP}/24)"
echo "   Client IP : $CLIENT_IP (offered via BOOTP/DHCP)"
echo "   ELF Image : $ELF_PATH -> tftp://${HOST_IP}/${BOOT_NAME}"
echo "========================================================================"
echo "Hold RBmAP2nD RESET while powering on (~15s until USR LED turns off)."
echo "Press Ctrl-C to stop once the RBmAP2nD finishes downloading the image."
echo ""

exec dnsmasq \
    --no-daemon \
    --log-dhcp \
    --port=0 \
    --interface="$IFACE" \
    --bind-interfaces \
    --dhcp-range="${CLIENT_IP},${CLIENT_IP},12h" \
    --dhcp-boot="$BOOT_NAME" \
    --enable-tftp \
    --tftp-root="$TFTP_DIR" \
    --bootp-dynamic
