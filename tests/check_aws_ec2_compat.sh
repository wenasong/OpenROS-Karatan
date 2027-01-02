#!/usr/bin/env bash
# Guard the AWS EC2 Nitro boot contract from issue #169.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

for cfg in CONFIG_NET_VENDOR_AMAZON CONFIG_ENA_ETHERNET CONFIG_NVME_CORE CONFIG_BLK_DEV_NVME; do
    grep -qx "${cfg}=y" "$ROOT/image/kernel.config" || {
        echo "FAIL: ${cfg}=y missing from image/kernel.config" >&2
        exit 1
    }
    grep -q "${cfg}" "$ROOT/image/build.sh" || {
        echo "FAIL: ${cfg} is not verified after olddefconfig in image/build.sh" >&2
        exit 1
    }
done

grep -q 'console=ttyS0,115200' "$ROOT/image/grub.cfg" || {
    echo "FAIL: serial console missing from image/grub.cfg" >&2
    exit 1
}
for text in '--boot-mode legacy-bios' '--ena-support' 'source/destination check'; do
    grep -qF -- "$text" "$ROOT/docs/USER_GUIDE.md" || {
        echo "FAIL: AWS EC2 guidance missing: $text" >&2
        exit 1
    }
done

echo "PASS: AWS EC2 Nitro ENA/NVMe, serial console, and AMI guidance are present."
