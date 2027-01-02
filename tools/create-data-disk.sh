#!/usr/bin/env bash
# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# Adapted from https://github.com/PawanOsman/OpenROS (tools/create-data-disk.sh)
# Rootless 128 MiB OPENROS-DATA ext4 data disk builder for QEMU/VM deployments.
set -euo pipefail
umask 077

usage() {
    echo "Usage: $0 [--format raw|qcow2] OUTPUT"
    echo "Create a new 128 MiB OPENROS-DATA ext4 filesystem without overwriting existing files."
}

refuse_overwrite() {
    printf 'Refusing to overwrite %s\n' "$output" >&2
    exit 1
}

format=""
while (($#)); do
    case "$1" in
        --format) [[ $# -ge 2 ]] || { usage >&2; exit 2; }; format=$2; shift 2 ;;
        --format=*) format=${1#*=}; shift ;;
        -h|--help) usage; exit 0 ;;
        *) break ;;
    esac
done
[[ $# == 1 && -n "$1" && "$1" != */ ]] || { usage >&2; exit 2; }
output=$1
if [[ -z "$format" ]]; then
    format=qcow2
    [[ "$output" == *.raw ]] && format=raw
fi
[[ "$format" == raw || "$format" == qcow2 ]] || { usage >&2; exit 2; }
[[ -e "$output" || -L "$output" ]] && refuse_overwrite

for cmd in truncate mkfs.ext4; do
    command -v "$cmd" >/dev/null 2>&1 || { printf 'Missing required tool: %s\n' "$cmd" >&2; exit 1; }
done
if [[ "$format" == qcow2 ]] && ! command -v qemu-img >/dev/null 2>&1; then
    printf 'Missing required tool: qemu-img (needed for qcow2; use --format raw)\n' >&2
    exit 1
fi

parent=$(cd -- "$(dirname -- "$output")" && pwd -P)
work=$(mktemp -d -- "$parent/.openros-disk.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT

# Seed the /rw skeleton: initramfs only accepts a data volume carrying
# `.openros-data` (or an existing /rw/etc/openros/config.json).
skel="$work/skel"
mkdir -p "$skel/etc/openros" "$skel/files" "$skel/packages" "$skel/upgrade"
printf 'openros-data\n' > "$skel/.openros-data"

truncate -s 128M "$work/data.raw"
mkfs.ext4 -q -F -m 0 -L OPENROS-DATA -d "$skel" "$work/data.raw"
if [[ "$format" == qcow2 ]]; then
    qemu-img convert -c -f raw -O qcow2 "$work/data.raw" "$work/data.qcow2"
fi

src="$work/data.$format"
mv -T -n -- "$src" "$output"
# `mv -n` exits 0 when it skips; a surviving source file means the target appeared mid-race.
if [[ -e "$src" || ! -f "$output" ]]; then
    refuse_overwrite
fi
printf 'Created %s (%s, 128 MiB, label OPENROS-DATA)\n' "$output" "$format"
