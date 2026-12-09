#!/bin/bash
# Collect AIPDUMP.TXT after the one-shot boot and restore boot state.
# Usage: collect.sh <BOOTNUM e.g. 001B>
set -eu
cd "$(dirname "$0")/../.."

BOOTNUM=${1:?usage: collect.sh 001B}
LOG=out/firmware/analysis/aip_dump_deploy.log
mkdir -p out/firmware/analysis/aip_dump_run
exec > >(tee -a "$LOG") 2>&1

printf '\n=== AIPDUMP collect ===\n'
date -u +'timestamp=%Y-%m-%dT%H:%M:%SZ'
sudo efibootmgr | grep -E '^(BootNext|BootCurrent|BootOrder):' || true

sudo test -f /boot/efi/AIPDUMP.TXT
sudo cp /boot/efi/AIPDUMP.TXT out/firmware/analysis/aip_dump_run/AIPDUMP.TXT
sudo chmod 644 out/firmware/analysis/aip_dump_run/AIPDUMP.TXT
sha256sum out/firmware/analysis/aip_dump_run/AIPDUMP.TXT
printf '\n--- AIPDUMP.TXT ---\n'
cat out/firmware/analysis/aip_dump_run/AIPDUMP.TXT
printf '\n--- end AIPDUMP.TXT ---\n'

ORIG_ORDER=$(grep '^original BootOrder=' "$LOG" | tail -1 | cut -d= -f2-)
printf 'restoring BootOrder=%s\n' "$ORIG_ORDER"
sudo efibootmgr -N || true
sudo efibootmgr -o "$ORIG_ORDER"
sudo efibootmgr -b "$BOOTNUM" -B
sudo rm -rf /boot/efi/EFI/AIPDUMP
sudo rm -f /boot/efi/AIPDUMP.TXT
printf 'cleanup done\n'
sudo efibootmgr | grep -E '^(BootNext|BootCurrent|BootOrder):' || true
