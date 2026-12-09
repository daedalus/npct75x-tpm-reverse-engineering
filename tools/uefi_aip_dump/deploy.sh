#!/bin/bash
# One-shot deployment of AIPDUMP.EFI. Does NOT reboot.
# Requires fresh explicit user authorization before running.
set -eu
cd "$(dirname "$0")/../.."

LOG=out/firmware/analysis/aip_dump_deploy.log
mkdir -p out/firmware/analysis
exec > >(tee -a "$LOG") 2>&1

printf '\n=== AIPDUMP deploy ===\n'
date -u +'timestamp=%Y-%m-%dT%H:%M:%SZ'
sha256sum tools/uefi_aip_dump/aip_dump.efi

ORIG_ORDER=$(sudo efibootmgr | awk '/^BootOrder:/{print $2}')
printf 'original BootOrder=%s\n' "$ORIG_ORDER"
sudo efibootmgr | grep -E '^(BootNext|BootCurrent|BootOrder):' || true

sudo mkdir -p /boot/efi/EFI/AIPDUMP
sudo cp tools/uefi_aip_dump/aip_dump.efi /boot/efi/EFI/AIPDUMP/AIPDUMP.EFI
sudo chmod 700 /boot/efi/EFI/AIPDUMP /boot/efi/EFI/AIPDUMP/AIPDUMP.EFI
sudo sha256sum /boot/efi/EFI/AIPDUMP/AIPDUMP.EFI

BOOTNUM=$(sudo efibootmgr | sed -n 's/^Boot\([0-9A-F][0-9A-F]*\)\* AIPDUMP.*/\1/p' | head -1 || true)

if [ -z "$BOOTNUM" ]; then
    # Keep the new entry out of the normal BootOrder; only BootNext selects it.
    # efibootmgr v18 doubles literal backslashes in -l; forward slashes are
    # converted to the single-backslash EFI File() path the firmware expects.
    sudo efibootmgr -C -d /dev/nvme0n1 -p 1 -L AIPDUMP \
        -l '/EFI/AIPDUMP/AIPDUMP.EFI'
    BOOTNUM=$(sudo efibootmgr | sed -n 's/^Boot\([0-9A-F][0-9A-F]*\)\* AIPDUMP.*/\1/p' | head -1 || true)
    printf 'created Boot%s\n' "$BOOTNUM"
else
    printf 'reusing existing Boot%s\n' "$BOOTNUM"
fi
test -n "$BOOTNUM"

sudo efibootmgr -n "$BOOTNUM"
printf 'armed BootNext=%s\n' "$BOOTNUM"
sudo efibootmgr | grep -E '^(BootNext|BootCurrent|BootOrder):' || true
printf 'deploy complete; reboot now, then run tools/uefi_aip_dump/collect.sh %s\n' "$BOOTNUM"
