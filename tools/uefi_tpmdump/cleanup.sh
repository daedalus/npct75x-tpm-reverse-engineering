#!/bin/bash
# Remove the one-shot EFI boot option and dump artifacts after the reboot.
set -euo pipefail
sudo -n rm -rf /boot/efi/EFI/TPMDUMP
sudo -n rm -f /boot/efi/TPMDUMP.TXT
ENTRY=$(sudo -n efibootmgr | awk -F'[ *]' '/TPM protocol dump/{print $2; exit}')
if [ -n "${ENTRY:-}" ]; then
    sudo -n efibootmgr -b "$ENTRY" -B
fi
sudo -n efibootmgr -n 0001 || true
echo "--- remaining entries ---"
sudo -n efibootmgr
