#!/bin/bash
# One-shot BootNext install for the TPM protocol dump agent.
# Requires root. Reversible via cleanup.sh after the reboot.
set -euo pipefail
EFI=/tmp/opencode/uefi_tpmdump/tpmdump.efi
DEST=/boot/efi/EFI/TPMDUMP
[ -f "$EFI" ] || { echo "missing $EFI" >&2; exit 1; }
sudo -n mkdir -p "$DEST"
sudo -n cp "$EFI" "$DEST/TPMDUMP.EFI"
sudo -n rm -f /boot/efi/TPMDUMP.TXT
sudo -n efibootmgr -c -d /dev/nvme0n1 -p 1 \
  -L "TPM protocol dump" -l '\EFI\TPMDUMP\TPMDUMP.EFI'
echo "--- boot entries ---"
sudo -n efibootmgr
