#!/bin/sh
# Build the consolidated read-only UEFI TPM/FUM investigation agent (gnu-efi).
set -eu
cd "$(dirname "$0")"
CFLAGS="-I/usr/include/efi -I/usr/include/efi/x86_64 -I/usr/include/efi/protocol -I. \
-DHAVE_USE_MS_ABI -fno-stack-protector -fshort-wchar -fpic -fPIE -ffreestanding \
-fno-builtin -O2 -m64"
/usr/bin/gcc $CFLAGS ${EXTRA_CFLAGS:-} -c tpm_agent.c -o tpm_agent.o
ld -shared -Bsymbolic -o tpm_agent.so -T /usr/lib/elf_x86_64_efi.lds \
   /usr/lib/crt0-efi-x86_64.o tpm_agent.o \
   -L/usr/lib -lgnuefi -lefi
if nm tpm_agent.so | grep -q ' U '; then
    echo 'ERROR: unresolved symbols' >&2
    nm tpm_agent.so | grep ' U '
    exit 1
fi
objcopy -j .text -j .rodata -j .sdata -j .data -j .dynamic -j .dynsym \
        -j .dynstr -j .rel -j .rela -j .reloc \
        --target=efi-app-x86_64 tpm_agent.so tpm_agent.efi
file tpm_agent.efi
sha256sum tpm_agent.efi
