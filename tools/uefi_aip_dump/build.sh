#!/bin/sh
# Build the read-only EFI Adapter Information Protocol record dump agent (gnu-efi).
set -eu
cd "$(dirname "$0")"
CFLAGS="-I/usr/include/efi -I/usr/include/efi/x86_64 -I/usr/include/efi/protocol -I. \
-DHAVE_USE_MS_ABI -fno-stack-protector -fshort-wchar -fpic -fPIE -ffreestanding \
-fno-builtin -O2 -m64"
/usr/bin/gcc $CFLAGS -c aip_dump.c -o aip_dump.o
ld -shared -Bsymbolic -o aip_dump.so -T /usr/lib/elf_x86_64_efi.lds \
   /usr/lib/crt0-efi-x86_64.o aip_dump.o \
   -L/usr/lib -lgnuefi -lefi
if nm aip_dump.so | grep -q ' U '; then
    echo 'ERROR: unresolved symbols' >&2
    nm aip_dump.so | grep ' U '
    exit 1
fi
objcopy -j .text -j .rodata -j .sdata -j .data -j .dynamic -j .dynsym \
        -j .dynstr -j .rel -j .rela -j .reloc \
        --target=efi-app-x86_64 aip_dump.so aip_dump.efi
file aip_dump.efi
sha256sum aip_dump.efi
