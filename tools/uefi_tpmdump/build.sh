#!/bin/sh
# Build the UEFI dump agent. Requires gnu-efi (gnu-efi-utils) and binutils.
set -eu
cd "$(dirname "$0")"
CFLAGS="-I/usr/include/efi -I/usr/include/efi/x86_64 -I/usr/include/efi/protocol -I. \
-DHAVE_USE_MS_ABI -fno-stack-protector -fshort-wchar -fpic -fPIE -ffreestanding -fno-builtin -O2 -m64"
/usr/bin/gcc $CFLAGS -c tpmdump.c -o tpmdump.o
/usr/bin/gcc $CFLAGS -c qr_gop.c -o qr_gop.o
/usr/bin/gcc $CFLAGS -c qr_text.c -o qr_text.o
/usr/bin/gcc $CFLAGS -c qr_serial.c -o qr_serial.o
/usr/bin/gcc $CFLAGS -c qrcodegen.c -o qrcodegen.o
/usr/bin/gcc $CFLAGS -c qr_shim.c -o qr_shim.o
ld -shared -Bsymbolic -o tpmdump.so -T /usr/lib/elf_x86_64_efi.lds \
   /usr/lib/crt0-efi-x86_64.o tpmdump.o qr_gop.o qr_text.o qr_serial.o qrcodegen.o qr_shim.o \
   -L/usr/lib -lgnuefi -lefi
if nm tpmdump.so | grep -q ' U '; then
    echo 'ERROR: unresolved symbols' >&2
    nm tpmdump.so | grep ' U '
    exit 1
fi
objcopy -j .text -j .rodata -j .sdata -j .data -j .dynamic -j .dynsym \
        -j .dynstr -j .rel -j .rela -j .reloc \
        --target=efi-app-x86_64 tpmdump.so tpmdump.efi
file tpmdump.efi
sha256sum tpmdump.efi
