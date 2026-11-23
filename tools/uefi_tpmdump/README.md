# UEFI Boot Services protocol dump agent

One-shot UEFI application that calls the AMI private protocol
`0314dde5-22d6-4ec2-8488-c71b17f5e802` and requests the records under:

- `f5b640aa-8701-364e-be59-0504efebc417` — plaintext PLATFORM authValue
- `ac61fe57-65dd-5240-b539-c7b42a868668` — cached policy record
- `f7486a10-0dd3-4927-a37c-d892b3a69ee1` — TPM firmware update roll nonce

Call signature (from Ghidra `section1.pe` analysis):

    EFI_STATUS fn0(VOID *This, EFI_GUID *Guid, VOID **Record, UINTN *Size);

Records carry a `u16` length at `+0x10` and raw bytes at `+0x12` (max 0x40).

Output paths, in order:
1. UEFI variable `TpmDump` under `6d9a4c31-7b2e-4f18-a053-d12f8c441970`
2. QR code of the full log, drawn on the **visible screen** (GOP if available,
   otherwise the VGA linear framebuffer located through PCI BAR0), and also
   emitted as a 1-bit PBM over COM1 (0x3F8) as a backup. Decode the PBM with
   zbarimg by extracting the text between `PBM_BEGIN`/`PBM_END` and rendering
   it at 8x scale.
3. `\TPMDUMP.TXT` on the ESP

The serial PBM is emitted **before** the screen attempt: in QEMU the failed
GOP lookup leaves `loglen` zeroed, so a later fallback would encode an empty
log. The image is held with a TSC busy-loop: `gBS->Stall()` returns immediately
under OVMF and `gRT->GetTime()` faults with `#GP`.

ConOut was removed: `OutputString` faults under QEMU/OVMF. `LocateProtocol()`
also faults for both SimpleFileSystem and GOP there, so every protocol lookup
uses `LocateHandleBuffer` + `HandleProtocol`.

The QR encoder is Project Nayuki's MIT-licensed `qrcodegen.c`, plus small libc
shims (`qr_shim.c`) — without them, unresolved `abs`/`strlen` calls jump to a
stub at `0xB0000` and fault with `#UD`.

On-screen layout: `WELCOME TO TPMDUMP` at the top, `YYYY-MM-DD HH:MM:SS` from
the CMOS RTC below it (port I/O — `gRT->GetTime()` faults here), the QR in the
middle, and the full log hex-encoded at the bottom. Text is rasterised with a
tiny 3x5 bitmap font in `qr_text.c`.

QEMU validation: the **production** `tpmdump.efi` was booted in OVMF, a
`screendump` was taken from QEMU's monitor, and `zbarimg` decoded the QR drawn
on the screen back to the exact runtime log (`TPMDUMP v2 ... DONE`). The header,
RTC timestamp (`2026-11-23 17:43:12`) and hex payload were verified from the
framebuffer pixels. No exception was raised. This OVMF exposes no GOP handle,
so the PCI-BAR0 VGA framebuffer path produced the on-screen image.

Build: `./build.sh` (gnu-efi, gcc, `ld -shared -Bsymbolic`, `objcopy`).

Safety: the agent sends **no TPM/FUM/policy/vendor command**. It only reads the
Boot Services protocol. It was armed on 2026-11-23 as BootNext entry `0003`
against ESP `/dev/nvme0n1p1`; `cleanup.sh` removes it. No physical boot has been
armed since.
