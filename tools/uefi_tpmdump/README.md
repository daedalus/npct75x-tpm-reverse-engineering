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
2. QR code of the full log drawn directly into the GOP framebuffer — photograph
   the screen and decode offline. This bypasses ConOut and the filesystem.
3. `\TPMDUMP.TXT` on the ESP

ConOut was removed: `OutputString` faults under QEMU/OVMF. `LocateProtocol()`
also faults for both SimpleFileSystem and GOP there, so every protocol lookup
uses `LocateHandleBuffer` + `HandleProtocol`.

The QR encoder is Project Nayuki's MIT-licensed `qrcodegen.c`. Its output was
verified end-to-end in userspace (`zbarimg` decoded the test payload). The GOP
drawing path itself could not be validated in QEMU: this OVMF build exposes no
GOP protocol handle to `LocateHandleBuffer`.

Build: `./build.sh` (gnu-efi, gcc, `ld -shared -Bsymbolic`, `objcopy`).

Safety: the agent sends **no TPM/FUM/policy/vendor command**. It only reads the
Boot Services protocol. It was armed on 2026-11-23 as BootNext entry `0003`
against ESP `/dev/nvme0n1p1`; `cleanup.sh` removes it. No physical boot has been
armed since.
