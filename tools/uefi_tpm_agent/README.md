# Consolidated UEFI TPM/FUM investigation agent

One PE32+ application replaces the four older `tools/uefi_tpm*` agents:

| Old agent | Consolidated mode |
|---|---|
| `uefi_tpmdump` (corrected AIP GUID path; older byte-swapped variant obsolete) | `AIP` |
| `uefi_tpmflash_probe` | `PROBE` |
| `uefi_tpmflash` | `FLASH` |
| `uefi_tpmhook` / `tpmhook2.c` (log-and-block variant) | `HOOK`, `TRIGGER` |

The QEMU-only QR/COM1 display shims from `uefi_tpmdump` are intentionally not
carried forward: the physical host has a working ESP and ConOut. The original
`tpmhook.c` v1, which forwarded intercepted commands to the TPM, is also not
carried forward. Only the v2 **log-and-block** behaviour is retained.

## Modes

With no UEFI load options the agent runs the three fully passive modes:

```
AIP + PROBE + FLASH
```

Mode selection uses the UEFI loaded-image `LoadOptions` string, parsed as an
uppercase ASCII comma/space/semicolon/pipe separated list:

| Token | Effect |
|---|---|
| `ALL` | Enable `AIP`, `PROBE`, `FLASH` |
| `AIP` | Enumerate EFI Adapter Information Protocol handles and records |
| `PROBE` | Probe all three legacy `TDCR`/`TRCB` I/O-port pairs |
| `FLASH` | Read the CPU-selected `ReadFlashPages` header and payload |
| `HOOK` | Install the log-and-block TPM Submit wrapper, then restore it |
| `TRIGGER` | `HOOK` plus scan/call `Tpm20ResetEmptyPlatformAuth` |
| `F5B640AA` | Read the AMI-private `f5b640aa-8701-364e-be59-0504efebc417` plaintext record (opt-in, read-only) |
| `VENDOR` | Parse vendor command TLV streams from `/EFI/TPMAGENT/VENDOR.BIN` on ESP (read-only file parse; no TIS/MMIO traffic) |
| `NONE` | Run no probes (beep/log only) |

`HOOK` and `TRIGGER` are **opt-in only** because they patch in-memory protocol
slots. `TRIGGER` additionally calls firmware code found by a boot-services
memory signature scan. Neither is part of the default mode.

Example one-shot boot entry (create only with explicit authorization):

```sh
sudo efibootmgr -C -d /dev/nvme0n1 -p 1 -L TPMAGENT \
  -l /EFI/TPMAGENT/TPMAGENT.EFI -@ /path/to/modes.txt
```

`modes.txt` should contain the ASCII mode string, e.g. `AIP,PROBE,FLASH`.
Do not pass literal backslashes in `-l`; `efibootmgr` v18 doubles them.

## Safety

- No TPM submit, FUM, policy, or vendor command is sent through TIS/MMIO.
- `AIP` calls only `GetInformation()` and `GetSupportedTypes()`; it never calls
  `SetInformation()`.
- `PROBE`/`FLASH` use only the legacy raw I/O-port `TDCR` (`0x52434454`) and
  `TRCB` (`0x42435254`) handshakes. All transmit/receive loops are bounded.
- `HOOK`/`TRIGGER` wrappers log command buffers and return
  `EFI_UNSUPPORTED` **without forwarding**. All patched slots are restored
  before `efi_main()` returns.
- No flash, TPM NV, or SPI write. The only persistent writes are the log file,
  two optional binary dumps, and one UEFI variable.
- No `ResetSystem()` call. Every path returns `EFI_SUCCESS`, so a one-shot
  `BootNext` launch falls through to the normal `BootOrder`/OS.
- One short PC-speaker beep at start and one at completion. The beep uses a
  TSC busy-loop for its on-time (not `gBS->Stall()`, which can block forever on
  real firmware when the platform timer is wedged) and clears the speaker gate
  on port `0x61` unconditionally, so an aborted or hung run can never leave the
  speaker latched on. A 300 s watchdog is armed at entry and disarmed on a
  normal return, so a wedged phase reboots instead of hanging. Screen output
  uses `gST->ConOut->OutputString` via gnu-efi's `EFIAPI` declaration; the build
  defines `-DHAVE_USE_MS_ABI`.
- Timestamps come from `gRT->GetTime()`.

## Output

| Path | Contents |
|---|---|
| `\TPMAGENT.TXT` | Timestamp, mode mask, and all phase logs |
| `\TPMAGENT_HDR.BIN` | Raw 4 KiB `ReadFlashPages` header (only in `FLASH`) |
| `\TPMAGENT_PAY.BIN` | Raw payload if the header magic/version/size validates |
| UEFI variable `TpmAgent` under `6d9a4c31-7b2e-4f18-a053-d12f8c441970` | Mirrors the text log |

A successful run ends with `DONE` in the text log and two audible beeps.

## Build

```sh
./build.sh
```

Build output hash recorded here:

```
91155dd4b383a81182e402f085882eeee687b3cd6ca68cd9d784695b64570216  tpm_agent.efi
```

### Test-only mode override

`build.sh` passes through `EXTRA_CFLAGS`. For QEMU validation of the hook path,
where OVMF exposes no TPM protocol handle, a temporary test image can be built
with:

```sh
EXTRA_CFLAGS="-DTPM_AGENT_FORCE_MODE -DTPM_AGENT_FORCE_TRIGGER" ./build.sh
```

This override is absent from the production image hash above.

## QEMU validation

Two OVMF smoke tests were run before any physical deploy:

| Run | Image | Preserved log | Result |
|---|---|---|---|
| Default modes | production `tpm_agent.efi` | `out/firmware/analysis/qemu_tpm_agent_run/TPMAGENT.TXT` (SHA-256 `3ce6cb0091e2319fbb7a0be5739d5485e2263d270a8cefd73d277d61494d3b70`) | `mode=DEFAULT(AIP,PROBE,FLASH)`, all three phases, `DONE`; no fault |
| Forced `HOOK,TRIGGER` | test-only image, SHA-256 `72d5a63fc7f42a3783446e4323c8ed673649c9519213ce2a2626dce7e4527562` | `out/firmware/analysis/qemu_tpm_agent_hook_run/TPMAGENT.TXT` (SHA-256 `95c09b4ce2fb386a3844340a753f9a57ea208954e3d35f1feefedd52e4de9e72`) | `ARMED hooks=0`, `NO_HOOK_ABORT`, `DONE`; no slot patched |

The default run observed the same floating legacy I/O ports as the physical
probe (`0xFF`) and the same two unrelated AIP information records as the
physical AIP dump. OVMF exposes no TPM protocol, so the hook wrapper itself
cannot be exercised there; the forced run only proves the install path safely
aborts and restores nothing.

After fresh explicit authorization, the stale older-agent boot entries and ESP
files were removed, this image was deployed as `/EFI/TPMAGENT/TPMAGENT.EFI`
with `Boot0003* TPMAGENT`, and a one-shot default-mode boot completed at
2026-11-25T16:10:33Z. `BootNext` was consumed and `BootCurrent=0001`; the boot
entry remains but is not in `BootOrder`. Pre-change snapshots, the action log,
and the physical run log are in
`out/firmware/analysis/efimgr_cleanup_deploy_20261125T160751Z/`; the preserved
`physical_TPMAGENT.TXT` has SHA-256
`eb44bec3ad26e2ef9c2a31ab6d08076d6bcdbb65838483d119b571fb87ac9681`.

A follow-up run with the **F5B640AA** load option (read-only probe of the AMI-private plaintext record) was performed at 2026-11-25 17:59:05. It reported `LocateHandleBuffer(F5B640AA) st=0x800000000000000e count=0` (EFI_NOT_FOUND), i.e., no handle publishes that GUID, so no authValue could be recovered. The file contains prior-run tail content because `write_file` opens with CREATE|WRITE|READ and truncates only on open — the previous physical run's log remains. BootNext consumed, `BootCurrent=0001`, `BootOrder` unchanged. No TPM/FUM/policy/vendor command was sent.
