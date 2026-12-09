# Read-only EFI Adapter Information Protocol dump agent

`aip_dump.efi` enumerates every handle exposing the standard UEFI
**Adapter Information Protocol** and dumps the information blocks it can read.
It was built to target the Nuvoton FMP DXE's PLATFORM-auth records, which are
not UEFI variables and do not survive into Linux.

## Why this exists

Ghidra showed the driver calling `LocateHandleBuffer(ByProtocol, ...)` with the
GUID it printed as `0314dde5…`; that is the **memory-byte view** of the standard
GUID `e5dd1403-d622-c24e-8488-c71b17f5e802`. The older `tools/uefi_tpmdump`
agent used the byte-reversed numeric fields (`0x0314dde5, 0x22d6, 0x4ec2`) and
also had `0x8f` where the spec has `0xe8`, so it would not have located the
protocol even if physically booted. This agent uses the correct EDK2 fields:

```c
{0xE5DD1403, 0xD622, 0xC24E, {0x84,0x88,0xC7,0x1B,0x17,0xF5,0xE8,0x02}}
```

## What it does

1. Short beep at start; timestamp via `gRT->GetTime()`.
2. `LocateHandleBuffer` for the Adapter Information Protocol.
3. For each handle (max 32):
   - log `HandleProtocol` result and all three interface pointers;
   - call `GetSupportedTypes()` and log every information-type GUID (max 64);
   - call `GetInformation()` for each supported type and dump up to 128 bytes;
   - explicitly query:
     - `f5b640aa-8701-364e-be59-0504efebc417` — plaintext PLATFORM auth string
     - `ac61fe57-65dd-5240-b539-c7b42a868668` — cached policy record
     - `f7486a10-0dd3-4927-a37c-d892b3a69ee1` — firmware-update roll nonce
   - for each returned block, decode `u16 length @0x10` and printable bytes
     at `+0x12` to reveal a possible plaintext secret.
4. Write `\AIPDUMP.TXT` to the ESP, print a short completion line to ConOut,
   short beep, return `EFI_SUCCESS`.

## Safety

- Calls only `GetInformation()` and `GetSupportedTypes()`.
- **Never calls `SetInformation()`**.
- Sends no TPM, FUM, policy, vendor, or TIS/MMIO command.
- Performs no firmware/NVRAM write; the only write is the ESP log file.
- Returns immediately so a one-shot BootNext boot falls through to Linux.

Build with `./build.sh`. Current local hash:
`f0faeafcab3675b78d773779171bfb35e71b2ef43ca9c2b7d26af4985e956822`.

Deploying or booting it requires fresh explicit user authorization.

## Physical result (2026-11-25T15:47:59)

The agent was booted once after explicit authorization. It found two AIP
handles, but each exposes only information type
`6be272c7-1320-4ccd-9017-d461-2c01-2b25` (UTF-16 strings `AMI AptioV v1.0`
and `AMD HSTI Implementation V2`). Explicit `GetInformation()` calls for the
auth, policy and nonce GUIDs all returned `EFI_NOT_FOUND`
(`0x8000000000000003`). See
`out/firmware/analysis/aip_dump_run/AIPDUMP.TXT` and knowledge §10.39.

Note: `efibootmgr` v18 doubles literal backslashes passed to `-l`. Create the
boot entry with `-l /EFI/AIPDUMP/AIPDUMP.EFI` (forward slashes) to get the
correct single-backslash EFI device path; `deploy.sh` does this.
