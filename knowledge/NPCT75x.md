# NPCT75x — field notes

Target: the discrete TPM 2.0 on a Lenovo ThinkCentre M75q Gen 2
(`11JQSASC00`, board `32E4`, BIOS `M47KT33A` dated 2023-11-29).
Host OS during collection: Debian 13, kernel `6.12.95+deb13-amd64`,
Secure Boot disabled, lockdown `[none] integrity confidentiality`.

Everything below is labelled as one of:

* **Observed** — returned by the device or read from sysfs/DMI.
* **Derived** — a direct consequence of an observation plus a published
  encoding rule.
* **Hypothesis** — a working guess, with the evidence that suggests it.
* **Unknown** — not established; do not treat as fact.

---

## 1. Identity

**Observed** (`GET_CAPABILITY(TPM_CAP_TPM_PROPERTIES)` + `ReadClock`):

| property | value |
| --- | --- |
| family indicator | `0x322E3000` → `"2.0\0"` |
| level | `0` |
| revision | `0x8A` → spec 1.38 |
| day/year | `0x12F` / `0x7E3` (303 / 2019) |
| manufacturer | `0x4E544300` → `"NTC\0"` (Nuvoton) |
| vendor string 1–4 | `"NPCT"`, `"75x\0"`, `"\"!!4"`, `"rls\0"` |
| vendor TPM type | `0` |
| firmware version 1 | `0x00070002` |
| firmware version 2 | `0x00020000` |
| input buffer | 1024 |
| max command / response | 2048 / 2048 |
| PCR count | 24 |
| max digest | 48 (SHA-384) |
| NV index max | 2048 |
| NV buffer max | 1024 |
| total / library / vendor commands | 113 / 104 / 9 |
| permanent flags | `tpmGeneratedEPS` (`0x400`) |
| startup clear | `phEnable, shEnable, ehEnable, phEnableNV` (`0x0F`) |

**Derived**: the EK certificate SAN carries
`tcg-at-tpmManufacturer=id:4E544300`, `tcg-at-tpmModel=NPCT75x`,
`tcg-at-tpmVersion=id:00070002`. The version value matches
`FIRMWARE_VERSION_1`, and the spec recommends major in the high 16 bits and
minor in the low 16 bits, so **7.2**. `FIRMWARE_VERSION_2` = `0x00020000`
is vendor-defined; `2.0` is the raw major.minor reading, and whether it
composes with `7.2` into a four-part version is **unknown**.

**Observed** (`TPM2_ReadClock`): one sample gave `time` = 53,251,633,034 ms,
`clock` = 53,339,945,806 ms, `resetCount` = 135, `restartCount` = 0,
`safe` = 1. Time/clock advance at ~1 ms/ms. `resetCount` is cumulative
across power cycles.

---

## 2. Interface

**Observed**:

* ACPI device `MSFT0101:00` → `/sys/devices/platform/MSFT0101:00` →
  `/dev/tpm0`; driver `tpm_tis` (TIS/FIFO, *not* CRB).
* `/dev/tpmrm0` is usable as a normal user in group `tss`.
* sysfs PCR bank directories: `pcr-sha1`, `pcr-sha256`; no `pcr-sha384`.
* `CONFIG_TCG_TPM2_HMAC` is **not** set in the running kernel.
* `/sys/kernel/security/tpm0/binary_bios_measurements` exists, is readable,
  and is **0 bytes** — no measured-boot event log is exposed.
* `/sys/firmware/acpi/tables/TPM2` is root-only; without `sudo` the toolkit
  reports that instead of guessing the start method.

**Open**: firmware-update mode has **not** been entered and will not be
entered without an explicit decision. The vendor commands
(`0x20000200..`) are the likely control path, but nothing is sent yet.

---

## 3. PCRs and NV

**Observed** (`PCR_Read`, one boot):

* update counter `238`
* SHA-256 PCR[0] `542a3ee043bfa39befa63df6c3f4848654aedd9f61cda9ff05ad6ee391168d95`
* SHA-256 PCR[4] `7bd2e701605ccc1c150eb45ddebdf447a05a6482ab251f35e95979b12afc0aec`
* SHA-256 PCR[7] `56a8e45a395cd1707f402948a6c9c5e39eb8759b2e65fbced1b786ba4f872f2c`
* SHA-1 PCR[0] `4bda354b8b6908639e17939e4ac2f775f7180e73`

**Observed** NV indices:

| index | size | attributes | content |
| --- | --- | --- | --- |
| `0x01C00002` | 861 | `0x620F1408` | RSA EK certificate (DER) |
| `0x01C0000A` | 659 | `0x620F1408` | ECC EK certificate (DER) |
| `0x01802006` | 16 | `0x62050005` | platform NV, 16 bytes, contents were not interpreted |

Attribute flags for the EK indices: `POLICYWRITE, POLICY_DELETE, WRITEALL,
PPREAD, OWNERREAD, AUTHREAD, POLICYREAD, NO_DA, WRITTEN, PLATFORMCREATE`.
For `0x01802006`: `PPWRITE, AUTHWRITE, PPREAD, AUTHREAD, NO_DA, WRITTEN,
PLATFORMCREATE`.

**Observed**: both EK certificates read with an empty password session. The
index auth value is empty and `TPM_RS_PW` is accepted. Reads are 64-byte
chunks under the 1024-byte `NV_BUFFER_MAX`.

Certificate summary (`openssl x509`):

| index | SHA-256 | subject | issuer | validity |
| --- | --- | --- | --- | --- |
| `0x01C00002` | `4f05a5c51b8511c8da41e0cf790eebe76e3c8834df7d8f790dafcd3cb1ee57ff` | empty | `CN=NPCTxxx ECC384 LeafCA 022110, O=Nuvoton Technology Corporation, C=TW` | 2023-10-08 → 2043-10-08 |
| `0x01C0000A` | `1449381eec39287ef3089b337949db28ed8012ce23a9d7285c304c1b0ad99de5` | empty | same | same |

Both have a critical SAN of type `DirName` with the TPM manufacturer/model/
version attributes above. Key usage: RSA cert = key encipherment, ECC cert =
key agreement. Empty subject plus critical SAN is normal for TPM EK certs.

---

## 4. Vendor surface

### 4.1 Vendor properties — **real, and easy to miss**

The specified capability is `TPM_CAP_VENDOR_PROPERTY = 0x100`. The initial
scan used capability values `0x00..0x0F` and found nothing meaningful,
because those capabilities ignore the property field. Probing `0x100` with
starting property `0` returns **three** properties:

| property | observed value | behaviour |
| --- | --- | --- |
| `0x00000000` | `0x00000000` | static |
| `0x00000001` | `0x001AD0A0` … `0x001AD0A6` across samples | not wall-clock: static over a 15 s gap and over 50 s, then `+2` between two samples 5 s apart, after about 55 s of the session. Slowly and irregularly incrementing. |
| `0x00000002` | `0x00004BF0` (19,440) | static across all samples |

Paging is well-formed: asking for property `0` returns `0,1,2`; asking for
`1` returns `1,2`; asking for `2` returns `2`; asking for `3` (or `0x10`,
`0x100`, `0x1000`, `0x20000000`) returns an empty list with `moreData = 0`.
So the vendor property space on this chip is exactly `0x0..0x2`.

**Hypothesis**: property 1 is a coarse internal counter/timestamp, not a
command counter (1, 2 and 10 `GetRandom` calls produced no change) and not
TPM time in milliseconds. The increment is too irregular to pin down from
two samples; a longer sampling run with `ReadClock` alongside it would
settle it. The meaning of properties 0 and 2 is **unknown**; `0x4BF0` looks
bitmask-like but that is not evidence.

### 4.2 Vendor commands — **listed, not called**

`TPM_PT_VENDOR_COMMANDS` says 9. `GET_CAPABILITY(TPM_CAP_COMMANDS)` lists
exactly nine entries with the `TPMA_CC.V` bit set. Their `commandIndex`
values (bits 15:0) are `0x200..0x216`; **Derived**: the command code on the
wire carries the V bit (bit 29), so the codes are:

```
0x20000200  0x20000201  0x20000202  0x20000203  0x20000204
0x20000211  0x20000213  0x20000214  0x20000216
```

Earlier versions of the toolkit dropped the V bit and printed
`0x00000200..`; those bare values are not valid command codes. Vendor codes
have no names in the TPM 2.0 tables, so the toolkit prints them as
`VENDOR_0x2000xxxx`. Sending them is gated behind `--allow-write`; the
read-only subset has been characterised live, and the update path is
**still never exercised** (see §7.2 for why `0x20000202` is permanently
banned).

### 4.3 Vendor-command semantics from the Nuvoton DevCap driver (static)

Disassembling the UEFI boot-service driver embedded in the Nuvoton firmware
package (§7.2, `NuvotonTpmDevCap.BIN` at file offset `0x118`) resolves part of
the vendor surface. The driver builds TPM commands as byte arrays with
**big-endian** command codes and calls a common sender at VA `0x23c0`:

* **VA `0x1427`** builds `80 01 00 00 00 0a 20 00 02 13` — a 10-byte,
  no-handle, no-parameter **`0x20000213`** command. After the send it
  byte-swaps the response code (masks `0xff0000`/`0xff00`) and requires it to
  be zero, then requires the **last byte of the response to be `0xAA`**
  (`cmp BYTE PTR [rsp+rax+0x40],0xaa` at VA `0x14e7`). Our previously probed
  live response, `ffffa700fbff7ffffbfffffffbf0ffffaaaa` (18 bytes), ends in
  `aa aa`, matching the driver's validation exactly. This is strong evidence
  that `0x20000213` is a read-only firmware/state query and that we decoded
  its response format correctly.
* **VA `0x3644`** builds a session-tagged command with CC big-endian
  `0x20000200`, handle `0x4000000C`, a session area whose 4-byte size is
  computed at runtime, and the 32-bit value `0x40000009` in the session area.
  The size field is patched from `authSize + payloadLen + 8`. This matches the
  live observation that `0x20000200` requires a handle and a session.
* Other commands in the same driver use `0x0000012E` and `0x0000017A`
  (`GetCapability`) with the same handle `0x4000000C`, confirming that this NV
  index is central to the firmware-update flow.
* The driver's error strings name failure modes we observed live:
  `Bad vendor code tag`, `Bad vendor code version`, `Bad vendor operation
  tag`, `Invalid source version`, `Blocked by TPM FW policy`, `Deferred
  Physical Presence Failed`, `Authorization failed`, `Target FW is already
  installed`.

None of this authorises sending the state-changing commands: `0x20000202`
with 16 parameter bytes already wedged the chip once (§6.1).

---

## 5. Wire-format lessons (these were real bugs)

### 5.1 GetCapability echoes the capability

```
response params = moreData(1) | capability(4) | TPML(count + entries)
```

Skipping the 4-byte echo shifts every entry. Symptom: property keys appeared
as `{0x0a: 0x100, 0x322e3000: 0x101, ...}` — i.e. each value landed in the
key of the next pair. With the echo consumed, `GetCapability(TPM_CAP_TPM_PROPERTIES,
0x100, 0x40)` returned 46 properties (`0x100..0x12D`) and
`NV_BUFFER_MAX = 1024`, matching `tpm2_getcap`.

### 5.2 Commands put authorization before parameters

```
command = tag(2) size(4) cc(4) handles(authArea) parameters
authArea = authorizationSize(4) + TPMS_AUTH_COMMAND[...]
```

`authorizationSize` is the **byte length of the auth structures only** — not
a session count and not including itself. One empty password session is
9 bytes, so the field is `0x00000009` and the whole auth area is 13 bytes.

The first implementation placed parameters before the auth area (the
response layout) and every `NV_Read` returned `TPM_RC_SIZE` (0x095). The
fix was confirmed two ways: by replaying the byte layout observed in
`strace` of `tpm2_nvread`, and by the spec line that the command
authorization area sits between the handle area and the parameter area.
Responses keep the other order: `paramSize | params | authArea`.

**Correction (§10.77, 2026-12-09):** that response order is complete
only for handle-less commands. A SESSIONS response that returns handles
places the handle area *before* `paramSize`:
`handles | paramSize | params | authArea(nonce || attrs || hmac)` (no
session-handle field in the response authArea). Verified byte-exact
against an ESYS `tpm2_createprimary` capture on this unit (handle
`0x80ffffff` at offset 10, `paramSize=467` at offset 14); see §10.77.
`tpm_re.wire.parse_response` now takes `num_handles` for this case
(default 0, preserving handle-less behaviour).

Minimal working `NV_Read` (35 bytes):

```
8002 00000023 0000014e
01c00002 01c00002
00000009 40000009 0000 01 0000
0040 0000
```

### 5.3 Other traps

* `TPML_CCA` entries are 4-byte `TPMA_CC` values (`commandIndex` in bits
  0–15, vendor flag `V` in bit 29), not 8-byte `{cc, attrs}` pairs. The
  command code is `commandIndex | V << 29`. Reading 8 bytes per entry fails on the first
  page boundary with an "offset 260, have 0" error.
* `GetCapability(TPM_CAP_ALGS)` can return `moreData = 1` when the requested
  count is exactly the number of returned entries. Use a large count and
  page if needed.
* For `TPM_CAP_COMMANDS`, the property argument is the *starting command
  code*, so paging advances to `last_cc + 1`.
* The ACPI `TPM2` table and the TCG event log are little-endian. Parsing
  them big-endian turns start method `6` into `0x06000000`.
* `PCR_Read` returns at most eight digests per call; label each digest
  from the returned `pcrSelectionOut` and repeat for the rest.

Cross-checks used during development:

```sh
export TPM2TOOLS_TCTI=device:/dev/tpmrm0
tpm2_getcap properties-fixed
tpm2_getcap algorithms
tpm2_getcap commands
tpm2_nvreadpublic
tpm2_nvread 0x01c00002 -s 64 -o /tmp/ek-head.bin
strace -f -xx -s 256 -e trace=write,read tpm2_nvread 0x01c00002 -s 64 -o /dev/null
```

`tpm2-tools` 5.7 here rejects `properties-vendor`; `python3 -m tpm_re vendor`
is the working path for the vendor property space.

---

## 6. AMI TPM FMP driver — NV `0x01802006` auth value (from Ghidra)

**Derived (statically proven)** from the AMI TPM Firmware Management driver
loaded in Ghidra as `section1.pe` (`TpmFmpUefiDrv_*` functions). This DXE driver
is what *creates* NV index `0x01802006` on this platform, so its code is
authoritative for the index auth value that live probing could not recover.

The chain in `TpmFmpUefiDrv_nv_init`:

1. `gBS->CopyMem` copies 26 bytes (`0x1a`) from `u_NovemberRain_000093a8`
   (`0x93a8`) into a local buffer. Those bytes are **UTF-16LE
   `"NovemberRain\0"`**: `4e006f00760065006d006200650072005200610069006e000000`.
   (`NovemberRain` is the UEFI variable name; there are also
   `TpmFwUpdMode` and `TpmFwUpdRollNonce` variables nearby.)
2. It enumerates NV indices (`FUN_00007020`) and, for `0x1802006`, calls
   `TpmFmpUefiDrv_version_payload(puVar3, local_858, 0x1a, ...)`.
3. When defining the index it calls `FUN_00008674(1, &buf, &len, out)` — a
   plain **SHA-256** (the standard IV `6a09e667 bb67ae85 3c6ef372 a54ff53a
   510e527f 9b05688c 1f83d9ab 5be0cd19` is visible in the function) over the
   26-byte buffer, producing a 32-byte digest.
4. That 32-byte digest is used as the `authValue` in `NV_DefineSpace`
   (`TpmFmpUefiDrv_nv_init_data`, attrs `0x42050005`, nameAlg `0xb`=SHA256,
   index `0x1802006`). Confirmed in x86-64 disassembly at `0x3571–0x35ae`.

Therefore the **NV `0x01802006` auth value** is:

```
SHA256( UTF-16LE("NovemberRain") || 00 00 )
= 4a2a5d8442d17e746f46ed1d990ee2213250e04005bbded804565ecfdab0afdf
```

`FUN_0000630c` / `FUN_00005a6c` implement **HMAC-SHA256** (ipad `0x36`, opad
`0x5c`) with this digest as the HMAC key, used to authorize the NV_Read of the
version payload. This explains why every empty/common-password attempt failed.

**Status**: statically proven **and live-confirmed on 2026-11-19**. After the
TPM hardware was restored, `NV_Read 0x01802006` with the 32-byte digest as
`TPM_RS_PW` succeeded and returned 16 bytes (`00` × 16); an empty password in
the same session still returned `0x9A2 BAD_AUTH`. This closes open question 0.

### 6.1 Non-reboot recovery attempts (2026-11-19)

With explicit authorization to reset the TPM but not reboot the platform:

* `/dev/tpm*` is absent. `tpm_tis` is **built into the kernel**
  (`CONFIG_TCG_TIS=y`), so `modprobe -r tpm_tis` reports "Module tpm_tis is
  builtin" and there is no module to reload.
* A sysfs rebind (`echo MSFT0101:00 > /sys/bus/platform/drivers/tpm_tis/bind`)
  fails with `EIO`; the probe returns `-ENODEV` because the silicon never
  answers. No new TPM lines appear in `dmesg`.
* S3 suspend/resume (RTC-alarm wake, `mem_sleep = s2idle [deep]`) completed
  cleanly but created no TPM device; a post-resume bind failed the same way.
* TPM MMIO at `0xfed40000` still reads `ffffffff` for `ACCESS` (`+0x00`),
  `STS` (`+0x18`) and `DID_VID` (`+0xf00`).
* The DSDT exposes `\_SB_.TPM_._DSM` with a PPI-style function 2 that forwards
  an operation byte through an SMI, and function 4 returning `TRST=2`. PPI
  operations are applied at the next platform boot, and guessing the op code
  could select "TPM Clear", so it was not invoked.

**2026-11-19 post-mortem:** a full warm reboot and then a true cold power
cycle (RTC-alarm shutdown, ~150 s off, automatic power-on) were both
authorized and performed. Neither recovered the chip. After *both* cycles
`/dev/tpm*` is absent, the `TPM2` ACPI table is gone, `\_SB_.TPM_` is now
enumerated as `PNP0C31:00` ("TPM 1.2 Device") with `_STA = 0` (disabled), and
MMIO at `0xfed40000` still reads `ffffffff` for `ACCESS`, `STS` and `DID_VID`.
UEFI TPM configuration variables (`TpmServFlags`, `OldTPM20FlagData`,
`TpmDefaultSetting`, `TPMPERBIOSFLAGS`) are byte-for-byte unchanged, so the
firmware is disabling the device because the silicon never answers, not
because a setting changed.

Conclusion at the time: the `0x20000202` probe with 16 zero-byte parameters
appeared to wedge this NPCT75x permanently; no software-level or
platform-level reset recovered it. **Update:** the TPM hardware was later
restored externally (2026-11-19), `/dev/tpm0` and the `MSFT0101:00` device
returned, and the NV auth was successfully validated live (see above). The
recovery attempts above remain recorded as failed on that occasion.

---

## 7. AMI TPM FMP driver — structure (from Ghidra)

Decompiling `section1.pe` shows the DXE is both an FMP **device** (reports the
TPM version) and an FMP **update client** (accepts `AMI ` capsules and
dispatches them to several backends). It still carries no firmware image of
its own.

**Correction to an earlier note**: the data at `0x8c80`/`0x8c88` is *not* the
FMP GUID — it is the vendor GUID used for the `TpmFmp*` UEFI variables
(`41ac299a-ce34-418c-86c3-600be599794f`). `TpmFmpUefiDrv_main_install`
installs the FMP protocol with GUID **`86c77a67-0b97-4633-a187-49104d0685c7`**
(data at `0x8c40`). The GUID at `0x8be0`,
`e5dd1403-d622-c24e-8488-c71b17f5e802`, is `gEfiHashProtocolGuid`;
`aa40b6f5-0187-4e36-be59-0504efebc417` is `gEfiHashAlgorithmSha256Guid`.
Both are consumed by `TpmFmpUefiDrv_setup_hash`.

FMP device descriptor (UTF-16LE strings in the image, file offset = VA):

| Offset | Value |
|---|---|
| `0x8ce0` | `AMI TPM Firmware Management Update Protocol` |
| `0x8dc0` | `XX.XX.XX.XX` (display-version template) |
| `0x8dd8` | `%02x.%02x.%02x.%02x` (version format string) |

`TpmFmpUefiDrv_main` queries the version twice, allocates a 24-byte (`0x18`)
buffer, calls `TpmFmpUefiDrv_firmware_write(..., 0x18, "%02x...", version)`,
and populates an FMP `EFI_FIRMWARE_IMAGE_DESCRIPTOR` (image size `0x70`,
lowest-supported-version index `0xf`, `Unsigned = 1`).

The misleading names are the trap:

* `TpmFmpUefiDrv_capsule_process` is **not a capsule parser** — it is a
  `SPrint`-style formatter. Its body branches on `%` (`0x25`), `.`, `0`–`9`,
  hex digits `A`–`F`/`a`–`f`, `-`, ` `, `*`, `\n`, `\r`, and tracks width,
  precision and left-align flags. It formats a string into the caller buffer.
* `TpmFmpUefiDrv_firmware_write` therefore **writes no firmware**: it calls
  that formatter to render the TPM version string (`XX.XX.XX.XX`) into the
  24-byte descriptor buffer.
* `TpmFmpUefiDrv_version_payload` reads the 16-byte NV index with `NV_Read`
  (CC `0x14e`), authorizing with the HMAC-SHA256 session key derived in §6,
  and returns up to 16 bytes. This confirms the auth chain from the other
  direction.

Consequences:

* The FMP *descriptor* reports `FIRMWARE_VERSION_1/2` (GetCapability properties
  `0x10B`/`0x10C`) through the UEFI FMP framework, but the driver contains no
  firmware image of its own — so no payload can be carved from it or from the
  BIOS ROM.
* The driver's PE image is embedded in `IMAGEM47.ROM` at file offset
  `0xc0b4a4` (MZ header). A full byte-for-byte match against the extracted
  `section1.pe` fails because extraction applied relocation fixups.
* The standard FMP capsule GUID `6DCBD5ED-E82D-4C44-BDA1-7194199AD92A` does
  **not** occur anywhere in the ROM — reinforcing that no TPM firmware
  capsule is shipped in the BIOS.
* Runtime efivars contain only the generic AMI/Lenovo TPM config variables
  (`TpmServFlags`, `OldTPM20FlagData`, `TpmDefaultSetting`,
  `TPMPERBIOSFLAGS`). None of the driver's own variables (`NovemberRain`,
  `TpmFwUpdMode`, `TpmFwUpdRollNonce`, `TpmFmp*`) are present in **efivars**.
  §9.20 corrects the earlier inference that they are runtime-only: a live
  SPI-flash dump shows `TpmFwUpdRollNonce` and other TPM variables in the AMI
  NVAR store, which Linux deliberately does not expose via `efivars`.
* `TpmFwUpdMode` is managed by two small functions using variable GUID
  `ed292d58-1ed2-422f-b685-7bce8c69edf2` (dwords `ed292d58`, `422f1ed2`,
  `ce7b85b6`, `f2ed698c`, built on the stack so it is not a contiguous
  constant in either the PE or the ROM). `FUN_00002be4` deletes it at driver
  init via `SetVariable(name, guid, 0, 0, 0)`. `FUN_00002c30` reads it with
  `GetVariable`, deletes any stale value, then zeroes 17 bytes with
  `FUN_00000320` (a `memset` helper) and writes them back with attributes `3`
  (NV|BS). A present variable is therefore an "update mode active" flag;
  absence means normal operation. The GUID occurs in neither the ROM nor the
  runtime efivars.

### 7.1 FMP capsule format and update backends

`main_install` installs the six-entry protocol table:
`GetImageInfo @0x830`, `GetImage @0x928` (stub returning `EFI_UNSUPPORTED`),
`SetImage @0xa74`, `CheckImage @0x934`, `EraseCapsule @0x928`,
`WriteCapsule @0x928`. The update path is therefore real. Disassembling the
not-auto-defined functions at those addresses (file offset = VA) shows:

* Both `CheckImage` and `SetImage` require the ASCII magic **`AMI `**
  (`0x20494d41`) at offset `0` of the capsule image. `SetImage` reads a version
  dword at `+0x10` and a lowest-supported-version dword at `+0x14`.
* The capsule has a section table of 16-byte descriptors (offset `8`, size `4`,
  type `4`); section types `1` and `2` are recognized. Each section payload is
  tried against a chain of backends until one succeeds:
  `0x1618` → `0x4cc8` → `0x4220` → `0x553c` → `0x3b4c`.
* `FUN_00004220` and `FUN_00003b4c` are both clients of the **same** FMP
  protocol GUID `86c77a67-0b97-4633-a187-49104d0685c7`. The first validates
  via `CheckImage` (protocol slot 3); the second calls `GetImageInfo` (slot 0)
  and requires the image-type GUID at `image+4` to equal
  `41e18891-fb01-4da3-a483-5b05ccbb5767` (built byte-by-byte on the stack, so
  it does not appear as a contiguous constant in the driver). Both show the
  confirmation *"Are you sure want to flash TPM FW. All TPM data will be
  cleared"*, then call `SetImage`. Strings `It might be TPM recovery` /
  `Keep Process?` and `Remaining Updates Count: %04d` belong to this flow.
  A second GUID, `27bc9064-eded-4820-85ce-47ba9b3e4920`, is used for the
  client's UEFI variable access. Neither GUID occurs anywhere in
  `IMAGEM47.ROM`, confirming no matching capsule is shipped in the BIOS.
* Successful/failed updates are recorded in the `TpmFmpLastUpdVersion`
  (`0x8e00`), `TpmFmpVersion` (`0x8da0`), `TpmFmpLowestSupportVersion`
  (`0x8e98`) and `TpmFmpLastUpdState` (`0x8e30`) UEFI variables.

So the mechanism to flash a TPM firmware capsule is present; only the capsule
itself is missing. A Lenovo/Nuvoton TPM firmware update package would supply
it, and its sections can be parsed with the layout above.

That layout is implemented offline as `tpm_re.firmware.scan_ami_capsules()`
and the `python3 -m tpm_re ami FILE [--extract FW.bin] [--json]` command. It
validates the `AMI ` magic, the section-table bounds and the presence of both
required section types, and can carve the type-2 firmware payload. A scan of
`IMAGEM47.ROM` finds zero `AMI ` magic occurrences, as expected.

### 7.2 External Lenovo TPM firmware packages — DevCap format

Two public Lenovo packages were downloaded with `python3 -m tpm_re fetch`
(URL + SHA-256 recorded in the `.meta` sidecars):

| package | URL | SHA-256 |
|---|---|---|
| `nuvoton_tpm_fw_update_v2.0.zip` | `https://download.lenovo.com/pccbbs/thinkcentre_drivers/nuvoton_tpm_fw_update_v2.0.zip` | `0412f9741235c838759726a91554ab361c8553e5b45f26466fed7c286fa3fe4c` |
| `m920_tpm20_7.85.4555.0.zip` | `https://download.lenovo.com/pccbbs/thinkcentre_drivers/tpmfwcapupd_m920_tpm20_7.85.4555.0.zip` | `90c31b7ab4a16d9fc6b669fd4910540f574d76f23cd9d343e6f61b278539ef12` |

The Nuvoton package contains `NuvotonTpmDevCap.BIN` (262,902 bytes,
SHA-256 `a9539285308a878b…`) and the Infineon package contains
`IFX_Tpm2020DevCap.BIN` (717,643 bytes). Both use the **same custom DevCap
container**, not the `AMI ` capsule format:

* header: u32 `1`, GUID `94599413-5c4a-4d67-99a8-6e9b2bb146a2`, u32 total size,
  u32 zero, u32 `total-0x200`, u32 `0x100`, u32 `0x256`, u32 `0x100`,
  u32 `total-0x100`, then zeros to `0x118`;
* a **UEFI boot-service driver PE** at `0x118` (x64, subsystem 11, four
  sections `.text/.xdata/.reloc`) with strings including `Nuvoton TPM Device:`,
  `Nuvoton TPM Firmware Version:`, `Bad vendor code tag`, `Invalid source
  version`, `Blocked by TPM FW policy`, `Deferred Physical Presence Failed`;
* for the Nuvoton BIN, a firmware descriptor at `0x5800`: a version table
  listing source versions `7.2.0.1`, `7.2.0.2`, `7.2.1.0` and target `7.2.2.0`
  (bytes `02 00 07 02 00 01/00 02/01 00` and `02 00 07 02 02 00`), a u64 size
  `0x3A9D6` (240,086), and a 16-byte digest at `0x5850`;
* from `0x5860` to `total-0x100` the data is high-entropy (~7.95 bits/byte),
  i.e. a **signed/encrypted firmware payload** (~240 KB), not plaintext code.

The Nuvoton readme states this package updates `TPM20_7.2.0.1`, `7.2.0.2` and
`7.2.1.0` to `7.2.2.0`, and is intended for M75q-**1** (not our Gen 2). Our live
TPM reports `TPM_PT_FIRMWARE_VERSION_1 = 0x00070002` (7.2), `VENDOR_STRING_1/2
= "NPCT" / "75x"`, so the payload family is at least related. Crucially,
`python3 -m tpm_re ami` finds **zero** `AMI ` capsules in either DevCap BIN or
the extracted UEFI driver, so the §7.1 parser does not apply here.

### 7.3 The payload is a **replayable vendor-command script** — firmware extracted

The region we initially called "high entropy" is not random at all: starting at
file offset **`0x5820`** it is a contiguous sequence of **257 pre-built TPM
2.0 commands**, each with a big-endian `tag|size|commandCode` header. Walking
`size` from command to command consumes exactly `0x3A9D6` bytes and lands on
`0x401F6`, the start of the 256-byte trailing signature/digest. This is the
entire "encrypted" region — it is a **firmware update script**, and the vendor
commands are now unambiguous:

| # | command | size | params | meaning |
|---|---|---|---|---|
| 1 | `0x20000200` | 312 | 302 | **update setup**: version table (7.2.0.1, 7.2.0.2, 7.2.1.0 → 7.2.2.0), 16-byte digest `ba438def602ed63ef53c7dea2538`, target ranges `0x0008A000..0x000C0FFF` |
| 2–4 | `0x20000201` | 18 | 8 | **erase/prepare flash ranges**: `0x0008A000..0x000A1FFF`, `0x000A2000..0x000B9FFF`, `0x000BA000..0x000C0FFF` (225,280 B total) |
| 5–255 | `0x20000202` ×251 | 952 | 942 | **write firmware data**: fixed 16-byte header `0000001c 00000010 00000010 00000010` + 926 bytes of firmware |
| 256 | `0x20000202` | 440 | 430 | final partial chunk: same header + 414 bytes |
| 257 | `0x20000203` | 328 | 318 | **commit/finalize**: starts with version `02 00 07 02 02 00` (7.2.2.0), then per-block digests and a final 256-byte digest |

The `0x20000202` data stream (concatenating the 926/414-byte payloads after
each 16-byte header) is **232,840 bytes**, SHA-256
`6659e5c55beb02bf55ecb818b7cb9288e59e7cd5e4ee6f0254f7e0b37b42ca16`. It is
kept at `out/firmware/npct75x_fw_7.2.2.0.bin` (gitignored) alongside the source
`out/firmware/NuvotonTpmDevCap.BIN` (SHA-256 `a9539285…fbc8baf`). Its byte
entropy is **7.9979 bits/byte** with all 256 byte values near-uniform (counts
808–1401) and no ASCII strings at all, so this is the **encrypted firmware
image as delivered to the TPM** — the TPM decrypts it internally during the
update. The 16-byte digest in the setup command (`ba438def…388e35`) does not
match SHA-256 of the stream, the script, or the setup params, so it likely
covers the plaintext. We now have the exact byte stream, not just a container.

This also explains the `0x20000202` wedge precisely: our probe sent **16 zero
bytes**, while every legitimate call in this script sends **942 bytes** (or
430 for the last chunk). The command is a raw flash write, so a short buffer
left the firmware updater in an invalid state. **Never resend it.**

The commit command `0x20000203` carries 318 bytes of per-block digest data;
the final 256 bytes of the `0x20000200` setup params (offset 302) and the
256-byte file trailer are the signature region. Neither has been verified
against the extracted stream yet.

### 7.4 Chunk framing and known-plaintext attack on the encrypted stream

Dumping the stream (head/tail/mid and single-chunk files under
`out/firmware/analysis/`) exposed structure invisible in a flat hexdump: the
stream contains **257 occurrences of `00 00`** where 232,840 random bytes
would give ~3.6. All 252 of them sit at offset 16 of a chunk and are the first
two bytes of a big-endian `u32` length:

```
0x20000202 params (942 B):  00 00 00 1c | 00000010 00000010 00000010  (16 B fixed)
                             + 16 B random-looking prefix
                             + u32 BE length = 906 (or 394 for the final chunk)
                             + 906 (or 394) bytes of payload
```

`u32 == len(chunk) - 20` holds for all 252 chunks. Accounting for a further
**10-byte trailer** per chunk gives `251*(926-30) + (414-30) = 225280 =
0x37000`, *exactly* the total of the three `0x20000201` erase ranges. The
framing is therefore 16-byte IV/nonce + 4-byte length + 896-byte ciphertext +
10-byte tag (10 is a legal AES-CCM tag length). All 252 prefixes and all 252
trailers are unique; none chains from the previous chunk by SHA-256, MD5 or
last-16-bytes.

A cleartext attack was run (`out/firmware/analysis/report.txt`, `report2.txt`):

| Attack | Result |
|---|---|
| Repeating-key XOR, periods 1–64 (Hamming + index of coincidence) | No structure: Hamming 3.91–4.05 bits/byte, IC 0.003912–0.003922 everywhere |
| Frequency-derived XOR keys, all 64 periods | Entropy stays 7.9973–7.9990 |
| Known plaintext (zeros, `0xff`, `NPCT75x`, `7.2.2.0`, version bytes, 8051 `LJMP`, ARM SP, gzip, zlib, ELF) | Entropy 7.9990–7.9991 for all; no key shorter than the header survives |
| Repeated 16-byte blocks (ECB oracle) | 14,552 blocks, all 14,552 unique |
| XOR / AES-ECB / AES-CTR with 15,308 keys sliced from setup, commit, script and trailer | Best entropy 7.9365 — random variation, no hit |
| AES-CCM `mac_len=10` and AES-GCM tag verification, 614 `NovemberRain`/setup/commit-derived keys × 7 nonce lengths × AAD variants | 12,280 combinations, **zero** tag-verified decryptions |
| Compression signatures in first 256 bytes | None |

Conclusion: the key is **internal to the TPM** (fuse/ROM-derived), and the
package contains only ciphertext plus a 256-byte signature. The framing is now
fully decoded, but offline decryption is not feasible from this artifact
alone.

---

## 8. NV `0x01802006` access chain — standard TPM commands only

A second decompilation pass mapped every reference to the index. The driver
never sends a vendor CC to reach it; it uses the ordinary TPM 2.0 command
set. Decoded with the CC names in `tpm_re/tables.py` (constants are stored
little-endian in the PE, so e.g. `0x69010000` → wire CC `0x169`):

| Function | CC | Command | Role |
|---|---|---|---|
| `FUN_00005bd4` | `0x169` | `NV_ReadPublic` | Reads the NV public area (nameAlg, attrs, dataSize, authPolicy) before any access |
| `TpmFmpUefiDrv_version_payload` | `0x14E` | `NV_Read` | Reads the 16-byte payload, authorized by the §6 HMAC session |
| `TpmFmpUefiDrv_nv_init` | `0x12A` | `NV_DefineSpace` | Creates the index with attrs `0x42050005`, nameAlg SHA256, size 16 |
| `FUN_00007124` | `0x176` | `StartAuthSession` | Creates the policy session |
| `FUN_0000716c` | `0x151` | `PolicySecret` | Contributes a secret to the policy digest |
| `TpmFmpUefiDrv_data_hash_check` | `0x149` | `PolicyNV` | Compares against the NV payload (`0x10` bytes) |
| `FUN_00006980` | `0x16C` | `PolicyCommandCode` | Limits the session to one command |
| `FUN_00006aec` | `0x189` | `PolicyGetDigest` | Retrieves the resulting policy digest |
| `FUN_00006d34` | `0x12E` | `SetPrimaryPolicy` | Installs the digest as a primary policy |

This matches the driver's debug strings `TPM2SimpleGetPolicyHandleWithPHAuthNull`,
`GetRtTpmFwUpdPolicyHndl` and `Tpm20ResetEmptyPlatformAuth`: the policy chain
is firmware-update authorization, not an obscure vendor protocol. The 16-byte
payload participates in a `PolicyNV` comparison, so it is best understood as
an authorization/anti-rollback value rather than a firmware image.

### 8.1 New vendor command: `0x2000012f`

The earlier statement "no `0x200002xx` vendor command in the driver" remains
true, but the search range was too narrow. A full scan for `0x2000xxxx`
immediates found **`0x2000012f`** twice, both in code:

* `FUN_00003904` (driver init) selects the firmware-update-start command by
  TPM detection: success from `FUN_000047ac` → `0x2000012f`; otherwise
  `0x129` (`HierarchyChangeAuth`) or `0x12f` (`FieldUpgradeStart`).
* The `SetImage` backend at `0x4cc8` passes the same value into
  `FUN_00007b38` / `FUN_00003134`, which build a policy session restricted to
  that command via `PolicyCommandCode` (CC `0x16C`).

So `0x2000012f` is the **vendor counterpart of standard `FieldUpgradeStart`
(`0x12f`)**, used when the driver detects this platform's TPM. It is a
state-changing update-start command — it has not been probed live.

Associated detection/state:

* `FUN_000047ac` reads a TPM capability/property and compares a magic value
  (`0x584649` = ASCII `IFX` in little-endian order) to choose vendor vs.
  standard command; it can also read TPM MMIO at `0xfed40f00`.
* `FUN_000035fc` runs `TpmFmpUefiDrv_data_hash_check` with the chosen command
  code, then stores the resulting 16-byte value in the `TpmFwUpdRollNonce`
  UEFI variable (GUID `f7486a10-4927-0dd3-92d8-7ca3e19ea6b3`). Note this is
  the policy/anti-rollback nonce, distinct from the `NovemberRain` auth seed.

---

## 9. Device-side dump attempts and external cross-checks (2026-11-20)

### 10.1 The vendor command surface — read-only inventory (corrected 2026-12-09)

**Observed** (`tpm2_getcap commands`, a read-only `GET_CAPABILITY(TPM_CAP_COMMANDS)`
call). Exactly nine entries carry `TPMA_CC.V = 1`:

```
0x20000200  0x20000201  0x20000202  0x20000203  0x20000204
0x20000211  0x20000213  0x20000214  0x20000216
```

`tpm2-getcap` prints the first and sixth as `0x22000200`/`0x22000211`
because its `value` field folds in the `cHandles = 1` attribute; the wire
command codes remain `0x20000200` and `0x20000211`. All nine are already
listed in §4.2. None of them is a firmware/flash read.

**Updated** (2026-12-09): vendor command `0x20000212` (`NTC2_LockPreConfig`)
exists in the NPCT75x vendor surface and is confirmed offline (IBM TSS,
wolfTPM `Implementation.h:1327`, `ntc2lockconfig.c`). It does **not** grant
access — it *locks* the configuration (`IsLocked = 0xAA` in `CFG_STRUCT`,
per `TPM_Types.h:2856`). After locking, `NTC2_PreConfig` writes are rejected
with `"Preconfig is already locked"`. This command is hidden from
`GET_CAPABILITY` once the TPM is in the locked state, but the DevCap EFI
driver (`devcap_driver.asm`) still forwards it verbatim if present in a
script. It is absent from the initial CAP_COMMANDS list (the nine commands
above) because the TPM enters the locked state after a prior `211` or `212`
execution; on this unit `IsLocked = 0xAA` live, confirming the lock is active.

`TPM_CC_NTC2_PreConfig = CC_VEND + 0x0211` → `0x20000211` (auth required,
state-changing, unprobed here, needs `TPM_RH_PLATFORM` authValue).
`TPM_CC_NTC2_GetConfig = CC_VEND + 0x0213` → `0x20000213` (read-only).
`TPM_CC_NTC2_LockPreConfig = CC_VEND + 0x0212` → `0x20000212` (no parameters,
locks config, one-way).

`NTC2_GetConfig` returns an 18-byte `CFG_STRUCT`, not an opaque bitmask. Our
live response `ffffa700fbff7ffffbfffffffbf0ffffaaaa` decodes as:

| field | value | field | value |
| --- | --- | --- | --- |
| `Base0` | `0xff` | `Cfg_D` | `0xff` |
| `Base1` | `0xff` | `Cfg_E` | `0xff` |
| `GpioAltCfg` | `0xa7` | `Cfg_F` | `0xff` |
| `GpioInitValue` | `0x00` | `Cfg_G` | `0xfb` |
| `GpioPullUp` | `0xfb` | `Cfg_H` | `0xf0` |
| `GpioPushPull` | `0xff` | `Cfg_I` | `0xff` |
| `Cfg_A` | `0x7f` | `Cfg_J` | `0xff` |
| `Cfg_B` | `0xff` | `isValid` | `0xaa` |
| `Cfg_C` | `0xfb` | `isLocked` | `0xaa` |

wolfTPM defines `NTC2_CFG_H_SPDM_DISABLE = 0x02`, i.e. SPDM is enabled when
`Cfg_H` bit 1 is **clear**. Our `Cfg_H = 0xf0` therefore indicates SPDM is
already enabled on this chip. That is a configuration observation only — it
does not provide a firmware read path.

The Nuvoton-specific SPDM vendor commands are `GET_PUBK`, `GIVE_PUB`,
`TPM2_CMD`, `GET_STS_` and `SPDMONLY` (wolfSPDM, `src/vendor/spdm_nuvoton.c`).
`TPM2_CMD` merely wraps ordinary TPM commands in an AES-256-GCM encrypted
SPDM session; none of these commands reads firmware.

**Correction**: The claim that the vendor command surface is "complete" in the
original §10.1 has been updated. Command `0x20000212` (`NTC2_LockPreConfig`)
is a real NPCT75x vendor command that exists in the surface but does not grant
access — it irreversibly locks configuration. No access-granting undocumented
vendor command beyond `211`/`213` (with known/unknown auth) has been found in
any offline source.

### 10.2 Public security targets confirm the plaintext never leaves the chip

* 2017 ANSSI ST for FW `7.2.0.1` (same family as our target): *"The Field
  Upgrade process does not expose the FW as plain text and uses
  authentication to verify the integrity and source of the FW."*
* 2026 NPCT7xx ST (rev 1.59, config 1.4.5.5): Booter and Cryplib are in ROM
  and their versions *"can't be changed or obtained by the TOE user"*;
  BootLoader and Upgradeable Software live in on-chip non-volatile memory.
  The internal version is exposed through `TPM_PT_VENDOR_STRING_3` — which
  is exactly why our `"!!4"` value matches wolfTPM's identification string
  `NPCT75x"!!4rls, Fw 7.2`.

**Derived**: the ciphertext we extracted is the *only* firmware
representation available over any host-visible interface. The decrypted
image exists only inside the TPM package.

### 10.3 Host-side read paths tried and ruled out

* `/dev/mem`: passwordless `sudo` is available, but `CONFIG_STRICT_DEVMEM`
  applies. Physical page 0 reads as zeros; the read at `0x100000` fails with
  EPERM. No system RAM or firmware region is reachable.
* `/dev/spidev*`: absent. `/dev/i2c-0..7` exist but are root-only; the only
  enumerated devices are `0x36`/`0x37` (`dummy`) and `0x50` (`ee1004`, DIMM
  SPD). `i2cdetect` is not installed. No TPM firmware path on any I²C bus.
* `/dev/gpiochip0` exists (root-only), but there is no evidence that any GPIO
  is wired to `TPM_RST` on this ThinkCentre — the GPIO-reset instructions in
  wolfTPM are for a Nuvoton daughter board on an SBC. Toggling GPIOs is
  therefore gated and was not attempted.
* EFI variables contain only small TPM flag blobs (10–12 bytes), no capsule
  or firmware image.
* `NV_ReadPublic` lists only three indices (`0x01802006`, `0x01C00002`,
  `0x01C0000A`); none holds firmware.

### 10.4 Further offline crypto dead ends

* The proven NV auth secret
  `4a2a5d8442d17e746f46ed1d990ee2213250e04005bbded804565ecfdab0afdf` and
  all `NovemberRain`/UTF-16LE-derived 16-byte keys were tried as AES keys
  with CCM `mac_len = 10` over seven nonce lengths and two AAD variants —
  zero tag-verified decryptions.
* The 252-byte trailing array in the `0x20000203` commit command has one byte
  per write chunk but entropy `7.16`; using each byte as a per-chunk XOR or
  subtract key leaves chunk entropy at ~`7.79`, so it is not a simple key
  stream.
* Together with §7.4 this closes the practical offline key-recovery search:
  the key is internal to the TPM, and the package contains ciphertext plus
  signature only.

### 10.5 What would actually be needed

A plaintext dump requires physical access to the NPCT75x package: a
SOIC/DFN chip programmer, a vendor JTAG/debug port, or fault injection. None
of those is present. No further host command or offline attack against the
captured package can produce plaintext.

### 10.6 Can the TPM be made to present a JTAG/SPI/I²C debug port?

No — not from the host, by software. Four independent sources agree:

* The FIPS 140-2 policy for NPCT7xx (`140sp3187.pdf`, §3, Table 7) lists only
  SPI bus, PP pin, platform reset and power as physical ports and states
  "The Module does not include a maintenance interface." The FIPS 140-3
  policy for hardware `0x00FC` (`140sp5057.pdf`) lists SPI, I²C, GPIO,
  power management and host interfaces only. The CC security target
  (`st2017.txt`, pp. 14–17) describes 28/32 pins: power/ground, SMBus/I²C,
  SPI, physical presence and GPIO. No JTAG, SWD or test-access port is
  documented in any of them.
* The only host-visible bus on this machine is LPC TIS:
  `/sys/class/tpm/tpm0/device` resolves to `platform/MSFT0101:00` with the
  `tpm_tis` platform driver. There is no `/dev/spidev*` and no TPM on any
  enumerated I²C bus.
* `0x20000211` (`NTC2_PreConfig`) writes the 18-byte `CFG_STRUCT`
  (`Base0`/`Base1` = I²C location, `GpioAltCfg`, `GpioInitValue`,
  `GpioPullUp`, `GpioPushPull`, `Cfg_A`..`Cfg_J`, `isValid`, `isLocked`).
  NPCT75x has only GPIO3 and GPIO4, and wolfTPM §16.2.2 documents them as
  **output-only** (push-pull, open-drain, open-drain with pull-up). There is
  no debug alternate function and no input mode, so the GPIOs cannot become
  a JTAG/SPI/I²C port. The live `Cfg_H=0xf0` already has SPDM enabled and
  `isLocked=0xaa`; the command needs PLATFORM auth and remains gated.
* SPDM (`GET_PUBK`, `GIVE_PUB`, `TPM2_CMD`, `GET_STS_`, `SPDMONLY`) only
  wraps the same TIS commands in AES-256-GCM on the same bus. It adds
  confidentiality, not a new interface. The nine vendor commands are
  update/config/query only; none reads flash, RAM or registers. Loading
  custom debug firmware is blocked by ECDSA-P384 verification of update
  images (FIPS 140-3 §4.5), and Booter/CrypLib are ROM.

Toggling host GPIO4 would only reset the TPM on a Nuvoton SBC daughter
board; there is no evidence it is wired on this ThinkCentre. The debug-port
route therefore reduces to the same physical requirement as §10.5.

### 10.7 Read-only diagnostic surface: `TPM2_GetTestResult`

`tpm2_gettestresult` is the one device-side command we had not exercised.
Live it returns `status: success` plus a 225-byte Nuvoton diagnostic blob
(`aa55 0000 0000 01 fe 01 00 04 00 ...`), mostly a run of big-endian u32
values in `0x29`–`0x34` followed by a short binary tail. Entropy is `2.35`
with 34 distinct byte values — a structured test record, not a memory dump.
No firmware marker, signature or recognizable code. Captured at
`out/firmware/analysis/gettestresult.{bin,hex}`.

### 10.8 Second encrypted image and offline decode attempts

A second Lenovo package was found at
`https://download.lenovo.com/pccbbs/thinkcentre_drivers/nuvoton_tpm_fw_update.zip`
(SHA-256 `a7be7ccf0f65b46ff84c8ecf78b04828aeb6e9e0d9f8b0c8ba094095c8339a6b`).
It targets M725s/M715q Gen 2/M920z/M820z and upgrades `7.2.0.1 → 7.2.0.2`.
Its `NuvotonTpmDevCap.BIN` (271,586 bytes, SHA-256
`642eda01e0fa50a6c68d4fc6ffc72a93933ecbb6c02e0cc52a354c3b3b8fc20b`) is the
same DevCap format: 266 commands, 261 `0x20000202` writes, 241,302-byte
firmware stream (SHA-256
`9b696c07015376878820c25b9932386a1ec5c8554c034869bdb59e4be66f2c09`).
Both are preserved under `out/firmware/` and compared by
`tools/fw_cross_version.py`.

FIPS 140-3 policy `140sp5057.pdf` states that `NTC_FIELD_UPGRADE` protects the
input firmware payload with **AES-CTR** and ECDSA signature verification, and
lists separate "Firmware Update Keys (ECC)" and "Firmware Update Keys (AES)"
in the Object Administrator role. The key is installed at manufacturing, not
derived from host-readable material.

Setup-command layout is now pinned down for both packages: version table,
`u32 bloblen = 256`, a 256-byte high-entropy blob (RSA-2048-sized, likely the
manufacturer signature), and an 8-byte erase range. Each `0x20000202` write is
`16B random nonce + BE u32 length + ciphertext + 10B tag`; the tag is
uniformly random (per-byte entropy 7.10–7.28 across 251 samples).

Negative results from this round (all reproducible offline):

* No decompression format is present (zlib/gzip/bzip2/lzma/zstd/xz magic
  scan), and the stream is not a repeating-key XOR (periods 1–64).
* 619 derived keys — `NovemberRain` in ASCII/UTF-16LE/null-terminated/doubled
  forms, the live NV auth SHA-256, GUID/version/commit strings, SHA-256 of
  DevCap regions, all 16-byte DevCap windows, and the setup blob windows —
  produced **zero** AES-CCM/GCM tag verifications and no low-entropy
  CTR/CFB/OFB/CBC/ECB decryptions.
* The 16-byte write header is a constant `0000001c000000100000001000000010`;
  the nonce is the following 16 bytes. No nonce repeats within or between the
  two images, no nonce equals a hash of its ciphertext, and no tag links to
  the next nonce.
* Cross-version exploit conditions are absent: 0 shared nonces, 0 identical
  16-byte ciphertext blocks, 0 shared ciphertext blocks. Both streams have
  entropy ≈7.998 and all sampled blocks unique.
* CRC32/adler32 and obvious HMAC constructions do not reproduce the 10-byte
  tag. Keystream-reuse XOR between chunks is at the random expectation
  (~3.5 zero bytes per 896-byte pair).
* The DXE driver's `NovemberRain` handling (Ghidra `FUN_00003134`,
  `TpmFmpUefiDrv_nv_init`) is NV-auth/policy material only; it does not derive
  a firmware AES key. `TpmFwUpdRollNonce` is a UEFI variable, absent on this
  host.
* The `DevCapWIN.EXE`/`DevCapWINx64.EXE` tools only replay the pre-built
  commands in the BIN; they do not decrypt it.
* No persistent TPM key object exists (`handles-persistent` empty), and the
  standard command inventory has no `TPM2_FirmwareRead` (the `0x122`/`0x124`
  indexes are `NV_UndefineSpace`/`ChangeEPS`).

Conclusion: the payload key is a manufacturing-installed AES key inside the
NPCT75x. With two independently randomized ciphertext images and no reused
nonce or block, there is no offline distinguisher available from the host
artifacts. Plaintext still requires reading the chip's internal flash or
otherwise extracting that key from the silicon.

### 10.9 Two-window sliding XOR differential (2026-11-20)

`tools/fw_slide_xor.py` slides two equal-length windows over the two images
independently: for lag `d = j - i` it compares `A[i:i+W]` with `B[j:j+W]`,
sweeping `i` across every valid offset. This detects a block copied between
versions but shifted by `n` bytes, which a single fixed anchor per lag misses.
A first pass uses FFT cross-correlation of the 256 byte-value indicators to
rank lags by total byte equality; a cumulative-sum sweep then locates the best
window at each candidate lag and re-scores those peaks for Shannon entropy,
zero-byte fraction, index of coincidence and longest constant-byte run.

Two artifacts had to be removed before the result was meaningful:

1. `DevCapScript.firmware` concatenates `nonce(16) || BE length(4) ||
   ciphertext || tag(10)` per chunk. The 4-byte length fields are identical
   across versions at aligned chunk positions, producing false equality at
   lags `0`, `±1` and `±926` (real z 30.9/8.7/35.6 vs permutation-control max
   5.95). The tool now strips nonce, length and tag by default and operates on
   **225,280 / 233,472 bytes of pure ciphertext**; `--raw` retains the framed
   stream for reproducing that artifact.
2. FFT lag indexing was verified against direct comparison at seven lags
   before use (exact match).

Clean-ciphertext result (W=512, 450,561 lags, 201 candidate lags, ~90M windows):

* Total-equality z: mean `0.001`, std `1.001`, max `4.852` — exactly the
  random null (expected max ≈4.7 for this many tests).
* Best window: `11/512` zero XOR bytes (2.15%); random expectation 2/512.
  Entropy `7.55`, IC `0.0041`, longest constant run `2`.
* Longest exact shared byte run between the two ciphertexts: **0 bytes** at
  seed length 8 (random expectation ≈4.45), i.e. no reused keystream block of
  even 8 bytes.

Conclusion: no shifted-block copy, no keystream reuse and no cross-version
plaintext correlate exists in the host artifacts. The earlier "structure" was
entirely the DevCap framing. This closes the sliding-window differential
avenue; it adds no key material.

### 10.10 Unified offline cryptanalysis harness (2026-11-20)

`tools/fw_crypto_harness.py` is the single entry point that reproduces every
offline avenue that has been tried against these images. It runs 14 checks in
four tiers and writes `out/firmware/analysis/harness/harness_report.txt` and
`.json` plus per-tool artifacts. It is strictly offline: no TPM commands and
no firmware-update replay.

* **environment** — inventories `binwalk`, `strings`, `openssl`, `objdump`,
  `gdb`, `z3`, and the Python modules (`numpy`, `scipy`, `pycryptodome`,
  `cryptography`, `capstone`, `elftools`, `asn1crypto`, `matplotlib`,
  `pandas`). Orchestrated tools are pinned to `/usr/bin/python3`, which is the
  interpreter with the full crypto stack (the venv has only numpy).
* **statistical** — byte chi-squared, Shannon entropy, IC, eight bit-plane
  balance z-scores, byte autocorrelation at lags 1–16, bit-level runs test,
  zlib compression ratio, and magic-signature counts scored as Poisson
  collisions (a naive 2-byte-magic scan falsely "finds" zlib/PE in random
  data; requiring z > 5 removes that).
  Results: entropy `7.999176`/`7.999132`, IC `0.003906`/`0.003907`,
  chi-squared `257`/`281` (df 255), all bit z within ±2.8, all autocorrelations
  within ±0.005, runs z `+0.06`/`+0.10`, compression ratio `1.00034`,
  zero above-chance signatures.
* **structural** — nonce counter/128-bit-LCG/hash-chain fit (none across 252
  and 261 nonces), per-tag byte entropy `7.11–7.28` with no `sha256(ct)[:10]`
  relation, framing parse (constant 16-byte header, all nonces unique), and a
  derived-key sweep of **15,718 unique keys** (NovemberRain variants, NV auth,
  setup-blob windows, DevCap header windows, string hashes) with **zero**
  AES-CTR decryptions below entropy 7.5.
* **external** — `binwalk` finds only the embedded PE driver and SHA-256
  constants in the *containers*, nothing in the ciphertext streams; `strings`
  finds no plaintext in the streams; `openssl dgst` records trailer digests.
* **orchestrated** — re-runs `fw_crypto_audit.py`, `fw_cross_version.py` and
  `fw_slide_xor.py` so one command reproduces all three previously separate
  reports.

Verdict: **no exploitable structure in the host artifacts**. This is the
consolidated negative result; the remaining gap is still the manufacturing
AES key inside the NPCT75x, reachable only with physical chip access.

### 10.11 Exhaustive external tools and deep Python modules (2026-11-20)

Two further scripts widen the net beyond the harness.

`tools/fw_tool_sweep.py` — 246 captures across every available external
binary, in several modes each: `file`, `binwalk -B/-A/-E/-I/-e`, `strings`
(lengths 4/6/8, decimal offsets, UTF-16LE and UTF-16BE), `xxd` and `hexdump`
and `od` head/tail, `md5sum`/`sha1sum`/`sha256sum`/`sha512sum`/`cksum`,
11 `openssl dgst` algorithms (MD5 through SM3), `exiftool`, `unzip -l`,
`7z l`, `objdump -x/-d/-s/-p`, `nm`, `readelf`, `gdb -batch`, gzip/bzip2/xz/
zstd integrity tests, and a `z3` SMT-LIB solve of the nonce LCG constraints.
Output: `out/firmware/analysis/sweep/<tool>/<artifact>.txt` plus
`tool_sweep_report.txt`. Results: `binwalk` sees only the embedded PE driver
and SHA-256 constants inside the *containers*, nothing inside the ciphertext
streams; all four decompression tests fail as expected; `z3` returns `unsat`
for a 128-bit LCG fitted to four consecutive nonces, confirming the
algebraic result in §10.10.

`tools/fw_deep_analysis.py` — the full local Python stack:

* `scipy.stats`: chi-squared p=0.45/0.12 (df 255), Spearman(index, byte)
  r≈0 (p>0.87), entropy 7.9992. KS and normality tests reject, but they are
  inapplicable here: KS assumes a continuous distribution and byte values are
  discrete; uniform-discrete data is deliberately non-normal.
* NIST SP 800-22 subset: monobit z −0.95/−1.56, block-frequency chi² 13,953
  over 14,080 blocks and 14,737 over 14,592 blocks (≈1 per block), longest
  run of ones 22/19, serial chi² 1.8/3.4 at m=2 and 3.4/7.5 at m=3 — all
  within acceptance regions.
* `sympy`/`gmpy2`: both setup blobs are 2046–2048-bit composites, not prime;
  gcd is 2; one has small factors 5 and 23, which is the expected frequency
  for random 2048-bit integers, not a key-structure signal.
* `mmh3`/`xxhash`/`blake3`/`hashlib` and HMAC-SHA1/256/384, CRC32 and adler32
  over 15,676 keys: zero matches for any of the 513 ten-byte tags.
* `capstone` disassembly of the embedded UEFI DXE driver's `.text`: 5,752
  decoded instructions with skipdata (the first ~1.4 KB is a high-entropy
  non-code blob, then EDK2 assertion strings around 0x800–0xc00 and real
  x86-64 code from ~0x1000). Zero AES-NI, SHA or PCLMUL instructions — the
  driver is a capsule-dispatch shim, and decryption happens inside the TPM,
  which agrees with the Ghidra result in §7.4. `networkx` byte-transition
  graphs: 63,432/63,680 of 65,536 possible edges, one strongly connected
  component, balanced out-degrees 239–255.
* `torch` next-byte MLP: 0.44% test accuracy versus the 0.3906% random
  baseline (≈0.8σ for 10k test samples) — the stream is not learnable.
* `pycryptodome` AES-ECB/CBC/CFB/OFB/CTR over all 15,676 derived keys: zero
  decryptions with entropy below 7.5.

Every additional tool agrees with the harness verdict: the ciphertext is
indistinguishable from random and no host-derivable key exists. Physical
access to the NPCT75x remains the only path to plaintext.

### 10.12 Firmware-packing scheme, EK surface and framing audit (2026-11-20)

A follow-up pass checked whether the "offline is closed" verdict overlooked a
different firmware-packing scheme or a key-bearing host artifact.

**FIPS 140-3 service table (policy 140sp5171, firmware 7.2.5.1, §4.3):** the
`NTC_FIELD_UPGRADE` service is explicitly `AES CTR` + `ECDSA SigVer`, role
Object Administrator, with *Firmware Update Keys (ECC)* and *Firmware Update
Keys (AES)* both marked `E` (execute). Table 6 stores both as `Flash:Obfuscated`
and zeroises both on `Clear TPM`; the ECC key's "Used With" field names the
AES key and vice versa. The older policy (140sp3187, 7.2.0.x) instead describes
a 2048-bit RSA firmware-update key verifying a SHA-256 signature — consistent
with the 256-byte setup blob being an RSA-2048 signature in our 7.2.2.0/7.2.0.2
packages. Nuvoton's `CryptoTool` (AN_0045) uses ECDH + AES-CFB for NuMicro OTA;
CFB was tested below even though the TPM service table says CTR.

**Live EK surface:** `tpm2_getcap handles-nv-index` returns only
`0x01802006`, `0x1C00002` (RSA EK cert) and `0x1C0000A` (ECC EK cert). Both
certs read with empty auth and are issued by `CN=NPCTxxx ECC384 LeafCA 022110`.
The ECC leaf is P-256, the RSA leaf is 2048-bit; these are endorsement keys,
distinct from the firmware-update keys. There are no persistent or transient
objects, and no EC point (P-256 or P-384) anywhere in the 256-byte setup blob.

**Framing audit:** `tools/fw_reframe.py` makes the per-chunk layout explicit —
16-byte fixed header `00 00 00 1c 00 00 00 10 00 00 00 10 00 00 00 10`,
16-byte random IV, big-endian `len(ct)+10`, ciphertext, 10-byte tag — verified
over 252/252 and 261/261 writes. This does **not** overturn the earlier crypto
results: `fw_deep_analysis._load()` and `fw_crypto_harness` already extract
`cmd.params[36:-10]`; `DevCapScript.firmware` returns the full framed body
(`params[16:]`), a different representation. Re-running AES-CTR/CBC/CFB/OFB on
the explicit stream with all 15,676 derived keys still gave zero hits, as did
AES-CFB at segment sizes 8/16/32/64/128 and a fresh sweep of 34 whole-artifact
hashes. Blob-derived KDFs (SHA-256/512, MD5, HMAC with `NovemberRain`, PBKDF2,
IV combinations) and IV-as-key variants were also negative.

**Other dead ends:** the Dell `DELLTPM_NPCT750_X10_7.2.3.1_64_v1.exe` utility
(SHA-256 `4ad47d120ab3d0895d695b9701957f081a9e3904e9b9811d837f78826e7f472f`)
contains only Dell PFS platform-firmware capsules, no TPM blob. The embedded
driver's SHA-256 constants are at PE offset `0x380`; there is no AES S-box.

The service table's `AES CTR` + manufacturing-installed, obfuscated keys —
not extractable via any standard or discovered vendor command — confirms the
earlier conclusion. Software-only decoding remains closed.

### 10.13 RSA blob analysis: no modulus, so no related-message attack (2026-11-20)

The 256-byte setup blob was tested as the RSA artifact suggested by the
FIPS 140-2 policy. A second, previously unexamined 256-byte blob was found in
the `0x20000203` commit command of each package (`u32 256` at offset 58,
followed by the blob), giving four RSA-sized values.

`tools/fw_rsa_analysis.py` reproduces all checks offline:

* **Not moduli.** The four blobs are 2046–2048-bit random-looking values, three
  are even and two have small factors (5, 23, 11, 29, 43). Pairwise GCDs are
  1–3 bits: no shared 2048-bit modulus.
* **Setup-as-modulus fails.** `pow(commit, e, setup)` for `e` in 3, 17, 65537,
  same- and cross-package, gives no PKCS#1 v1.5 `00 01 ff…ff 00` prefix in any
  of 12 combinations. The setup blob is therefore not the firmware-update
  public modulus.
* **Modulus-from-signatures fails.** `gcd(s1**e - m1, s2**e - m2)` over all
  blob pairs, `e` in 3, 17, messages = SHA-256 of DevCap / firmware stream /
  setup / version table / commit-body, PKCS#1-DigestInfo and raw encodings:
  zero 2040–2060-bit candidates.
* **Same-message randomized padding fails.** If two blobs signed the identical
  padded message, `n` would divide `s1**e - s2**e`; gcd across disjoint pairs
  produced no 2048-bit factor at `e` = 3 or 17.
* **`rsakeyfind` (Halderman/Heninger RSAKeyFinder 1.0)** found no BER-encoded
  RSA private/public key in any artifact (both DevCaps, both firmware streams,
  reframed stream, DXE driver `.text`, EK certs, updater EXEs/SYS,
  `section1.pe`). A further 6,662 odd 2048-bit no-small-factor windows in the
  updater binaries, tested as candidate `n` against all four blobs at `e` = 3
  and 65537, produced zero PKCS#1 hits.

A Franklin–Reiter related-message attack requires two RSA *encryptions*
`c1 = m1**e mod n`, `c2 = m2**e mod n` under a **known** modulus `n` with a
known affine relation `m2 = a*m1 + b`. Here the blobs are RSA *signatures*
`m**d mod n` under a manufacturing-installed key, `n` is unpublished and
obfuscated in TPM flash, and no candidate `n` exists in any host artifact. The
prerequisite is absent, so the attack is inapplicable. Firmware decoding stays
closed without physical extraction.

### 10.14 Cross-vendor packages, GetTestResult, and CC key details

**HP SoftPaq SP111032 ships the identical encrypted firmware.** HP's public
TPM firmware update for 7.2.2.0
(`https://ftp.hp.com/pub/softpaq/sp111001-111500/sp111032.exe`, SHA-256
`edb3e356848ae2a68b1d964c86399a3d67235f5c2d405218f05dad91504d1489`) extracts
`FU_2.0_7.2.2.0_0.bin` (240,086 bytes, SHA-256
`5bbc726c5e2084a0fc8b1b5c8aa11b6bbb548494bfe43927b9ac3c781c60a72d`). Its
layout is an HP-specific 48-byte header, the 256-byte setup blob at offset 48,
padding to offset 376, then 252 firmware chunks on a 952-byte stride, a short
commit chunk, and the 256-byte commit signature.

A byte-level comparison against `out/firmware/NuvotonTpmDevCap.BIN` (Lenovo
7.2.2.0) found:

- all 252 firmware chunk IVs, ciphertexts and 10-byte tags identical;
- the 256-byte setup blob (`ba438def…`) and 256-byte commit blob
  (`eb0790e8…`) identical (SHA-256 `58028c31…` for the latter);
- HP's 253rd chunk is the same 6-byte commit value with the same tag and IV.

This is decisive: Nuvoton encrypts the firmware **once** with a single global
key and fixed per-chunk nonces, then hands the same payload to every OEM. No
OEM package can provide a second encryption under a different key, a reused
nonce, or a plaintext copy. Dell's 7.2.2.0 and 7.2.3.1 utilities were already
shown to contain only platform firmware PFS capsules (§10.x); the HP package
closes the remaining cross-vendor avenue.

**`TPM2_GetTestResult` is not a key source.** The live command returns 225
bytes beginning `aa55 0000 000001fe 0100 0400 0011 …`. At offset 8 onward it
is a run of big-endian small integers (41, 52, 43, 44, 42, …) consistent with
Nuvoton self-test counters, followed by build constants
(`00040001 0103 0020 00001000 …`). Every 16-byte sliding window and the
SHA-256/MD5 of the whole blob were tested as AES-128 keys against the first
firmware chunk under GCM/CCM/EAX tag verification and as an AES-ECB keystream
looking for an ARM vector-table prefix: zero hits. The command is read-only
and safe; it yields no key material.

**CC documentation agrees with the FIPS policies.** The TPM 1.2 Security
Target states that field-upgrade data is decrypted with AES-128-CTR and
integrity-protected with an RSA PKCS#1 v2.0 signature. The NPCT7xx TPM 2.0
targets call the deliverable a "Zip file with the encrypted field upgrade
payload" sent by Nuvoton to the OEM, and require signature/digest verification
before leaving the firmware-update mode. The FIPS 140-3 policies for 7.2.4.1
and 7.2.5.1 confirm `NTC_FIELD_UPGRADE` = AES-CTR + ECDSA SigVer with
manufacturing-installed, obfuscated, Clear-zeroized firmware-update keys; the
7.2.5.1 table also lists an "ECDSA SigVer (legacy)" service for older images.
No document publishes a modulus, public key, or key-derivation input.

Consequently every offline decoding route is exhausted. A plaintext dump now
requires either a key leak from Nuvoton, a decrypted image published elsewhere,
or authorized physical extraction from the NPCT75x package.

### 10.15 Authorized live FUM experiments — second wedge (2026-11-20)

After the offline routes above were exhausted, live FUM probing was explicitly
authorized. The goal was a decryption/read-back oracle; **no erase, write,
commit, `0x2000012f`, `0x20000211` or full DevCap replay was ever sent.** All
experiments used CC `0x20000200` (setup) or the read-only vendor commands.

* **Bare DevCap setup is not a wire command.** The stored 312-byte command
  (`tag=0x8001`, SHA-256 `02407501…`) has no handle, and returns
  `rc=0x184 VALUE (handle 1)`. The real tool injects a handle and an auth area.
* **Setup requires PLATFORM.** With handle `0x4000000C` and an empty
  `TPM_RS_PW` session (SHA-256 `3cb30cc8…`) the answer is `rc=0x9A2 BAD_AUTH
  (session 1)`. All other handles (`0x40000001`, `0x4000000B`, `0x4000000D`,
  `0x4000000A`, `0x4000000C`, `0x81000000`, `0x01802006`) return
  `VALUE (handle 1)`, so `0x4000000C` is mandatory and its authValue is
  non-empty.
* **The PLATFORM authValue is unknown.** Correctly formed HMAC password
  sessions using the NovemberRain NV digest, its ASCII/SHA-256 forms, 32 zero
  bytes and the setup digest, across four cpHash layouts and three attribute
  bytes, all return `rc=0xA84 VALUE (session 2)`, i.e. HMAC rejected. Guessing
  the secret was abandoned. **Correction (§9.19): the `0xA84` was a u32-vs-u16
  TPM2B wire-format bug in the probe scripts; with correct formatting the
  verdict is the ordinary `0x9A2 BAD_AUTH`.**
* **Read commands expose nothing.** `0x20000204`, `0x20000213`, `0x20000216`
  return their fixed responses with or without handle/session; adding any
  parameter yields `SIZE`. `0x20000214` is a 1-byte selector: bare →
  `INSUFFICIENT (parameter 1)`, one byte → `COMMAND_CODE`, two or more → `SIZE`.
* **A blind 1-byte selector sweep on `0x20000214` wedged the TPM.** Roughly
  halfway through the 0x00..0xFF sweep, `DeviceTransport` raised
  `BrokenPipeError`; one selector evidently dispatched a state-changing
  operation. The chip has not answered since: blocking writes to `/dev/tpm0`
  and `/dev/tpmrm0` return `EINVAL (22)` and reads time out, and `tpm2_*`
  tools report `EPERM` reading the response header. Restarting `tpm2-abrmd`
  did not help.

  **Correction (§10.51, 2026-12-09):** the culprit was selector `0x02` — the
  second selector tried — not a mid-sweep value; the 9,165-byte log was ~256
  failure lines (post-wedge sends into an already-broken stdout pipe), which
  misled the "roughly halfway" estimate. And "one byte → `COMMAND_CODE`"
  holds for 254 of 256 selectors; `0x01` and `0x02` return success (empty).

This is the same wedge signature as §6.1. No reboot or power cycle was
attempted in this phase (no authorization). The previous incident recovered
only through **external hardware restoration** — warm reboot and cold power
cycle both failed — so that was expected to be required again. The live FUM
path is closed twice over: setup is gated by an unknown PLATFORM authValue and
§10.1 establishes there is no firmware read-back command even inside FUM.

**Recovery by S3 suspend/resume (2026-11-20).** Unlike the first incident,
`/dev/tpm0` and the `MSFT0101:00` device were still present while wedged, so
the driver's resume path could be exercised. A single S3 cycle
(`mem`/`deep`, RTC alarm armed via `/sys/class/rtc/rtc0/wakealarm`, though an
unknown source woke the box after ~8 s) fully recovered the chip: writes stop
returning `EINVAL`, `0x20000213` again returns
`ffffa700fbff7ffffbfffffffbf0ffffaaaa`, `0x20000204`/`0x20000216` return their
baseline values, `tpm2_getcap` and `tpm2_gettestresult` work, and `NV_Read` with
the NovemberRain auth returns the 16-byte index. **An S3 cycle is therefore a
valid non-reboot recovery for a wedged NPCT75x when the platform device is
still bound** — the earlier S3 attempt failed only because the device had
already disappeared. `/dev/mem` MMIO poking remains blocked by
`CONFIG_STRICT_DEVMEM`, and PPI `transition_action` is `2: Reboot`.

---

### 10.16 New artifact sweep and residual decode gaps (2026-11-20)

A fresh pass looked for artifacts outside the exhausted ciphertext/crypto
paths (§10.10–10.15). All were negative:

* **DevCap container gaps** — the 22,560-byte pre-command region is entirely
  the embedded PE UEFI DXE driver (`MZ` at `0x118`, length `0x56f8`); the
  256-byte trailing region is the commit signature. No plaintext firmware,
  key blob or hidden section. Strings in the driver are only the known error
  table (`Authorization failed`, `Target FW is already installed`, …).
* **`DevCapWIN.EXE` / `DevCapWINx64.EXE`** — generic Nuvoton updaters; the
  `November` string is the CRT month table, not a password. No AES key,
  platform auth or vendor CC immediates (`0x200002xx`) are embedded — the
  tool reads the command codes from the DevCap file at runtime.
* **EK certificates** — read-only `NV_Read` of the two platform-created
  indices exposed `0x1C00002` (RSA-2048 EK cert, `Key Encipherment`) and
  `0x1C0000A` (P-256 ECDH EK cert), both issued by `NPCTxxx ECC384 LeafCA
  022110`. These are device EKs, not firmware keys; cross-vendor payloads are
  byte-identical (§10.14), so no firmware key can be wrapped to them.
* **FUM auth, raw password variant** — the earlier HMAC attempts (§10.15)
  were re-checked against `_custom_auth()`: a `TPM_RS_PW` session carries the
  authValue itself in the hmac field, which is what the working NV auth uses.
  32 raw candidates (NovemberRain derivations, SHA-1/256, MD5, UTF-16,
  setup digest, common words) all return `rc=0xA84`; the TPM stays healthy
  (`0x20000213` baseline unchanged). PLATFORM authValue remains unknown and
  is not simply NovemberRain-derived. (§9.19: these `0xA84` results were
  wire-format artifacts; correct formatting yields `0x9A2 BAD_AUTH`.)
* **Residual crypto gap closed** — tested (a) AES-ECB/HMAC of chunk counters
  against the 16-byte IVs (15,676 candidate keys, 7 counter encodings, zero
  hits) and (b) AES-CTR using each chunk's own IV as the 128-bit initial
  counter (the prior sweeps all used counter 0 on the concatenated stream).
  Best decryption entropy was 7.447 on 512 bytes — i.e. random. No signal.
* **Advisories** — SA-005/CVE-2025-2884 is DoS-only ("No confidential data is
  at risk"); SA-006/CVE-2026-6726 is attestation-key falsification; SA-004 and
  SA-007 are physical/timing side channels. None gives a firmware read
  primitive on 7.2.2.0.

Conclusion: offline decoding is closed unless a genuinely new key-bearing
artifact appears. Remaining routes are a published decrypted image, a key
leak, explicitly authorized physical extraction, or a safe FUM read command
(which the complete nine-command vendor surface shows does not exist).

### 9.15 PLATFORM auth is runtime/policy-derived (Ghidra, 2026-11-20)

A full decompilation pass over `TpmFmpUefiDrv` (`section1.pe`) renamed all 73
functions. The auth path resolves as follows:

| Address | Name | Role |
|---|---|---|
| `0x4220` | `TpmFmpUefiDrvSetImage` | FMP `SetImage`; calls reset-auth at `0x450F` |
| `0x2d18` | `Tpm20ResetEmptyPlatformAuth` | error string at `0x9B70` confirms the name |
| `0x3134` | `GetRtTpmFwUpdPolicyHndl` | HMAC-SHA256 of `NovemberRain` + roll nonce |
| `0x35fc` | `ProvisionTpmFwUpdRollNonce` | generates/writes the 16-byte nonce |
| `0x6e94` | `NpctVendorCmd93_SetAuthBlob` | vendor CC `0x93`, subcmd `0x129` |
| `0x716c` | `NpctVendorCmdE5_HmacAuth` | vendor CC `0xE5`, subcmd `0x151` |
| `0x756c` | `NpctVendorCmd93_HmacAuth` | vendor CC `0x93`, subcmd `0x149` |
| `0x630c` | `NpctVendorCmd93_137_HmacAuth` | vendor CC `0x93`, subcmd `0x137` |
| `0x6aec` | `NpctVendorCmd4C` | vendor CC `0x4C`, subcmd `0x189` |
| `0x66fc` | `NpctGetRandomBytes` | vendor CC `0x4C`, subcmd `0x17B` |
| `0x2acc` | `SubmitVendorCommand` | low-level submit via `DAT_0000a128+0x140` |
| `0x5a6c` | `HmacSha256TwoPart` | HMAC-SHA256 (ipad `0x36`, opad `0x5c`) |
| `0x8674` | `Sha256HashBuffers` | SHA-256 over a buffer list |

`ProvisionTpmFwUpdRollNonce` is the decisive find. It calls
`NpctGetRandomBytes(0x10, ...)`, copies `NovemberRain` into two buffers, hashes
them with `TpmFmpUefiDrv_data_hash_check`, then **writes the 16-byte nonce into
the `TpmFwUpdRollNonce` UEFI variable** (`SetVariable`, attrs `3`, size `0x10`,
GUID `106a48f7-d30d-2749-a37c-d892b3a69ee1`). `GetRtTpmFwUpdPolicyHndl` reads
that variable back and HMACs it with `NovemberRain` to obtain the policy handle.
`TpmFmpUefiDrvSetImage` uses subcommand `0x12F` (the one that wedged the TPM).

Consequences:

* The PLATFORM auth is **not a fixed static string** — it is BIOS/runtime state.
  The driver *clears* it to empty using a policy session bound to a per-update
  random nonce that it provisions (see §9.15 correction). This explains why
  every offline XOR/AES/HMAC/sliding-window search over static artifacts failed.
* ~~The driver talks to the TPM over vendor command codes `0x93`, `0xE5`,
  `0x4C`, …~~ **Superseded — see the correction below.** Those small values are
  response-buffer sizes; the driver uses only *standard* TPM 2.0 commands.
  Initial size-field placeholders misread as command codes include `0xDD`
  (`0x6ebd`), `0x15F` (`0x67c9`), `0xE9`, `0xDF`; `0xe5dd1403` is the GUID
  component `0314dde5-…`, not a command.
* The nonce variable is **absent from live NVRAM** (checked 2026-11-20): neither
  `TpmFwUpdRollNonce` nor `TpmFwUpdMode`, and none of the other driver GUIDs,
  appear among the 156 exported EFI variables. The 16-byte NV index
  `0x01802006` is all zeroes. This is consistent with the driver only
  provisioning/clearing the nonce during an actual FMP capsule update — which
  this machine has never run through.
* Recovering the live PLATFORM auth therefore requires either running the
  driver's provisioning step (state-changing, effectively an update) or driving
  the standard policy commands (`SetPrimaryPolicy`, `PolicySecret`, `PolicyNV`,
  `HierarchyChangeAuth`) with the correct nonce/session. Both remain outside
  the non-destructive boundary.

#### Driver command map — standard TPM 2.0 commands, not vendor commands

**Correction (2026-11-20).** The small values previously read as "vendor command
codes" (`0x93`, `0xE5`, `0x4C`, …) are actually **maximum response-buffer sizes**
passed as the fourth argument to the UEFI protocol call in `SubmitVendorCommand`
(`0x2acc`). The real TPM command is the big-endian dword at payload offset 6
(shown byte-swapped by the decompiler, e.g. `0x29010000` → `0x00000129`).
Cross-checked against wolfTPM's `TPM_CC_T`: every value resolves to a **standard
TPM 2.0 command**. There is no separate vendor command surface in this driver —
`0x2000012f` is the vendor *alias* of standard `TPM_CC_FieldUpgradeStart`
(`0x0000012f`), which is why both spellings appear in the literature.

`SubmitVendorCommand(length, payload*, maxResponseSize*, response*)` calls
`(**(protocol + 0x18))(protocol, length, payload, maxResponseSize, response)`
and overwrites the size argument with the actual response size on success.
Payload prefix: tag `0x8002` (`TPM_ST_SESSIONS`) or `0x8001`
(`TPM_ST_NO_SESSIONS`), then size, then command code.

| Function | Address | TPM command | Code | maxRsp | Notes |
|---|---|---|---|---|---|
| `NpctVendorCmd9E` | `0x5bd4` | `NV_ReadPublic` | `0x169` | `0x9E` | reads a two-field blob |
| `NpctVendorCmd93_137_HmacAuth` | `0x630c` | `NV_Write` | `0x137` | `0x93` | HMAC over 6 buffers + caller data |
| `NpctGetRandomBytes` | `0x66fc` | `GetRandom` | `0x17B` | `0x4C` | reads `param_1` random bytes |
| `NpctVendorCmd50` | `0x67c4` | `StartAuthSession` | `0x176` | `0x50` | handle `0x04000007`; creates session |
| `NpctVendorCmd93_16C` | `0x6980` | `PolicyCommandCode` | `0x16C` | `0x93` | two u32 params |
| `NpctVendorCmd0A` | `0x6a44` | `FlushContext` | `0x165` | `0x0A` | flush/close handle |
| `NpctVendorCmd4C` | `0x6aec` | `PolicyGetDigest` | `0x189` | `0x4C` | reads a length-prefixed blob |
| `NpctVendorCmd93_SetPolicyHandle` | `0x6bdc` | `HierarchyChangeAuth` | `0x129` | `0x93` | handle `0x4000000C` |
| `NpctVendorCmd93_12E` | `0x6d34` | `SetPrimaryPolicy` | `0x12E` | `0x93` | handles `0x4000000C`, `0x40000009` |
| `NpctVendorCmd93_SetAuthBlob` | `0x6e94` | `HierarchyChangeAuth` | `0x129` | `0x93` | handles `0x4000000C`, `0x40000009`; auth blob |
| `NpctVendorCmd40B` | `0x7020` | `GetCapability` (+`0x17A`) | `0x17A` | `0x40B` | returns a 128-byte blob |
| `NpctVendorCmdE5_HmacAuth` | `0x716c` | `PolicySecret` | `0x151` | `0xE5` | HMAC with nonce + `NovemberRain` |
| `NpctVendorCmd93_HmacAuth` | `0x756c` | `PolicyNV` | `0x149` | `0x93` | HMAC with `NovemberRain` |

`HierarchyChangeAuth` appears twice with different payloads: `0x6bdc` sets a
policy handle, `0x6e94` sets an auth blob. Both target platform handle
`0x4000000C`. This is the pair `Tpm20ResetEmptyPlatformAuth` drives. Other
families (`0x100` magic probes, `0x200` legacy owner check, `0x1E` deferred PP)
are separate compatibility checks, not the FMP auth path.

**Implication for the auth problem:** all of these are *standard* TPM commands on
`/dev/tpmrm0`, so in principle they can be issued from Linux. But the PLATFORM
auth is still not recoverable: `HierarchyChangeAuth` *writes* the auth and no TPM
command reads a hierarchy authValue back. The `0x93`/`0xE5` values wedging the
TPM earlier were sizing-sensitive payloads, not an undocumented command family;
the state-changing commands themselves (`SetPrimaryPolicy`, `PolicySecret`,
`HierarchyChangeAuth`, `FieldUpgradeStart`) remain off-limits without explicit
authorization.

#### Exact policy/HMAC derivation (definitive offline closure)

`HmacSha256TwoPart(key, n, ptr[], len[], out)` at `0x5a6c` is textbook
HMAC-SHA256 (ipad `0x36` at `0xa030`, opad `0x5c` at `0xa040`): key copied into a
64-byte block, `SHA256((key^ipad) || data)`, then
`SHA256((key^opad) || inner)`. The data is `n` buffers addressed by `ptr[]`
with parallel `len[]`.

`Tpm2PolicySecret_HmacAuth` (`0x716c`, TPM `PolicySecret`=`0x151`) computes:

```
nonce        = 16 B read from TpmFwUpdRollNonce UEFI variable
digestNonce  = SHA256(nonce)                       # 0x6d3, 32 B
cpHash       = SHA256(8 buffers: cmdCode 0x151, NV public area from
               NV_ReadPublic, policy session handle, digestNonce,
               random blob, …)                     # 0x5c8, 32 B
authKey      = SHA256(UTF-16LE("NovemberRain\0"))  # 0x506, 32 B
             = 4a2a5d8442d17e746f46ed1d990ee2213250e04005bbded804565ecfdab0afdf
hmac         = HMAC-SHA256(authKey,
                 cpHash || TPM_GetRandom(32) || StartAuthSession blob || 0x00)
```

**Correction to the earlier "policy digest becomes the PLATFORM auth" claim.**
Re-reading both `HierarchyChangeAuth` wrappers settles what is actually written:

* `Tpm2HierarchyChangeAuth_SetAuthBlob` (`0x6e94`, `0x129`) sends `newAuth` =
  the caller's `param_1` bytes at `0x16d`; with `(0, NULL, …)` it writes an
  **empty** authValue. This is the first thing `Tpm20ResetEmptyPlatformAuth`
  tries. It succeeds only if the current PLATFORM auth is already empty.
* `Tpm2HierarchyChangeAuth_PolicyHandle` (`0x6bdc`, `0x129`) sends
  `local_17d = 0` — i.e. `newAuth` size **zero** — using the *policy session*
  handle as the authorization. It also writes an **empty** authValue; the
  policy session is only the *authorization* for the reset.

So the driver never installs the policy digest as the PLATFORM authValue. The
full `Tpm20ResetEmptyPlatformAuth` (`0x2d18`) flow is:

1. Try `HierarchyChangeAuth(empty, password session)` → done if auth was empty.
2. On failure, read a cached 32-byte policy digest from an AMI proprietary
   variable store (`ReadUefiVariableByGuid` `0x80e4`: protocol `0314dde5-…`,
   record `ac61fe57-65dd-5240-b539-c7b42a868668`); compare its header `0x129`.
3. Build the policy via `GetRtTpmFwUpdPolicyHndl(0x129, …)`, optionally checking
   the recomputed `PolicyGetDigest` against the cached value.
4. Call `HierarchyChangeAuth_PolicyHandle(policySession)` — reset PLATFORM auth
   to **empty**, authorized by the policy. FUM setup then works with an empty
   password.

`ProvisionTpmFwUpdRollNonce` (`0x35fc`) is the writer of that cached digest
(protocol call at `0x138` with the same `0314dde5-…` GUID, data from
`PolicyGetDigest`) and of the `TpmFwUpdRollNonce` UEFI variable. Both the cached
digest and the nonce are runtime/provisioning state; the digest lives in AMI
NVRAM under `ac61fe57-…`, **not** in the 156 exported efivars (re-checked
2026-11-20: no `ac61fe57`, `0314dde5`, `106a48f7`, `582d29ed` or `677ac786`).

**Net effect is unchanged:** the PLATFORM auth is non-empty on this machine
because the update path never ran; the driver would clear it to empty using a
policy session. No TPM command reads a hierarchy authValue back, and the cached
digest is not exposed to Linux. Every offline route remains closed. The policy
route was tested live on 2026-11-23 and is also closed (see below).

**Correction + definitive live result (2026-11-23).** Re-reading TPM 2.0 Part 1
§19.7 / Part 3 `PolicySecret`: `policyDigest ≔ H(policyDigest ||
TPM_CC_PolicySecret || Name(authHandle) || policyRef)`. The `nonceTPM`, `cpHashA`,
expiration and HMAC authorization are *not* part of the digest — the absent UEFI
nonce affects only the authorization HMAC (`§9.14`), not `policyDigest`. This
means the cached digest is in principle reproducible offline, and policy
sessions were worth one live attempt. The user explicitly authorized the full
policy flow (`PolicySecret` → `PolicyCommandCode(0x129)` →
`HierarchyChangeAuth(PLATFORM, empty)` → FUM setup), no erase/write/commit.

What was actually observed, with every transient session flushed and **no
persistent state change** (health before/after identical
`ffffa700fbff7ffffbfffffffbf0ffffaaaa`):

| Probe | Result |
|---|---|
| `NV_ReadPublic(0x01802006)` | `nvPublic=01802006000b6205000500000010`, `Name=000b37fc61…2cc8e2f71`, `authPolicySize=0` |
| Start policy session + `PolicySecret(NV)` with known NV auth | `SUCCESS`; `PolicyGetDigest = a97509ad745372145620b2d4fe0bad0510db4e375e5c68d7490a30f4af84679b` after adding `PolicyCommandCode(0x129)` |
| `HierarchyChangeAuth(PLATFORM, empty)` via that policy session | **`0x12F AUTH_UNAVAILABLE`** |
| Same, with a deliberately wrong **password** session | `0x9A2 BAD_AUTH (session 1)` |
| FUM setup `0x20000200` via policy session (`PolicyCommandCode(0x20000200)`) | **`0x12F AUTH_UNAVAILABLE`** |

Interpretation: `AUTH_UNAVAILABLE` ("authValue or authPolicy is not available
for selected entity") plus `BAD_AUTH` on the password path means PLATFORM has a
**non-empty authValue but an empty authPolicy**. No policy session — regardless
of chain, digest, or `PolicyCommandCode` — can ever authorize PLATFORM or the
vendor setup command; the only path is the unknown authValue itself. The driver's
policy fallback would only work on a machine where provisioning had installed a
non-empty platform policy, which this machine never did.

The reference implementation makes this unambiguous: `CheckPolicyAuthSession()`
returns `TPM_RC_POLICY_FAIL` (not `AUTH_UNAVAILABLE`) when a policy session's
`policyDigest` differs from the entity's `authPolicy`. Our `AUTH_UNAVAILABLE`
therefore arises *before* any digest comparison — the entity has no `authPolicy`
to compare against. That is independent confirmation that PLATFORM's
`authPolicy` is empty, not merely that we guessed the wrong digest.

A follow-up `strace` pass on `tpm2-tools` (2026-11-23) confirmed the raw wire
work and refined two details:

* `tpm2_policysecret` and `tpm2_policycommandcode` produce exactly the same
  digests as the raw commands (`8ba293e2…`, then `a97509ad…`). The
  `PolicyCommandCode` extension is reproducible offline:
  `H(prevDigest || 0000016c || commandCode)` — from a fresh session this gives
  `be698d8b…`, and extending `8ba293e2…` with `0x129` gives `a97509ad…`.
* **`PolicySecret` digest layout solved (2026-11-23).** The TCG reference
  implementation's `PolicyContextUpdate()` (`Policy_spt.c`) splits the spec's
  single `H(policyDigest || CC || Name || policyRef)` into a **two-stage hash
  with no TPM2B length prefixes**:
  `first = H(policyDigest || 00000151 || Name(authHandle))`,
  `digest = H(first || policyRef)`. Verified with `tpm2_policysecret -q`: with
  an empty `policyRef` this gives `8ba293e2…` and with `-q aabbccdd` it gives
  `bed3db11…`, both matching live `tpm2_getpolicydigest` exactly. The full
  driver chain is now reproducible offline in `tpm_re/policy.py` (5 tests).
  This confirms the earlier `Name`/`policyRef` encoding attempts failed only
  because they used a single-stage hash and/or TPM2B length prefixes.
* `tpm2_changeauth -S` is documented as an *auxiliary* session for
  encryption/auditing, **not** the authorizing session. Running the full policy
  chain through the tools still returned `0x9A2 BAD_AUTH` from `changeauth`,
  confirming the tools cannot exercise the policy fallback; the raw session was
  the correct approach.
* A third raw test with a deliberately different policy digest
  (`be698d8b…`, from `PolicyCommandCode` alone) also returned
  `0x12F AUTH_UNAVAILABLE`, proving the error is independent of the digest
  value — it is the empty platform authPolicy that blocks every policy session.

`PolicyNV` (the third link in the driver chain) could not be constructed — the
NV index has `AUTHREAD` but no `POLICYREAD`, and raw attempts returned
`SIZE`/`HANDLE` errors. This is moot given the empty platform authPolicy.

**Bottom line: the policy route is closed on this hardware.** Recovering the
PLATFORM authValue would require physical/firmware access (SPI flash dump,
debug probe, or the AMI SMM variable store) that is not available here. No
further live TPM probing is warranted without a genuinely new artifact.

### 9.15 FV2_main.bin decompilation (2026-11-20)

Loaded the 16 MiB M47KT41A BIOS's `FV2_main` segment (`0x6f3000`,
`0x6fe000` B, SHA-256 `482e5dcbc595fee524c87cd4f5088ea0fc65d5b21dc890244706d802982afc80`)
into Ghidra and decompiled all 158 auto-detected functions. It is **not** the
TPM FMP driver and contains no TP-related material:

* Two embedded Windows kernel USB-filter drivers (`x86`/`x64` `usbf.sys`,
  PDB `D:\bussnessSoft\SmartUsb\SourceCode\usbfilter\product\{x86,x64}\usbf.pdb`),
  which expose an SMM-communication interface:
  `BtdGetACPISmmCommTbl` (`0xd6ac`, RSDP → RSDT → "UEFI" table walk),
  `BtdSmmCommBufferAccessRev2` (`0xdb18`),
  `CompareSmmCommTableGuid` (`0xdc94`), and
  `TriggerSmiViaIoPort` (`0x930c`, raw `out` to the SMI port).
* A large EDK2/Phoenix `securewipe2.144` UEFI application with OPAL/ATA/NVMe
  erase, password prompts, PNG/GIF/JPEG decoders and GUI code (build paths
  `d:\sct\securewipe2.144\...`).
* Keyword scans for `tpm`, `Nuvoton`, `NovemberRain`, `TpmFmp`, `TCG` (only
  `TCG OPAL`, a storage standard), `PCR`, `Seal`, `NV index`, `GetRandom`,
  `PlatformAuth` returned nothing relevant.

No TPM, Nuvoton, policy-auth, or key material. The `section1.pe`
`TpmFmpUefiDrv` remains the correct Ghidra program for the auth work; the
`FV2_main.bin` renames above are local Ghidra-database changes only.

### 9.16 binwalk LZMA extraction of the BIOS segments (2026-11-20)

**Correction to earlier scope:** the M47KT41A ROM contains the TPM driver, but
only inside **LZMA-compressed** nested firmware volumes. The earlier string
sweeps that found no `Nuvoton`/`NovemberRain`/`PlatformAuth` used raw bytes and
zlib only; they did not decompress LZMA. `binwalk -e` on the carved segments in
`/tmp/opencode/bios/segments/` extracts the compressed members into
`/tmp/opencode/bios/seg_extract/<segment>/<segment>.extracted/`.

The relevant extracted members:

| member | size | content |
|---|---|---|
| `FV2_main/…/111028` | 13,963,280 B | decompressed UEFI FV (`8C8CE578-…`) containing the AMI TPM FMP driver plus a Lenovo `LDEVFWUPD` driver |
| `FV2_main/…/3E770` | 2,531,344 B | AMD fTPM material (`0314dde5` protocol GUID, no NovemberRain/TpmFmp) |
| `FV2_main/…/F2648` | 278,544 B | TPM **vendor-ID string table** only (`AMD … NUVOTON … WINBOND`, `TPM 1.2`/`TPM 2.0`) |
| `FV6_2mb/…/2100` | 4,194,336 B | AMD PSP/fTPM PEI strings; not Nuvoton |

Two PE images inside `111028` reference `NovemberRain`/`TpmFwUpdRollNonce`:

* `PE_3217d4` — SHA-256 `9ce07f4188c125105b7ec6ec167ed98129c1a49edc3fd399920232624d8232b5`,
  44,480 B. `.text` is **byte-identical** to `~/section1.pe`
  (SHA-256 `8940d5aea6834217c478f16be10604946120796323f1fc8bfe16f11039aeca6a`);
  only 5 bytes differ, at `0x8c90–0x8c96` in `.data` (build metadata). This is
  the same `TpmFmpUefiDrv` already decompiled in Ghidra — no new logic.
* `PE_712c64` — SHA-256 `ec3406baa6097562ac17650a7c61a57e6f211be1ec5ef070b396b9ee1982b8f3`,
  53,280 B. A different, larger Lenovo `LDEVFWUPD` (device firmware-update)
  driver. Disassembly (capstone) of its `.text` shows a **second, independent
  implementation of the same platform-auth flow**:
  * `0x6158` reads the 16-byte `TpmFwUpdRollNonce` variable (GUID built on stack
    at `0x6182–0x619d` as `106a48f7-d30d-2749-a37c-d892b3a69ee1`), opens a
    **policy** session (`cl=1` at `0x8565`), HMACs the nonce with UTF-16
    `NovemberRain` (calls `0x8540` → `0x8588` → `0x8988`), then submits
    `HierarchyChangeAuth` (`edx=0x129` at `0x6274`) via the generic TIS submit
    primitive `0x5c28` (also used for `0x149`/`0x4c` commands).
  * `0x6618` is a nonce-provisioning / digest-cache routine: `GetRandom`
    (`0x9310` path), writes `TpmFwUpdRollNonce`, builds both protocol GUIDs
    `0314dde5-…` (hash interface) and `ac61fe57-…` (cached-policy record),
    then `LocateProtocol` (`[gBS+0x138]`) and reads the 32-byte cached digest
    via `[iface+8]`/`[iface+0x98]`. This confirms the cached policy digest is
    obtained through the AMI `0314dde5` protocol, which is why it was absent
    from the 156 exported efivars.
  * No nonce value, no authValue, and no manufacturing key are stored in the
    driver; everything is regenerated at runtime from live TPM randomness.

Also decoded from `111028`: a BIOS setup prompt at `0x228f84`
("Enables or Disables **Platform Hierarchy randomization** … OVERRIDE
ChangePlatformAuth ELINK for production platforms supporting TXT"). This is a
development-only AMI setup option; it is consistent with the BIOS randomizing
PLATFORM auth at boot, i.e. it explains *why* PLATFORM auth is non-empty, but
it exposes no recoverable value.

**Net effect:** the binwalk extraction changes the evidence base (the driver is
present, compressed) but not the conclusion. No stored nonce, cached digest, or
key material exists in any BIOS segment; the second driver re-derives the same
runtime policy. Offline auth recovery remains closed; no live action is
authorized.

### 9.17 Full extraction of `_FV2_main.bin.extracted/` (2026-11-20)

Continued recursive extraction of all 30 files in
`/tmp/opencode/bios/seg_extract/FV2_main/_FV2_main.bin.extracted/`. Result:
**no new key-bearing artifact**; every remaining file is accounted for.

* The `*.7z` siblings are raw LZMA-alone streams (binwalk output). `7z x -so`
  confirms each decompresses byte-for-byte to its plain-named partner (e.g.
  `1095F8.7z` → `1095F8`, 47,810 B), so those plain files are already the
  decoded output — not a further compression layer.
* `1095F8`, `10A2D8`, `108C38`, `106780`, `13360`, `10AC68`, `10BF60`,
  `10DD30`, `10F0E8`, `1094E0` are **AMI-wrapped BMP bitmaps** (BIOS splash /
  logo images), not compressed firmware modules. Each has a 4-byte AMI
  wrapper (`u24 size` + `0x19`) followed by the `42 4d` = `BM` BMP signature
  at offset 4; binwalk identifies e.g. `1095F8` as a 125×127×24 PC bitmap and
  `106780` as a 768×432×32 bitmap. Their low-entropy repeated-byte patterns
  are bitmap pixel data. `1094E0` additionally carries an `IMA` palette
  chunk. No TPM/crypto content.
* `34330` is a small UEFI FV with five PE images (AmdS3Lib / S3 table code),
  e.g. "AmdS3Lib table Signature check fail". No TPM content.
* `13360` holds two nested LZMA streams at `0x43B09` (4,864 B) and `0x4EB70`
  (3,328 B), recovered with `binwalk -e`. Both expand to opaque binary with no
  strings, PE/FV headers, or signatures — not key material.
* **`3E770` AES S-boxes are TLS, not TPM.** The reported tables
  `0x1EBE6C` (inverse S-box, starts `52 09 6a d5 …`) and `0x1EC08C`
  (S-box, starts `63 7c 77 7b …`) are standard AES tables. They live in the
  PE at file offset `0x8A11C` whose FFS GUID immediately before `MZ` is
  `3aceb0c0-3c72-11e4-9a56-74d435052646` — the EDK2 `NetworkPkg/TlsDxe`
  driver (confirmed against upstream `.inf`). RIP-relative xrefs from `.text`
  at `0x1287C1…0x128ACB` (AES decrypt) and `0x13155C…0x131756` (key
  expansion / encrypt), plus the GHASH reduction constant
  `0xE100000000000000` at `0x128C1B`, confirm OpenSSL AES-GCM used for TLS
  records. No TPM / Nuvoton / NovemberRain strings occur anywhere in `3E770`;
  all `policy` strings are X.509 certificate-policy names. This is generic
  UEFI network-stack crypto and is unrelated to NPCT75x firmware decryption.
* `111028` contains seven AES S-box instances; they map to BIOS setup/HII
  code, an OpenSSL `CryptoPkg` library, and AMI `RegisterPasswordUpdateProtocolNotify`
  DXE/SMM modules — none TPM firmware-update related.
* A byte-level scan of every extracted file for `NovemberRain`, `Nuvoton`,
  `NPCT75`, `TpmFwUpd`, `RollNonce`, `HierarchyChangeAuth` and all five known
  GUIDs (ASCII and UTF-16LE) matched **only** `PE_3217d4`, `PE_712c64`, and
  their parent `111028` — the two drivers already fully analysed in §9.16.

**Net effect:** offline key/auth recovery remains closed. No live action is
authorized.

### 9.18 Read-only hardware re-probe after S3 recovery (2026-11-20)

With the TPM recovered and no new live authorization, a strictly read-only
dossier was collected from `/dev/tpmrm0`. Key results:

* **NV space** is exactly three indices: `0x01802006` (16 bytes, **all zero**
  when read with the derived `NovemberRain` digest) and the RSA/ECC EK
  certificates at `0x01C00002` (861 B) / `0x01C0000A` (659 B). No persistent
  or transient object handles exist; `GetCapability(CAP_HANDLES)` returns
  empty for both ranges, so there is no hidden key object to load.
* **Property scan**: every property `0x000..0x500` was queried individually;
  67 returned data, all inside the documented fixed (`0x1xx`) and variable
  (`0x2xx`) ranges. No vendor-specific TPM properties exist outside
  `CAP_VENDOR_PROPERTY = 0x100`.
* **`ReadClock`**: `time = 86,747,795 ms`, `clock = 86,005,306 ms`,
  `resetCount = 2`, `restartCount = 0`, `safe = 1`. The S3 recovery therefore
  left the chip with two lifetime resets.
* **New correlation — vendor property 1 is the `GetTestResult` diagnostic
  counter.** The u16 big-endian field at offset 13 of the 225-byte Nuvoton
  diagnostic blob (§10.7) and `VENDOR_PROP_0x00000001` were sampled together
  five times and matched **exactly** on every sample:
  `0x12F0 → 0x12F0 → 0x12F2 → 0x12F2 → 0x12F2`. They increment in lockstep
  in short bursts, then hold. This resolves the "what drives property 1"
  question: it is a firmware-internal diagnostic counter exposed through two
  read-only interfaces, not a command counter, wall clock, or nonce.
* **Both interfaces changed across the reset boundary.** The earlier
  baseline recorded `PROP1 = 0x001AD0A0` and `PROP2 = 0x00004BF0`; current
  readings are `PROP1 ≈ 0x12F2` and `PROP2 = 0x6060`. The diagnostic blob's
  offset-13 field likewise moved from `0x10BC` to `0x12F0` while the rest of
  its structure was preserved. `PROP2` remains static within a session; its
  meaning is still unknown, but it is not a constant burn-in value.
* **Baseline vendor reads unchanged**: `0x20000204 → 0200001a`,
  `0x20000213 → ffffa700fbff7ffffbfffffffbf0ffffaaaa`,
  `0x20000216 → (empty)`, all `rc=000`.

No auth-bearing material was found. The correlation narrows the vendor
property semantics but does not move the PLATFORM authValue problem.

### 9.19 Targeted FUM auth probe — wire-format bug found (2026-11-20)

With a narrow authorization for setup-only probing (CC `0x20000200`, handle
`0x4000000C`, no erase/write/commit/`0x2000012f`/`0x20000211`), a new batch of
PLATFORM auth candidates was tried. The decisive finding is a **tooling bug in
all prior FUM auth scripts**, not a new secret:

* `fum_auth.py`, `fum_hmac.py`, `fum_rawpw.py` and `fum_nonce_derived.py` each
  define a local `tpm2b(b) = u32(len(b)) + b`. TPM2B uses a **u16** length
  prefix (see `tpm_re.wire.tpm2b`). The extra two bytes per TPM2B (nonce,
  hmac) made the TPM misparse the auth area and return the misleading
  `0xA84 VALUE (session 2)` — it was **not** evidence of "HMAC rejected" as
  §10.15/§10.16 claimed. Only the *empty-password* result (`0x9A2 BAD_AUTH
  (session 1)`) happened to survive, because `u32(0)` vs `u16(0)` does not
  shift following fields in a way that changes that verdict.
* Rebuilt with `tpm_re.wire.build` / `tpm2b` (correct u16 lengths), **every**
  candidate — 12 nonce/default derivations plus re-tests of the NV digest,
  ASCII `NovemberRain` and 32 zero bytes — returns the clean `0x9A2 BAD_AUTH
  (session 1)`. Wrong PLATFORM auth behaves exactly like any other wrong auth;
  there is no special `VALUE` signal to exploit.
* Error semantics were calibrated with a read-only `NV_Read(0x01802006,
  authHandle=PLATFORM)`: empty, zeros, random and the NV digest **all** return
  `0x9A2 BAD_AUTH (session 1)`. So the FUM setup auth check is conventional.
* Structural variants tested (all setup-only, TPM stayed healthy): no session
  → `0x125 AUTH_MISSING`; one empty → `0x9A2`; two empty → `0x9A2`; candidate
  + empty → `0x9A2`; attrs=3 → `0x982 ATTRIBUTES`; attrs=0 → `0x9A2`. Modified
  setup params (new version `7.2.3.0`, truncated to 16/100 B) did not change
  the error — the gate is the authValue, not the parameters.
* New zero-nonce derivations (the driver's `TpmFwUpdRollNonce` is absent from
  NVRAM, so a default/zero nonce was plausible) were all rejected: the
  all-zero 16-byte NV data value, `HMAC-SHA256` of the NV digest / UTF-16 /
  ASCII `NovemberRain` over 16 zero bytes, `SHA256` concatenations with zero
  nonce, and both 16-byte halves of the NV digest.

**Net effect:** the targeted auth attempt confirms PLATFORM auth remains an
unknown runtime value; the earlier `0xA84` evidence was a wire-format artifact.
No vendor/firmware state was touched and the `0x20000213` baseline was
unchanged before and after every batch.

### 9.20 Live SPI-flash NVRAM dump — roll nonce recovered (2026-11-23)

A read-only 16 MiB dump of `/dev/mem` at `0xFF000000` (root, no reboot, no
TPM/vendor command) exposed the **live SPI flash**, including the AMI Aptio
variable store that Linux `efivars` deliberately hides. Dump SHA-256
`ca8f5baf7a716aa17ce486707d2a08c17c06efee02b8579d35bcbc987662c65e`
(scratch `/tmp/opencode/spi_dump.bin`). It differs from the downloaded
`IMAGEM47.ROM` (`115e6bf6…`) because it contains live NVRAM state.

The store uses `NVAR` records: `NVAR` signature, u16 record size, 3 flag
bytes, u16 AMI-private GUID index, NUL-terminated name, then data. 186
distinct variable names were recovered (parser: `tpm_re/nvram.py`, 4 tests).

**`TpmFwUpdRollNonce` is present twice** in the AMI NVAR store: the active
copy at `0x2ce80` (606 records, FV `_FVH @0x21028`) holds

```
84 08 48 23 e0 e1 06 99 91 74 01 4e 27 58 d7 3a
```

and the older backup FV (`_FVH @0x41028`, 361 records) at `0x4cede` holds a
different value, `bb178a6a7cad182081d005d6b7ec72b9`. The active FV is the
one with the fuller record set; the backup is stale. Both FVs share identical
headers and GUID tables, so the duplicate is a generation difference, not two
distinct variables.

This overturns the §9.19 assumption that the nonce was absent from NVRAM and
that a zero nonce was plausible. It is a genuinely new key-bearing artifact:
the driver's `GetRtTpmFwUpdPolicyHndl` passes this exact value as the
`policyRef` to `PolicySecret` (verified by Ghidra decompilation at `0x3134`:
`Tpm2PolicySecret_HmacAuth(session, NovemberRain, 0x1a, rollNonce, 0x10, …)`).

Offline derivation with the recovered nonce (using the solved §9.15 digest
layout, NV Name `000b37fc…`):

```
PolicySecret(NV, ref=rollNonce)  = d8c731ff69ef12e67ef05d5dc7164d548c427483b7a9b873576c03f968a7e3ce
  + PolicyCommandCode(0x129)    = 0e078314711bd48ebea72780c69be77a7acdd99b321c004c4c3a1545902ce684
```

None of these appear anywhere in the flash dump, so the cached policy record
is not stored in this NVRAM image. However, the nonce changes the policy
inputs and therefore **reopens the offline firmware-key derivations** that
previously assumed a zero/absent nonce. No live TPM command has been sent as
part of this finding.

Other notable NVRAM values recovered (all read-only, untested against the
TPM): `UnlockID`/`UnlockIDCopy` 32-byte blob
`f407182a5ea9c7241cd417a60d932279d4ddc976e3db58b7f851aa352d12220c`,
`LmRandomNumber` 32 bytes, `CurrentPolicy` 32-byte blob
`2257af2bf23b0d30517ffcc00447860c85ea29bb5a948645efc4bc97157d344f2b`.
The GUIDs referenced by the driver (`0314dde5`, `f5b640aa`, `ac61fe57`)
are stored as indices in an AMI-private table, not as inline GUID bytes.

No FUM/policy state was touched: the `0x20000213` health baseline remains
`ffffa700fbff7ffffbfffffffbf0ffffaaaa`.

### 9.21 Third authorization path — plaintext authValue from an AMI record (2026-11-23)

Ghidra decompilation of `Tpm20ResetEmptyPlatformAuth @0x2d18` reveals a path
we had not previously recognised, which explains where the unknown non-empty
PLATFORM authValue comes from and how the driver can clear it **without** a
policy session:

1. `Tpm2HierarchyChangeAuth_SetAuthBlob(0, NULL, …)` — try empty auth. On
   this TPM it fails (`BAD_AUTH`), proving authValue is non-empty.
2. `ReadUefiVariableByGuid @0x80e4` searches variables under GUIDs
   `0314dde5…` / `ac61fe57…`; each record has `u32 commandCode @0x10`,
   `u16 digestLen @0x14`, digest @0x16. If `commandCode == 0x129` and the
   cached digest matches a freshly built policy digest, a policy session is
   used for `HierarchyChangeAuth`. On this machine the cached record is
   absent, so this path is skipped.
3. **Fallback:** the driver locates records under GUIDs `0314dde5…` /
   `f5b640aa-8701-364e-be59-0504efebc417`, reads a buffer whose layout is
   `u16 length @0x10`, `length` bytes of *raw authValue string @0x12*
   (max 0x40), and calls
   `Tpm2HierarchyChangeAuth_SetAuthBlob(length, string, length)`. That helper
   submits vendor command `0x93`, whose parameter block embeds TPM command
   code `0x129` and the raw string bytes as a TPM2B — no hashing, no policy
   session. On success it writes back a 0x54-byte "cleared" record
   (`f5b640aa` GUID + zero length) so the secret is consumed.

So the PLATFORM authValue is a **plaintext string held in an AMI-private
record under GUID `f5b640aa…`**, not a derived digest. This is a genuinely
new lead: the string is the actual password. Searching the live SPI dump for
that record has not yet found it — the driver's GUIDs are stored as indices
in an AMI-private table, and no `f5b640aa` bytes, no u16-length/ASCII-string
record at the expected offsets, and no `NovemberRain` string occur anywhere
in the flash image. It may live in the runtime-only AMI variable protocol
rather than the NVAR store, or be generated during BIOS POST.

This does **not** change the conclusion that a policy session cannot
authorize PLATFORM: `authPolicy` is empty (§9.11). It does mean that the
`0x9A2 BAD_AUTH` from FUM setup is a plain password check against this
stored string. No live command was sent to test it.

### 9.22 Ghidra re-pass with `section1.pe` — protocol chain resolved (offline)

A fresh decompilation pass with `section1.pe` loaded in Ghidra settled several
previously inferred details. All of this is static analysis; **no live TPM,
FUM, policy or vendor command was sent**.

* `TpmFmpUefiDrv_init` assigns `DAT_0000a138 = *(SystemTable + 0x58)` and
  `DAT_0000a128 = *(SystemTable + 0x60)`, confirming the earlier inference
  that these are `gRT` and `gBS` respectively. The offsets used throughout
  the driver are now unambiguous: `gBS+0x138` `LocateHandleBuffer`,
  `gBS+0x140` `LocateProtocol`, `gBS+0x98` `HandleProtocol`, `gBS+0x48`
  `FreePool`, `gBS+0x160/0x168` `CopyMem`/`SetMem`, `gRT+0x48`
  `GetVariable`, `gRT+0x58` `SetVariable`.
* The `f5b640aa…` plaintext is **not** a UEFI variable. Both
  `ReadUefiVariableByGuid` and the fallback branch of
  `Tpm20ResetEmptyPlatformAuth` do
  `gBS->LocateHandleBuffer(ByProtocol, 0314dde5-22d6-4ec2-8488-c71b17f5e802, …)`
  → `gBS->HandleProtocol` → `iface->fn0(iface, targetGuid, &rec, &size)`.
  Records returned by `fn0` carry a `u16` length at `+0x10` and raw bytes at
  `+0x12`, capped at `0x40`; the auth string is copied verbatim into the
  TPM2B passed to `Tpm2HierarchyChangeAuth_SetAuthBlob`. `fn8` of the same
  interface is used by `ProvisionTpmFwUpdRollNonce` to **write** the
  `ac61fe57-65dd-5240-b539-c7b42a868668` cached-policy record (0x58 bytes).
* `Tpm2HierarchyChangeAuth_SetAuthBlob` wraps vendor command `0x93` with the
  embedded TPM command `0x129` and sends the auth bytes directly as a TPM2B
  — no hashing, no KDF, no policy digest. This is consistent with the
  `BAD_AUTH` observations.
* None of the GUIDs `f5b640aa…`, `0314dde5…` or `ac61fe57…` occur in the
  live SPI dump in native, mixed-endian, or PE-dword byte order; the driver
  constructs them from immediate dwords. Together with the fact that the
  backing service is a **Boot Services** protocol, this explains why neither
  the auth record nor the cached policy record is visible in the NVAR store
  or in Linux `efivars`. A runtime dump of this protocol would require a UEFI
  shell agent during POST; that route is **not authorized**.
* Offline retry with the newly recovered roll nonce (active
  `84084823…` and stale `bb178a6a…`): 122 nonce-derived keys × 513 DevCap
  write chunks × AES-ECB/CTR/CBC/CFB/OFB plus HMAC/SHA tag checks produced
  **no** structured plaintext or matching tag. Firmware-key assumption is
  unchanged (key is TPM-internal).
* Re-dumping the SPI flash after this session gave SHA-256
  `a3bec04c7939de774851cfaca4e9361017e0fe7371a7ee02b10a1acae8bda8fc`
  (607 NVAR records rather than 606). Both roll-nonce records are unchanged
  at offsets `0x2ce80` and `0x4cede`, so ordinary NVRAM churn — not a change
  to the recovered material — accounts for the hash drift.

## 10. Open questions

0. ~~What is the auth value for NV `0x01802006`?~~ Answered in §6 and
   confirmed live: `SHA256(UTF-16LE("NovemberRain\0"))` =
   `4a2a5d8442d17e746f46ed1d990ee2213250e04005bbded804565ecfdab0afdf`.
   `NV_Read` with this auth returns 16 bytes; empty password returns BAD_AUTH.
1. ~~What drives vendor property 1?~~ §9.18 shows it is the same diagnostic
   counter exposed at offset 13 of the `GetTestResult` blob; both increment
   in lockstep. Properties 0 (always `0`) and 2 (session-static, currently
   `0x6060`) remain unexplained.
2. What do vendor commands `0x20000200..0x20000216` do? Which are read-only?
   §8.1 adds `0x2000012f`, statically identified as a vendor
   `FieldUpgradeStart`; it is state-changing and unprobed.
3. Where does the TPM get its firmware? The working assumption is on-die
   flash in the NPCT75x package with no public read-back command. §7 shows the
   BIOS FMP driver has a real capsule-dispatch/`SetImage` path but ships no
   firmware image, so it is not the source. The practical source is a
   Nuvoton/Lenovo TPM firmware updater package.
4. Which Lenovo/Nuvoton package contains the TPM payload? A BIOS update will
   not (§7). Candidate: a dedicated Nuvoton NPCT75x firmware/updater release
   or the Lenovo TPM firmware update for this platform. The Lenovo support
   page blocks plain fetches; a direct `download.lenovo.com` URL still needs
   verification.
5. Why is the BIOS measurement log empty? (Could be a firmware/OS policy,
   not necessarily a TPM property.)
6. Does `FIRMWARE_VERSION_2` combine with version 1 into a four-part
   version? Nuvoton's own updater naming would settle it.

## 10.42 New read-only avenues explored (2026-11-25)

Four additional host-side read-only avenues were tested during this session, all non-destructive and without TPM commands:

### DevCap TLV entry analysis
`opencode/fwpkg/extracted/nuvoton/NuvotonTpmDevCap.BIN` parsed successfully by `tpm_re.firmware.scan_devcap_script` - 257 commands confirmed. The setup command `0x20000200` carries 302 bytes of parameters. Assembly at `devcap_driver.asm:1481` confirms `cmp edx,0x20000200` branches into TLV-entry iteration at param offset `+0x1a`, each entry 6 bytes (2-byte tag + 4-byte value). However, the putative TLV count at offset `+0x16` reads `0x02070002` (34013186), which is implausible, indicating the count field is at a different offset or uses non-trivial encoding. Full TLV decode requires deeper disassembly of the `0xefc`/`0x1184` function prologue; no auth material was visible in the parameter hex dump. Related: `opencode/lvfs/N4OCZNTC7251.devcap.bin` does NOT match the `DEVCAP_CONTAINER_GUID`/`DEVCAP_MAGIC` format expected by `scan_devcap_script` (different container format).

### HP TPMConfig OS-side utility
`strings -a` and `strings -el` on `opencode/hp/TPMConfig64.exe` / `TPMConfig.exe` reveal EFI flash error strings (`EFI flash failed: 0x%X`, `No TPM firmware bin file`, `TpmFWUpdate-UniqueMutexName-TeamB`), MFC class hierarchy, and BitLocker/HPDE/SecureDoc warning messages. No `authValue`, `hierarchy`, `VendorCode`, `NovemberRain`, `Nuvoton`, or `NPCT` strings. Confirms HP utility delegates firmware flash to EFI/BIOS; PLATFORM authValue is BIOS-side, not derivable from the OS utility.

### Lenovo Nuvoton updater binary
`strings -a` on `opencode/lvfs/n4ocz01w.exe` yields `PasswordHash`, `PasswordSalt`, `fumG`, `TPmX`, `JW/LTpm` - generic firmware updater strings. No `NovemberRain`, no `authValue`, no `Nuvoton`/`NPCT`. Confirms the updater delegates authentication to `DevCapWIN`/`DevCapWINx64` and to BIOS.

### f5b640aa GUID byte search
Searched `opencode/spi_dump.bin` (16 MiB) for `f5b640aa-8701-364e-be59-0504efebc417` in LE GUID bytes, BE GUID bytes, mixed dword-swapped, `a440b6f5` alone, and ASCII `f5b640aa`. Zero matches in every encoding. Combined with prior NVAR parsing (606 records, no f5b640aa record) and AIP dump (EFI_NOT_FOUND for all three Nuvoton info types), confirms the AMI-private `f5b640aa` plaintext authValue record is genuinely runtime-only and not persisted anywhere host-side.

All read-only host-side avenues for authValue recovery are now exhausted.

## 10.43 Live hardware re-probe (2026-12-09) — read-only

A strictly read-only live session against `/dev/tpmrm0` (tpm_tis), repeating
the §9.18 dossier plus targeted correlations. No TPM/FUM/policy/vendor
state-changing command was sent; the only vendor commands used were the
documented read-only queries `0x20000213`, `0x20000204`, `0x20000216`.

**Clock / resets.** `ReadClock`: `time` = 1,680,618,656 ms (19.45 d),
`clock` = 1,679,329,354 ms (19.44 d), `resetCount` = **51** (was 2 at
§9.18), `restartCount` = 0, `safe` = 1. Roughly 49 resets in 19 days. Both
millisecond counters are near-equal and ≈19.4 d — they evidently started
near zero at the 2026-11-19/20 wedge-recovery boundary and kept counting
across the intervening resets/restarts rather than `time` resetting to a
small value each boot. (Observation only; no spec claim is made.)

**Vendor prop1 — still the diagnostic counter, still bursty.** Value at
probe start `0x0000DFD9` (57305); the `GetTestResult` blob's u16 BE field
at offset 13 read `0xDFD9` in the same session — exact match, re-confirming
§9.18. A 60-sample 1 Hz run (63.3 s clock span) showed a single **+2 burst
at ~17 s** and a hold otherwise (57309 → 57311). Long-term: `0x12F2` (4850,
2026-11-20 post-recovery) → `0xDFDF` (57311) = +52,461 over 19.45 d
(≈1 increment / 32 s average, but delivered in rare +2 bursts, not steadily).

**Vendor prop2 — stable across resets.** `0x00006060` (24672), unchanged
since §9.18 despite ~49 resets. It changed exactly once, at the
wedge-recovery boundary (`0x4BF0` → `0x6060`), and has been static since.
New evidence (weak) that prop2 is a static/OTP-derived configuration value
rather than runtime state; meaning still unknown. Prop0 remains `0`.

**Vendor baselines unchanged.** `0x20000213` (GetConfig) =
`ffffa700fbff7ffffbfffffffbf0ffffaaaa` (Cfg_H=`0xf0`, SPDM enabled,
isValid/isLocked=`0xaa`); `0x20000204` = `0200001a`; `0x20000216` = empty.
All `rc=0x000`, byte-identical to §9.18.

**NV health.** `NV_Read(0x01802006)`: empty password → `0x9A2 BAD_AUTH`;
NovemberRain digest (`tpm_re/nvauth.py`) → SUCCESS, 16 zero bytes —
unchanged. NV inventory still exactly the three known indices; EK certs
unchanged (SHA-256s match §3).

**PCRs (this boot).** SHA-256 updateCounter = 242. PCR[0] =
`542a3ee043bfa39b…` matches the §3 baseline byte-for-byte (deterministic
CRTM/firmware chain). PCR[17..22] = `0xFF…` (debug), PCR[11..13,15,16,23]
= `0x00…`. The sysfs BIOS measurement log is still 0 bytes — open
question 5 persists.

Session dossier saved to `out/probe_20261209/tpm-dossier.{json,md}` (gitignored).

## 10.44 Vendor prop2 (0x2) characterization (2026-12-09)

Live confirmation of the §10.43 conclusions, strictly read-only:

* **prop0 = 0x00000000** (constant, static).
* **prop1** = 0x0000DFEB→0x0000DFED over those six samples — still the
  `GetTestResult` offset-13 diagnostic counter (see §9.18); prop1 remains
  bursty (+2 events) while prop0/prop2 are static.
* **prop2** = `0x00006060` (24672), held identical across six consecutive
  4 s samples (~24 s) in a single capability query batch. It is now
  confirmed static within a session (the §9.18 "static" observation is
  extended to 6+ samples with no drift).

**Still absent from the surfaces checked:** `0x6060` does not occur
anywhere in the 231-byte `GetTestResult` blob (byte scan for `60 60` and
`4BF0` found nothing) or in the known constant `0x20000204`/`0x20000213`/
`0x20000216` responses. It also did not appear in the pre-recovery
baselines (0x4BF0) in any of those surfaces.

**Value history:** `0x00004BF0` (19440) before the 2026-11-19/20 wedge
recovery → `0x00006060` (24672) since, i.e. exactly one observed change,
at the recovery boundary. Hypothesis tracking: the original hypothesis
"Vendor property 0x2 is constant at 19440 (0x4BF0)" is now
superseded by the new value.

**Meaning:** still unknown. 0x6060 = binary 0110 0000 0110 0000
(bits 5, 6, 13, 14 set). The toolkit convention (per `tpm_re/caps.py`)
is to report vendor property values raw without guessing; no further
identification route was available within read-only constraints.

## 10.45 TPM access verified/restored (2026-12-09) — read-only, no reboot needed

A dedicated access-restoration check was run after a (mistaken) suggestion
that the TPM was still wedged from the November incident. The historical
wedge (§10.15, `CHECKPOINT_SUMMARY.md`) is not the current state: **no
reboot, suspend/resume, driver reload or bus rescan was needed or performed
in this session** (one `echo 1 > /sys/bus/pci/rescan` attempt was denied by
permissions and had no effect). Access was already present and is verified
live:

* **Host/device:** booted 2026-12-04 10:13 -03 (~4d23h uptime), ACPI
  `MSFT0101:00` bound to `tpm_tis`, sysfs `tpm_version_major = 2`,
  `/dev/tpm0` (10,224) and `/dev/tpmrm0` (253,65536) present, user in
  group `tss`. `tpm2-abrmd.service` active since boot (PID 1049) and holds
  `/dev/tpm0` (fd 5) — userspace access correctly goes via `/dev/tpmrm0`,
  so the raw device being busy is expected, not a loss of access.
* **Kernel log:** no `MSFT0101`/`tpm_tis` errors in `dmesg` for this boot.
* **Full read-only dossier:** `python3 -m tpm_re probe --vendor` completed
  with exit 0 and an empty `errors` map
  (`out/restore_20261209/tpm-dossier.{json,md}`, gitignored): identity,
  algorithms, commands, PCR banks (SHA1/SHA256 0–23), NV indices
  (`0x01802006`, `0x01C00002`, `0x01C0000A`) and EK certs (SHA-256s match
  §3) all read successfully. Variable props show `LOCKOUT_COUNTER = 0`,
  `HR_LOADED = 0`, `HR_PERSISTENT = 0` (persistent avail 14) — not locked.
* **Clock:** `ReadClock` rc=0x000, `resetCount = 51`, `restartCount = 0`,
  `safe = 1`, with `time`/`clock` advancing between reads in this session
  (`time_ms` 1680618656 → 1681389247). Not wedged, not frozen.
* **Vendor props:** `0x0 = 0x00000000`, `0x1 = 0x0000DFF3` (57331, still
  climbing in bursts from 57311 at §10.43), `0x2 = 0x00006060` (unchanged,
  extending §10.44). `GetTestResult` rc=0x000, 231-byte params;
  the u16 at blob offset 13 (params offset 15) = `0xDFF3`, exactly prop1
  — the §9.18 correlation still holds live.
* **NV:** `NV_Read(0x01802006)` empty password → `0x9A2 BAD_AUTH`
  (expected); NovemberRain digest (`tpm_re/nvauth.py`) → rc=0x000,
  16 zero bytes. Index is `NO_DA`, so these reads carry no lockout risk.
* **PCRs (sysfs):** PCR0 SHA-256 =
  `542A3EE043BFA39BEFA63DF6C3F4848654AEDD9F61CDA9FF05AD6EE391168D95`,
  matching the §3 baseline; PCR17 = `0xFF…` as before.

**Scope limit:** restored/verified TPM *command* access does not enable a
firmware dump. There is no TPM read-back command for the on-die firmware
(§7), and the vendor update commands (`0x20000200-0x20000216`,
`0x2000012f`) must not be sent experimentally — `0x20000202` with a
16-byte parameter wedge is exactly what caused the November incident.
Firmware extraction would require physical/internal-flash access outside
the TPM command interface, not restored host access.

Net: TPM access is **present and healthy in this boot**; nothing was reset,
reloaded or rebooted to achieve it.

## 10.46 Firmware image inventory — all host-obtainable versions extracted (2026-12-09)

The resumed objective "dump the firmware from the TPM" was pursued offline
against every firmware source reachable from the host. Result: the
firmware **images** are fully extracted for every published version, but a
read-back **from this unit's on-die flash** remains architecturally
impossible via the TPM command interface (§7, §10.14, §10.45 scope limit).
The two must not be conflated.

### Extracted images (encrypted update payloads, 16-byte chunk-header stripped)

Extraction rule (§7.3/§7.4): concatenating the params of each
`0x20000202` write command minus its 16-byte fixed header
(`0000001c 00000010 00000010 00000010`). Verified fresh 2026-12-09:

| version | source package | script cmds (setup/erase/write/commit) | payload size | SHA-256 |
|---|---|---|---|---|
| 7.2.0.2 | `NuvotonTpmDevCap_7.2.0.2.BIN` (271,586 B, M920 pkg) | 1/3/261/1 | 241,302 B | `9b696c0701537687…` |
| 7.2.2.0 | `NuvotonTpmDevCap.BIN` (262,902 B, Lenovo v2.0) | 1/3/252/1 | 232,840 B | `6659e5c55beb02bf…` |
| 7.2.5.1 | `N4OCZNTC7251.cap` → `.devcap.bin` (240,104 B, lvfs) | 1/3/252/1 | 232,840 B | `7bae9f820f511f0a…` |

Files: `out/firmware/npct75x_fw_{7.2.0.2,7.2.2.0,7.2.5.1}.bin` (gitignored
`out/`). The `npct75x_fw_7.2.5.1.bin` image was extracted this session from
the lvfs capsule's embedded DevCap script (script starts `8001…20000200`,
setup target `07 02 05 01` = 7.2.5.1); its SHA-256 `7bae9f82…e140fd` does
not collide with 7.2.2.0. The older `*_sec1/sec2/sec4.bin` files (225,280 B
= total flash range `0x8A000..0xC0FFF`) are alternate-framing extracts and
are superseded by the canonical 16-byte-header extraction above; `sec1`
agrees with the 7.2.5.1 payload for its first 896 bytes from offset 20
then diverges (different per-chunk framing), confirming the canonical
extraction is the consistent one.

### On-chip version correlation

Live fixed properties (§10.43 dossier): `FIRMWARE_VERSION_1 = 0x00070002`
(7.2), `FIRMWARE_VERSION_2 = 0x00020000` (2.0) — four-part **7.2.2.0**.
This unit therefore runs exactly the version whose image is extracted
above (`6659e5c5…b37b42ca16`, §7.3). Cross-vendor identity was already
proven (§10.14): HP SoftPaq SP111032's 7.2.2.0 payload is byte-identical
to Lenovo's — all chunk IVs, ciphertexts, 10-byte tags, and the
setup/commit 256-byte blobs match — so no OEM package holds a
differently-keyed or plaintext copy.

### Why on-chip readback is still blocked

1. **No read-back command exists.** The vendor set is
   `0x20000200–0x20000204`, `0x20000211`, `0x20000213`, `0x20000214`,
   `0x20000216` (+ alias `0x2000012f`): setup/erase/write/commit,
   config query/set, and two undocumented queries returning 4–13 B /
   empty. None streams flash (§7). Sending any of them experimentally
   is prohibited — `0x20000202` (short params) and the `0x20000214`
   selector sweep each wedged the chip (§10.15, §10.43).
2. **Payloads are AES-CTR encrypted** (entropy ≈7.998–7.999 bits/byte,
   no ARM vector table, §7.4). The `NTC_FIELD_UPGRADE` key is
   manufacturing-installed, obfuscated and clear-zeroized (FIPS 140-3,
   §10.14); HP/Lenovo/Dell payloads are one global encryption with
   fixed per-chunk nonces — no reuse, no second key, no plaintext.
3. **No debug/maintenance port is host-enableable** (§10.6; FIPS/CC
   agree — no JTAG/SWD/test pins exposed).

A plaintext dump of *this unit's* firmware therefore requires
**authorized physical/internal-flash extraction** (chip-off read or
in-circuit probing of the NPCT75x package) — hardware work outside the
host command interface. The extracted package images above are the
complete host-side firmware record; they are what the TPM would decrypt
and execute, obtained from Nuvoton's signed packages rather than read
back from the die.

## 10.47 SPI/I²C/JTAG "internal commands" hunt — complete negative (2026-12-09)

Tasked to find SPI/JTAG internal (undocumented) commands on the NPCT75x,
i.e. any low-level command set bypassing the TPM command interface.
Offline sweep of every reachable source. **There is no such command set.**
The SPI and I²C slave interfaces implement only the standardized TCG
PTP/TIS register spaces, and no JTAG/test-access port exists on the
package. Three authoritative sources agree independently:

* **CC security target** (`st2017.txt` lines 617–622): 28/32 pins are
  "power and ground, SMBus (I2C), SPI interface, a Physical Presence pin
  and general purpose I/Os" — every pin accounted for; no TDI/TDO/TCK/TMS,
  no flash-master pins. SPI = "as defined in [TIS] and [PTP]" (line 209),
  I²C = "TIS emulation" (line 210).
* **FIPS 140-3 policy** for this hardware (`140sp5057`, §3): physical
  ports are exactly SPI Bus, I2C Bus, GPIO, Power Management and Host
  Interfaces. **FIPS 140-2** (`140sp3187.txt:439`): "The Module does not
  include a maintenance interface."
* **Public drivers/models** enumerate the *entire* register space with
  no vendor extensions (below).

### SPI slave: what exists (standardized, no vendor opcodes)

Framing (PTP, kernel `tpm_tis_spi_main.c`): 1 header byte
`[R/W(0x80) | len-1]` (max 64-byte burst) + 3-byte address, then data,
with TPM wait-state polling. Register map (`linux/tpm_ptp.h`, identical
over SPI and LPC) — per-locality base `locality<<12`: `ACCESS+0x0000`,
`INT_ENABLE+0x0008`, `INT_VECTOR+0x000C`, `INT_STATUS+0x0010`,
`INTF_CAPS+0x0014`, `STS+0x0018`, `DATA_FIFO+0x0024`, `INTF_ID+0x0030`;
global `DID_VID+0x0F00` (NPCT75x: VID `0x1050`, DID `0x00FC`), `RID+0x0F04`.
That is the complete SPI-accessible space; QEMU's `tpm_tis_spi` NPCT75x
model and the OpenBMC device trees (`compatible="nuvoton,npct75x",
"tcg,tpm-tis-i2c"`, Slave address `0x2E`) expose nothing beyond it.
No flash-read, register-peek, test-mode or vendor SPI opcodes exist in
any driver, model or the datasheet references (NPCT75x_DS_Rev1.5, cited
in ANSSI-CC-2018/61, Nuvoton-controlled distribution).

### I²C slave: five registers, all standardized

Linux `tpm_i2c_nuvoton.c` (fetched this session) defines the full I²C
TIS-emulation protocol: `STS 0x00`, `BURST_COUNT 0x01`, `DATA_FIFO_W 0x20`,
`DATA_FIFO_R 0x40`, `VID_DID_RID 0x60`. Nothing else is ever addressed.

### JTAG: absent, not merely disabled

The NPCx *service-processor* cousins (NPCM7xx/NPCX) do carry Quad-SPI
FIU + ARM debug, which makes the question legitimate — but the TPM
variant bonds out none of it: §10.6's pin arithmetic (32-pin QFN fully
allocated to power/GND/SPI-or-LPC/I²C/PP/GPIO/RST/CLK) leaves no pins for
JTAG (4) or a flash master (≥4). The academic record agrees: the
physical-access thesis using an NPCT75x (fw 7.2.1.0) as test dTPM cites
JTAG only against SED controllers, and silicon attacks only against
Infineon SLE66 / ST19 via FIB (Tarnovsky) — no NPCT75x JTAG attack or
pinout has ever been published because there are no pins to attack.

### Applicability to this machine

Moot regardless: this unit is **LPC-attached** (`platform/MSFT0101:00`,
`tpm_tis`; no SPI TPM device enumerated). Even the standardized SPI/I²C
slave interfaces are not host-visible here. The only low-level surface
is the LPC TIS register space above — the same registers, same commands,
no back door. Conclusion extends §10.6 from "cannot be enabled from the
host" to "the command set does not exist in any public or certified
source"; the residual unknown is limited to unpublished silicon errata,
which by definition cannot be enumerated from the host.

## 10.48 This machine's own BIOS flash holds no TPM firmware capsule (2026-12-09)

§7.1 established that the downloaded package BIOS (`IMAGEM47.ROM`,
M47KT41A) ships the AMI FMP driver shim but **no capsule**. The last
untested host-side firmware source was *this machine's* flash: DMI
reports BIOS **M47KT33A**, and the read-only SPI dump
(`opencode/spi_dump.bin`, 16 MiB) had only ever been raw-string-scanned
(zero `AMI `, zero DevCap GUID, zero `0x20000200` command headers,
zero `Nuvoton`/`NPCT` strings — the content sits LZMA-compressed
inside firmware volumes).

Carving the main FV (offset `0x6F3000`, 7,327,744 B — note: *not*
byte-identical to the package FV2, different build) and binwalk-
extracting it yields 28 files / ~111 MB decompressed. Full scan:

* `AMI ` magic: 18 raw hits (17 in `110E58`, 1 in `F24A8`) — all FMP
  driver code constants; `tpm_re.firmware.scan_ami_capsules()` finds
  **0 valid capsules** in both files (magic + section-table + both
  section types required).
* DevCap container GUID `94599413-…`: **0 hits** in all 111 MB.
* TPM vendor setup headers (`8001 … 20000200` BE): **0 hits**.
* FMP protocol GUID `86c77a67-…`: 6 hits, all inside `110E58` — the
  driver PE (13,967,376 B; package equivalent `111028` is 13,967,280 B,
  different build, same role).

So this machine's BIOS, exactly like the package BIOS, contains the
capsule *dispatcher* but no capsule. TPM firmware reaches the chip only
via external delivery (Lenovo DevCap packages, LVFS capsule, HP
SoftPaq, Windows Update) — all already inventoried in §10.46. With the
BIOS-embedded avenue now closed for the actual machine flash, every
host-side firmware source is exhausted; the remaining path to a dump
of *this unit's* firmware is unchanged: authorized physical/internal-
flash extraction (§10.46).

### 10.49 Undocumented function `0x20000212` — NTC2_LockPreConfig

**Finding**: Offline analysis of IBM TSS (`kgoldman/ibmtss`, cloned to
`/tmp/opencode/ibmtss`) and wolfTPM definitions reveals that vendor command
`0x20000212` is defined as **`NTC2_LockPreConfig`** in `utils/ibmtss/Implementation.h:1327`
and implemented in `ntc2lockconfig.c`. It takes no parameters, variadic
terminator `TPM_RH_NULL, NULL, 0`, and calls:

```
sub edx, 0x20000211; je 0x1410   // 211 PreConfig pre-check (builds 8001…20000213)
cmp edx, 1; je 0x14fc            // 212 LockPreConfig (forwards verbatim via sender 0x25c4)
```

Key semantics:
- **212 = `LockPreConfig`**: locks `CFG_STRUCT` with `IsLocked = 0xAA`. After locking,
  `NTC2_PreConfig` writes are rejected ("Preconfig is already locked"). This is
  the opposite of an access-granting command.
- `211 = PreConfig`: writes `CFG_STRUCT` (needs `TPM_RH_PLATFORM` auth per
  wolfTPM `tpm2.c:6857`), state-changing but grants config.
- `213 = GetConfig`: read-only, returns the 18-byte `CFG_STRUCT`.
- `214` = 1-byte selector dispatch; selector map completed 2026-12-09 (§10.51):
  only selectors `0x01`/`0x02` are valid (both silent success); `0x02` wedges
  command processing until reset. Semantics of the two valid selectors remain
  hypotheses (§10.51).
- `216` = empty (in CAP_COMMANDS list only, not live because hidden once locked).

`0x20000212` is **not** in the initial advertised `CAP_COMMANDS` (the nine
entries listed in §10.1) because it becomes hidden once the TPM enters the
locked state. The DevCap driver (`devcap_driver.asm`) still forwards it verbatim
if present in a script, which contradicts §10.1's "vendor surface is complete"
claim. Sending `212` live would be state-changing (locks config); therefore it
must be used only with explicit authorization naming the exact command.

No other gap code between `205–210`, `215`, or `217+` was found granting internal/
debug access; the search across `opencode/**/*.exe/.efi/.pe/.sys/BIN/bin` files
(70 files scanned for codes `0x20xx`) returned zero meaningful hits for these
gap codes. The residual unknowns (e.g., `0x20000204` probe behavior, `0x20000216`)
are covered by existing §10.43–§10.45 findings.

## 10.50 Firmware dump remains on-die (2026-12-09)

Firmware plaintext or key can only be recovered from DevCap container gaps or the
Nuvoton Windows updater by mapping non-command bytes in both DevCaps; disassemble
embedded PE drivers; strings/disasm `DevCapWIN.EXE`/`DevCapWINx64.EXE` for keys,
auth, vendor CCs. No safe FUM read command exists (no read-back primitive on 7.2.2.0;
payloads AES-CTR encrypted, key manufacturing-installed/clear-zeroized, FIPS 140-3;
HP/Lenovo/Dell byte-identical, no plaintext copy or nonce reuse). Requires
physical/internal-flash extraction (chip-off/in-circuit), user-provided hardware
access only. See §10.46.

This concludes §10.48 and §10.49.

## 10.51 `0x20000214` selector map completed — two valid selectors (2026-12-09)

**Authorization.** The user authorized a full careful live sweep of
`0x20000214` selector bytes (after the offline gap-code sweep found no other
candidate). Follow-up characterization sends (e.g., `0x02`-alone-from-clean-state,
`0x01` effect probe) were proposed but not authorized (question unanswered) and
were **not** performed; everything below the "Open" list is therefore sweep
evidence only, with semantics explicitly labeled hypotheses.

**Method.** Sequential selectors `0x00`–`0xFF`, one byte each
(`send_vendor(0x20000214, params=bytes([v]))`). Every result was appended to a
log file and `fsync`ed immediately (no stdout pipes — the Nov failure mode).
After every selector, a health check (`0x20000213`, compared byte-for-byte to
the pre-sweep baseline `ffffa700fbff7ffffbfffffffbf0ffffaaaa`) gated progress;
first failure stopped the run with the culprit marked. On the wedge: S3
suspend/resume (RTC wakealarm +15 s, `echo mem > /sys/power/state`, deep),
baseline re-verified, sweep resumed skipping the culprit.

**Results (complete 256-selector map).**

| selector | response | note |
| --- | --- | --- |
| `0x00` | `rc=0x143`, empty | `COMMAND_CODE`-class rejection |
| `0x01` | `rc=0x000`, empty | **valid**; TPM stays healthy (`213` unchanged) |
| `0x02` | `rc=0x000`, empty | **valid**; command processing then dies (below) |
| `0x03`–`0xFF` (253 values) | `rc=0x143`, empty | rejected |

255 of 256 post-selector health checks passed; the only failure was after
`0x02`. Parameter framing (from §10.15, unchanged): bare `214` →
`INSUFFICIENT (parameter 1)`; ≥2 param bytes → `SIZE`. So the firmware has a
real `214` handler that size-validates exactly 1 parameter byte, then
dispatches on it — 254 arms of the dispatch return `COMMAND_CODE`, two arms
return silent success.

**The `0x02` wedge.** Immediately after `0x02`'s success response, the next
`213` health check raised `BrokenPipeError` (EPIPE) on write; a fresh process
opening `/dev/tpmrm0` got the same EPIPE — the failure is at the device level,
not per-fd. (Nov's signature was `EINVAL` on writes; different errno, same
class — plausibly abrmd/kernel-state differences; not pursued.) S3
suspend/resume fully recovered the chip: post-recovery baseline byte-identical
(`213 ...aaaa`, `204` `0200001a`, `216` empty, prop0 `0`, prop2 `0x6060`;
prop1 ticked +2 across the suspend, its known behavior). **The `0x02` effect
is volatile** — no persistent change survived reset. The remaining
`0x03`–`0xFF` sweep then completed cleanly (exit 0), and the final baseline
was again identical to pre-sweep.

**Corrections to §10.15** (also noted inline there): (1) "one byte →
`COMMAND_CODE`" is true for 254/256 selectors — `0x01`/`0x02` return
`rc=0x000`, empty. (2) "Roughly halfway" was wrong: the wedge was at `0x02`,
the second selector; the 9,165-byte Nov log was ~256 post-wedge `EXC` lines
feeding a broken stdout pipe, which *looked* like a long sweep. The Nov
chip's prop2 change (`0x4BF0`→`0x6060`) is **not** reproduced by this incident
(prop2 unchanged across today's wedge+S3), so it remains attributed to the
broader Nov 19–20 window, not specifically to `214`/`0x02`.

**Semantics — hypotheses, not established:**
- `214` is a selector-dispatched vendor function with exactly two valid
  selectors. Its `cHandles=0`/`rHandle=0` attributes (CAP_COMMANDS) and
  empty-success responses rule out a data-returning query (not a
  `GetTPMStatus`-style read); the valid arms are *actions* returning nothing.
- `0x01` behaves like a benign mode-set (silent, `213` unaffected). Whether it
  changes `204`/`216`/vendor props mid-state was **not** probed (health checks
  used `213` only).
- `0x02` transitions the TPM out of plain TPM 2.0 command processing until
  reset — consistent with entering an alternate mode (SPDM-only, test/debug,
  or a transport reconfiguration). It returns no data and does not by itself
  expose firmware. Order dependence is unresolved: in run 1, `0x02` was sent
  immediately after `0x01`; whether `0x02` alone (clean state) wedges, or
  `0x01` arms a state `0x02` completes, was not tested.

  **Correction (§10.53, 2026-12-09):** the "alternate mode" is the CRB PTP
  interface — `214/0x02` flips the interface selector TIS→CRB (`INTF_ID`
  type=1, selector=1); commands answer normally over CRB loc0–3. Sent alone
  from clean state it suffices (no `0x01` prerequisite). `0x01` is presumably
  "select TIS" (switchback untested — blocked by a CRB error latch). The
  "wedge" language elsewhere in §10.15/§10.51 means "TIS driver sees a silent
  chip", not TPM damage.
- No public tool sends `214` at all (verified: IBM TSS, wolfTPM, kernel,
  DevCap driver + FMP shim pattern scans, 7 DevCap packages) — it remains the
  only advertised-but-unused vendor command, i.e., the undocumented function
  surface. Whether `0x01`/`0x02` constitute a manufacturing/test-mode pair
  (the "gains access inside the TPM" candidate) is exactly what the
  unauthorized follow-ups would have determined.

**Open (needs fresh per-action authorization):** (a) `0x02` alone from clean
state — mode-setter vs sequence-pair; (b) `0x01` then full baseline compare
(`204`/`216`/props/GetTestResult) — observable effect; (c) behavior of other
commands *while* in the post-`0x02` state (e.g., whether `204`/`216` answer
differently before the transport dies, or whether SPDM framing is accepted) —
requires capturing state between `0x02` and wedge, likely same-session.

## 10.52 Wedge recovery codified in `tpm_re` (2026-12-09)

**Request.** The S3 suspend/resume recovery proven in Nov (§10.15) and again
during the §10.51 `214` sweep was promoted from the standalone
`tools/tpm_recover.py` script into the `tpm_re` package, hardened with the
lessons of those live uses, and documented in the new repo-root `AGENTS.md`
(which now carries the TPM-safety hard rules and this runbook — agents must
read it before any live probe).

**Implementation (`tpm_re/recover.py`, entry `python3 -m tpm_re recover`;
`tools/tpm_recover.py` is now a thin shim preserving the historical
invocation):**

1. Probe the three read-only baseline commands (`0x20000204`, `0x20000213`,
   `0x20000216`) and compare with this unit's healthy values; if healthy and
   not `--force`, do nothing. `--check-only` needs no root and never suspends.
   Any transport error (`EINVAL`/`EPIPE`/timeout) counts as wedged.
2. Preconditions, checked before any suspend: `MSFT0101:00` still bound under
   `/sys/bus/platform/drivers/tpm_tis/` (unbound ⇒ S3 cannot help — the first
   Nov incident's failure mode, refused early); `mem` supported in
   `/sys/power/state`; RTC wakealarm present; and **`deep` is the selected
   `/sys/power/mem_sleep` mode** — shallow `s2idle` resume was never proven
   to power-cycle the TPM interface, so the tool refuses shallow by default
   (`--allow-shallow` overrides at the operator's risk, `--dry-run` prints
   the plan without suspending).
3. Arm and verify the RTC wakealarm (default +30 s; the pre-existing script
   used 120 s — 30 s proved ample on 2026-12-09 and shortens the outage),
   suspend to RAM, and on resume **poll** the baseline probe (fresh transport
   per attempt, 60 s deadline) instead of a single shot — the device may need
   a moment to rebind after resume.
4. Structured JSON report (`--json`): `healthy_before`, `action`
   (`none`/`check-only`/`dry-run`/`suspend`), `recovered`, observations,
   attempt count, exit code (0 recovered/healthy, 1 still wedged or check
   failed, 2 needs root).

Explicitly never done by the tool (unchanged prohibitions): FUM
erase/write/commit, `0x2000012f`/`0x20000211`, DevCap replay, PPI requests
(`transition_action` is Reboot; guessing can select TPM Clear), reboot,
module reload, `/dev/mem` pokes.

**Validation.** `tests/test_tpm_recover.py` (15 tests: baseline probe,
mismatch/error classification, alarm set/verify, args defaults, deep/shallow
precondition, unbound-device refusal, resume polling, orchestration) — all
passing; full suite green. Live `--check-only` verified on all three entry
points (package CLI human + JSON, tools shim) against the healthy TPM —
identical `213`/`204`/`216` baseline, no suspend triggered. The full
suspend path was not re-exercised for this change (it is the procedure
already proven in §10.15/§10.51; re-running it on a healthy TPM would need
`--force`).

**Baseline bytes note.** The `BASELINE` table in `recover.py` encodes this
unit's healthy responses (213 `...aaaa`, 204 `0200001a`, 216 empty). On a
differently-configured NPCT75x only responsiveness (`rc=0x000`), not the
exact `213` payload, should be treated as the health signal — the mismatch
path is a heuristic, and a healthy-but-different unit will report wedged.

## 10.53 `214/0x02` switches the PTP interface TIS→CRB — the "wedge" was a mode, not damage (2026-12-09)

**Authorization.** Following an "think outside of the box" brainstorm, the user
authorized: (1) send `214` selector `0x02`, then scan TIS localities/MMIO in the
resulting state; (2) while in that state, characterize via CRB (`204` +
GetCapability, `214` selectors `0x00`/`0x03`, CRB localities 1–4); (3) a
switchback test sending `214` selector `0x01` via CRB. Item (3) was attempted
but blocked by an error latch (below) — it is **untested**, not disproved.

**Access path (new tooling, `tools/tpm_mmio/`).** `/dev/mem` is hard-blocked by
`CONFIG_STRICT_DEVMEM` even for root (`EPERM`; range owned by `MSFT0101:00` in
iomem), and the platform device exposes no sysfs `resource0`. A minimal
out-of-tree kernel module (`tpmmmio`: `ioremap(0xFED40000, 0x5000)` behind a
bounded read/write char device `/dev/tpmmmio`, root-only) provides the window;
all TIS/CRB protocol logic lives in Python (`locprobe.py`, `crb_probe.py`).
Module is unsigned (taints kernel while loaded); it was unloaded after the
experiment. `tpm2-abrmd` was stopped during raw-MMIO phases and restarted
after. Healthy-chip validation first: raw TIS FIFO `213` sent bytewise
(mirroring `tpm_tis_send_data`) returns the exact baseline from **all five
localities** — every locality is grantable when idle, and `213` is not
locality-gated in TIS mode.

**Healthy PTP identity (`INTF_ID` @ loc+0x30 = `0x00086100`):** interface type
0 (TIS), version 0, locality-capable, **both TIS-cap and CRB-cap bits set**,
selector 0, selector-lock bit set. The silicon can speak CRB; firmware merely
boots it in TIS.

**The send.** `214/0x02` alone from a clean state (baseline `213` immediately
before; no preceding `0x01`) → `rc=0x000`, empty, 0.002 s. This resolves
§10.51's order-dependence question: `0x01` is **not** a prerequisite.

**Wedged-state MMIO (pure reads, driver bypassed).** TIS layout collapses:
`DID_VID`@`0xf00` = `0xffffffff`, `INTF_CAPS` = `0xffffffff`, no TIS locality
grantable. But a coherent **CRB layout** is present, replicated per locality:
`INTF_ID` = `0x01027911` (**type 1 = CRB, selector 1**), `INTF_ID2`@`0x34` =
`0x00fc1050` (VID/DID), and CRB buffer descriptors `cmd_size`@`0x58` =
`rsp_size`@`0x64` = `0x800`, `cmd_pa`/`rsp_pa` = `0xfed40080`. The control
registers (`ctrl_req/sts/cancel/start` @`0x40–0x4c`) read `0xffffffff` until a
CRB locality is requested (`loc_ctrl`@`0x08` = 1 → `loc_state`@`0x00` =
`0x83` assigned|valid, `ctrl_sts` = `0x02` TPM_IDLE).

**CRB command processing works.** Staging commands at buffer `+0x80` and
writing `ctrl_start` INVOKE returns normal responses: loc0 `213` → `rc=0x000`,
exact baseline; `204` → `0200001a`; `214` selectors `0x00`/`0x03` → `rc=0x143`
(same dispatch as TIS); CRB localities 1–3 → `213` exact baseline. (One
GetCapability attempt via CRB returned `rc=0x3da` — that command was malformed
by the probe script, missing the `propertyCount` u32; not a CRB anomaly, and
not re-run.)

**Loc4 CRB attempt latched an error state.** CRB locality 4: locality granted
but `ctrl_req` CMD_READY never clears (2 s poll). Afterwards `loc_state` =
`0x93` (extra bit4) on **all** localities and the CRB tail stopped decoding
entirely; both authorized `214/0x01` switchback attempts (loc0) then failed at
the CMD_READY handshake. Whether loc4 CRB is unimplemented or needs different
handling is unresolved — operationally: **do not probe CRB loc4; do switchback
tests before any loc4 attempt.**

**Recovery.** S3 suspend/resume (the §10.52 tool) restored TIS: post-resume
`INTF_ID` = `0x00086100` (selector 0), baseline byte-identical, module
unloaded, `abrmd` restarted. The `214/0x01` = "select TIS" half of the
interface-select hypothesis remains **plausible but untested**.

**Corrections to §10.51:** (1) "0x02 wedges command processing" → `0x02`
switches the PTP interface selector TIS→CRB; the TPM never stopped processing
commands — the Linux `tpm_tis` driver simply cannot speak CRB. (2) Order
dependence resolved: `0x02` alone suffices. (3) The "driver-state poisoning"
alternative is disproved: raw MMIO (no driver involved) shows the TIS register
layout itself undecoded. (4) In-mode behavior (§10.51 open item c): CRB loc0–3
answer ordinary commands with identical results; selector dispatch unchanged.
Caveat: the Nov 2026-11-19 incident (§11) showed the same MMIO-`FF` signature
but survived cold power cycles and needed external hardware restoration —
whether that was this same CRB mode latched differently or the separate
`0x20000202` short-params damage remains unresolved; today's state is
S3-recoverable and volatile.

**Semantics (updated):** `214` is a PTP interface-select vendor command:
selector `0x02` = select CRB (confirmed by `INTF_ID` type/selector bits and a
working CRB command path); selector `0x01` = presumably select TIS (untested —
switchback attempt blocked by the loc4 error latch). This is the undocumented
function — but it grants a different *transport*, not data access: every
command answered over CRB answers identically over TIS. No firmware read-back
appears through either interface.

**Correction (§10.55, 2026-12-09):** switchback confirmed — `214/0x01` via
CRB loc0 returns `rc=0x000` and restores TIS (selector 0) with the exact
baseline, no S3 needed. Residue: `intf_sel_lock` (INTF_ID bit19) reads 0
after switchback vs 1 at boot.

**Open (needs fresh per-action authorization):** (a) `214/0x01` switchback via
CRB loc0 — test **first**, skip loc4 CRB entirely; (b) properly-formed
GetCapability via CRB; (c) `214/0x01` send from healthy TIS then `INTF_ID`
read (expect no change) as a cheap selector-semantics confirmation.

## 10.54 `0xFED40080` in DXE/firmware — AMI CRB send routine (2026-12-09)

**Request.** Locate the CRB buffer physical address `0xFED40080` (§10.53)
in DXE drivers and firmware images. Byte-pattern scan (LE/BE dword + ASCII)
over: package ROM FV trees (`seg_extract/` FV2_main incl. module `111028`,
FV6_2mb), this machine's main FV carved from `spi_dump.bin` @`0x6F3000`
(7,327,744 B; binwalk: 28 files, ~106 MB), `out/firmware/`, Nuvoton/Infineon
DevCap packages, HP tools, installer EXE. 105 raw hits; all `FED40080` hits
disassembled with capstone (`tools/fw_fed40080_scan.py` preserves the scan).

**Exact `0xFED40080` dword — only in AMI's TPM platform driver.** Four hits in
the package BIOS and the same code in this machine's BIOS:

| module | arch | hits (file offset) |
| --- | --- | --- |
| `F2648` (package FV2_main, DXE) | x86-64 | `0x3ee9b`, `0x3eeb3` |
| `2100` (package FV6_2mb blob, PEI) | x86-32 | `0x93243`, `0x93257` |
| `F24A8` (M47KT33A main FV, DXE) | x86-64 | `0x3ee1e`, `0x3ee36` |

Disassembly (identical logic in all three) — a CRB send routine:

```
base = 0xFED40000
if (probe(base) != 2) bail                    # probe: INTF_ID@+0x30, bit14 CRB-cap -> 2
[base+0x08] = 1                               # loc_ctrl REQUEST_ACCESS, poll loc_state
[base+0x40] = 1                               # ctrl_req CMD_READY, poll clear
if ([base+0x5c] == 0) {                       # only if cmd_pa unset:
    [base+0x5c] = 0xFED40080                  # ctrl_cmd_pa_lo
    [base+0x58] = 0x500                       # ctrl_cmd_size
    [base+0x68] = 0xFED40080                  # ctrl_rsp_pa_lo
    [base+0x64] = 0x500                       # ctrl_rsp_size
}
copy command to [*((u32*)base+0x5c)] buffer; ...poll...
[base+0x4c] = 1                               # ctrl_start INVOKE
```

Module identity: AMI **`Tpm20PlatformDxe`** (UTF-16 UI strings in `F24A8`;
`PSP.Ftpm.*` debug strings in both builds; `F24A8` and `F2648` are the same
size, 278,544 B, different builds/hashes) — AMI's unified discrete-TPM /
AMD-PSP-fTPM DXE driver carrying both TIS and CRB paths, with a 32-bit PEI
twin in FV6. The descriptor programming is **conditional** (`cmd_pa == 0`
gate) and uses size `0x500` — note the chip's own reset defaults read in
§10.53 (no driver init in that OS-runtime state) were `0x800`.

**`0xFED40000` base references (code-confirmed):** AMI FMP drivers
`111028`/`110E58` (DID_VID reads at `+0xf00`); Nuvoton DevCap EFI driver in
the DevCap packages (stores base to a global); Infineon DevCap BIN
(`mov edi, 0xFED40000` ×2); HP `TPMConfig.exe` (`cmp esi, 0xFED40000`).
Remaining hits (BIOS installer EXE, HP `TPMConfig64.exe` resource data) are
data-table byte patterns, not identified code references. **No `FED40080`
anywhere else** — none in NPCT75x firmware payloads, DevCap scripts (beyond
the embedded DXE driver's base reference), or the AMI FMP driver; no BE or
ASCII occurrences anywhere.

**Significance.** The BIOS ships a working CRB driver (PEI + DXE) for the
`FED40000` window that selects CRB when `INTF_ID` reports CRB-capable — the
firmware-side counterpart of the §10.53 hardware switch, and independent
confirmation that the CRB buffer at `FED40080` is a designed platform
interface, not an accident. Caveat: the same module serves discrete TPM and
PSP fTPM personalities; on this machine (dTPM present, ACPI start method =
6 MEMORY_MAPPED — **Correction (§10.55):** not TIS per se; MEMORY_MAPPED
means the driver discovers the interface from `INTF_ID`, and Linux's
partition by start-method alone is why CRB mode is invisible to it) there
is no evidence the CRB personality ever runs for the NPCT75x at
boot — the `214/0x02` switch at OS runtime (§10.53) is reachable only via
the vendor command, with BIOS DXE not involved.

## 10.55 CRB round 2 — switchback confirmed; ACPI/DSDT/DXE machinery decoded (2026-12-09)

**Authorization.** "Keep exploring the CRB mode." Before any live send, the
exact sequence was put to the user and authorized: reload `tpmmmio`, stop
`abrmd`, healthy MMIO dump; send `214` selector `0x02`; in CRB mode loc0
properly-formed GetCapability + `213`, loc1–3 `213` with owner checks (no
loc4); then `214` selector `0x01` via CRB loc0 (switchback test); S3 only
if switchback fails. Probes preserved in `tools/tpm_mmio/crb2_char.py` /
`crb2_dump.py` (the former mirrors AMI DXE's helper semantics below and
refuses loc4).

### Offline: how firmware/OS machinery is wired for CRB

**ACPI TPM2 table (Correction to §10.54).** The table is revision 4 with
`start_method = 6` (**MEMORY_MAPPED**, offset `0x30`), `platform_class = 0`,
`control_address = 0`, trailer `log_min_len = 0x10000`,
`log_addr = 0xbb0bc000`. Method 6 is *not* "TIS": it means "discover the
interface from the device at its MMIO resource." Linux made the partition
explicit (v6.12 sources): `tpm_tis` `check_acpi_tpm2()` claims the device
iff `start_method == MEMORY_MAPPED` (otherwise `-ENODEV`, "the tpm2_crb
driver handles this device"); `tpm_crb` `crb_acpi_probe()` refuses method 6
with `-ENODEV` ("Should the FIFO driver handle this?"). **Neither driver
reads `INTF_ID` type at probe** — on a MEMORY_MAPPED platform Linux assumes
the device presents TIS, which is exactly why CRB mode looks dead. (The
TCG driver-principles flowchart does contemplate `CapCRB`/`CapTIS` probing
and selector switching by the OS driver; Linux simply never implemented it
for method 6. What Windows does here is unknown/offline-unavailable.)

**DSDT `\_SB.TPM` (decompiled with `iasl`).** `_HID` returns `"MSFT0101"`
for this personality (`TTDP=1` = TPM 2.0, `TCMF=0`). OpRegion `TMMB`
(SystemMemory `0xFED40000`, `0x5000`) exposes TIS fields `ACC0@0x00`,
`INTE@0x08`, `INTV@0x0C`, `INTS@0x10`, `INTF@0x14` (INTF_CAPS),
`TSTS@0x18`, `FIFO@0x24`, `IDTF@0x30` (INTF_ID) and `SCMD@0x4C` — the last
being the CRB `ctrl_start` offset, a shared-template artifact. `_CRS`
returns the `0xFED40000`/`0x5000` RW resource (observed OS resource
`fed40000–fed44fff`, polling, no IRQ claimed). A second OpRegion `CRBD` at
`TPMM` (=`0xFED40000`, len `0x48`) aliases `HERR@+0x04`, `HCMD@+0x40`
(`ctrl_req`), `HSTS@+0x44` (`ctrl_sts`) for the `_DSM` implementations:
GUID `6bbf6cab-5463-4714-b7cd-f0203c0368d4` → `STRT` (the CRB-start GUID
also compiled into Linux `tpm_crb`; fn1 non-AMD path: if
`(ctrl_sts & 3) == 3` write `ctrl_req = 1`, else error fields), GUID
`cf8e16a5-c1e8-4e25-b712-4f54a96702c8` → `CRYF` (fn1 returns
`{1, {1, 0x20}}`). The PPI `_DSM` (`3dddfaa6…`, fn0–8, `PPIV`=1 → `"1.3"`)
and a second UUID (`376054ed…`, fn1 = FLAG 9) drive SMI (IO 0xB2, OFST
0x35) over the `PPIM = 0xBC0E8718` variable block (`RQST/RCNT/ERRO/FLAG/
MISC/OPTN/SRSP`). **No `_DSM`, AML code, or DXE code constructs command
`0x20000214`** (byte scan of `F24A8`/`F2648`/`111028`/DSDT: zero hits) —
firmware never switches the interface at runtime.

**DXE dispatcher (`F24A8`, disassembly).** `probe()` reads `INTF_ID`: if the
register is valid/nonzero it tests bit14 (CRB-capable) → returns 2, else
0; the invalid-ID path returns 1 via a protocol check. The execute wrapper
dispatches probe==2 → CRB (`crb_send` + `GetResponse`), probe==1 → TIS.
CRB helpers: request-locality loop (assigned check = `loc_state` valid &&
assigned && **owner field bits 2–4 == 0**, writes `loc_ctrl=1`), sts decode
(`ctrl_sts` bit0 ERROR → 0xFF, bit1 IDLE → 1), cmd-ready (writes
`ctrl_req=1` while IDLE, polls until not-IDLE), wait-start-clear (polls
`ctrl_start`), go-idle (writes `ctrl_req=2`). BIOS never relinquishes the
CRB locality in these helpers, and descriptor programming stays conditional
(`cmd_pa==0`, size `0x500` vs chip default `0x800`).

### Live round 2

`214/0x02` via `/dev/tpmrm0` → `rc=0x000` empty in 0.002 s; CRB dump clean
(`state=0x81` all localities, descriptors `0x800`/`0xfed40080`).

- **Loc0**: properly-formed `GetCapability(COMMANDS)` → `rc=0`, `moreData=0`,
  TPML count **113**, vendor tail decodes to `200 201 202 203 204 211 213
  214 216` (212 absent — same hidden-when-locked picture as TIS). `213` →
  exact baseline. (A `property=0` query returned an anomalous empty
  count-0/moreData=1 response; noted, not pursued.)
- **Loc1–3**: all answer `213` with exact baseline from their per-locality
  buffers (`loc+0x80`). **`loc_state` bits 2–4 are the owner-locality
  field**: granted states read `0x87`/`0x8b`/`0x8f` for owners 1/2/3, and
  relinquish returns every locality to `0x81` owner 0. This retroactively
  explains the §10.53 loc4 latch: `0x93` = owner **4** stuck granted —
  BIOS's own assigned-check (owner must be 0) then fails for loc0, and the
  CRB tail (decoded only for the owning locality) goes dark. Loc4 is still
  avoid-at-all-costs (its CMD_READY never cleared in round 1).
- **Switchback (headline)**: `214` selector `0x01` via CRB loc0 → `rc=0x000`
  empty; post-send dump shows TIS restored (`INTF_ID` type 0 selector 0,
  `INTF_CAPS=0x30000697`, `DID_VID=0x00fc1050`), and TIS health is the exact
  baseline with **no S3, no driver reload**. `214` semantics are therefore
  **confirmed in both directions**: selector param 1 = select TIS
  (`INTF_ID` selector 0), param 2 = select CRB (selector 1) — param =
  selector + 1. §10.53's open items (a) and (b) are done; (c) is subsumed
  (the CRB-side send proves sel `0x01` semantics; a healthy-TIS send would
  only re-confirm a no-op).

**One residue**: post-switchback `INTF_ID = 0x00006100` vs boot
`0x00086100` — bit19 is `intf_sel_lock` (per the kernel PTP `INTF_ID`
bitfield: type 0–3, version 4–7, cap_locality 8, cap_tis 13, cap_crb 14,
selector 17–18, lock 19). Boot: selector 0, **lock 1**. CRB: selector 1,
lock 0. Post-switchback: selector 0, **lock 0**. So the vendor switch
bypasses/clears the lock that OS-driver policy is supposed to respect
(and `0x02` worked from the locked boot state). All commands, caps and
the `213` payload are byte-identical to boot; whether lock=1 returns on
reset/S3 was not tested (no suspend was needed or authorized this round).

**Recovery, updated**: from CRB mode there are now two proven exits —
(1) `214/0x01` via CRB loc0 using raw-MMIO tooling (root + `tpmmmio` +
`abrmd` stopped), no suspend; (2) S3 (`tpm_re recover`) as before. Exit
(1) requires leaving the stock driver stack, so the runbook keeps S3
primary; `AGENTS.md` updated accordingly.

**Correction (§10.56, 2026-12-09):** the `property=0` "anomaly" above was a
probe bug — `crb2_char.py` sent `(capability, propertyCount, property)`
instead of the spec order `(capability, property, propertyCount)`, so the
empty reply was a correct answer to `count=0`. Firmware GetCapability is
spec-conformant over both transports. The lock=1-on-reset question is also
now answered (§10.56): S3/TPM reset restores selector 0 + lock 1.

## 10.56 CRB round 3 — GetCapability anomaly was a probe bug; loc4 definitively unserviced; reset restores selector+lock (2026-12-09)

**Authorization.** "Keep exploring the CRB mode." The exact round was put
to the user first and authorized: load `tpmmmio`, stop `abrmd`, read-only
dump; one `214` selector `0x02`; CRB loc0 GetCapability+`213`; careful
loc4 probe (invoke only if CMD_READY completes); exit via `214/0x01` loc0
or S3, plus an S3 selector/lock persistence test. When loc4 latched
exactly as predicted, one further send — `214` selector `0x01` invoked
via loc4 despite the CMD_READY timeout — was separately authorized by
name before being attempted. Tooling: fixed `crb2_char.py`, new guarded
`crb2_loc4.py` (`tools/tpm_mmio/`).

**Pre-state (same Dec-4 boot as §10.55).** `INTF_ID=0x00006100` (selector
0, lock 0 — the §10.55 switchback residue had persisted ~25 min / the
whole boot so far), `resetCount=53`, baseline healthy.

### GetCapability "property=0 anomaly" — disproved (probe field swap)

Spec parameter order is `(capabilityArea, property, propertyCount)`. The
§10.55 probe packed `(capability, propertyCount, property)`, so its
"property=0" query was actually `property=32, propertyCount=0` — empty +
`moreData=1` is the *correct* answer — and its "vendor" query was
`property=16, propertyCount=0x20000200`, hence the full 113-entry list.
Re-probed read-only over TIS with correct order (`/tmp/opencode/
getcap_spec.py`):

| query (COMMANDS) | result |
| --- | --- |
| `property=0, count=0` | empty, `more=1` (correct: nothing requested) |
| `property=0, count=1` | 1 entry: `0x0440011F` (NV_UndefineSpaceSpecial; CC entries carry attribute bits above the 11-bit command index — `tpm2_getcap` decode agrees), `more=1` |
| `property=0, count=32` | 32 entries from `0x11F`, `more=1` |
| `property=0x120, count=1` | `0x120` (pagination is inclusive of `property`) |
| `property=0x20000200, count=9` | 9 vendor CCs (`0x22000200…0x20000216`), `more=0` |
| `property=0x20000213, count=2` | `[213, 214]`, `more=1` (216 remains) |

`TPM_PROPERTIES` and `ALGORITHMS` areas likewise follow spec order
(`property=0` returns the first entry, `0x100`/`0x0001`). **Firmware
GetCapability is spec-conformant; there was never an anomaly.** CRB loc0
re-verified with the fixed probe: `prop=0,count=1` → size 23, `more=1`,
count 1, `0x0440011F`; `prop=0x20000200,count=9` → 9 CCs, `more=0`;
`213` exact baseline. Transport equivalence is now demonstrated with
correctly-formed queries, not just over-count ones.

### CRB loc4 — definitively unserviced, no in-band exit

Careful probe (request → owner poll → `ctrl_sts` gate → pre-invoke wait →
CMD_READY poll; no invoke on failure):

- **Request alone latches it.** `loc_ctrl=1` at loc4 grants instantly:
  `loc_state=0x93` (valid|assigned|owner=4), replicated on all five
  localities; loc4's `loc_sts(+0x0C)=1`, others 0. No command was invoked
  in this run before the latch was fully formed — the latch is
  grant-related, not invoke-related (round 1's identical outcome is
  explained: its probe also aborted pre-invoke at CMD_READY, and its
  blanket relinquish of all localities was likewise ineffective).
- **CMD_READY is never serviced for loc4:** `ctrl_req` stuck at 1,
  `ctrl_sts` stuck at IDLE (2). Loc0–3 clear `ctrl_req` and drop IDLE
  promptly. (Loc4's tail does decode — `ctrl_sts`/`ctrl_req` read back —
  but the CRB engine never acts on them.)
- **Relinquish is ineffective** (`loc_ctrl=2` written at loc4, twice;
  owner stays 4).
- **Force-invoke test (separately authorized):** staged `214` selector
  `0x01` at loc4 buffer and global buffer, wrote `ctrl_start=1` at loc4
  despite the CMD_READY timeout. `ctrl_start` never cleared, both buffers
  read `ff…`, `INTF_ID` unchanged (CRB). So `ctrl_start` is equally
  unserviced for loc4 — there is **no S3-free exit from the loc4 latch**
  (no relinquish, no owning-locality switchback).

Interpretation: on this firmware the CRB command engine services the
ctrl tails of localities 0–3 only. Loc4 exists in the ACCESS-directory
sense (it can be granted and becomes the global owner, which then darkens
loc0–3 tails per §10.55's owner-decode observation) but its CRB tail is
not implemented — consistent with loc4 being the TIS/manufacturing
locality, never a CRB locality in the PTP design (BIOS/kernel CRB paths
only ever use loc0). **Never request CRB loc4; if latched, S3 only.**

### Selector/lock persistence across reset — answered

The authorized S3 then doubled as the persistence test, with MMIO dumps
immediately before and after in the same boot:

| | selector | lock (bit19) | owner | `INTF_ID` | resetCount |
| --- | --- | --- | --- | --- | --- |
| pre-S3 (CRB, loc4-latched) | 1 (CRB) | 0 | 4 | `0x01027911` | 53 |
| post-S3 resume | 0 (TIS) | **1** | 0 | `0x00086100` | 54 |

A TPM reset (here: S3 resume) restores the boot personality **selector 0
+ lock 1** regardless of prior CRB/loc4 state; the vendor switch in
either direction clears the lock until reset. (This also retroactively
explains §10.55's pre-experiment `0x00086100`: round 1's S3 had already
restored lock=1 in the same boot.) Note the security shape: `214` needs
no auth (no handles/sessions in CAP_COMMANDS; sent successfully both via
plain `/dev/tpmrm0` writes and raw CRB), yet it flips the interface and
clears `intf_sel_lock` — anyone with TPM command access can switch the
transport and leave it unlocked until reset.

**Recovery, final form:** CRB (loc0–3) → `214/0x01` via loc0 *or* S3;
CRB loc4-latched → **S3 only**. `AGENTS.md` updated; module unloaded,
`abrmd` restarted, baseline byte-identical after recovery.

## 10.57 Patched kernel CRB driver (`tpm_crbmm`) drives the chip in CRB mode (2026-12-09)

**Authorization.** "Yes" to the proposed patched-`tpm_crb` live test. Exact
sequence authorized and executed: build offline from Debian 6.12.118
sources; load `tpmmmio`, stop `abrmd`, read-only dump; one `214` selector
`0x02`; unbind `tpm_tis`; `insmod tpm_crbmm.ko`; read-only tests if bound
(GetCapability, vendor `213`/`204`/`216`); `rmmod`; one `214` selector
`0x01` via raw-MMIO CRB loc0; rebind `tpm_tis`; verify baseline; unload
`tpmmmio`; restart `abrmd`. Fallback (raw-MMIO switchback / S3) was
authorized but not needed. Preserved in `tools/tpm_crbmm/` (patched
`tpm_crb.c` + `tpm.h` + Makefile + README).

**Why stock `tpm_crb` refuses this chip (re-confirmed on 6.12.118):**
(1) `crb_acpi_add()` returns `-ENODEV` for start method MEMORY_MAPPED
("Should the FIFO driver handle this?") — upstream master still does
this in `crb_acpi_probe()`; (2) `crb_map_io()` selects the control tail
by requiring `control_address` inside an ACPI MEM resource — this
firmware publishes `control_address = 0`, so no resource matches.

**The three patches** (full detail in `tools/tpm_crbmm/README.md`):
accept MEMORY_MAPPED in probe; in `crb_map_io()`, for MEMORY_MAPPED with
`control_address == 0` map head at the resource base and tail at
`base + 0x40`, then gate on INTF_ID (type == 1 and selector == 1, low
u32 at offset 0x30 — `ioread64` is not exported on x86) returning
`-ENODEV` otherwise; register as ACPI driver `tpm_crbmm` (stock
`tpm_crb` is already registered). Buffer PAs/sizes are *read* from the
loc0 tail (firmware-programmed `0xFED40080`/`0x800`, §10.54) and mapped
MMIO — the driver allocates no RAM command buffer on this path.

**Live result — the kernel can now drive CRB mode:**

- Probe passed the gate (`INTF_ID=0x1027911`), requested loc0, CMD_READY,
  mapped `FED40080` cmd/rsp, registered `/dev/tpm1` (no `tpmrm` node:
  resource-manager setup is skipped when bootstrap fails, below).
- **Bootstrap hiccup:** the first core command (`tpm2_get_timeouts`
  GetCapability inside `tpm_chip_bootstrap`) timed out after ~750 ms;
  core logged "TPM in field failure mode, requires firmware upgrade",
  set `TPM_CHIP_FLAG_FIRMWARE_UPGRADE`, disabled hwrng — and still
  registered the chip. Every later command through the same driver
  succeeded: `sudo TPM2TOOLS_TCTI=device:/dev/tpm1 tpm2_getcap
  properties-fixed` returned the full property set (NTC / NPCT75x /
  FW 7.2.2.0), and direct `/dev/tpm1` writes of vendor `213`/`204`/`216`
  returned the exact healthy baselines. Interpretation: cold first
  CRB invoke after the interface switch exceeds the core's initial
  750 ms (timeout-A) budget; it is not a mapping or protocol error.
  (Userspace tpm2-tools likewise printed one transient
  "timeout waiting for response" TCTI line yet completed rc=0.)
- Cleanup worked as designed: `rmmod tpm_crbmm` → `214/0x01` via
  raw-MMIO loc0 (`rc=0x000`) → `INTF_ID=0x00006100` → `tpm_tis` rebind →
  baseline exact via the new device nodes.

**Device renumbering side-effect.** After the unbind/bind round trip the
chip came back as `/dev/tpm1` + `/dev/tpmrm1` (not 0). Two fallouts:
(1) `tpm_re` transport auto-detect only tried `tpmrm0`/`tpm0` and falsely
reported "no kernel TPM" — fixed to fall back to the lowest
`/dev/tpmrm[0-9]*` then `/dev/tpm[0-9]*` (with unit tests); (2) stock
`tpm2-abrmd.service` hard-requires `dev-tpm0.device`, so it will not
start while renumbered. Restored for this boot with `/dev/tpm0 -> tpm1`,
`/dev/tpmrm0 -> tpmrm1` symlinks (devtmpfs-only; abrmd's ExecStart opens
`/dev/tpm0`) plus a local full-unit override
`/etc/systemd/system/tpm2-abrmd.service` (stock unit with the
`dev-tpm0.device` deps dropped, `Wants=dev-tpm1.device`, and an
`ExecStartPre` node-wait; delete the file + daemon-reload to restore
stock — an empty-assignment drop-in did not reset the deps on this
systemd). Reboot-safe: after reboot the real `tpm0` exists, symlinks
are gone, and the override behaves identically. A reboot also restores
selector 0 + lock 1 (§10.56) and stock numbering.

**Net:** MEMORY_MAPPED + CRB-selected NPCT75x is fully driveable by a
patched stock CRB driver — three small, contained changes, no protocol
surprises. This closes the last transport question from §10.55 (whether
`tpm_crb` could be made to work at all); the remaining bootstrap-timeout
quirk (first-command 750 ms) is the only rough edge, and it is benign
here because the chip registers anyway and subsequent commands succeed.

**Correction (§10.58, 2026-12-09):** two §10.57 details refined —
(1) the "Disabling hwrng" dmesg line is the upstream AMD quirk in
`crb_acpi_add()` (`CONFIG_X86` branch), not a consequence of the
field-failure flag; (2) the timed-out bootstrap command is not the
first CRB invoke overall but the first GetCapability *after SelfTest*
(see §10.58). V1 driver behaviour is unaffected by either correction.

## 10.58 Bootstrap timeout attributed: first post-SelfTest GetCapability; warm-up premise disproved (2026-12-09)

**Authorization.** "Keep exploring the CRB mode." Offline analysis first
(TPM2 table re-parse + 6.12.118 core source trace + warm-up driver v2
build), then an exact live sequence authorized: `tpmmmio` + abrmd stop +
dump; one `214/0x02`; unbind `tpm_tis`; insmod v2 (warm-up); read-only
tests; `rmmod`; one `214/0x01` via raw-MMIO loc0; rebind; baseline;
cleanup. Fallbacks unused.

**Warm-up result — premise disproved.** V2's `crbmm_warmup()` issued
three sacrificial GetCapability invokes (request → CMD_READY → invoke →
recv → relinquish) in probe, before bootstrap. All three completed in
~1 ms (`rc=25` = crb_recv length, positive). Early pre-bootstrap invokes
are *fast*. Bootstrap then reproduced §10.57 exactly: timeout log at
warm-up-end + 751 ms, "field failure mode", `/dev/tpm1` only. Slow
invokes are not a cold-switch property that sacrificial invokes absorb.

**Correct attribution (source trace, 6.12.118).**
`tpm2_get_timeouts()` sends nothing (sets fixed spec values;
`TPM2_TIMEOUT_A=750`, `TPM_MEDIUM=750`, `TPM_LONG=2000` ms).
`tpm_chip_start()` = locality + CMD_READY only. `tpm2_auto_startup()`:
SelfTest (TPM_LONG, 2000 ms) succeeded; then
`tpm2_get_cc_attrs_tbl()` first calls
`tpm2_get_tpm_pt(TPM_PT_TOTAL_COMMANDS)` — a GetCapability with the
750 ms TPM_MEDIUM budget — and *that* is the invoke that times out
(the "field failure mode" log is this function's error branch,
`tpm2-cmd.c`). Steady-state contrast: with v2 bound,
`tpm2_getcap commands` (113 entries, internally paged) completed in
26 ms total; vendor `213`/`204`/`216` exact. So the first invoke
immediately after SelfTest uniquely exceeds 750 ms — SelfTest leaves
this firmware either needing settle time or a fresh CMD_READY before
the next invoke (mechanisms not yet separated; the core issues
CMD_READY only in `tpm_chip_start`, never per-command).

**TPM2 table, exact layout** (`actbl3.h`): platform_class u16 @36,
control_address u64 @40 = 0, start_method u32 @48 = 6; 24-byte trailer
= TCG log area (min length `0x10000` @64, start `0xbb0bc000` @68).
Method 6 publishes no ACPI buffer addresses — the loc0-tail descriptors
(`FED40080`) remain the sole buffer source, as the driver assumes.

**V3 driver (built offline, not yet live-tested).** Based on v1 (warm-up
dropped): in `crb_send()`, MEMORY_MAPPED path now issues CMD_READY
before every invoke (stock reserves this for Pluton; slow/failed cases
logged with elapsed ms for attribution, failure tolerated) and raises
`chip->duration[TPM_MEDIUM]` to 15 s for GetCapability (core computes
its poll budget after `send()` returns, so this applies in-flight).
Builds clean against 6.12.118 headers
(`/tmp/opencode/tpm_crbmm3/tpm_crbmm.ko`, repo still carries live-proven
v1 until v3 is tested). Round-6 live test pending authorization.

Round-5 cleanup verified: switchback `rc=0x000`, `INTF_ID=0x00006100`,
baseline exact, numbering stable at `tpm1`/`tpmrm1` (existing symlinks
correct), `abrmd` active under the §10.57 local unit override.

## 10.59 V3 driver: per-invoke CMD_READY fixes bootstrap — clean probe, RM registered (2026-12-09)

**Authorization.** Exact round-6 sequence approved: `tpmmmio` + abrmd
stop + dump/baseline; one `214/0x02`; unbind `tpm_tis`; insmod v3;
read-only tests; `rmmod`; one `214/0x01` via raw-MMIO loc0; rebind;
baseline/symlink check; cleanup; abrmd restart. Fallbacks unused.

**Result — bootstrap completely clean.** Dmesg for the v3 insmod:

```
tpm_crbmm MSFT0101:00: MEMORY_MAPPED device selects CRB (INTF_ID=0x1027911); proceeding
tpm_crbmm MSFT0101:00: Disabling hwrng
```

No "Operation Timed out", no "field failure mode", and **no slow
CMD_READY logs** (v3 logs only `rc!=0` or >20 ms — none fired, including
for the first post-SelfTest invoke). Proceeding→registering took ~8 ms
total. `/dev/tpm1` **and** `/dev/tpmrm1` both registered (rounds 4–5 had
no `tpmrm`). Read-only verification through the RM: `tpm2_getcap
properties-fixed` correct, vendor `213`/`204`/`216` exact, and
`recover --check-only` healthy via the kernel CRB driver itself.

**Mechanism discrimination.** The two v3 changes were confounded by
design, but the timing logs separate them: every CMD_READY poll returned
in ≤20 ms (most ~1 ms), and the whole probe including SelfTest +
cc_attrs GetCapability finished in ~8 ms — far under the 750 ms budget
the bump raised to 15 s. The operative factor must therefore be the
CMD_READY *write* re-arming the firmware after SelfTest (the poll
acknowledges immediately once written), not extra poll budget: without
the write, the post-SelfTest invoke simply never starts (750 ms of
polling, then core cancel); with it, the invoke completes in ~1 ms.
The duration bump is retained as belt-and-braces (harmless: steady-state
invokes are ~1 ms either way). Firmware picture: `TPM2_SelfTest` leaves
the NPCT75x CRB engine in a state that silently ignores `ctrl_start`
until `ctrl_req.CMD_READY` is written again — a quirk stock `tpm_crb`
never hits on PTT/fTPM because those firmwares don't do this (and the
core only issues CMD_READY at chip-start).

**Cleanup** as rounds 4–5: switchback `rc=0x000`, `INTF_ID=0x00006100`,
`tpm_tis` rebind → `tpm1`/`tpmrm1` (symlinks correct), baseline exact,
modules unloaded, `abrmd` active.

**Repo state:** v3 source promoted to `tools/tpm_crbmm/` (README
updated); this closes the bootstrap quirk — the patched driver is now
indistinguishable from a stock-bind success (modulo the AMD hwrng
quirk, which is upstream behaviour). Remaining CRB unknowns are now
only cosmetic: whether the 15 s bump is ever needed (probably not,
given ~1 ms invokes), and Windows' MEMORY_MAPPED handling (offline
inaccessible). A reboot would be the next full-cycle test (stock
`provider` boot numbering + selector/lock reset), not a CRB question.

## 10.60 Gate protection is by resource claim first; S3 leaves CRB driver stale-bound but harmless (2026-12-09)

**Authorization.** Exact round-7 sequence approved: (A0) insmod v3 in
TIS mode + rmmod; (A) `tpmmmio`/abrmd-stop/dump/baseline; (B) one
`214/0x02`; (C) unbind `tpm_tis`; (D) insmod v3 + sanity; (E) deliberate
manual S3 (RTC wakealarm + `echo mem`) with driver bound, post-resume
dump + one timed read-only attempt; (F) cleanup with switchback only if
INTF_ID still selected CRB. Fallbacks unused; worst case (rmmod wedge →
reboot) did not materialize.

**A0 gate test — resource claim fires first.** With `tpm_tis` bound,
`insmod tpm_crbmm3.ko` failed probe with
`error -EBUSY: can't request region for resource [mem 0xfed40000-0xfed44fff]`
(`devm_ioremap_resource` in `crb_map_res`): the platform driver already
owns the MMIO region, so probe dies *before* the INTF_ID gate is
reached. `tpm_tis` was untouched, baseline healthy. So TIS-mode safety
is doubly protected — resource claim in the normal bound case, INTF_ID
gate when the resource is free but the chip still selects TIS (tis
unbound, no `214/0x02` yet). The gate's refusal line itself remains
unexercised live; exercising it needs an unbind-without-switch cycle
(noted as possible future micro-test, not done here). This refines
§10.57's "inspected-not-tested" gate row.

**S3 with CRB driver bound — TPM resets to TIS, driver goes stale,
nothing hangs.** Suspend (`tpm_pm_suspend` → `TPM2_Shutdown(SU_STATE)`
via CRB) completed without errors. On resume (deep S3, early wake):
`INTF_ID=0x00086100` — selector 0, **lock 1**: the TPM reset to its
boot personality (§10.56) despite the OS having a CRB driver bound;
BIOS does **not** restore CRB selection. Core `tpm_pm_resume()` is a
no-op ("BIOS already restored the TPM state"), so `tpm_crbmm` stayed
bound expecting CRB. The first post-resume RM command failed fast and
bounded: `__crb_request_locality` polls `loc_state` for mask `0x82`
(valid|assigned) which never matches TIS ACCESS semantics
(`0xffffffa1`) → two 200 ms `requestAccess timed out` warns, userspace
error in 0.4 s, no hang. The only write issued was `loc_ctrl`
REQUEST_ACCESS at +0x08 (overlapping TIS locality-request — benign;
nothing downstream was reached). Cleanup: `rmmod` clean (bounded
polls), `tpm_tis` rebind immediate, baseline byte-identical, numbering
`tpm1`/`tpmrm1`, `abrmd` active. No `214/0x01` needed post-S3 (already
TIS) — the authorized branch logic worked as designed.

**Operational conclusion.** Leaving `tpm_crbmm` loaded across S3 is
safe (no hang, no corruption) but useless: after any S3 the chip is
back in TIS+lock1 and the CRB driver is stale-bound until removed.
Practical flow: post-S3 either reboot (stock tis + numbering 0) or
`rmmod tpm_crbmm` + rebind `tpm_tis`; to use CRB again after S3 you
must re-switch (`214/0x02`) and re-insmod. A productionized driver
would need a custom PM-resume that detects the selector flip and
fails the chip gracefully — out of scope for this lab driver, recorded
here as the known limitation.

## 10.61 Round 8: INTF_ID gate refusal exercised live; duration-bump bisect — bump inert, dropped (2026-12-09)

**Authorization.** Exact round-8 sequence approved: (A) stop `abrmd`,
unbind `tpm_tis` while chip still TIS-selected, insmod v3 (gate test),
`rmmod`, rebind, baseline; (B) `tpmmmio` + dump/baseline; (C) one
`214/0x02`; (D) unbind `tpm_tis`, insmod v3a (CMD_READY-only, bump
removed); (E) read-only tests + bound-state dump; (F) `rmmod`, one
`214/0x01` via raw-MMIO loc0, rebind, baseline/symlinks, unload
`tpmmmio`, artifacts cleaned, `abrmd` restarted. Fallbacks unused.

**Phase A — gate refusal live.** With `tpm_tis` unbound and the chip
still TIS-selected (`INTF_ID=0x00086100`), insmod v3 logged:

```
tpm_crbmm MSFT0101:00: start method MEMORY_MAPPED but INTF_ID=0x86100 does not select CRB; refusing (FIFO driver territory)
```

probe failed `-ENODEV` (module loaded, device unbound); no locality
register was touched — the gate precedes `__crb_request_locality`
(source order verified pre-test). This closes §10.60's unexercised
branch: with `tpm_tis` bound, probe dies earlier on the MMIO resource
claim (`-EBUSY`, §10.60); with the resource free but TIS selected, the
INTF_ID gate refuses. `rmmod` + `tpm_tis` rebind immediate, baseline
exact, numbering stable (`tpm1`/`tpmrm1`).

**Phase D — v3a bisect.** V3a = v3 minus the GetCapability duration
bump (15 s), keeping per-invoke CMD_READY. Bootstrap was completely
clean without the bump: gate pass → `Disabling hwrng` in ~8 ms, no
timeout, no field-failure flag, no slow-CMD_READY logs, `/dev/tpm1`
and `/dev/tpmrm1` registered fresh from `tpm_crbmm`. Phase E through
the RM: full properties correct, `tpm2_getcap commands` = 113 entries,
vendor `213`/`204`/`216` exact; bound-state MMIO dump confirmed CRB
descriptors (`cmd_pa=rsp_pa=0xFED40080`, size `0x800`). **The bump was
inert** — settle-time was never the mechanism; the CMD_READY write
re-arming the firmware after SelfTest (§10.59) is the sole operative
fix. Repo `tools/tpm_crbmm/tpm_crb.c` promoted to v3a (source diffed
against live-tested module: comment-only difference; rebuilt clean,
vermagic matches).

**Cleanup** as rounds 4–7: switchback `rc=0x000` via raw-MMIO loc0,
`INTF_ID=0x00006100`, `tpm_tis` rebind, baseline byte-identical,
modules unloaded, `abrmd` active under the §10.57 local unit override.

**CRB exploration status.** All identified CRB questions are now
live-closed: switching (unauthenticated `214`, §10.53), transport
semantics + loc4 dead-end (§10.55/§10.56), kernel driveability
(§10.57), bootstrap quirk mechanism + minimal fix (§10.58/§10.59),
gate/resource protection live both ways (§10.60/§10.61), S3 behaviour
(§10.60), bump bisect (§10.61). Remaining items would need new
hardware/OS surfaces (Windows MEMORY_MAPPED handling, datasheet) —
offline-inaccessible. Further "keep exploring CRB mode" rounds should
motivate a specific new question rather than a standing authorization.

## 10.62 V4: stateless INTF_ID re-check makes post-S3 stale-binding fail fast (2026-12-09)

**New specific question (this round's motivation).** §10.60 left one
engineering item: after S3 the TPM resets to TIS while `tpm_crbmm`
stays bound (core `tpm_pm_resume()` is a no-op), producing opaque
`requestAccess` timeouts. §10.60 guessed a production driver would
need a custom PM-resume detecting the flip. Round 9 tested a simpler
mechanism: a **stateless per-command re-check** instead of any PM
callback.

**Offline prep.** (1) Re-checked torvalds/master `tpm_crb.c`
(2026-12-09): probe still returns `-ENODEV` for MEMORY_MAPPED
("Should the FIFO driver handle this?") — the MEMORY_MAPPED branches
in upstream `crb_map_io()`/`crb_send()` remain unreachable, and
upstream has since converted acpi_driver→platform_driver without
lifting the refusal. Patch 1 remains necessary. (2) V4 = v3a +
27-line hunk in `crb_request_locality()`: for MEMORY_MAPPED loc0,
re-read INTF_ID (offset 0x30, readable in both modes on this chip,
§10.60) before the locality request; if type≠1 or selector≠1, log a
ratelimited warn and return `-ENODEV` immediately. Built clean
against 6.12.118 headers. Design virtues: no PM callback (core
resume no-op left untouched; unregistering from resume would be
unsafe), stateless (auto-recovers if CRB is re-selected while bound),
probe path unchanged.

**Authorization.** Exact round-9 sequence approved: `tpmmmio` +
abrmd stop + dump/baseline; one `214/0x02`; unbind `tpm_tis`; insmod
v4; read-only sanity; manual S3 (RTC wakealarm + `echo mem`) with v4
bound; post-resume dump + one timed read-only attempt via
`/dev/tpmrm1`; `rmmod`; switchback only if still CRB-selected;
rebind; baseline/symlinks; cleanup; `abrmd` restart. Fallbacks unused.

**Result — both directions proven.** Normal path: silent re-check,
bootstrap ~9 ms, getcap + vendor `213`/`204`/`216` exact (no
regression). Post-S3: `INTF_ID=0x00086100` (TIS lock1, as §10.60);
the timed attempt failed in **9 ms** total with userspace `ENODEV`
(errno 19, vs round-7 `ETIME`/0.4 s) and dmesg:

```
tpm tpm1: INTF_ID=0x86100 no longer selects CRB (post-S3 reset?); failing fast
```

(twice, from the TCTI init retries; ratelimited thereafter) — and
**zero** `requestAccess timed out` lines. Cleanup: `rmmod` clean,
switchback correctly skipped (already TIS), `tpm_tis` rebind
immediate, baseline byte-identical.

**Refinement of §10.60.** The "custom PM-resume" guess is superseded:
selector-flip detection belongs in the request-locality path, not PM
callbacks. The remaining post-S3 limitation is now purely cosmetic
(chip stays bound-but-failing until `rmmod`/rebind rather than
unregistering itself) — acceptable for this lab driver, and arguably
preferable here since the stateless check self-heals on re-selection.

**Repo state:** v4 promoted bit-identical to `tools/tpm_crbmm/`
(live-tested source == shipped source); README patch list + live
results updated, upstream-master status re-verified in §10.62. CRB
mode exploration remains closed beyond this engineering hardening;
the next round again needs a specific new question.

## 10.63 Firmware-dump frontier revisited: XOR anomaly explained; CRB descriptors are RO (2026-12-09)

**Motivation.** The user resumed the objective "dump the firmware from
the TPM" and asked to think outside the box. Two untried host-side
angles were tested offline/live; both closed cleanly. No FUM/vendor
state-changing commands were sent (beyond the one authorized
`214/0x02`+`214/0x01` switch pair in the probe choreography); no boot
entries armed.

**Cross-version XOR anomaly — explained, no keystream reuse.** The
canonical payloads (§10.46) XOR to 0.81% identical bytes vs 0.39%
random (~32σ), which the November sliding-XOR tests (older framings)
had not seen. Residue analysis mod the 926-byte chunk stride resolved
it completely: residues 16–19 of every chunk are a **plaintext framing
field** (`00 00 {01|03} 8a`, chunk address/flag bytes, identical
across versions by construction; 252 chunks × 4 B ≈ the excess).
Everywhere else is exactly random (deciles 1–9: 0.33–0.42%; XOR IC
0.00392; longest identical run 5 B). No two-time pad, no nonce reuse
— §10.46's conclusion stands, now with the framing bytes identified.

**Legacy flash-read loose end — re-audited, conclusively dead.** The
first UEFI `tpmflash` deploy had a CPUID ECX/EDX swap bug and the
README left "corrected image not redeployed" open. Re-audit of the
physical multi-port probe logs (`TPMFLASHPROBE.TXT`,
`physical_TPMAGENT.TXT`, 2026-11-25) shows all three candidate pairs
(AMD `0x598/0x59C`, Intel `0x1618/0x161C`, ALT `0x0E00/0x0E04`) read
`0xFF` with `setup_tag r=-1` on the real host — the probe tested every
pair regardless of CPU selection, so the CPUID bug never mattered.
Ports are not populated/enabled here; a corrected re-boot cannot help.

**CRB descriptor writability probe — RO.** Creative angle: if the
loc0 tail `ctrl_cmd_pa_low` register accepted writes, the command
buffer window might be aliasable onto other internal memory. Probe
(`/tmp/opencode/crb_desc_probe.py`, raw MMIO via `tpmmmio`, locality
never requested, no invokes): snapshot `cmd_pa_low=0xfed40080`,
write-back same value (readback same), write `0xfed41080` (+0x1000) →
**readback `0xfed40080`: the register is read-only**. Restored/verified
identical; post-probe dump byte-identical; switchback + rebind +
baseline clean, no wedge, no S3 needed. Descriptor aliasing is closed
on this firmware (registers are hardware/firmware-locked, consistent
with the driver reading them as constants).

**Standing conclusion unchanged.** A plaintext dump of this unit's
on-die firmware still requires physical/internal-flash extraction
(user-provided hardware) or a key-bearing leak. Remaining user-side
option not yet exercised: board-level inspection for a companion
external SPI flash/test pads (falsifies/confirm the on-die assumption
for this specific board at zero host risk). Host-side, the avenue list
is now genuinely exhausted.

## 10.64 Frontier re-attack: within-image reuse excluded; chunk structure decoded; auth recovery shown orthogonal to dumping (2026-12-09)

**Motivation.** User resumed the dump objective asking to "think
outside the box." Three new offline angles were tested; all closed.
No TPM commands sent this round; TPM health verified unchanged.

**Within-image CTR keystream reuse — excluded by direct test.** §10.14
asserted per-chunk nonces, but the direct test had never been run on
the canonical payload: if chunk bytes 0–15 were ciphertext (not IV),
a reused keystream would make chunk-pair XORs structured. Chunk-pair
XORs (0^1, 0^2, 0^10, 5^9, 100^200, ciphertext region and full-chunk):
zero fraction 0.22–0.89% (random 0.39%, small-sample noise), XOR IC
0.00379–0.00401 (random 0.0039) — indistinguishable from random.
Per-chunk IVs are real; reuse exists neither within nor across images.

**Chunk structure fully decoded (refines §10.63).** The plaintext
residues 16–19 are a big-endian ciphertext-length field: 906 for all
full chunks, 394 for the last (232,840 = 251×926 + 414; last chunk
414 B total). Chunk layout: IV(16) ‖ len_BE32(4) ‖ AES-CTR ciphertext
(906/394). No tag inside the payload chunk. No exploitable structure
remains: IVs random per chunk per image, keystream blocks unique.

**The auth subtree is orthogonal to dumping — logical closure.**
The most tempting remaining host-side rabbit hole is recovering the
PLATFORM authValue (e.g., by analyzing the producer DXE in the local
16 MB BIOS dump `opencode/spi_dump.bin` — raw GUID-pattern search:
0 hits, expected since FV sections are LZMA-compressed; the earlier
extracted-module search already established the value itself is
absent). But even complete auth recovery **cannot yield a firmware
dump**: FUM setup/erase/write/commit is a write-only pipeline at
every authorization level; no read primitive exists behind auth
either (§7, §10.46). Auth recovery would only enable write-side
experiments (a different objective). Chasing it for the dump goal is
a category error — recorded here to close the subtree permanently.

**Advisory re-check.** SA-001/CVE-2021-32015 (unauthorized NV access)
affects NPCT75x TPM **1.2** firmware 7.4.0.0 — not this TPM 2.0
7.2.2.0 unit. SPDM enablement via `NTC2_PreConfig` (0x20000211) needs
the same PLATFORM auth and exposes measurements, not firmware.

**Net.** Host-side firmware-dump avenues: exhaustively closed
(command interface, FUM oracle, legacy I/O ports, descriptor
aliasing, CTR reuse/length structure, auth chain, advisories, web).
Remaining: user-side board inspection (external flash/test pads?) or
physical extraction hardware. The objective stays blocked on exactly
that, with no host-side step left to take.

## 10.65 Frontier re-attack II: exhaustive collisions, FU_5 decoded, wolfTPM/wolfSPDM enumerated, DevCapWIN audited (2026-12-09)

**Motivation.** User resumed the dump objective asking again to think
outside the box. Four further angles were executed to completion
offline; all closed. No TPM commands sent this round.

**Exhaustive IV/block collision test — none at any granularity.**
Across all three canonical images (762 chunks): 0 exact IV duplicates;
0 IV-prefix collisions at 4, 8, or 12 bytes; 0 duplicate aligned
16-byte ciphertext blocks among 42,672; cross-version chunkwise IV
XOR takes 251 distinct values (no constant relation). Combined with
§10.63 (cross-image) and §10.64 (within-image): CTR reuse is excluded
not just statistically but exhaustively at every granularity available
to an offline analyst.

**`FU_2.0_7.2.5.1_5.bin` fully decoded — package framing, nothing new.**
719,668 B, three command-stream segments (8-byte `d901…` headers), each
exactly: 1× `0x20000200` setup, 3× `0x20000201` erase, 252×
`0x20000202` write, 1× `0x20000203` commit. Erase ranges are identical
in all segments and give the update flash map: `[0x8A000,0xA1FFF]`,
`[0xA2000,0xB9FFF]`, `[0xBA000,0xC0FFF]`. Segment write-params contain
`sec1`/`sec2`/`sec4` respectively; segment 0 contains all 252 canonical
chunk IVs verbatim. This is the HP-style package layout of §10.14
(ciphertext chunks pre-framed as TPM commands), not a capture from this
unit and not plaintext. Useful residue: the flash-region map above,
recorded for any future physical-extraction planning.

**Public open-source implementations enumerated — no hidden readback.**
Fresh clones of wolfTPM and wolfSPDM: the entire public Nuvoton TPM 2.0
vendor surface is `TPM_CC_NTC2_PreConfig = CC_VEND+0x211` and
`TPM_CC_NTC2_GetConfig = CC_VEND+0x213` (`wolftpm/tpm2.h:327-328`); the
tree's FieldUpgrade wrappers are Infineon/ST33, not Nuvoton. wolfSPDM's
Nuvoton vendor commands are `GET_STS_` (4-byte reply: SPDM spec
major/minor + SPDMOnly lock byte) and `SPDMONLY` lock/unlock
(`src/vendor/spdm_nuvoton.c`). No firmware readout exists in the public
implementations either; SPDM enablement still routes through
`0x20000211` + PLATFORM auth.

**DevCapWIN host updater audited — no key, no host-side decryption.**
§10.50's outstanding recommendation executed on
`opencode/devcapwin/DevCapWINx64.EXE` (159,344 B): imports are
SHELL32/USER32/KERNEL32 (`CreateFileA`, `DeviceIoControl`) + ADVAPI32
privilege APIs only; strings show `/CapFile`, a runtime password prompt
(password supplied externally, cf. `Flash.cmd /pw:%1`), and shutdown
handling; binary scan finds no AES S-box, no SHA-256 constants, no
crypto imports. The tool streams the ciphertext CAPFILE to a driver —
it never possesses key or plaintext, consistent with on-die decryption.
The sweep's `driver.pe` is separately identified as an EDK2 EFI DXE
(`"Nuvoton TPM Device"`, `TIS_ERR_*` strings), already objdump-swept,
with no crypto/password strings.

**Net.** Every avenue named in §10.50–§10.64 has now been executed, not
just asserted closed: collisions exhaustive, FU package decoded, public
implementations enumerated, host updater audited. The firmware dump
remains blocked on exactly two things, both user-side: board inspection
(external flash / test pads around the NPCT75x) or physical extraction
hardware.

## 10.66 Frontier re-attack III: BIOS-dump copy, fwupd cache, ACPI strings, legacy config ports (2026-12-09)

**Motivation.** User again asked to think outside the box. Four
never-tested host surfaces were probed read-only; all negative. No TPM
commands sent; the only live touches were legacy port *reads* (inb) plus
standard SuperIO index-set/data-read ID queries with the index register
restored afterwards (lm-sensors-style, no device configuration changed).

**No second capsule copy in the BIOS flash.** Raw search of the local
16 MB `opencode/spi_dump.bin` for the 7.2.2.0 chunk-0 IV (16 B), chunk-0
first 64 B, FU segment-0 setup params (first 32 B), and a write-record
IV: 0 hits each. No uncompressed copy of the update payload exists in
BIOS flash (consistent with LZMA-compressed firmware volumes;
§10.64 raw-GUID result stands).

**fwupd/OS caches hold no payload.** `/var/lib/fwupd` + `/var/cache/fwupd`
contain only LVFS metadata and the daemon's own PKI — no capsule files,
no cached images. Nothing on this host ever stored a decrypted artifact.

**ACPI strings negative.** Strings audit of DSDT, all 11 SSDTs, and TPM2
for `nuvoton|npct|msft0101|tpm|FED4`: zero hits. No vendor SSDT methods
surface at strings level (the TPM2 table's MEMORY_MAPPED start method 6
was already parsed in earlier rounds).

**Legacy config ports absent.** `inb`: 0x2E=0x02, 0x2F=0xFF, 0x4E=0xFF,
0x4F=0xFF, 0x870/0x871=0xFF. Index-set ID reads at 0x2E/0x2F (regs
0x20/0x21 chip ID, 0x07 LDN) all return 0xFF — neither 0x2E nor 0x4E
hosts a SuperIO-style configuration space here (the stray 0x02 read on
the index port is an LPC latch artifact; index restored to 0x02).
NPCT75x configuration on this board is MMIO-only, and that space was
already fully dumped in prior rounds. No test-mode back door via
legacy ports.

**Net.** The set of "surfaces never actually looked at" is now empty to
the best of our knowledge: command interface, MMIO (incl. writability),
legacy I/O + config ports, BIOS flash, OS caches, ACPI, host updaters,
public implementations, and the payloads' cryptography at every
granularity. The dump objective remains blocked only on board
inspection / physical extraction hardware.

## 10.67 CRB descriptor writability completed: all tail regs RO; loc1–3 tails are identical mirrors (2026-12-09)

**Authorization.** User authorized this exact round after the offline
gap check: round 10 had tested only `ctrl_cmd_pa_low`; loc1–3 tails had
never been read; five loc0 tail regs were untested. Choreography was
round 10's proven sequence (one `214/0x02`, unbind `tpm_tis`, raw-MMIO
probe via `tpmmmio`, one `214/0x01` switchback, rebind, baseline,
cleanup, abrmd restart); no locality requests, no command-buffer
invokes.

**Loc1–3 tails — identical mirrors.** First-ever read of the loc1/2/3
tail blocks (+0x40…+0x6c): byte-identical to loc0 in every register
(`cmd_size=rsp_size=0x800`, `cmd_pa=rsp_pa=0xFED40080`, highs 0,
+0x40…+0x54 = 0xFFFFFFFF). Descriptors are global constants replicated
per locality, not per-locality state.

**Writability completed — all RO.** Each of the remaining five loc0
tail regs (`cmd_size` 0x58, `cmd_pa_high` 0x60, `rsp_size` 0x64,
`rsp_pa_low` 0x68, `rsp_pa_high` 0x6c) was snapshotted (all asserted
equal to expected values before any write), write-same tested, written
with a test value (`0x800→0x900`, `0→1`, `0xFED40080→0xFED41080`), and
read back: **every write failed to stick** — combined with round 10's
`cmd_pa_low`, the entire descriptor set is read-only. Restores verified
per-register and in a finally-sweep; post-probe dump byte-identical;
switchback/rebind/baseline clean, no wedge, no S3 needed.

**Net.** §10.63's aliasing closure is upgraded from sampled (1 of 6 regs)
to complete (6 of 6 regs, all localities read). Buffer-window aliasing
via descriptors is definitively impossible on this firmware. CRB
register-level exploration has no remaining writable surface; further
CRB work would need a new specific question (e.g., cancel semantics),
not more register surveying.

## 10.68 CRB ctrl_cancel probe attempted: command rejected pre-cancel (platform hierarchy), cancel still untested (2026-12-09)

**Authorization.** User authorized the exact round-15 sequence:
`tpmmmio` raw-MMIO loc0 invoke of TPM2_CreatePrimary (CC 0x131,
RSA-2048 template, platform hierarchy `0x4000000B`, attrs
`0x00030072`) with `CRB_CANCEL_INVOKE` (bit0 @tail+0x48) written at
+300 ms if still in flight; FlushContext cleanup if a primary was
created; round-10 switch choreography. No other live sends.

**New tail-register data (post-grant).** After REQUEST_ACCESS granted
(state 0x83, owner 0): `ctrl_req=0`, `ctrl_sts=0x2` (IDLE),
`ctrl_cancel=0`, `ctrl_start=0`, `ctrl_int_en=0`, `ctrl_int_sts=0`;
after per-invoke CMD_READY, `ctrl_sts` reads 0x0. Confirms §10.53's
observation that the tail block is valid only after locality grant,
now with complete values recorded.

**Outcome: window missed — command rejected in 8 ms.** CreatePrimary
returned `rc=0x185` (tpm2_rc_decode: "handle(1): hierarchy is not
enabled or is not correct for the use") with `ctrl_start` already
clear at +8 ms. The cancel bit was therefore never written, no primary
was created (no flush needed), and locality relinquished cleanly.
Small new finding: the **platform hierarchy is not usable for
CreatePrimary on this unit** (disabled or restricted by OEM policy);
owner/endorsement hierarchies were not tested with this command.

**Net / retry shape.** `ctrl_cancel` semantics remain untested live —
this round tested the template's hierarchy handle, not cancel. A retry
needs fresh per-action authorization because the command bytes change:
identical probe with `primaryHandle = TPM_RH_OWNER (0x40000001)`
(owner hierarchy is the remaining plausible CreatePrimary parent).
Everything else (choreography, timings, flush-on-success) stays as
authorized here. TPM state after the round: byte-identical baseline,
no wedge, no S3 needed.

**Correction (§10.76, 2026-12-09):** the handle sent here, `0x4000000B`, is
`TPM_RH_ENDORSEMENT`, not platform (platform is `0x4000000C`). The
`rc=0x185` therefore measured the *endorsement* hierarchy as disabled.
See §10.76 for the full handle correction.

**Correction (§10.77, 2026-12-09):** superseded in turn. Rounds 22–23
proved the `rc=0x185` here (and in §10.69) was a NO_SESSIONS marshaling
artifact (no auth session and a truncated parameter area), not a
hierarchy-enable measurement. The owner hierarchy the identical
marshaling rejected in §10.69 in fact creates primaries successfully
once marshaled correctly (§10.77). Endorsement enable state is therefore
*unmeasured* with a valid session, not measured disabled. See §10.77.

## 10.69 CRB ctrl_cancel retry: owner hierarchy also rejects CreatePrimary (rc 0x185); cancel pending after two attempts (2026-12-09)

**Authorization.** User said "continue" on §10.68's proposed retry:
identical round-15 probe with `primaryHandle = TPM_RH_OWNER
(0x40000001)` (poll window extended to 30 s; cancel still at +300 ms).

**Outcome: same fast rejection.** Locality granted (state 0x83, tail
values identical to round 15); CreatePrimary returned `rc=0x185`
in 5 ms — `tpm2_rc_decode`: "handle(1): hierarchy is not enabled or
is not correct for the use". `ctrl_start` never stayed set through
the cancel point; `ctrl_cancel` was never written; no primary created;
relinquish clean; switchback/rebind/baseline byte-identical; no wedge.

**Interpretation.** Both storage hierarchies (platform §10.68, owner
here) reject CreatePrimary with a hierarchy error as marshaled. The
decoder pointing at the handle (rather than an ATTRIBUTES/VALUE error
on the template) supports hierarchy-state as the cause: the plausible
deployment picture is OEM policy with platform+owner disabled and
endorsement left as the only CreatePrimary parent (modern
Windows/EK-centric provisioning). A grep of the dossier finds no prior
successful CreatePrimary on this unit to contradict either reading.
Template-attribute causes cannot be fully excluded from one rc, but
two different hierarchy handles failing identically makes pure
template error unlikely.

**Net.** `ctrl_cancel` remains untested after two authorized attempts;
the blocker is finding a *slow command this TPM accepts*, not the
cancel mechanism itself. Remaining variant, if pursued: endorsement
hierarchy (`TPM_RH_ENDORSEMENT 0x4000000C`), same RSA-2048 template —
a third command variant requiring fresh per-action authorization.
CRB otherwise remains closed at §10.67.

**Correction (§10.76, 2026-12-09):** `TPM_RH_ENDORSEMENT` is `0x4000000B`,
not `0x4000000C` (that is `TPM_RH_PLATFORM`), and §10.68 already sent
`0x4000000B`. The interpretation above is inverted: endorsement (§10.68)
and owner (here) are the disabled hierarchies; platform is enabled but
auth-gated (§10.75 account, handle-corrected in §10.76). No endorsement
retry remains — all three parents are now measured. See §10.76.

**Correction (§10.77, 2026-12-09):** superseded. The owner hierarchy is
enabled with empty auth: a correctly marshaled CreatePrimary under
`TPM_RH_OWNER` succeeds over both TIS (`/dev/tpmrm0`) and CRB loc0
(§10.77, rounds 23b–23e). The `rc=0x185` in this section was a
NO_SESSIONS marshaling artifact, and the symmetric endorsement result
in §10.68 likewise does not measure endorsement state (unmeasured with
a valid session). What survives from §§10.68–10.69 is only that those
particular sends tested marshaling, not `ctrl_cancel`. See §10.77.

## 10.70 Internal-memory accessibility: complete MMIO aperture sweep — no hidden blocks (2026-12-09)

**Authorization.** User asked to find whether the TPM's internal memory
can be dumped. After offline prep showed prior dumps sampled only ~15
offsets per 4 KiB locality page, user authorized a read-only sweep of
the full mapped 0x5000 window in TIS state (no interface switch, no
writes, `tpm_tis` stayed bound; `tpmmmio` loaded, abrmd stopped during,
then unloaded and abrmd restarted; baseline exact afterwards).

**Sweep result (5,120 words classified).** 97 known registers, 4,493
words read `0xFFFFFFFF`, 512 words in the loc0 buffer window
(+0x80…+0x87F) — all-FF in TIS mode (window decodes only in CRB mode,
and then holds host-supplied command/response data only) — and exactly
18 anomalous words: three patterns replicated identically in *every*
locality page:

- `+0x10 = 0x00000083` — locality status word not previously sampled
  (valid|assigned pattern, same in all localities; status, not storage);
- `+0xF00/+0xF04` — DID_VID/RID (`0x00fc1050`/`0xffffff01`) mirrored in
  every locality page, not just loc0 as previously dumped;
- `+0xF90 = 0xFFFFFF00` — single reserved/status word per page.

Every other gap (+0x1C–0x2F, +0x70–0x7F, +0x880–0xEFF, +0xF08… except
above, per-loc equivalents) reads all-FF: unimplemented address space,
no decoded storage. No zero-filled RAM-like regions exist either
(0 words read 0x00000000).

**Verdict on internal-memory dumping.** The host-visible memory map is
now exhaustive at word granularity: sampled registers are *all* the
registers; internal SRAM/flash is not reachable through the MMIO
aperture in either interface mode. Combined with §10.63–§10.66
(command interface, descriptors, legacy ports, config ports, BIOS/OS
caches all closed), there is no host-side path to internal memory.
The only untested variant — extending the mapping beyond 0x5000 to
check for decode past the five locality pages — was offered and not
authorized; it could at most reveal differently-placed registers,
not flash/SRAM contents, since the window that *does* decode contains
none. A plaintext internal-memory dump still requires physical
extraction hardware (or the board inspection for external flash /
test pads).

## 10.71 FUM setup-only replication: bit-identical to November probe, BAD_AUTH, no state change (2026-12-09)

**Authorization.** User named the FUM family (200/201/202/203/12f) from
§10.70's untried list and then explicitly authorized the setup-only
replication option (exact bytes/effects/recovery presented first; the
erase-probe option was offered with its brick risk and not chosen).

**Execution.** Offline prep extracted the canonical 302-byte setup
params from `NuvotonTpmDevCap.BIN` (script command #1 @0x5820; stored
312-byte command SHA-256 `02407501…` matches §10.15; params contain
digest `ba438def…`). One send over `/dev/tpmrm0` (abrmd stopped):
CC `0x20000200`, handle `TPM_RH_PLATFORM 0x4000000C`, empty
`TPM_RS_PW` session attrs 0, correct u16 TPM2B framing via
`tpm_re.wire`. Full wire command (329 B) SHA-256
`3cb30cc8dcde…` — **bit-identical to the November §10.15 probe**
(prefix `3cb30cc8…` recorded then). Response in 2 ms:
`8001 size=10 rc=0x9a2` (`BAD_AUTH`; tpm2_rc_decode: session 1
authorization failure without DA implications). No erase/write/commit/
`12f` sent. Post-send baseline (`204`/`213`/`216`) byte-identical;
abrmd restarted; TPM healthy.

**Conclusion.** Current firmware behaves exactly as in November:
setup is gated by the unknown PLATFORM authValue before any state
change, and an empty-auth setup touches nothing. This closes the
"retry setup" branch definitively — the remaining FUM unknowns
(erase/write/commit auth-gate ordering) stay untested by choice,
since testing erase ordering risks nonvolatile flash damage whose
recovery would need the same unknown authValue (§10.70 proposal
recorded the risk; user did not authorize it). FUM remains closed
for the dump objective: write-only pipeline behind unknown auth
(§10.64).

## 10.72 tpm2_clear (lockout) returns success but is partial on this firmware: NV survives, platform auth still set (2026-12-09)

**Authorization chain.** User asked whether the TPM needs provisioning,
then said "run tmp2_clear". Exact invocation was put back for
per-action authorization and user chose bare `tpm2_clear` (defaults:
authHandle `TPM_RH_LOCKOUT`, empty password auth — man page), TPM2_Clear
CC 0x126, one send via `/dev/tpmrm0`, abrmd left running.

**Pre-check (LUKS).** Root volume `/dev/nvme0n1p3` inspected first:
`cryptsetup luksDump` shows a single passphrase keyslot (slot 0) and
**no tokens**; `systemd-cryptenroll --list` shows no TPM2 slot. The
root LUKS volume is not TPM-sealed, so even a complete Clear could not
lock the disk.

**Clear outcome: exit 0, silent — but NV and platform auth untouched.**
After the send, baseline vendor reads (`204`/`213`/`216`) unchanged
(expected: config reads, not auth state). Read-only post-checks:
`handles-persistent` empty (but this was already empty before —
§10-era record — so not evidence), and `tpm2_nvreadpublic` still lists
**all three NV indices** (`0x1802006` 16 B,
`0x1c00002` 861 B, `0x1c0000a` 659 B; attributes/templates identical
to pre-Clear records). A spec-complete Clear deletes NV indices; this
firmware's lockout-path Clear evidently does not (or does not run to
completion and still returns success).

**Auth probe (two attempts, first invalid — marshaling error).** To
test whether hierarchy auths were reset, user authorized a
HierarchyControl no-op probe (platform handle, empty PW session,
enable=YES on already-enabled platform). Attempt 1 used CC `0x146`
by mistake (correct: `0x121` per `/usr/include/tss2` headers);
TPM returned `rc=0x95` SIZE (`tpm2_rc_decode`: "structure is the wrong
size"), baseline verified unchanged — invalid probe, no state change.
Attempt 2 (corrected CC `0x121`, otherwise byte-identical 32 B
command) returned **`rc=0x9A2 BAD_AUTH`** in 2 ms.

**Conclusion.** The platform authValue remains non-empty after a
returning-success lockout-authorized `TPM2_Clear`; NV indices also
survived. On this unit/firmware the lockout path of Clear is
**partial**: it does not deliver the spec's auth-reset/NV-deletion
effects (whether partial implementation or lockout-path semantics is
unresolved — one unit observation). The FUM gate therefore remains
exactly as §10.71 left it: platform-authorized Clear (`-c p`) is
circular (needs the unknown auth), and the only remaining Clear route
is BIOS physical-presence (setup menu), after which DXE would
presumably re-install its platform authValue at next POST anyway.
Provisioning-by-Clear is a dead end for the FUM/dump objective on
this machine; nothing about the TPM's measurable state changed
(baseline byte-identical throughout; abrmd restored; TPM healthy).

## 10.73 Reboot to BIOS firmware setup: completed, returned to OS, TPM readable state identical (2026-12-09)

**Authorization.** User said "reboot to bios"; exact command was put
back for per-action authorization (`sudo systemctl reboot
--firmware-setup`, UEFI present confirmed read-only first) and user
authorized it explicitly. Purpose: reach the BIOS physical-presence
route (§10.72) — the only remaining Clear path.

**Execution.** The authorized reboot command was issued; the agent
session/shell was interrupted by the reboot itself (no retry sent).
Post-restart verification (read-only only): uptime ~1 min at check,
`tpm2-abrmd` active, baseline `204`/`213`/`216` byte-identical to
pre-reboot, `tpm2_nvreadpublic` shows all three NV indices
(`0x1802006`, `0x1c00002`, `0x1c0000a`) with their pre-reboot names
and sizes, `handles-persistent` empty. No TPM commands beyond the
default-safe baseline reads were sent after the reboot, and no
platform-auth probe was repeated.

**Interpretation.** Observable TPM state after the firmware-setup
visit and return is identical to before. This is consistent with
exiting setup without changes; a BIOS-side Clear followed by DXE
re-creation of identical NV definitions at POST would be
indistinguishable from this read-only evidence, so no claim is made
either way about what was selected inside setup. Either way, per
§10.72 the DXE platform-auth installation at POST is the expected
steady state, and the FUM gate verdicts are unaffected.

**Correction (§10.73, 2026-12-09): user reports a TPM Clear was
performed in BIOS setup during this visit.** The identical post-boot
NV surface (same three indices, names, sizes) therefore indicates
DXE re-created the platform NV definitions during POST after the
clear (NV Name hashes the definition, not the contents), rather
than the clear having had no effect. Platform authValue state after
BIOS clear + DXE re-provisioning was not probed (§10.73 sent no
auth-bearing command); the steady-state expectation per
§10.46/§10.72 is that DXE re-installs its derived platform auth at
POST.

## 10.74 Post-BIOS-clear auth measured: platform authValue present again (DXE re-installs at POST) (2026-12-09)

**Authorization.** After the Correction (§10.73) recording the
user-reported BIOS TPM Clear, user authorized re-running the exact
§10.72 probe in the changed state: one HierarchyControl send
(CC `0x121`, handle `TPM_RH_PLATFORM 0x4000000C`, empty PW session,
enable=YES no-op), abrmd stopped during and restarted after. (First
attempt found `/tmp` wiped by the reboot — script missing, no send
occurred; script recreated bit-identically and the single authorized
send executed.)

**Outcome.** Response `rc=0x9A2 BAD_AUTH` in 2 ms; post-send baseline
byte-identical; TPM healthy. The platform authValue is **non-empty**
in the booted OS after the BIOS clear.

**Conclusion.** Whatever the BIOS Clear reset during setup, the
platform authValue present in the OS afterwards is set — consistent
with DXE re-installing its derived platform auth during POST (§10.46
mechanism), before the OS ever runs. There is therefore no
post-clear "empty auth window" reachable from the OS on this
machine: BIOS Clear → POST re-provisioning → OS sees the gate
closed, exactly as §10.71/§10.72 left it. Provisioning the platform
hierarchy into a known/empty state from the host is closed by
measurement (OS-side lockout Clear partial §10.72; BIOS Clear
overwritten at POST here). FUM remains closed for the dump
objective on both established grounds (§10.64 write-only; unknown
auth gate §§10.71–10.74).

## 10.75 CVE-2025-2884 probe: blocked at step 1 — endorsement hierarchy auth is non-empty (2026-12-09)

**Authorization.** User selected the CVE-2025-2884 avenue from the
outside-the-box scan, then authorized both trigger variants
("try both 1 and 2"): exact sequence presented first — endorsement
CreatePrimary → KEYEDHASH/HMAC key Create+Load → Sign triggers
(hashAlg `TPM_ALG_NULL` 0x0010, then `0xFFFF`) → FlushContext
cleanup; abrmd stopped during; hard-fault/power-cycle risk stated.

**Execution: stopped at step 1, nothing else sent.** CreatePrimary
(CC `0x131`, handle `TPM_RH_ENDORSEMENT 0x4000000C`, empty PW
session, RSA-2048 EK template as §10.68) returned
**`rc=0x9A2 BAD_AUTH` in 2 ms**. Per the presented abort rule the
sequence ended there: no Create/Load/Sign/flush sends occurred, no
objects were created (`handles-transient` empty), abrmd restarted,
baseline `204`/`213`/`216` byte-identical.

**New finding.** The endorsement hierarchy behaves differently from
the storage hierarchies: platform/owner reject CreatePrimary with
`rc=0x185` hierarchy-not-enabled (§10.68/§10.69), whereas endorsement
reaches the auth check and fails it — i.e. the hierarchy is enabled
but its authValue is **not empty-callable** on this unit (OEM
provisioning of the endorsement hierarchy as well, most
parsimoniously; a firmware policy-session requirement cannot be
fully excluded from one rc).

**Consequences.**
- *CVE-2025-2884 trigger unreachable here:* the `CryptHmacSign` OOB
  needs a loaded HMAC signing key; creation needs a primary parent;
  all three parents are now measured unusable from the OS
  (platform/owner disabled, endorsement auth-gated). `LoadExternal`
  of a public-only object cannot sign, so it does not substitute.
  The path reopens only if an endorsement/platform authValue is
  recovered by other avenues (BIOS capsule reversal, LPC capture —
  both presented in the scan, neither yet pursued).
- *CRB `ctrl_cancel`:* the endorsement-CreatePrimary slow command
  (§10.69's remaining variant) is likewise dead at the same first
  step — keygen never starts in any transport. Cancel remains
  untested and, via CreatePrimary, now unreachable on this unit.

**Correction (§10.76, 2026-12-09):** the handle sent here, `0x4000000C`,
is `TPM_RH_PLATFORM`, not endorsement (endorsement is `0x4000000B`, sent
in §10.68). The `BAD_AUTH` above re-measured the already-known platform
auth gate (§§10.71–10.74); endorsement auth state was not measured here.
The CVE/cancel unreachability conclusions survive with corrected
reasons. See §10.76.

**Correction (§10.77, 2026-12-09):** the unreachability conclusions are
withdrawn. Using the owner hierarchy (enabled, empty auth) with a raw
HMAC session, rounds 23b–23e created and loaded a KEYEDHASH/HMAC key
and reached both CVE-2025-2884 Sign triggers (`hashAlg` NULL and
`0xFFFF`) for the first time; both were cleanly rejected
`HASH(parameter 2)` with no hard fault. CRB `ctrl_cancel` was likewise
exercised live (`rc=0x909`). See §10.77.

## 10.76 BIOS capsule reversal: DXE platform auth is fresh random per Clear, never persisted — capsule route closed; hierarchy-handle corrections (2026-12-09)

**Scope: offline only, no TPM sends.** Source is the official Lenovo
`M47KT33A` capsule (`IMAGEM47.ROM`, SHA-256
`1c870b38b572033ec66cc6d59f32ebf368c91fa8b8260070b5d5855ab5ec634d`),
UEFIExtract dump, PE32 bodies disassembled with objdump:
`Tpm20PlatformDxe` (GUID `0718AD81-F26A-4850-A6EC-F268E309D707`, 77,088 B,
SHA-256 `6bab4d17fa48a714696f2ec880504f591c556832247ecbbf9e167533b554d5e7`),
`TcgPlatformSetupPolicy` (GUID `196CA3D8-9A5A-4735-B328-8FFC1D93D188`,
3,456 B, SHA-256 `ecb0f1b2f99d7c9c499e38d608d5fa4e70cd75a632d8841d2fe2f43ef6ae4cb8`),
`AmiTcgPlatformDxe` (GUID `A29A63E3-E4E7-495F-8A6A-07738300CBB3`, 35,616 B,
SHA-256 `3171b6327dcbf63f09d80e6e675c6f9e2486f144aa49080620074e32894eb501`),
`TcgDxeplatform` (GUID `2688B232-9C02-4C12-BE1F-857C0FF2AAE3`, 5,568 B,
SHA-256 `bfd558923180c8e46096a1e03fa5191dd8772a32a748e83137210d37b645a170`).

**Provisioning mechanism (`Tpm20PlatformDxe`).** The provisioning
callback at `0x1b7c` (callback table `0x10150[0]`, dispatcher `0x1c88`)
`LocateProtocol`s the SetupPolicy interface
(`bb6cbeff-e072-40d2-a6eb-bab75bde87e7`) via gBS+0x140. If the protocol
is present and its byte `+0x10` is 0, provisioning is skipped (Setup
disabled it); a `LocateProtocol` failure falls through with defaults.
Auth length is cached in the global WORD at `0x10160` (init `0xFFFF`):
on first use it reads protocol byte `+0x06` — `1` → `0x14` (20 B),
`2` → `0x20` (32 B), anything else or an unreadable protocol → `0x14`.
The sole call site of the fill helper `0x28c0` generates that many bytes,
then calls the `HierarchyChangeAuth` wrapper `0x2ab8` (CC `0x129`,
handle `TPM_RH_PLATFORM 0x4000000C`, **empty PW session** — session
builder `0x26fc` NULL-auth branch writes handle `0x40000009`, empty
auth/nonce — newAuth = `TPM2B_AUTH` over the stack buffer). The caller
discards the wrapper result. The sibling `HierarchyControl` path
(`0x2e90` → wrapper `0x2c78`, CC `0x121`, platform handle, empty PW)
disables endorsement `0x4000000B` iff byte `+0x16`==0, owner
`0x40000001` iff byte `+0x15`==0, platform `0x4000000C` iff byte
`+0x14`==0.

**Random source (helper `0x28c0`).** It `LocateProtocol`s
`EFI_TCG2_PROTOCOL` (`607f766c-7455-42be-930b-e4d76db2720f`; cached at
`0x10f18`), calls `GetCapability` (method+0x00, `Size=0x24`) and compares
the capability `ManufacturerID` at +0x18 against `0x494E5443` (`INTC`).
Intel match → local byte generator `0xefb4` (gRT `GetTime` mixed with
gBS `GetNextMonotonicCount`). Otherwise → `TPM2_GetRandom`
(tag `0x8001`, CC `0x17B`, `bytesRequested`=length) via `SubmitCommand`
(method+0x18), response-code checked at rsp+0x86, bytes copied from
rsp+0x8c. This unit's NPCT75x is not `INTC`, so the `GetRandom` branch
mints the auth.

**SetupPolicy protocol (`TcgPlatformSetupPolicy`).** Its init (`0x790`)
allocates the 0x28-byte interface and fills it field-by-field from the
AMI `Setup` variable (name `Setup`, GUID
`ec87d643-eba4-4bb5-a1e5-3f3e36b20da9`, 0x244 B, via gRT `GetVariable`);
method+0x20 (`0x34c`) re-syncs Setup↔interface and maintains
`TcgInternalSyncFlag`. Semantics: `+0x06` auth-length selector,
`+0x10` provision-enable, `+0x14/+0x15/+0x16` hierarchy-disable flags.
`AmiTcgPlatformDxe` locates this protocol and calls its +0x20 sync for
PPI/setup handling, but contains no TCG2 protocol and no
`HierarchyChangeAuth`/`GetRandom`/`HierarchyControl` command
construction; `TcgDxeplatform` contains neither GUID nor those CCs.
`Tpm20PlatformDxe` is the sole provisioning site among the TCG platform
modules.

**Persistence check: none.** After `HierarchyChangeAuth` the caller
(`0x1b7c`) only emits a debug print and returns; the wrapper only
`SubmitCommand`s. The generated bytes exist solely in the caller's stack
`TPM2B_AUTH` and are discarded — no `SetVariable` (gRT+0x58), no store
into the SetupPolicy interface, Setup, `TPMPERBIOSFLAGS`, or any PPI
variable on this path. Because the wrapper authenticates with an empty
PW session, installation can only succeed when the platform authValue is
already empty (post-Clear) — precisely the §10.74 observation; on later
boots the same attempt fails `BAD_AUTH` silently and the NV-resident
value persists.

**Verdict.** The installed platform authValue is fresh randomness minted
at the post-Clear POST (`TPM2_GetRandom` here), 20 or 32 bytes per the
Setup selector, never written anywhere host-readable. The BIOS capsule
therefore cannot recover it — deterministically or otherwise. The
capsule avenue is closed (disproved). The only theoretical recovery left
is bus-level capture of the DXE `HierarchyChangeAuth` during a
post-Clear POST (LPC tap), which per §10.64 would still not enable
firmware readout.

**Correction (§10.76) — hierarchy handles in §§10.68/10.69/10.75.**
EDK2 `Tpm20.h`: `TPM_RH_ENDORSEMENT=0x4000000B`,
`TPM_RH_PLATFORM=0x4000000C`, `TPM_RH_OWNER=0x40000001` (corroborated by
the `HierarchyControl` targets above). §10.68 sent `0x4000000B` labeled
platform — actually endorsement, `rc=0x185` = endorsement disabled.
§10.75 sent `0x4000000C` labeled endorsement — actually platform,
`rc=0x9A2 BAD_AUTH` = platform enabled with non-empty authValue
(consistent with §§10.71–10.74, no new endorsement finding). §10.69
(owner) stands. Corrected CreatePrimary map: endorsement disabled,
owner disabled, platform enabled-but-auth-gated — the inverse of
§10.69's interpretation. Surviving conclusions: CVE-2025-2884 remains
unreachable from the OS (platform parent auth-gated with unknown random
auth; endorsement/owner disabled), and CRB `ctrl_cancel` via
CreatePrimary is now measured closed for all three hierarchies, no
retry needed. Withdrawn: "endorsement authValue non-empty measured"
(§10.75) and "platform+owner disabled, endorsement only parent"
(§§10.68–10.69). This correction is offline (spec constants + DXE code);
no live sends were made or are needed for it.

**Correction (§10.77, 2026-12-09):** the hierarchy map in the paragraph
above is itself superseded by live measurement. Owner is enabled with
empty auth (successful raw CreatePrimary, rounds 23b–23e); platform
remains enabled-but-auth-gated (§§10.71–10.74, §10.75); endorsement is
unmeasured with a valid session (the §10.68 `rc=0x185` was a NO_SESSIONS
marshaling artifact, by symmetry with the owner result in §10.69).
The BIOS-capsule verdict of this section (fresh random platform auth,
never persisted) is unaffected. See §10.77.



## 10.77 Raw HMAC-session CreatePrimary/Create/Load works; CRB ctrl_cancel confirmed live; CVE-2025-2884 Sign triggers cleanly rejected (2026-12-09)

**Scope.** Rounds 22–23 (2026-12-09): raw, library-free TPM2 command
chains over `/dev/tpmrm0` (TIS) and CRB loc0 (raw MMIO), aimed first at
exercising `CRB_CANCEL_INVOKE` against a genuinely in-flight
CreatePrimary keygen and second at reaching the CVE-2025-2884
`CryptHmacSign` trigger condition (loaded KEYEDHASH/HMAC key, scheme
HMAC). The rounds were run under explicit authorization of the exact
scripts presented; the user then directed that non-breaking,
non-rebooting work proceed without per-action authorization prompts.
Scripts/logs in `/tmp/opencode/` (`cve2884_probe2.py` final SHA-256
`4240c3d3…`, `crb_cancel_probe2.py` SHA-256 `04ecd703…`); no firmware
readout resulted and the dump objective remains open.

**Round 22 — two marshaling bugs in our probes (not TPM behaviour).**
(a) `TPMS_SENSITIVE_CREATE` has no `sensitiveType` field; a spurious
leading field made CreatePrimary fail `rc=0x1d5 SIZE(parameter 1)` on
both transports. The correct both-empty encoding is the outer TPM2B
wrapping `userAuth` TPM2B + `data` TPM2B, i.e. `0004 0000 0000`
(libtss2-mu verified). (b) With that fixed, password-session
CreatePrimary returned `rc=0x3da INSUFFICIENT(parameter 3)` on both
TIS and CRB, with session attributes `0x00` and `0x01` alike
(`pw_attrs` discriminator), i.e. independent of the attrs byte.

**Round 23 root cause — missing parameter tail.** `TPM2_CreatePrimary`
and `TPM2_Create` take two further parameters after `inPublic`:
`outsideInfo` (TPM2B_DATA) and `creationPCR` (TPML_PCR_SELECTION).
Both empty they marshal to `0000` + `00000000` (6 bytes; libtss2-mu
`mu_check2.c` proof == the 6 trailing bytes ESYS appends in its
capture). Omitting them makes NPCT unmarshal hit end-of-buffer at
`outsideInfo`: `INSUFFICIENT(parameter 3)`, raised before any auth
check, on PW and HMAC sessions alike. The round-22 PW results were
therefore *not* evidence that this firmware demands HMAC sessions.
With the tail appended, our CreatePrimary parameter area is
byte-identical to the ESYS capture (131 B total).

**HMAC session — formula verified both directions.** Unbound/unsalted
(`tpmKey=bind=TPM_RH_NULL`, as ESYS sends): sessionKey is the empty
buffer, HMAC key is the entity authValue (empty in these probes),
`authHMAC = HMAC(cpHash || nonceCallerCmd || lastNonceTPM || 0x01)`
with `cpHash = SHA256(cc || Name(authHandle) || params)`. A read+write
`strace` capture of a benign `tpm2_createprimary`
(`/tmp/opencode/createprimary_capture2.log`, SHA-256 `40d3932d…`)
let us verify: our computed command HMAC MATCHES ESYS's captured
command HMAC, and the response HMAC
`HMAC(rpHash || nextNonceTPM || nonceCallerCmd || attrs)` with
`rpHash = SHA256(rc || cc || params)` MATCHES ESYS's captured
response. Nonce rolling from each response authArea is thus correct.

**SESSIONS response layout on this unit (corrects §5.2).** Byte-exact
against both the ESYS capture and our own round-23b run (554 B
CreatePrimary response):
`header || handles || parameterSize || params || authArea`, with the
response authArea being `nonceTPM2B || attrs || hmacTPM2B` and *no*
session-handle field. Our earlier `parameterSize`-first assumption
(and `tpm_re.wire.parse_response`'s offset-10 read) mispicked the
handle/nonce and aborted round 23b safely after a successful
CreatePrimary. NPCT transient handles descend from `0x80ffffff`
(first primary `0x80ffffff`, loaded child `0x80fffffe`); sessions are
`0x02000000`, `0x02000001`, …. `parse_response` now accepts
`num_handles` (default 0) and returns a `handles` tuple; tests cover
the handle-returning shape taken from this capture.

**Parent-Name fix (round 23c).** Create under a transient primary
failed `rc=0x98e AUTH_FAIL(session 1)` when the cpHash Name was hashed
from the creation *template* public (empty unique). The response-HMAC
check proved the nonce roll correct, isolating the Name: it must be
`nameAlg || H(returned outPublic)` with the unique field filled
(primary Name here `000b80a828…8f`, identical across runs — the owner
primary is deterministic). Fixed in the script; Create/Load then
succeeded.

**CRB cancel — confirmed live (round 23b).** `214/0x02` switch to CRB,
loc0 `StartAuthSession` ok, then CreatePrimary (owner, full 131 B
parameter area) genuinely entered keygen: still busy at +300 ms,
`ctrl_cancel=1` written at +0.301 s, invoke finished at +0.306 s with
`rc=0x909 CANCELED` (the dossier's first live CRB cancel). Session
flush `rc=0x000`, `214/0x01` switchback `rc=0x000`, baseline identical
afterwards, no S3 needed. Loc4 untouched throughout.

**CVE chain — trigger reached, cleanly rejected (rounds 23d–23e).**
Over `/dev/tpmrm0` with the HMAC session: CreatePrimary owner
(`0x80ffffff`, ~2.4 s, `rc=0x000`) → Create KEYEDHASH/HMAC-SHA256 key
(priv 158 B, pub 48 B, `rc=0x000`) → Load (`0x80fffffe`, `rc=0x000`) →
Sign with scheme HMAC, `hashAlg=TPM_ALG_NULL (0x0010)`:
`rc=0x2c3 HASH(parameter 2)` in 62 ms. A clean error response carries
no authArea nonce to roll, so round 23d stopped there; round 23e
restarted the session (new handle `0x02000001`, old flushed `rc=0x000`)
and sent `hashAlg=0xFFFF`: again `rc=0x2c3 HASH(parameter 2)` in
62 ms — no timeout, no hard fault, no wedge. Flush key/primary/
session all `rc=0x000`; `tpm2-abrmd` restarted; baseline
`204/213/216` byte-identical after; transient/session handle lists
empty.

**Corrected hierarchy/auth state.** Owner: enabled, empty auth
(raw CreatePrimary succeeds; consistent with `tpm2_tools`). Platform:
enabled, non-empty unknown auth (`rc=0x9A2`, §§10.71–10.74). Endorsement:
unmeasured with a valid session — the §10.68/§10.69 `rc=0x185` results
were NO_SESSIONS marshaling artifacts and measure no hierarchy state
(see Correction (§10.77) notes in §§10.68, 10.69, 10.75, 10.76).

**Verdict.** (1) CRB `ctrl_cancel` works on NPCT75x: aborts an
in-flight keygen in ~5 ms with `TPM_RC_CANCELED`. (2) The
CVE-2025-2884 construction (loaded HMAC signing key + Sign) *is*
reachable from the OS via the owner hierarchy — withdrawing §10.75's
unreachability conclusion — but on this unit/firmware (7.2.2.0) both
`hashAlg` variants tested are rejected at scheme validation
(`HASH(parameter 2)`) before any OOB behaviour; no fault observed.
Other key/scheme variants remain untested. (3) Raw HMAC-session
object creation is fully operational here, which also reopens nothing
for the firmware-dump objective: the vendor command set still
contains no readback primitive (§§10.46/10.64).

## 10.78 SPDM framing probe: raw `0x8101` FIFO packets rejected BAD_TAG; `216` is not an SPDM mailbox (2026-12-09)

**Question (reopened from §10.51(c), dropped when `214/0x02` proved to
be CRB).** `Cfg_H=0xf0` has the SPDM-enable bit clear (§10.1), yet SPDM
was only ever inventoried from public code and dismissed as "wraps the
same commands" (§10.6). wolfSPDM's TIS transport
(`opencode/wolftpm/src/tpm2_spdm.c`, `wolfTPM2_SPDM_TisIoCb`) sends raw
TCG-binding packets through the FIFO: 16-byte header `tag(0x8101 clear)
| size | connectionHandle | fips | reserved` (BE) + SPDM message.
Tested read-only, clear messages only (no GIVE_PUB/SPDMONLY/PSK/secured):
`GET_VERSION` (SPDM 1.2) and `VENDOR_DEFINED("GET_STS_", 4x00)` per
`spdm_nuvoton.c`, via `/dev/tpm0` with abrmd stopped
(`/tmp/opencode/spdm_probe.py`).

**Result: rejected.** Both packets answered in ~3 ms with a well-formed
TPM error packet `8001 size=10 rc=0x1e` (`BAD_TAG`). The write itself
succeeded and a response packet was returned, i.e. this is a
chip-generated rejection on the kernel-chardev path (the kernel returns
`-EINVAL` at write for locally rejected input; it does not fabricate
TPM response packets), not a local validation failure.

**Mailbox variant also rejected.** Bare `0x20000216` control: `rc=0x000`,
empty (baseline behaviour). `216` with the TCG-framed GET_VERSION (or
raw SPDM bytes) as parameters: `rc=0x95 SIZE` in both shapes
(`/tmp/opencode/spdm216_probe.py`). `216` is a no-parameter query, not
an SPDM transport mailbox on this firmware.

**Caveats / still open.** `connectionHandle=0` and version bytes
`0x12/0x13` were used as in wolfSPDM's clear flow; a raw-MMIO FIFO send
(bypassing the kernel chardev entirely, via tpmmmio) was not tested and
remains the definitive discriminator. SPDM on this LPC SKU may simply
be binding-defined only for the SPI/I2C transport variants (wolfSPDM's
tested Nuvoton boards are SPI daughterboards), with the `Cfg_H` enable
bit gating a responder this LPC build does not attach to its FIFO
parser. Either way: no SPDM surface is reachable on this unit as
probed, and §10.51(c) is closed on the kernel path. Post-probe
baseline byte-identical, abrmd restarted, no wedge.

**Outside-box avenues that remain (ranked, none yet pursued):**
1. *DPA/EM on the FUM AES-CTR decrypt.* Published FUM payloads must
   decrypt on any NPCT75x that installs them, so the AES key is
   family-global, not per-chip (§10.8). Chunk IVs are known, making
   AES-CTR keystream generation a textbook CPA target during a
   legitimate signed update (LPC traffic gives the trace sync). Needs
   probe hardware + an authorized update run; payoff is universal
   payload decryption, including the 7.2.2.0 image already on disk.
2. *LPC tap during a post-Clear POST.* DXE's `HierarchyChangeAuth`
   sends the fresh random platform authValue in cleartext over LPC
   inside an empty-PW-session command (§10.76). Capturing it would
   open FUM setup — the one TPM state never observed live (vendor
   props/`213`/`214`/SPDM behaviour inside update mode is unknown).
   Auth alone still yields no readback (§10.64), but it is also the
   sync trigger avenue 1 needs.
3. *hashAlg bug-class sweep beyond Sign.* `TPM2_Sign` validated the
   scheme hashAlg incl. `0xFFFF` (§10.77), but sibling commands taking
   a bare `hashAlg` (`TPM2_HMAC`, `TPM2_Hash`) were never probed. The
   CVE-2025-2884 pattern is exactly an unchecked alg-to-digest-size
   lookup. Wedge risk: needs explicit per-action go.
4. *MMIO beyond `0x5000`.* The one variant §10.70 explicitly left
   untested; read-only once `tpmmmio`'s mapping length is raised.
5. *Differential fuzzing vs the IBM simulator* using the now-working
   raw HMAC machinery (§10.77): parser deviations from reference are
   where this firmware's nonstandard choices (descending handles)
   already showed up once.
6. *`ctrl_cancel` as a glitch primitive* during decrypt-shaped
   commands (Import/ActivateCredential), where cancel was never
   targeted — only keygen (§10.77).
7. *GetTestResult blob differential* (§10.7): 44 small u32s
   (`0x29`–`0x34`) plus a tail; sampling before/after operations is
   read-only and could reveal whether it is a static test record or a
   moving internal counter channel.

## 10.79 Outside-box avenues register — documented in full (2026-12-09)

**Scope: documentation only, no TPM sends this round.** At the user's
direction ("document all"), the §10.78 ranked list is expanded here
into a standing register: for each avenue, the hypothesis, why the
existing closed verdicts do not already cover it, the cheapest
concrete test, prerequisites, and risk class. §10.78's SPDM probe
results stand as executed. Tether: *get on-die firmware out, or the
key that decrypts it, despite every documented read path being
closed.*

### A0. SPDM raw-MMIO FIFO discriminator (cheapest open item)

- **Hypothesis:** the §10.78 `BAD_TAG` was generated by the kernel
  chardev path, not the chip, and the chip would accept a `0x8101`
  TCG-framed packet written directly to its FIFO.
- **Why not closed:** §10.78 argued chip-generation from write/read
  behaviour but did not test the raw register path; the argument is
  strong, not definitive.
- **Cheapest test:** with `tpmmmio` loaded and abrmd stopped, drive
  loc0 directly (offsets per §10.47: ACCESS +0x00, STS +0x18,
  DATA_FIFO +0x24): request locality, write the 20-byte GET_VERSION
  packet byte-wise honouring burstCount, poll STS, read the response.
- **Risk class:** read-only intent; worst case `BAD_TAG` again or a
  wedged FIFO repaid by S3 (§10.52). **Yield if positive:** a live
  SPDM responder — `GET_MEASUREMENTS` (firmware-component digests),
  `GET_PUBK`, and a fuzzable pre-auth parser.

### A1. DPA/EM against the FUM AES-CTR decrypt (flagship physical)

- **Hypothesis:** the manufacturing AES key can be recovered from
  power/EM leakage while the chip decrypts a legitimate update.
- **Why not closed:** every key-recovery attempt to date was
  host-side (§10.8: 619 derived keys, all negative) or logical
  (§10.63–10.66 collisions/reuse). No physical measurement has ever
  been taken of this chip. The key *must* be family-global: payloads
  published by Lenovo decrypt on any NPCT75x that installs them, so
  one recovered key decrypts all canonical images (7.2.0.2, 7.2.2.0,
  7.2.5.1) offline.
- **Target specifics (§10.64):** chunk = `IV(16) ‖ len_BE32 ‖
  AES-CTR ciphertext (906 B full, 394 B last)`. IVs/counters are
  known — CPA against AES-CTR keystream generation (initial counter
  block = IV) needs no plaintext knowledge. Trace sync is free: LPC
  traffic carrying the replayable DevCap FUM commands (§10.65's
  decoded `FU_2.0_7.2.5.1` package) marks each write/commit.
- **Prerequisites:** shunt or EM probe on the TPM supply/decoupling
  network (board mod), oscilloscope/ChipWhisperer-class capture, one
  authorized legitimate update run (BIOS FMP path needs no OS-side
  auth). **Honest uncertainty:** whether NPCT75x implements AES in
  software on its internal core or a hardware accelerator is
  unpublished; HW-AES leakage is weaker/shorter but CPA-able with
  enough traces. EMFI (fault injection) is the parked variant.

### A2. LPC tap during a post-Clear POST (key-capture prerequisite)

- **Hypothesis:** the DXE-installed platform authValue can be read
  directly off the LPC bus at the one moment it exists in cleartext.
- **Why not closed:** §10.76 proved the bytes are generated by
  `TPM2_GetRandom` and sent via `HierarchyChangeAuth` under an empty
  PW session — i.e. the `TPM2B_AUTH` payload traverses LPC
  unencrypted — but nobody has ever observed the bus. Host-side
  recovery was exhausted (§§10.42/10.72–10.74); bus-side was never
  attempted.
- **Cheapest test:** logic analyzer (≥8 ch) on LAD[0:3], LCLK,
  LFRAME#, RST# at the TPM (QFN-32 — fly-wire/interposer work, the
  real cost), sigrok `lpc` decoder; perform BIOS Clear, capture the
  next POST, extract CC `0x129` payload.
- **Yield, stated honestly:** auth ≠ dump (§10.64 — FUM is a
  write-only pipeline). But first door: FUM setup entry puts
  the chip in update mode, a state never observed live (vendor
  props/`213`/`214` behaviour inside it unknown); door #2: it is the
  trigger/sync A1 needs; door #3: replaying a canonical signed
  update under observation. `0x211` PreConfig writes are already
  dead (`isLocked=0xaa`, §10.1) regardless of auth.

### A3. hashAlg bug-class sweep beyond Sign

- **Hypothesis:** sibling commands taking a bare `hashAlg` skip the
  validation `TPM2_Sign` demonstrably performs (§10.77: `0xFFFF` →
  clean `HASH(parameter 2)`).
- **Why not closed:** only Sign's `scheme.inScheme.hashAlg` was
  tested. Untested: `TPM2_HMAC` (CC `0x15B`: keyHandle ‖ message ‖
  hashAlg — the closest relative of the CVE-2025-2884 `CryptHmacSign`
  path), `TPM2_Hash` (CC `0x171`: data ‖ hashAlg ‖ hierarchy, needs
  no key at all — cheapest first), `TPM2_Quote`/`Certify` schemes.
- **Cheapest test:** reuse the §10.77 machinery (owner primary →
  loaded KEYEDHASH/HMAC key), one `hashAlg=0xFFFF` send per command,
  abort rules as in `cve2884_probe2.py`.
- **Risk class:** the one avenue here that can hard-fault the chip
  (the bug class's signature). Needs explicit per-action go; S3
  recovery proven (§10.52), power-cycle worst case.

### A4. MMIO sweep beyond `0x5000`

- **Hypothesis:** address space past the five locality pages decodes
  something other than the replicated mirrors or all-FF float.
- **Why not closed:** §10.70's sweep was bounded by `tpmmmio`'s
  `TPM_MMIO_LEN 0x5000` mapping; beyond-window behaviour was offered
  and not authorized, and remains literally untested.
- **Cheapest test:** raise the constant, rebuild the module, sweep
  `0x5000..0xFFFF` in small chunks classifying FF vs defined words.
- **Risk class:** read-only; undecoded LPC reads are expected to
  float (chips return all-ones), small hang risk mitigated by
  chunking. Expected yield is low (mirrors already plateau) but it
  closes the last literal gap in the memory-map verdict.

### A5. Differential fuzzing against the reference simulator

- **Hypothesis:** NPCT parser deviations from the IBM reference
  implementation cluster where its other nonstandard choices did
  (descending transient handles, §10.77) — and deviation = vuln
  candidate.
- **Why not closed:** every prior probe was single-target. No
  command has ever been diffed NPCT-vs-reference systematically.
- **Cheapest test:** install `swtpm` (not currently installed) or
  build IBM ibmtpm; harness sends identical raw commands to both,
  normalizes handles/nonces, diffs rc + response shape. Corpus:
  truncated/oversized TPM2Bs, exotic algs/curves/schemes, session
  attribute matrices — the §10.77 HMAC machinery is the reusable
  chassis.
- **Risk class:** simulator side free; live side restricted to
  malformed-but-rejectable sends with §10.77 abort rules. Pure
  offline prep (harness + corpus) needs no authorization at all.

### A6. `ctrl_cancel` as a glitch primitive (beyond keygen)

- **Hypothesis:** cancelling decrypt-shaped, multi-step commands at
  varied delays exposes partial-state or partial-decrypt behaviour
  that a clean completion never shows.
- **Why not closed:** cancel was exercised exactly once, against
  CreatePrimary keygen (§10.77). Import (decrypts a sensitive seed
  under the parent), ActivateCredential (RSA-decrypts a credential
  blob), and LoadExternal were never cancel targets.
- **Cheapest test:** CRB loc0 (`TPM_RC_CANCELED` proven, §10.77), cancel-delay
  sweep 10–500 ms against Import/ActivateCredential, health +
  repeat-operation diff after each. NV-write targets excluded by
  design (persistent state).
- **Risk class:** low for Import/Activate (no persistent TPM state
  until a subsequent Load the host chooses not to do); medium if a
  delay lands on a commit point — hence the target whitelist.

### A7. GetTestResult blob differential

- **Hypothesis:** the 225-byte diagnostic blob (§10.7) is not static:
  some fields track operations, giving a free side channel into
  internal test state.
- **Known anchor:** the u16 at blob offset 13 *is* vendor prop1, in
  lockstep (§9.18, §10.43) — so at least one field is a live counter
  (incrementing irregularly, +2 in ~55 s once observed; purpose
  unknown). The remaining run of small u32s (`0x29`–`0x34`) and the
  high-entropy tail are unidentified.
- **Cheapest test:** read-only `TPM2_GetTestResult` sampling
  before/after a battery (boot, SelfTest, CreatePrimary, suspend/
  resume, auth-failure attempts already on record) and diff field by
  field. Also settles prop1's tick source against `ReadClock`
  (§4.1's open suggestion).
- **Risk class:** read-only command, already in the default-safe
  spirit of the baseline set. Yield: counter semantics; possibly an
  operation oracle useful to A3/A6 abort detection.

### A8. Endorsement hierarchy with a valid session

- **Hypothesis:** endorsement enable/auth state, unmeasured since
  §10.77 voided the NO_SESSIONS evidence (§§10.68/10.69/10.76
  corrections).
- **Cheapest test:** one ESYS `tpm2_createek` (HMAC session, transient
  EK, flush after) — read-only in effect, no persistent change.
- **Yield:** closes the last hierarchy unknown; dump relevance is
  low (EK certify paths), completeness value high. Risk class:
  non-breaking.

### Consolidated open-threads register

| # | Thread | Origin | Status / gate | Cheapest next step |
|---|---|---|---|---|
| 1 | SPDM over FIFO, raw-MMIO discriminator | §10.51(c), §10.78 | Open; read-only | A0 |
| 2 | Endorsement hierarchy, valid session | §10.77 | Open; non-breaking | A8 (`tpm2_createek`) |
| 3 | MMIO beyond `0x5000` | §10.70 | Open; read-only | A4 |
| 4 | GetTestResult blob semantics (incl. prop1 counter purpose) | §10.7, §9.18 | Open; read-only | A7 |
| 5 | Vendor prop0 (always 0) / prop2 (`0x6060`, session-static) meaning | §4.1, §10.44 | Unknown | Long-run sampling vs operations, prop1 method |
| 6 | hashAlg validation on `TPM2_HMAC`/`TPM2_Hash` siblings | §10.77, §10.78 | Open; wedge risk | A3 (needs go) |
| 7 | FUM erase/commit auth-gate ordering | §10.71 | Gated: brick risk if probed blind | Only with A2 auth + valid signed image staged |
| 8 | FUM AES key recovery (DPA/EM) | §10.64, §10.78-A1 | Hardware | A1 |
| 9 | Platform authValue via LPC capture | §10.76, §10.78-A2 | Hardware | A2 |
| 10 | NPCT-vs-reference parser deviations | §10.77 | Open; offline prep free | A5 |
| 11 | Cancel-as-glitch on Import/ActivateCredential | §10.77 base | Open; low-med risk | A6 |
| 12 | `FIRMWARE_VERSION_2` composition into 7.2.2.0 | §1, Q6 | Unknown | Package naming already hints (`FU_2.0_7.2.5.1`); Nuvoton doc would settle |
| 13 | BIOS measurement log is 0 bytes | §2, Q5 | Unknown | BIOS measured-boot setting — reboot-class, not pursued |
| 14 | `214` selector mid-state behaviour | §10.51 | Superseded by CRB identification (§10.53) | Closed |

**Classification summary.** Runnable now under the standing
non-breaking instruction: A0, A4, A7, A8 (all read-only in effect),
plus A5's offline harness build. Needs an explicit go because a
wedge is a plausible outcome: A3. Needs hardware and board work:
A1, A2 (and A2 feeds A1). Needs auth first, hence A2: thread 7.
Everything host-side that could be closed by reading has been;
what remains is measurement, capture, or one careful fault probe.

## 10.80 A1 execution attempt: CPA dataset built and verified; capture blocked on absent instrument (2026-12-09)

**Directive:** user ordered "run A1" (register §10.79). Executed as
far as the environment permits. TPM healthy throughout (baseline
`213`/`204`/`216` exact, pre- and post-attempt); no FUM/update command
was sent — deliberately (below).

**Instrument inventory — negative.** USB tree on this host contains
only keyboard, mouse, webcam, headset and hubs. No oscilloscope, no
ChipWhisperer (the `cwutil` on PATH is AWS CloudWatch; the
`chipwhisperer` Python module is not installed), no Saleae, no
`sigrok-cli` binary (`tpm_re/sigrok.py` is annotation-parsing tooling
with no attached analyzer and no capture files on disk). There is
nothing to take a power/EM trace with. Board access (opening the
unit, probing the NPCT75x QFN supply network) is likewise user-side
physical work no host command can perform.

**Host-side prep — completed and verified.** New tracked tool
`tools/a1_cpa_prep.py` builds the CPA known-input dataset for a
canonical image: per chunk, IV (the CTR counter block 0, fully
known), ciphertext length, block count, per-chunk ciphertext
SHA-256, and the wire size of the matching `0x20000202` write in the
DevCap script (the LPC-carried burst is the per-chunk sync/trigger
marker). Datasets (gitignored `out/`):

- `out/a1/7.2.2.0/` (on-chip version's image,
  `6659e5c55beb02bf…`): 252 chunks, 14,332 AES blocks, IV₀ =
  `747cb390d44c7f9c0c85f58568f1b542`, write sizes 440..952 B matched
  1:1 against `NuvotonTpmDevCap.BIN`'s 252 writes.
- `out/a1/7.2.5.1/` (upgrade candidate, `7bae9f820f511f0a…`): 252
  chunks, 14,332 blocks, IV₀ = `571d88142aa6707d521e0251229e76d3`;
  the FU package carries 3×252 writes (three segments, §10.65) —
  first-segment sizes used.

CPA model: every block's AES input is known (block 0 = IV; later
blocks = IV incremented per CTR convention — block-0-only analysis
needs no increment-endianness assumption). Target intermediate:
`Sbox[IV[i] ^ key[i]]`, Hamming-weight model, 252 independent
known-input byte-occurrences per key byte.

**One-shot constraint (sequencing rule recorded).** This unit runs
7.2.2.0; the natural trigger run is an authorized update to 7.2.5.1.
The FUM setup version gate has never been observed live (§10.71),
so a re-run of the same version after success, or a downgrade, may
well be refused — plausibly exactly one decrypt pass is available,
ever, per direction. **Therefore the update must not be fired before
a capture instrument is attached, armed, and trigger-verified.**
Firing it now, uncaptured, would spend the one-shot for nothing.
A second unknown the capture itself must resolve: decrypt-on-write
(per chunk, 252 bursts synced by LPC writes) vs decrypt-at-commit
(one burst after the final write) — the trigger design differs.

**To actually execute A1, user-side:** (1) an oscilloscope
(≥100 MSa/s) or ChipWhisperer-class platform, plus near-field EM
probe or a shunt fitted on the TPM's VCC decoupling network — the
NPCT75x is a QFN on the mainboard (`11JQSASC00` / board `32E4`), so
this is probe-over-package or cap-work, not a header; an LPC
fly-wire tap (LAD/LCLK/LFRAME#) gives the cleanest trigger if
opened anyway; (2) trigger dry-run capturing an ordinary TPM command
(the `213` baseline reads) to prove alignment end-to-end;
(3) only then the authorized 7.2.2.0 → 7.2.5.1 update with capture
armed. Honest uncertainty stands (§10.79-A1): SW-vs-HW AES and any
countermeasures are unpublished; a single-pass budget makes (2)
non-optional.

**Status:** A1 prep complete; execution blocked on hardware +
physical access. Datasets and tool are committed/stashed ready for
whichever instrument arrives.

## 10.81 A0 executed: raw-MMIO FIFO send proves BAD_TAG is chip-generated — SPDM not on the LPC FIFO parser (2026-12-09)

**Question (A0, §10.79):** was §10.78's `rc=0x1e BAD_TAG` for
`0x8101`-framed SPDM packets generated by the kernel chardev path or
by the chip? §10.78 argued chip-generation from write/read behaviour;
a raw path test was the stated discriminator. User also confirmed no
physical-access avenues (A1/A2) are available on this unit; A1 stays
parked at its §10.80 prep state.

**Method.** `tpmmmio` loaded (prebuilt `.ko` matched the running
6.12.118 kernel), abrmd stopped. Loc0 driven directly bytewise
honouring STS (`DATA_EXPECT` checked per byte), per
`tools/tpm_mmio/locprobe.py`'s `fifo_send` pattern; harness at
`/tmp/opencode/a0_spdm_mmio.py` (SHA-256 recorded in session log),
full STS trace in `/tmp/opencode/a0_mmio.log`. Three sends, locality
requested/relinquished around each:

1. **CONTROL** bare `0x20000213`: `rc=0x000`, full 18-byte config
   response — raw FIFO path proven end-to-end on this run.
2. **TCG-clear GET_VERSION** (20 B, `8101…12840000`): FIFO accept
   clean (STS `0x84→0xc4` ready, per-byte `DATA_EXPECT` as expected,
   GO → `DATA_AVAIL`), response `8001 size=10 rc=0x01e BAD_TAG`.
3. **TCG-clear GET_STS_** (37 B): identical shape, identical
   `BAD_TAG`.

**Verdict: chip-generated, definitively.** The control proves the
bytes reached the TPM and the readback path works; the SPDM packets
were accepted into the FIFO with normal handshaking and rejected by
the chip's own tag check (`0x8101` is not a TPM command tag; the
parser expects `0x8001`/`0x8002` sessions). No kernel involvement was
possible on this path. Combined with §10.78 (`216` is a no-param
query, `SIZE` on parameters), there is **no SPDM surface reachable on
this LPC unit**: the `Cfg_H` SPDM-enable bit (§10.1) gates a responder
this SKU does not attach to its FIFO parser — consistent with SPDM
being defined for the SPI/I²C binding variants. §10.51(c),
§10.78's caveat, and register item A0 are all closed.

**Post-state:** module unloaded, locality relinquished after every
send (ACCESS returned to `0x81`), abrmd restarted, baseline
byte-identical (`213 …aaaa`, `204 0200001a`, `216` empty), no wedge.
**Register update (§10.79):** A0 → closed (disproved). Runnable-now
set shrinks to A4 (MMIO beyond `0x5000`), A7 (GetTestResult
differential), A8 (endorsement valid-session), A5-offline. A1/A2 →
parked: no physical access to this unit.

## 10.82 Standing directive: bypass the kernel entirely, always (2026-12-09)

**Directive (user, verbatim):** "from now on bypass the kernel entirely
always." Codified as AGENTS.md Hard Rule 5. Effective immediately for
all future rounds:

- **No TPM command bytes** travel `/dev/tpm0`, `/dev/tpmrm0`,
  `tpm2-abrmd`, or ESYS/`tpm2_tools`. The kernel chardev + abrmd stack
  is out of the loop for every live send, baseline check included.
- **Standard procedure:** stop abrmd → `insmod
  tools/tpm_mmio/tpmmmio.ko` → raw loc0 FIFO, bytewise honouring STS
  (the §10.81 harness pattern, from `tools/tpm_mmio/locprobe.py`) →
  relinquish locality → `rmmod` → restart abrmd. Health verification
  is a raw control send (bare `213`/`204`/`216`), not a chardev read.
- **Sole exception (explicit, narrow):** `tpm_re recover`'s built-in
  pre/post health probe still uses the kernel chardev — it is
  recovery tooling, not probe traffic — and S3 suspend is power
  management, not TPM traffic. If that exception ever matters, port
  the probe to the raw path rather than widening it.

**Why:** the kernel path forced §10.78's `BAD_TAG` attribution to be
argued rather than observed; §10.81's raw control settled it in one
run. Raw FIFO also exposes STS/locality state the chardev abstracts
away, and it is the only path that makes A4 (MMIO beyond `0x5000`)
possible at all.

**Consequence for the register (§10.79):** A8's cheapest test was
written as `tpm2_createek` (ESYS) — superseded. Under this directive
A8 becomes a raw HMAC-session CreatePrimary under
`TPM_RH_ENDORSEMENT=0x4000000B`, reusing the §10.77 machinery
(`cve2884_probe2.py` chassis, full outsideInfo+creationPCR tail).
A7 (GetTestResult sampling) and A4 are raw-native already. Nothing
else in the register changes.

## 10.83 A8 executed: endorsement hierarchy ENABLED with empty auth (2026-12-09)

**Question (A8, §10.79 register item 2, adapted per §10.82):**
endorsement enable/auth state has been unmeasured since §10.77
voided the NO_SESSIONS `rc=0x185` evidence in §§10.68/10.69/10.76.
Per the §10.82 kernel-bypass directive the test is a raw loc0 FIFO
HMAC-session `CreatePrimary` under `TPM_RH_ENDORSEMENT=0x4000000B`
(unbound/unsalted session, empty HMAC key — the §10.77 construction),
not ESYS `tpm2_createek`. Harness `/tmp/opencode/a8_ek_probe.py`;
full log `/tmp/opencode/a8_ek_probe.log`.

**Result: SUCCESS (1.784 s).** `rc=0x000`, primary handle
`0x80000000` returned with a full 554-byte response (RSA-2048 EK
template, attrs `0x30072`). A valid-session empty-key HMAC can only
be accepted if the endorsement hierarchy is **enabled with an empty
authValue**. Primary and session flushed (`rc=0` each); raw `213`
control byte-identical before and after; locality relinquished;
module unloaded; abrmd restarted. Nothing persistent changed (EK
creation is deterministic from the endorsement seed; no NV/auth
state touched).

**Corrected complete hierarchy state (supersedes §§10.68/10.69/10.75/10.76
maps as refined by §10.77):**

| hierarchy | enabled | authValue |
|---|---|---|
| owner (`0x40000001`) | yes | empty (§10.77) |
| platform (`0x4000000C`) | yes | non-empty, unknown (§§10.72–10.74) |
| endorsement (`0x4000000B`) | yes | **empty (this round)** |

**Dump-objective relevance:** none directly — an enabled empty-auth
endorsement hierarchy is the factory-normal state and grants no
firmware readout (§10.64). It is also the reason §10.75's
`BAD_AUTH` could never have been an endorsement measurement. The
register item is closed; the last hierarchy unknown is settled.
(One cosmetic difference noted: this raw-path primary drew handle
`0x80000000`; owner primaries via the chardev resource manager drew
descending `0x80ffffff…` per §10.77. Handle-allocation base differs
by path — recorded, not pursued.)

## 10.84 A7 executed: GetTestResult blob is a static record + prop1 counter; STS=0xFF idle phenomenon (2026-12-09)

**Method (raw loc0 FIFO throughout, §10.82).** Two harnesses:
`a7_gtr_diff.py` (stages S0 baseline / S1 +12 s / S2 after owner
CreatePrimary+flush / S3 after bad-HMAC CreatePrimary) and
`a7b_timed.py` (timed samples T0..T+30 s at 15 s spacing, settle-wait
+ retry added after harness desync — see below). Each snapshot:
`TPM2_GetTestResult` blob + `ReadClock` + vendor props 0..2.

**Blob verdict: static except the prop1 counter field.** All
successful snapshots (4 in run 1, 3 in run 2) are byte-identical
225-byte blobs — CreatePrimary, its flush, and a `BAD_AUTH` attempt
move **no field at all**. The only live field is the u32 at blob
offset 11 (`0x0000EA93`@60051 in run 1; u16 at offset 13 per §9.18),
which always equals vendor prop1 in the same snapshot. Between run 1
S0 and run 2 T0 (~84 s apart, ~50 commands sent in between) prop1
went 60051 → 60055 (+4); within run 2's T0→T+30 s window it was
constant while `ReadClock.clock` advanced 41.5 s. So prop1: not a
ms clock, not command-counted at this granularity (constant across
CreatePrimary in run 1), increments irregularly at roughly
+1 per ~20 s scale. Tick source still unidentified — same open
status as §4.1, now with tighter bounds. (Curiosity for the record:
`ReadClock.restartCount` advanced 1:1 with `clock_ms` deltas across
samples — NPCT's clock-info layout evidently reuses the tick counter
there; `safe=0`, `resetCount=0` throughout. Interpreted cautiously:
layout assumptions, not asserted semantics.)

**STS=0xFF phenomenon (harness-relevant, chip healthy).** Idle STS
can read `0xFF` (all bits, incl. `DATA_AVAIL`/`DATA_EXPECT`).
Run 1 S4/S5 and run 2 from T+45 s hit states where STS stuck at
`0xFF` under a continuously held locality: settle-waits timed out,
`CMD_READY` writes did not clear it, FIFO reads returned float
`0xFF`. In every case the TPM was **not** wedged: after relinquish +
fresh locality request, STS normalized to `0x84` and a raw `213`
returned the exact baseline (verified live twice). Practical rule
adopted: on stuck-`0xFF` STS, relinquish and re-request locality
rather than hammering `CMD_READY`. No S3 was needed at any point;
post-run baseline byte-identical.

## 10.85 Can firmware be dumped through the MMIO registers? No (2026-12-09)

**Question (user):** dump via the MMIO-mapped registers directly.
**Answer: no — and as of this round the last untested sub-gap (A4)
is closed too.**

What the aperture actually is: `0xFED40000` decoded by the LPC bridge
contains five 0x1000 locality pages of **control/status registers**
(ACCESS, STS, INT_CANCEL, INT_STATUS, CAPABILITY, INTF_ID, FIFO,
burst) plus the CRB register block and its host-RAM command/response
buffers (+0x80, descriptors hardwired `cmd_pa=rsp_pa=0xFED40080`).
Everything there is *host↔TPM signalling*, not storage: the firmware
executes from on-die flash that is never mapped into LPC space, the
TPM is an LPC slave with no bus-master/DMA path to move flash
contents anywhere, and `DATA_FIFO` is a byte pipe for commands — the
chip will only ever put command responses there.

Evidence, now complete over `0x0000..0x10000`:
- §10.70 round 17 swept the original `0x5000` window (5,120 words):
  97 known registers, 4,493 words `0xFFFFFFFF`, 0 zero words, buffer
  window all-FF in TIS, 18 anomalies = per-locality register mirrors.
  No code-like block anywhere.
- **A4 (this round, `a4_mmio_sweep.py`):** module temporarily rebuilt
  with `TPM_MMIO_LEN 0x10000` (source reverted after), abrmd stopped,
  read-only word sweep `0x5000..0x10000`: **11,264 words, all
  `0xFFFFFFFF`, 0 defined, 0 zero**. Nothing decodes past the
  aperture; undecoded reads float high exactly as expected.
  (Sanity: DID_VID@0xf00 read back `0x00fc1050` in the same session.)

So the MMIO map is fully enumerated end-to-end (0x0000–0xFFFF) with
no firmware-readable surface at any offset — register semantics
(§10.47), CRB descriptors (§§10.53–10.67), and raw sweeps (§§10.70,
10.85) all agree. Firmware extraction remains physical-only
(A1/A2, parked: no physical access to this unit). Register A4 →
closed (disproved).

## 10.86 Clarified MMIO hypothesis: an internal staging process — tested, none exists (2026-12-09)

**Clarification (user):** not flash mapped into host RAM, but an
internal TPM process that copies firmware into the registers/buffers
for the host to read — i.e. an undocumented address/data register
pair, a buffered readback window, or a command that stages flash
into the FIFO/CRB response buffer. Tested directly this round
(raw, abrmd stopped, `tpmmmio` loaded; enumeration harness
`/tmp/opencode/a86_defined_enum.py`):

**1. Defined-word enumeration (TIS idle, loc0).** Every non-`0xFF`
word in the page, complete list:

| offset | value | identity |
|---|---|---|
| +0x000 | `0xffffff81` | ACCESS (byte + float padding) |
| +0x008 | `0x0000008f` | INTF_CAPS low word (TIS) |
| +0x010 | `0x00000083` | locality status (§10.70 anomaly) |
| +0x014 | `0x30000697` | INTF_CAPS |
| +0x030 | `0x00006100` | INTF_ID |
| +0xF00 | `0x00fc1050` | DID_VID |
| +0xF04 | `0xffffff01` | RID |
| +0xF90 | `0xffffff00` | reserved/status (§10.70 anomaly) |

Eight words, all documented TIS registers. There is **no
address-select register, no data port, no buffer window register**
hiding anywhere in the aperture — and per §10.85 nothing at all
decodes past `0x5000`. (Loc1–4 pages read all-FF in this idle state;
their register mirrors appear under locality/CRB conditions per
§10.70 — state-dependent visibility, not extra storage.)

**2. Write-latch test.** Wrote `0xDEADBEEF` to a float gap (+0x900,
reads `0xFFFFFFFF`): readback `0xFFFFFFFF` — no latch, no hidden
storage cell listening. Undecoded space is truly undecoded, for
writes as well as reads.

**3. Command-triggered staging.** The only buffers the firmware
itself writes are the FIFO response path and the CRB response
buffer — both carry *command responses by construction*. The
complete command surface (§10.46) contains no readback: the three
safe vendor queries (`213`/`204`/`216`) return fixed 4–18-byte
values and reject any parameter (`SIZE`, §10.78) — there is no
offset/length addressing to stage a chunk against; vendor
properties are three fixed values (§4.1); FUM (`200`–`203`) is
write-only at every auth level (§10.64). A staging routine would
have to exist behind one of those, and each is exhaustively
characterised as fixed-response or write-only.

**Verdict.** No internal process on this chip/firmware copies
firmware into host-readable registers, buffers, or properties.
The register map is the standard TIS/CRB set with the entire vendor
surface living in command space — which is closed. This answers
the clarified hypothesis in all three of its possible forms.
Post-run raw `213` exact; module unloaded; abrmd restarted.

## 10.87 A5: differential parser/validation corpus vs libtpms — no divergence (2026-12-10)

**Goal.** With the register map (§§10.85–10.86) and the command
surface (§10.46) closed, the remaining host-side lever was
behavioural: drive the chip's command parser and parameter
validator with deliberately malformed and edge-case inputs and
compare every return code against a reference implementation.
A deviation would fingerprint a hand-rolled or forked TPM stack
(and possibly expose an unexpected code path); a clean sweep
characterises the firmware as spec-conformant on this surface.

**Method.** Harness `tools/a5_diff.py` (now tracked).

- **Reference:** libtpms 0.9.2 in-process via ctypes
  (`TPMLIB_RegisterCallbacks` + `TPMLIB_MainInit`), ephemeral
  manufacture. NVRAM callbacks return libc-`malloc`'d buffers
  (libtpms frees them itself), `TPM_RETRY (0x800)` means "no
  file". Startup (SU_CLEAR) and SelfTest both `rc=0`.
- **Device:** identical bytes over raw loc0 FIFO via
  `/dev/tpmmmio` (abrmd stopped, module loaded), bytewise STS
  handshake (`locprobe.py` pattern), §10.84 heal before every
  command, logs to a file with fsync per record (Hard Rule 4).
- **Corpus, 53 items:** 33 plain commands plus 20
  `CreatePrimary` variants under a real HMAC session
  (`StartAuthSession` RH_NULL/RH_NULL, SHA-256, empty sessionKey;
  `cpHash = SHA256(cc ‖ handle ‖ params)`, HMAC key = entity
  authValue = empty).
  - plain: GetCapability over caps `0..8`, `0x100`,
    `0x80000000`; count `0`/`0xFFFF`; truncated parameter area;
    ReadClock / GetTestResult garbage; SelfTest(`2`); Startup
    again; GetRandom `0`/`0xFFFF`; PCR_Read bad hashAlg,
    3-byte-FF selection, `0xFFFF` count; NV_ReadPublic bad index;
    FlushContext `0xDEADBEEF`; StartAuthSession variants (bad
    type, bad hash, bad sym, nonce lengths 0 and 33, bad bind,
    tpmKey=owner) and a valid control.
  - hmac: CreatePrimary under owner with RSA type/nameAlg/keybits
    `0/1024/2048/4096/0xFFFF`, exponent 3, sym keybits/mode
    `0xFFFF`, scheme `0xFFFF`, attrs all-ones and sign-bit; ECC
    curve `0xFFFF`, kdf `0xFFFF`/NULL, scheme `0xFFFF`/NULL, and
    a valid control.
- **Comparison:** return codes normalised; format-one codes mask
  the parameter/handle-number bits (8–11) so both sides match when
  they merely blame different parameters.

**Result.** Two consecutive full runs, identical output:

    SUMMARY total=53 diffs=1 ['getcap-cap0x100']

The single divergence is GetCapability(`0x100`, the vendor
property capability): libtpms returns `TPM_RC_VALUE(param 1)`
(unknown capability), the NPCT75x returns `SUCCESS` with its
three vendor properties (`0x20000204/213/216`, §4.1). Expected:
the vendor capability is a Nuvoton extension the reference has no
reason to implement. Every malformed input produced the same rc
semantics on both sides — e.g. `rsa-keybits0` and
`rsa-keybits4096` both `VALUE(param 2)`, `ecc-curveFFFF` both
`CURVE(param 2)`, SAS with bad type/hash/sym identical, flush of
`0xDEADBEEF` identical.

**Controls.** All items that must succeed do succeed on both
sides: `rsa-valid-control` (2048), `rsa-keybits1024`,
`ecc-valid-control`, `ecc-kdfNULL`, `ecc-schemeNULL`,
`sas-valid-control` → `SUCCESS`.

**Methodology caveat (worth keeping).** The first runs were
meaningless. A wrong `TPMT_RSA_SCHEME`/`TPMT_ECC_SCHEME`/
`TPMT_KDF_SCHEME` union encoding (emitting the details field even
when the selector is `TPM_ALG_NULL`) made *both* sides reject the
"valid" controls identically, and the diff still reported MATCH.
Differential testing proves absence of divergence, not absolute
correctness — a malformed control hides template bugs. Ground
truth was captured from `tpm2-tools CreatePrimary` against swtpm
(`SWTPM_IO_Read` trace) and matched byte-for-byte:

| template | bytes (26 B each) |
|---|---|
| RSA | `0001 000b 00030072 0000 0006 0080 0043 0010 0800 00000000 0000` |
| ECC | `0023 000b 00030072 0000 0006 0080 0043 0010 0003 0010 0000 0000` |

Two subtleties fall out: (a) a NULL scheme serialises to its two
bytes alone — the details field exists only for non-NULL
selectors; (b) the empty ECC `unique` is **4** zero bytes, not
the spec-minimal 2 — libtpms rejects the 24-byte form with
`SIZE(param 2)`, and swtpm emits the 4-byte form, which the
reference accepts (`rc=0`).

**Transport stability (§10.84 follow-up).** Intermittent post-GO
no-response on HMAC items was resolved by: retrying only when GO
was never written (never re-send a possibly-executed command),
filtering `STS=0xFF` in every wait mask, healing before each
command, and a 20 s response timeout. Two full 53-item runs then
completed with the identical SUMMARY; post-run control `213`
`rc=0` and relinquish `ACCESS=0x81`.

**Verdict.** A5 → closed: no parser or parameter-validation
divergence from libtpms 0.9.2 in a 53-item malformed-input
corpus, apart from the documented vendor-property capability.
Firmware 7.2.2.0 behaves like a reference TPM 2.0 stack on this
surface, so no parser bug is available to leverage for firmware
readout; extraction remains physical-only (A1/A2 parked), and A6
(cancel-as-glitch) is the next behavioural probe.
Safety: raw FIFO only, abrmd stopped for the runs, module
unloaded and abrmd restarted afterwards.

## 10.88 A6 cancelled-decode: CreatePrimary over CRB with validated handle; session lifecycle; nonce-freshness (2026-12-10)

**Context.** Earlier A6 harness runs failed with `0x984 VALUE (session 1)`
on `CreatePrimary` and with garbage session handles
(`0xfaededd7`, `0x9a058255`) returned from `StartAuthSession`. Two
independent bugs were present in the harness, not in the chip:

1. **CRB response payload offset.** `Crb.invoke`
   read the response tail at `0x90` (0x80+16) instead of `0x8a`
   (0x80+10), dropping the first 6 bytes of the payload. The field
   read as the session handle was really the first 4 bytes of
   `nonceTPM`; the "handle" therefore appeared random.
2. **Capability echo read as count.** `parse_handles`
   read `GetCapability(CAP_HANDLES)` at offset 11 as count, but the
   response is `moreData(1) || capability(4, echoed) || count(4) ||
   handles`. The echoed capability (`0x00000001`) was read as
   count=1, and the real count was read as a bogus handle (= number
   of loaded objects), producing the earlier "session census"
   (`count=2, handle 0`) artefact. No sessions ever leaked.

**Method.** Harness `tools/a6_cancel.py` (now tracked), all TPM traffic
raw loc0 via `/dev/tpmmmio` (standing directive §10.82): stop
`tpm2-abrmd` → insmod `tpmmmio` → send → relinquish → rmmod → start
abrmd. `parse_session` now validates: handle
`0x02000000`..`0x02FFFFFF`, `nonceTPM` size 16..64, response length ≥
16+n; on mismatch the harness scrubs session slots and retries
(≤4 attempts). `newsess()` generates a fresh random `nonceCaller`
per call.

**Nonce-freshness diagnostic (`/tmp/opencode/a6_diag.py`).** Variants:
- A. HMAC session, fresh random command nonce → `CreatePrimary rc=0`
  in 2.287s, handle `0x80000000`.
- B. HMAC session, reuse the `StartAuthSession`
  `nonceCaller` as the command nonce → `rc=0` in 2.267s.
- C. Password session (`0x40000009`) → `0x95 SIZE` (expected; not the
  HMAC path).

Variant B succeeding disproves the nonce-reuse hypothesis for the
earlier `0x984`. Per TPM 2.0 library spec, the HMAC is
`HMAC(cpHash || nonceCallerCmd || lastNonceTPM || 0x01)`; this chip accepts
both a fresh `nonceCallerCmd` and the session-creation `nonceCaller`
value — consistent with correct behaviour. The nonce-freshness
hypothesis is **downgraded**: `0x984` came from the garbage handle
produced by the offset bug, not from nonce reuse. The
Nonce-freshness rule is not enforced as a freshness check on this
chip (at least for a single reuse immediately after creation).

**ReadClock constant correction.** `CC_READCLOCK` was `0x17E` in the
harness; that is `PCR_Read`, which demands a selection parameter and
returned `0x1DA INSUFFICIENT (parameter 1)`. The corrected constant
is `0x181`; raw TIS probe: `0x181` → rc=0 (35B), `0x17E` → rc=0x1DA.

**Live A6 cancellation run (`tools/a6_cancel.py`): OK.**

- TIS→CRB switch (`214/0x02`, authorised) → `INTF_ID=0x01027911`,
  selector=1.
- `CreatePrimary` ×3 (storage parent, EK, AK) over CRB with validated
  session handle → rc=0, handles `0x80000000`/`0x80000001`/`0x80000002`,
  durations 2.322s / 1.745s / 5.397s.
- `MakeCredential` → blob 68B, secret 256B returned.
- `ActivateCredential` baseline: 3/3 rc=0, median 0.0736s,
  credential matches.
- Cancel sweep: 8 points — 6× `0x909 CANCELED` (at 3.7, 11.0, 22.1,
  33.1, 44.2, 58.9 ms; `latched=True`, `done=True`), then rc=0 at
  73.6 ms and 95.7 ms (cancel after completion). Replays rc=0,
  credential matches; no credential bytes in the CRB data area
  during cancel; sessions flushed cleanly; transient census stable.
- Latched-cancel-bleed: cancel completed → next
  `ReadClock` rc=0 (no bleed).
- Keygen control: `CreatePrimary` timed 2.309s; cancel at 1.154s →
  `0x909 CANCELED`; following `CreatePrimary` rc=0 (engine healthy).
- Final census: `transient=[] sessions=[]`.
- CRB→TIS switchback (`214/0x01`) → `INTF_ID=0x00006100`, selector 0,
  lock 0.
- Baselines byte-identical: `213` =
  `ffffa700fbff7ffffbfffffffbf0ffffaaaa`, `204` = `0200001a`,
  `216` empty.

Two earlier failed runs are explained by the two harness bugs above;
the final run(`harness_rc=0`, 27 RESULT OK lines, no FAIL/SUSPECT)
is the clean record. The 170+ StartAuthSession invokes in the
response-read stress (`crb_stress.py`) are consistent with correct
handling once the payload is read at the right offset; the garbage
handles seen once (immediately after the forced S3 reset) are treated
as a one-shot transient, hence the validation+scrub-retry in the
harness.

**GetCapability layout (corrected).** Response:
`moreData(1) || capability(4) || count(4) || data`. With zero objects
the chip returns `count=0` followed by nothing (response length 15+4),
not a `handle=0` entry.

## 10.89 A9 executed (partial): capability census + response-shape diff; prop1 and nonceTPM verdicts; new-avenues register B (2026-12-10)

**Trigger.** "Open new avenues, be creative" — audit of §10.79 found
A3 (hashAlg siblings) still the only deliberately-open live thread.
This round ran a read-only/transient batch (`/tmp/opencode/a9_probe.py`,
`a9_probe2.py`; abrmd stopped, `tpmmmio` loaded, TIS loc0 FIFO,
cleanup verified: module unloaded, abrmd active) plus offline
shape-diff analysis vs libtpms 0.9.2 (A5 chassis, `tools/a5_diff.py`).

**Capability census (new complete data).**

- `ALGS`: 24 entries, 6 B each. Present: RSA, SHA1, HMAC, AES, MGF1,
  KEYEDHASH, XOR, SHA256, SHA384, RSASSA, RSAES, RSAPSS, OAEP, ECDSA,
  ECDH, ECDAA, SM2(0x1C), 0x20, KDF1_SP800_56A(0x22), KDF2(0x23), ECC,
  SYMCIPHER, CAMELLIA(0x41), CTR. Absent vs libtpms: TDES (0x0003) and
  SHA512/SM3 entries.
- `COMMANDS`: first page 32 entries byte-identical to libtpms,
  including per-command attribute bits in the upper half (e.g.
  `0x0440011F` NV_UndefineSpaceSpecial, `0x012000131`
  CreatePrimary). Chip omits TPM_CC_ClockRateAdjust (0x12C) from the
  first page. **The upper bits are spec-conformant** — identical on
  the reference — falsifying the "Nuvoton marshaling quirk"
  hypothesis (see Interrupt below).
- `ECC_CURVES`: 3 entries, 2 B curveIDs: NIST_P256 (0x0003),
  NIST_P384 (0x0004), BN_P256 (0x0010). Also byte-conformant with the
  reference encoding; libtpms simply advertises 8 curves.
- `PCRS`: 3 banks — SHA1 (PCRs 0–23), SHA256 (0–23), **SHA384 with a
  zeroed selection** (`000c 03 000000`). No SHA512 bank. Live check:
  `PCR_Read`(SHA384, PCR0) → `0x1C4` (CAPABILITY): the bank is
  advertised but no PCRs are allocated.
- `TPM_PROPERTIES`: 46, 0x100–0x12E minus 0x115 (values in
  `/tmp/opencode/a9_probe2.json`). Headlines: FW1 7.2.2.0
  (`0x70002`), FW2 2.0.0.0, `TOTAL_COMMANDS=113` =
  `LIBRARY_COMMANDS=104` + **`VENDOR_COMMANDS=9`** (libtpms:
  110 + 0), `ACTIVE_SESSIONS_MAX=64`, `MAX_DIGEST=48` (SHA-384),
  `CLOCK_UPDATE=0x400000` (libtpms 0x1000), `MAX_COMMAND/RESPONSE
  _SIZE=0x800`, `CONTEXT_GAP_MAX=0xFF`.
- `PP_COMMANDS` = [0x12D ClearControl]; `AUDIT_COMMANDS` = [0x140
  HashSequence]; caps 0x9/0xA/0xB/0xC unsupported
  (rc 0x2C4 VALUE / 0x1C4 CAPABILITY). NV indices are therefore not
  enumerable via GetCapability on this firmware — but the NV census
  was already closed (§10.43: exactly 3 indices).

**Response-shape diff (A5 follow-up, offline).** A5 diffed return
codes only. This round diffed full GetCapability response bytes
chip-vs-libtpms for caps 0–8, 0x100: format identical everywhere;
divergences are supported-set only (TDES absent, SHA384 PCR bank
zeroed + no SHA512 bank, 3 vs 8 ECC curves, 104 vs 110 library
commands, one PCR_PROPERTIES byte for PCR8: chip `0xF1` vs sim
`0x81`). The sole rc divergence remains cap 0x100 (vendor property),
reconformed here (sim `0x1C4` CAPABILITY).

**prop1 oracle — hypotheses killed, one refined.** Vendor prop1 read
flat at 60301 across: 5 s idle ×2, 20× ReadClock, 20× GetCapability,
10× StartAuthSession+FlushContext, 20× GetRandom (batch 1), and
across SelfTest (batch 2). Per-command and per-second ticking are
**disproved**. Between batch 1's last sample (60301) and batch 2's
first (60305) it advanced **+4**; the only substantial activity in
between was batch-1 Phase 3: 60 further StartAuthSession+Flush
pairs (10 had produced no tick in Phase 2). Refined hypothesis:
**prop1 ticks ≈ once per 16 session creations** (70 total ⇒ +4,
remainder-dependent), or per-16 FlushContext (same count — the two
are confounded in the data). Counted-span test registered as B3.

**nonceTPM — no weakness.** 60 StartAuthSession samples: all
handles `0x02000000` (lowest-free after flush), all `nonceTPM`
32 B and unique, no byte position monotonic or low-entropy, no
`SHA256(nonceCaller)` relation. Session nonce generation looks
properly random at this depth. Avenue closed unless a structural
test (e.g. CTR-detection over ≥2^20 samples) is ever funded.

⚡ **Interrupt.** The census initially looked like marshaling quirks
(COMMANDS upper bits, 2-byte ECC entries). Byte-diff vs the
reference falsified both in one step — a reminder that "looks
nonstandard" ≠ "is nonstandard" without the reference in hand. The
same discipline is why B1 (below) diffs shapes, not just codes.

**New-avenues register B** (A0–A8 in §10.79; A3 unchanged, still
needs an explicit go — wedge risk):

| # | Avenue | Cheapest test | Gate |
|---|---|---|---|
| B1 | Complete COMMANDS enumeration (correct paging: property = plain next CC) → identify the exact 9 vendor CCs the firmware counts (11 codes probed historically: 200,201,202,203,204,211,212,213,214,216,12f) and the 6 library commands libtpms has that NPCT lacks | fold into next live session | read-only |
| B2 | ECC sign timing (Minerva / TPM-FAIL class): P256/P384 present, ECC EK exists, ECDSA advertised. Create ECC AK (transient), many `Sign` ops, host-side duration distribution (CRB invoke poll / TIS FIFO timing); test scalar-dependent timing statistically | offline harness + noise calibration vs libtpms first | transient key; flush after |
| B3 | prop1 ≈ session-count÷16: counted spans of 16/32 StartAuth+Flush (separating create vs flush counts) bracketed by prop1 reads | fold into B1 session | read-only/transient |
| B4 | Import completion: valid Import blob via chip's own `Duplicate` (duplicable child → duplicate to RH_NULL newParent → `Import` under storage parent → `Load`), then the original A6 cancel-sweep on Import | offline marshaling vs libtpms first (§10.88 AC roles) | transient objects only |
| B6 | TIS localities 1–3: claim loc1/2/3 pages (+0x1000/+0x2000/+0x3000), GetCapability + PCR_Read of locality PCRs (debug PCRs 17–23 per locality). **Loc4 never** (§10.56 latch) | one MMIO session | medium-low; wedge→S3; needs explicit go |
| B7 | State persistence: HMAC session + loaded object across S3 (reuse post-resume without re-auth); ContextSave/Load tamper differential vs libtpms | ContextSave part offline-first; S3 part needs go | S3-adjacent |
| B8 | RSA private-op timing oracle: AC duration was rock-stable 73.6 ms (±0.05 ms, n=3 — suspiciously quantized); widen to Sign/Decrypt duration-vs-input distributions (OAEP reject timing) | fold measurement into B2 session | transient key |
| B9 | GetRandom structure: 1000× GetRandom(16) archival sample + offline structure tests (counter/CTR/repeat) | fold into B1 session if slot free | read-only |

Pruned explicitly: "COMMANDS attribute bits decode" (B9 draft) —
closed by the byte-identical diff; NUMERIC PCR8 PCR_PROPERTIES byte
diff (0xF1 vs 0x81) parked as Frontier trivia. Parked behind A2
auth: FUM chosen-ciphertext oracle (per-chunk decrypt is live before
commit signature check, §10.64/§10.71 — only reachable in update
mode). Parked on hardware: cross-unit/variant comparison (vendor
command count 9 hints at firmware-variant surface differences).

**Classification.** Runnable now (read-only/transient): B1, B3, B9,
B2/B8 offline prep. Needs explicit go: B6 (locality claims), B7 S3
part, A3. Needs offline build-out first: B4, B2 live part.
Everything else remains as §10.79 classified it.

**Addendum (same day): web verification sweep — advisories change
two register priorities and close one generalization.**

A parallel web-research pass returned a mixed bag (real wolfTPM
SPDM-for-NPCT75x support welded to ST33 firmware-update material
from a different vendor). Every load-bearing claim was re-verified
against primary sources (wolfSSL/wolfTPM GitHub API + `src/spdm/
README.md`; nuvoton.com SA-002…SA-007; NVD CVE-2020-25082) before
admission here; unverified residue was discarded.

*Advisory applicability to this unit (FW 7.2.2.0):*

| Advisory | Issue | Affected | This unit |
|---|---|---|---|
| SA-002 / CVE-2020-25082 | ECC (ECDSA/EC-SCHNORR/ECDAA) timing key extraction | NPCT75x FW < 7.2.2.0 | **Fixed in our exact FW** |
| SA-004 / CVE-2026-6923 | ECDH key side-channel (uSec) | NPCT7xx FW < 7.2.4.0 | **Affected** |
| SA-005 / CVE-2025-2884 | OOB read DoS | NPCT7xx FW < 7.2.4.1 | Affected; probed §10.77 (rejected) |
| SA-006 / CVE-2026-6726 | Falsified TPM keys → fraudulent attestations (TCG VRT0010, reference-code bug) | NPCT7xx FW < 7.2.4.1 and 7.2.5.0 | **Affected, High** |
| SA-007 / CVE-2026-6727 | RSA OAEP decryption timing (TCG VRT0011, reference-code bug) | NPCT7xx FW < 7.2.3.0 | **Affected** |
| SA-003 / CVE-2023-1017 | OOB write DoS | NPCT65x FW 1.3.x | Different chip — closed by scope |
| SA-001 / CVE-2021-32015 | NV unauthorized access | NPCT75x TPM 1.2 FW 7.4.0.0 | Different mode — closed by scope |

*SPDM (wolfTPM, verified in primary README):* NPCT75x does ship an
SPDM responder (TCG SPDM Binding, identity-key P-384 mode, AES-256-
GCM secured channel; wolfTPM ≥ v4.0.0 supports it with hardware CI).
Enabling is one-time and persistent via the **`NTC2_PreConfig`**
vendor command — i.e. our `0x20000211`. On this unit that door is
doubly gated: `isLocked=0xaa` (§10.1, PreConfig writes dead
regardless of auth) and the PLATFORM authValue is unknown (§10.76).
So the §10.81 verdict stands *locally*, with the mechanism now
understood: the LPC FIFO rejected raw SPDM because the responder is
enable-gated, not absent. The family-level generalization "no SPDM
on NPCT75x" is **falsified**. (wolfTPM's GPIO4-reset dance is their
SPI dev-board wiring; the ST33/LMS firmware-update material in the
same release is STMicroelectronics-only and has no bearing on
Nuvoton FUM, §10.64 unchanged.)

*Register updates (supersede B2/B8 rows above):*

- **B2 downgraded.** SA-002 was fixed in 7.2.2.0 — our firmware.
  ECC-sign timing is now a fix-completeness check only; low prior.
- **B8 promoted to top timing avenue (SA-007).** Our FW is inside
  the affected range (< 7.2.3.0) and the bug is in the TCG reference
  OAEP path. Cheapest discriminator: ActivateCredential duration
  distribution for valid blobs (73.6 ms, rock-stable in §10.88) vs
  crafted blobs failing at successive OAEP stages. Local attack
  class — no instrument needed.
- **B11 (new): SA-006 falsified keys.** Research the TCG VRT0010
  mechanism first (public disclosure), then a targeted
  Import/Duplicate differential vs libtpms: does 7.2.2.0 accept a
  key object whose public/private mismatch? High severity, our FW
  affected; attestation impact, not dump impact — but the first
  genuinely new *code-path* lead in this round.
- **B12 (new): SA-004 ECDH timing.** Physical-class advisory, but a
  host-timing variant is testable (ECDH_ZDec/KeyGen duration
  distributions with controlled peer points, ECC EK is P-256).
- **B10 (new, offline-only):** read wolfSSL's `NTC2_PreConfig`
  selector format from source — free intel on the 0x211 parameter
  space. Any live `0x211` send stays forbidden (platform auth +
  explicit per-action authorization, AGENTS Hard Rules).

Revised runnable order: B1+B3 (+B9 if slot) next live session →
B8′ (SA-007 discriminator) → B11 research → B4/B12 prep. A3, B6,
B7-S3 gates unchanged.
