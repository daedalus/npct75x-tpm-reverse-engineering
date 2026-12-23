## 10.116 DevCap setup-command layout resolved; ECDSA signature-order sweep still negative (2026-12-23)

**Trigger.** Resolving the §10.42 open note ("the putative TLV count at offset +0x16 reads 0x02070002") and extending the §10.115 ECDSA public-key recovery attempt to more candidate messages and signature orders.

**Setup `0x20000200` parameter layout (verified on 7.2.0.2, 7.2.2.0 and all three 7.2.5.1 LVFS segments).** Decoder: `tpm_re`-independent `parse_setup()` in `tools/fw_sig_recover.py` (tests in `tests/test_fw_sig_recover.py`):

```
u32 manifest_len
manifest[manifest_len]:
    u16 manifest_tag    # 0x0044 (7.2.0.2, 7.2.2.0, 7.2.5.1 seg 1) | 0x0050 (7.2.5.1 seg 2/4)
    u16 version_tag     # 0x0200
    u32 new_version     # e.g. 0x07020501 = 7.2.5.1 (BCD bytes)
    u32 old_list_len    # bytes, multiple of 6
    u16 0x0200 || u32 old_version   # old_list_len / 6 entries
    [u32 0]              # present in the 7.2.5.1 segments 2 and 4 only
u32 blob_len
u8  blob[blob_len]      # signature: 256 B (7.2.0.2, 7.2.2.0, 7.2.5.1 seg 1), 96 B (seg 2/4)
u32 erase_start
u32 erase_size
```

Decoded values:

| Source | manifest_tag | new_version | old_versions | tail | blob_len | erase |
| --- | --- | --- | --- | --- | --- | --- |
| 7.2.0.2 DevCap | `0044` | `07020002` | `07020001` | - | 256 | `0x88000 + 0x39000` |
| 7.2.2.0 DevCap | `0044` | `07020200` | `07020001, 07020002, 07020100` | - | 256 | `0x8A000 + 0x37000` |
| 7.2.5.1 LVFS seg 1 | `0044` | `07020501` | `07020401, 07020400, 07020301, 07020300, 07020200, 07020100` | - | 256 | `0x8A000 + 0x37000` |
| 7.2.5.1 LVFS seg 2 | `0050` | `07020501` | `07020300, 07020301, 07020400, 07020401, 07020500` | `00000000` | 96 | `0x8A000 + 0x37000` |
| 7.2.5.1 LVFS seg 4 | `0050` | `07020501` | `07020500` | `00000000` | 96 | `0x8A000 + 0x37000` |

**Where §10.42's "TLV count 0x02070002" came from.** In a bare DevCap script the command header is 10 bytes, so the old-version list byte length sits at command offset 0x16 = parameter offset 0x0c (for 7.2.2.0: `00 00 00 12` = 18). The value `0x02070002` is the little-endian u32 at parameter offset 0x06 (command offset 0x10): `version_tag 0x0200` followed by the first two bytes of `new_version 0x07020200`. It is not a count. The DevCap driver (`opencode/devcap_driver.asm` `0x1298-0x12ee`) indeed reads the big-endian u32 at command offset 0x16, divides it by 6 with the `0xaaaaaaaaaaaaaaab` magic multiply (`0x12bf-0x12cc`), and scans `old_list_len/6` 6-byte entries at command offset 0x1a (parameter offset 0x10) for a match against the current TPM version. There is no separate TLV count: the old-version entries *are* the TLV records (`u16 0x0200 || u32 version`). The 4-byte zero tail in 7.2.5.1 segments 2 and 4 is unexplained but inside the manifest length.

**ECDSA public-key recovery — extended sweep still negative.** `tools/fw_sig_recover.py` now also tries `s || r` and little-endian `r || s` signature halve orders (`--all-orders`), cpHash-style preimages (`CC || handle || params` with CC `0x20000200`/`0x20000203` and `TPM_RH_PLATFORM` `0x4000000C`), tag-`0x8002` command images with the platform handle, TPM2B/u32 length-prefixed wrappers, and the whole RAW DevCap body. Candidate counts rose to 739 (segment 2) and 691 (segment 4). Result (`python3 tools/fw_sig_recover.py --all-orders`):

```
capsule: /home/dclavijo/my_code/npct75x-tpm-reverse-engineering/opencode/lvfs/N4OCZNTC7251.cap
sha256:  9edccf3cfd2b71283bb476d7fb8615d3097ec01fd775c3faf5787e9ba1b8dae9
signature orders: raw, swap, le
segment 1: commands=257 setup_blob=256B commit_blob=256B
segment 2: commands=257 setup_blob=96B commit_blob=96B setup_blob_on_p384=False commit_blob_on_p384=False messages=739 setup_recovered_keys=18728 commit_recovered_keys=37456 same_segment_collisions=0
segment 4: commands=257 setup_blob=96B commit_blob=96B setup_blob_on_p384=False commit_blob_on_p384=False messages=691 setup_recovered_keys=52752 commit_recovered_keys=35168 same_segment_collisions=0
cross-segment collisions: 0
```

**Read-only command differential (addendum to §10.115).** The live `ECC_Parameters`, `Hash`, `TestParms` and `GetRandom(0)` responses are byte-identical to libtpms 0.9.2 for every tested shape (curves `0x0003/0x0004/0x0010/0xFFFF`; `"abc"` with SHA-1/SHA-256/SHA-384 and empty SHA-256; valid ECC P-256 parms and bad curve `0xFFFF`; `GetRandom(0)`). So the newly exercised read-only commands match the reference implementation exactly.

**Net.** No public key was recovered and no firmware/backdoor path was found; the setup command layout open item is resolved. The dump objective remains blocked on physical extraction or an explicitly authorized state-changing probe.

## 10.115 Read-only census closed (caps 0x00-0x120, ECC_Parameters/Hash/TestParms) and the 0x80000000 object is our own un-flushed B7 primary; ECDSA pubkey recovery negative (2026-12-23)

**Trigger.** Continuing the firmware-dump/backdoor objective. Three concrete questions were left open: (a) is the TPM capability space exhausted beyond the caps tested so far, and do the advertised read-only commands never exercised live behave normally; (b) what is the transient object at `0x80000000` returned by a live `ReadPublic`; (c) can Nuvoton's firmware-update ECDSA public key be recovered offline from the 7.2.5.1 capsule's signature blobs?

**Read-only raw-MMIO census (`tools/ro_cap_sweep.py`).** One locality-0 session (`tpmmmio` loaded, `tpm2-abrmd` stopped), only read-only commands: `GetCapability`, `ECC_Parameters`, `Hash` (valid algorithms only), `TestParms` (valid ECC parameters only), `GetRandom`, `ReadPublic`, `NV_ReadPublic`, `GetTestResult`, vendor queries `0x20000204/213/216`. No state-changing command, no session, no FUM, no locality beyond 0. Identity `INTF_ID=0x00006100 DID_VID=0x00fc1050 ACCESS=0xa1 STS=0x84`; pre/post vendor baselines byte-identical (`213 ffffa700fbff7ffffbfffffffbf0ffffaaaa`, `204 0200001a`, `216` empty). Evidence: `out/ro_session_20261223/cap_sweep.txt`, `cap_sweep.jsonl`. Tests: `tests/test_ro_cap_sweep.py`.

- **Capability sweep `0x00..0x120`** (property 0, count 1): exactly **10** capabilities supported — `0x00`–`0x08` and `0x100`. Of the remaining 279, 278 return `0x1C4 CAPABILITY` and `0x09` returns `0x2C4 VALUE`. Nothing hidden in `0x0D..0xFF` or `0x101..0x120`.
- **Vendor properties** (`cap 0x100`, count 4): 3 entries: prop0 `0x00000000`, prop1 `0x00017a99`, prop2 `0x00006060`. prop1 remains the slow free-running counter (new samples: 2026-12-18T17:57Z `0x144d9`, 2026-12-21T12:42Z `0x16360`/`0x16362`, 2026-12-21T13:17Z `0x163a3`, 2026-12-23T15:29Z `0x17a99`; long spans give 30.75 s per unit). **Correction (§10.89 addendum):** prop1 is not "always odd" and does not step only by +2 — the 2026-12-21 samples are even (`0x16360`, `0x16362`); the earlier odd-only/+2 reading was a sampling artifact. prop2 is still `0x6060`.
- **ECC_Parameters** (advertised, never sent live before): curves `0x0003`, `0x0004`, `0x0010` return 217 / 313 / 184-byte parameter blobs; `0xFFFF` → `0x1E6 CURVE (parameter 1)`.
- **Hash** (advertised, never sent live before): `"abc"` → SHA-1 `a9993e36…`, SHA-256 `ba7816bf…`, SHA-384 `cb00753f…`; empty → SHA-256 `e3b0c442…` — all standard.
- **TestParms** (advertised, never sent live before): ECC P-256 params → `SUCCESS`; curve `0xFFFF` → `0x1E6 CURVE (parameter 1)`.
- **GetRandom(0)** → empty; **GetRandom(16)** → 16 bytes.
- **NV_ReadPublic**: `0x01802006`, `0x01C00002`, `0x01C0000A` → `SUCCESS` (52-byte public areas); `0x01802099` → `0x18B HANDLE`.
- **GetTestResult**: 225-byte blob, prop1 in the u32 at blob offset 11 (`0x00017a99`), tail unchanged.
- **ReadPublic(0x80000000)**: `SUCCESS`, 356-byte payload; `0x80000001..3` → `0x910`.

**The `0x80000000` object is our own B7 storage primary, not a backdoor.** The 356-byte payload is `TPM2B_PUBLIC` (282 B) + Name (36 B) + QualifiedName (36 B):
- RSA (`0x0001`), nameAlg SHA-256 (`0x000B`), attrs `0x00030072` (fixedTPM, fixedParent, sensitiveDataOrigin, userWithAuth, restricted, decrypt), empty authPolicy, symmetric AES-128-CFB (`0x0006/0x0080/0x0043`), scheme NULL, keyBits 2048, exponent 0, unique = 256-byte modulus (`sha256 76f8eab382e1d00e75d8629131a4d1555acbd4c0d47dfee3dbd71960555ea7d7`);
- `Name = SHA256(TPMT_PUBLIC)` verified = `80a828b587ca850f00e5279995aa247e96c7e48392fe9686de2384d5cba4328f`;
- `QualifiedName = SHA256(0x40000001 || Name)` verified = `b6e31e3023bf73fc4ce7ce72d3dc26ed930e066e9e13cae97c7f676e8644f462` → **owner hierarchy**.

This is exactly the `CreatePrimary` parent from `tools/b7_context_tamper.py --live` (2026-12-21): `out/b7_session_20261221/b7_live.txt` records `context: seq=1 handle=0x80000000 hier=0x40000001 blob=1794B`; the harness flushed only objects returned by `ContextLoad`, never the parent. The host has been up since 2026-12-18 13:24:39 (`uptime -s`), so the transient object persisted. `tools/b13_stale_state.py` and `b14_session_stale.py` do flush their parents. Fixed `tools/b7_context_tamper.py` to flush the parent in a `finally` block (`tpm.send(build(0x165, u32(parent)))`); the simulator run still reports `accepted: 1 (control must be 1); tampered accepted: 0; aborted: 0`. The loaded chip object clears on the next TPM reset; flushing it live would be an authorized `FlushContext(0x80000000)`.

**ECDSA public-key recovery from the 7.2.5.1 signature blobs — negative.** New offline tool `tools/fw_sig_recover.py` (tests in `tests/test_fw_sig_recover.py`). The RAW DevCap file's three segments carry setup/commit signature blobs of 256/256 B (segment 1) and 96/96 B (segments 2 and 4). 96 B is the size of a raw P-384 ECDSA `r||s` signature (ANSSI NPCT7xx rev 1.59 ST: ECDSA P-384 + SHA-256 for the field upgrade). The tool checks that the 96-byte blobs are not raw P-384 public points (they are not), then for each 96-byte setup/commit signature:
- enumerates ~700 candidate signed messages per segment (manifest, setup/commit parameter fields, every prefix of setup/commit/wire commands, suffixes, blob-removed/zeroed variants, ciphertext, segment stream, artifact digests, whole capsule);
- hashes each with SHA-1/SHA-256/SHA-384/SHA-512/SHA3-256 (plain, left-shifted to 384 bits, double-hashed);
- recovers the P-384 public-key candidates `Q = r^-1(sR − zG)` for each and checks for any `Q` shared between the setup and commit signatures (within or across segments).

Output (`python3 tools/fw_sig_recover.py`; the extended `--all-orders` run is in §10.116):
```
capsule: /home/dclavijo/my_code/npct75x-tpm-reverse-engineering/opencode/lvfs/N4OCZNTC7251.cap
sha256:  9edccf3cfd2b71283bb476d7fb8615d3097ec01fd775c3faf5787e9ba1b8dae9
signature orders: raw
segment 1: commands=257 setup_blob=256B commit_blob=256B new=07020501 old=['07020401', '07020400', '07020301', '07020300', '07020200', '07020100'] erase=0x8a000+0x37000
segment 2: commands=257 setup_blob=96B commit_blob=96B new=07020501 old=['07020300', '07020301', '07020400', '07020401', '07020500'] erase=0x8a000+0x37000 setup_blob_on_p384=False commit_blob_on_p384=False messages=739 setup_recovered_keys=18728 commit_recovered_keys=18728 same_segment_collisions=0
segment 4: commands=257 setup_blob=96B commit_blob=96B new=07020501 old=['07020500'] erase=0x8a000+0x37000 setup_blob_on_p384=False commit_blob_on_p384=False messages=691 setup_recovered_keys=17584 commit_recovered_keys=17584 same_segment_collisions=0
cross-segment collisions: 0
```
`python3 tools/fw_sig_recover.py --selftest` (synthetic P-384 key, deterministic signature) returns `selftest: expected_in_recovered=True verify=True wrong_z_rejected=True`, so the EC recovery code is exercised end to end.

**Net.** The read-only command surface is now exhaustively censused; the unexplained live object was our own test leftover; the ECDSA public-key recovery attempt was negative for every tried message encoding. No firmware-dump or backdoor path was found. The dump remains blocked on physical extraction or an explicitly authorized state-changing probe — the unprobed standard command family is `FieldUpgrade*`/`PCR_*`/`SetAlgorithmSet`/`ACT_SetTimeout` (§10.102); the cheapest named test is a `TPM2_FieldUpgradeData` (`0x141`) dispatch probe.

## 10.114 Lenovo 7.2.5.1 LVFS capsule drivers analyzed: FMP provider has no GetImage, backup is the capsule payload, FUM flow uses SetPrimaryPolicy + PolicyCommandCode(0x20000200) (2026-12-23)

**Trigger.** Continuing the firmware-dump objective offline. The 7.2.5.1 Lenovo LVFS capsule (`opencode/lvfs/N4OCZNTC7251.cap`, Lenovo DS580345, SHA-256 `9edccf3c…b1b8dae9`) was previously audited only for its 257-command DevCap RAW payload (`tools/fw_lenovo_capsule.py`, §10.46). Its two embedded UEFI drivers (`NuvotonFwManagementDxe.efi`, `NuvotonFmpDevice.efi`) were not analyzed in this dossier. New offline tool: `tools/lvfs_fmp_audit.py` (never opens `/dev/tpm*`, loads no module, sends no command); tests in `tests/test_lvfs_fmp_audit.py`.

**Capsule layout (verified byte-for-byte).** FV filesystem GUID `8c8ce578-8a3d-4f1c-9935-896185c32dd3`, FvLength `0xBD000` (774,144 B), HeaderLength `0x48`, revision 2. Four FFS files:

| FFS offset | type | name GUID | size | content |
| --- | --- | --- | --- | --- |
| `0x48` | `0xF0` PAD | `ffffffff-ffff-ffff-ffff-ffffffffffff` | `0x468` | 1104 B non-FF body starting with the ESRT FwClass GUID `efac70de…` (entropy 7.79); purpose not identified |
| `0x4b0` | `0x01` RAW | `3266f223-8abf-451c-9b7e-adf3000d171a` | `0xAFB4C` | three `d9 01` DevCap segments (indices 1, 2, 4) |
| `0xb0000` | `0x07` DRIVER | `3b37e564-b38c-4b5a-bda7-dc087707590d` | `0x801c` | 4-byte PE32 section header (`size 0x8004, type 0x10`) + `NuvotonFwManagementDxe.efi` (32,768 B, SHA-256 `d20fda1d…485bea`) |
| `0xb8020` | `0x07` DRIVER | `ad8da671-1d78-46fe-acab-d8d9a4c23e2b` | `0x479c` | 4-byte PE32 section header (`size 0x4784, type 0x10`) + `NuvotonFmpDevice.efi` (18,304 B, SHA-256 `f4821def…6ebaf2`) |

**RAW DevCap segments are three different update streams, not copies.** Each has 257 commands: 1 setup `0x20000200`, 3 erase `0x20000201`, 252 write `0x20000202`, 1 commit `0x20000203`, and all three erase the same flash ranges `[0x8A000,0xA1FFF]`, `[0xA2000,0xB9FFF]`, `[0xBA000,0xC0FFF]`. But the ciphertexts differ (SHA-256 of concatenated ciphertext chunks `6433b876…`, `2970a0bf…`, `087d59f5…`, exactly matching `out/firmware/npct75x_fw_7.2.5.1_sec{1,2,4}.bin`), and the setup version tables and signature blobs differ:
- index 1: 6 old versions (7.2.4.1, 7.2.4.0, 7.2.3.1, 7.2.3.0, 7.2.2.0, 7.2.1.0), new 7.2.5.1, **256-byte** signature blob (commit blob also 256 B);
- index 2: 5 old versions (7.2.3.0, 7.2.3.1, 7.2.4.0, 7.2.4.1, 7.2.5.0), new 7.2.5.1, **96-byte** signature blob (commit blob 96 B);
- index 4: 1 old version (7.2.5.0), new 7.2.5.1, **96-byte** signature blob (commit blob 96 B).

96 B is the size of an ECDSA P-384 raw `r||s` signature and 256 B the size of an RSA-2048 signature; FIPS 140-3 policy 140sp5171 lists both ECDSA SigVer and ECDSA SigVer (legacy) for `NTC_FIELD_UPGRADE`. No nonce/r reuse between the 96-byte signatures (first 48 bytes differ). This refines §10.46: the three `sec*` payloads are the three distinct encrypted segments of the same 7.2.5.1 release, not alternate framings of one stream.

**`NuvotonFwManagementDxe.efi` (32,768 B, PE32+ x64, entry `0x52f5`) — the FMP provider.**
- It installs `EFI_FIRMWARE_MANAGEMENT_PROTOCOL` (GUID `86c77a67-0b97-4633-a187-49104d0685c7`) at code `0x54ba`, after reading DID_VID from MMIO `0xFED40F00` and requiring its low word to equal `0x1050` (NPCT75x DID; live DID_VID `0x00fc1050`, §10.91).
- FMP interface table at file offset `0x6040`: `GetImageInfo=0x2df3`, `GetImage=0x19e3`, `SetImage=0x5009`, `CheckImage=0x2af3`, `EraseCapsule=0x19d8`, `WriteCapsule=0x19cd`. **`GetImage`, `EraseCapsule` and `WriteCapsule` are literal `movabs $0x8000000000000003,%rax; ret` stubs (`EFI_UNSUPPORTED`)** — even Lenovo's own signed updater exposes no firmware read-back through FMP.
- `GetImageInfo` reports ImageTypeId `0eb9bda9-3010-493a-a6a8-b5e80eddf870`, max size `0x78`, and reads the live firmware version with `GetCapability(TPM_CAP_TPM_PROPERTIES, 0x10B/0x10C)` (embedded templates `0x5650`/`0x5630`).
- TPM transport: direct TIS MMIO at `0xFED40000`, localities 0–4 at `0xFED40000/1000/2000/3000/4000` (code `0x1660-0x16ad`; STS `+0x18`, burst-count `+0x19/+0x1a`, DATA_FIFO `+0x24`, DID_VID `+0xF00`). It prefers `EFI_TCG_PROTOCOL` (`f541796d-…`) or `EFI_TCG2_PROTOCOL` (`607f766c-…`) as command transport when present, falling back to direct TIS.
- FUM command codes present: the timeout table at `0x5a00` has 19 `(cc u32 LE, timeout_ms u32 LE)` entries; the last three are `0x20000202`, `0x20000203`, `0x20000201` (all 300,000 ms), and it also lists `0x20000033/34/35` (300,000 ms) plus twelve non-TPM-2.0 low ordinals (`0x99, 0x65, 0x50, 0x15, 0x6f, 0x70, 0x72, 0x5d, 0x54, 0x7c, 0x78, 0x71`, `0x4000000a`); the default is 300,000 ms. Setup `0x20000200` is composed dynamically.
- Embedded command templates: `GetCapability(TPM_CAP_VENDOR_PROPERTY=0x100, 0, 1)` at `0x5610`; `GetCapability(TPM_CAP_TPM_PROPERTIES=6, 0x10C/0x10B, 1)` at `0x5630`/`0x5650`; bare vendor query `0x20000204` at `0x5668`; a 14-byte `FlushContext(0)` skeleton at `0x5678` that code rewrites into **`PolicyCommandCode(session, 0x20000200)`** (`80 01 00 00 00 12 00 00 01 6c <4-byte session handle> 20 00 02 00`; immediates at `0x475c`, `0x4791`, `0x479b`).
- The update path also composes **`SetPrimaryPolicy` (CC `0x12E`)** on `TPM_RH_PLATFORM` (`0x4000000C`, immediates at `0x42cc`, `0x42d4`) in a `tag=0x8002` session command, and `StartAuthSession` (CC `0x176`) with both HMAC/SHA-256 (`authHash=0x0b`) and policy/SHA-1 (`authHash=0x04`) variants. This is the Lenovo provisioning dance for a platform hierarchy whose authPolicy was installed by the update flow. On this unit PLATFORM has an empty authPolicy, so every policy session returns `0x12F AUTH_UNAVAILABLE` (§9.15/§10.76); the dance cannot be replayed without the unknown PLATFORM authValue.
- FUM error strings (Nuvoton): `"Maximum count limit exceeded"`, `"Invalid Command tag/ordinal"`, `"Deferred Physical Presence Failed"`, `"Blocked by TPM FW policy"`, `"Invalid source version"`, `"Authorization failed"`, `"Preconfig is already locked"`, `"TPM is in FU mode"`, `"Target FW is already installed"`, `"SHA1 digest error"`, `"Bad vendor code tag"`, `"Bad vendor code version"`, `"Bad vendor operation tag"`; plus TIS error strings (`TIS_ERR_*`). No AES S-box or key material is present.

**`NuvotonFmpDevice.efi` (18,304 B, PE32+ x64, entry `0x300`) — Lenovo FMP glue.**
- Strings: `"Writing TPM Firmware Backup...Please do not power off!"`, `"Reading TPM Firmware Backup...Please do not power off!"`, `"Updating TPM Firmware...Please do not power off!"`, `"AbortReason: %s"`, `"Nuvoton TPM Firmware Version: "`, `"Nuvoton TPM Device: "`, `"rsrcDestFwVersions"`.
- UEFI variables: `LenovoBiosFeature` (GUID `2a4dc6b7-41f5-45dd-b46f-2dd334c1cf65`), `TpmFwBackupVerifyStatus` and `TpmFwEsrtEntry` (GUID `24879601-5ce0-4ca5-9ba1-e4183ff5a830`), `PLDFS` (GUID `efac70de-de3f-55c0-8af5-0684900a7cfe`, the ESRT FwClass), `TdkFlashProgress` (GUID `da48669f-63cc-4c23-bd99-78a09ff989c4`), `EventLog` (GUID `ceaf299f-3dff-40b1-812a-c0189a53f8d9`).
- The "TPM Firmware Backup" record (`TPMD`) is read/written through a Lenovo flash protocol over legacy x86 I/O ports: **Intel data/status `0x1618`/`0x161C`, AMD `0x598`/`0x59C`**, selected by a CPUID vendor check for `"AuthenticAMD"` (immediates `0x68747541`, `0x69746e65`, `0x444d4163` at `0x39b3`-`0x39c3`); read tags `"TDCR"` (`0x52434454`) / `"TRCB"` (`0x42435254`), write tags `"TUCR"` (`0x52435554`) / `"TWCB"` (`0x42435754`). This is the same interface §10.63/§10.66 found floating at `0xFF` from Linux and the deployed UEFI tpmflash agent could not drive (`tools/uefi_tpmflash/`).
- Header block is 0x1000 bytes: magic `'TPMD'` (`0x444d5054`), version `1`, size u32, `"NTC\0"` (`0x0043544e`), `0x00070002`, `0x00050000`; the data follows at `+0x1000`. The data source is looked up by a two-GUID array at `0x3aa0`: `{0x3a40 -> 3266f223-8abf-451c-9b7e-adf3000d171a (the capsule's RAW DevCap script file), 0x3a50 -> 7bf0710f-d86e-46ae-b661-59ca625b8b70}`. **So the backup is a copy of the update payload from the capsule/FV, not a readback of the TPM's current firmware**; it adds no dump path. (Our M75q BIOS has none of these strings; its AMI FMP driver is the `section1.pe` of §7.)
- `LocateProtocol` at entry uses `0379be4e-d706-437d-b037-edb82fb772a4`; init also locates `19ee75b9-8e6b-41ca-a10c-92205067d03a` and uses `220e73b6-6bdb-4413-8405-b974b108619a` with `LoadedImage->DeviceHandle` to look up FV sections.

**Verdict for the dump objective.** Lenovo's signed 7.2.5.1 updater, like the AMI one, contains no firmware read primitive: `GetImage`/`EraseCapsule`/`WriteCapsule` are `EFI_UNSUPPORTED`, the only TPM traffic is FUM setup/erase/write/commit + `GetCapability` + vendor `0x20000204`, and the "TPM Firmware Backup" stores the capsule's own RAW update script, not the TPM's current firmware. The dump remains blocked on physical access exactly as §10.113 concludes; this closes the last unexamined host-side artifact in the update chain.

## 10.113 Firmware-dump objective re-opened: cross-version keystream test re-verified closed, key/decap search negative, extraction runbook consolidated (2026-12-23)

**Trigger.** Goal re-set to "dump the firmware." Rather than recite the prior closure (§10.46, §10.63-10.66), this round re-ran the single freshest offline lever end to end and did one targeted external search, then consolidated the actionable extraction path. No TPM commands sent; offline only.

**Cross-version CTR keystream reuse - re-verified closed (independent run).** The three full canonical images (7.2.0.2 241302 B, 7.2.2.0 and 7.2.5.1 both 232840 B) were XORed pairwise. The result shows ~2x the random zero-byte rate (e.g. 7.2.2.0 ^ 7.2.5.1 = 1896 zero bytes vs ~910 random, XOR-entropy 7.9966). Localizing the zeros by the 926-byte chunk stride resolves it completely: residues 16,17,18,19 each hold exactly 252 zero bytes (one per chunk) = 1008 of the excess, because the big-endian length field `0000038a` is identical across versions in all 252 chunks; every other residue is at random level (max 4). This independently reproduces §10.63/§10.64 - the anomaly is the plaintext framing field, not keystream reuse. No two-time pad; the AES-CTR keystream is unique per chunk per image (exhaustive at every granularity, §10.65). Tool preserved as `tools/fw_slide_xor.py`/`fw_cross_version.py`; the one-shot localization is in this session's notes.

**Targeted external search - negative.** A fresh extended web search for a published NPCT75x firmware-decryption / manufacturing-AES-key / decap result returned only the known artifacts: SA-002/CVE-2020-25082 (tpm.fail ECC timing side-channel, already fixed in this unit's 7.2.2.0), CVE-2021-32015 (NPCT75x TPM **1.2** only), the Common Criteria / FIPS 140-3 policies (describe AES-CFB/CTR/OFB support and "a secure method to upgrade firmware" but no key), and this project's own public repo. No public key, no decap of this part. The family-global manufacturing key (one key decrypts every OEM's canonical image - §10.14/A1) has never been published.

**Why the dump stays blocked (unchanged, now re-confirmed by fresh work).**
- On-die readback: no vendor read-back command exists (`0x20000200-204/211/213/214/216` are setup/erase/write/commit + config + two short queries); no host-enableable debug port (no JTAG/SWD/test pins per FIPS/CC); payloads AES-CTR with an internal, clear-zeroized, FIPS-managed key (§10.46).
- The FUM per-chunk decrypt is **not** a usable software oracle: the setup/erase/write/commit pipeline is write-only with no plaintext readback (§10.64); the internal decrypt is observable only via a physical side-channel (A1), not in-band.
- MMIO aperture fully swept, no hidden memory, no over-read (§10.70/§10.85).

**Consolidated extraction runbook (the only paths that can actually dump this unit - all user-side).**
1. **Board inspection (zero host risk, do first).** Visually/electrically check the NPCT75x (QFN-32, LPC-attached `MSFT0101:00`) on the Lenovo ThinkCentre M75q Gen 2 board for a companion external SPI/I2C flash or exposed test pads. On-die flash is the standing assumption; this falsifies/confirms it for this board at no cost. If an external flash exists, a `flashrom`/SPI reader dumps it directly.
2. **A1 - DPA/EM key recovery (recovers the family-global key; decrypts all images offline).** Target: chunk = `IV(16) || len_BE32(4) || AES-CTR ciphertext (906 B full / 394 B last)`; IV = initial counter block, so CPA on keystream generation needs no known plaintext. Sync: LPC traffic of the replayable DevCap FUM package (`out/firmware/FU_2.0_7.2.5.1_5.bin`, decoded §10.65) marks each write/commit. Needs: shunt/EM probe on the TPM supply (board mod), ChipWhisperer-class capture, one authorized legit update run (BIOS FMP path). Unknown: SW vs HW AES core (affects trace count).
3. **Chip-off / in-circuit flash read (dumps this die's ciphertext directly; still needs the A1 key to get plaintext unless flash stores it decrypted).** Flash map from the FU package erase ranges: `[0x8A000,0xA1FFF] [0xA2000,0xB9FFF] [0xBA000,0xC0FFF]`, total `0x37000` = 225280 B.
4. **A2 - LPC tap** recovers the PLATFORM authValue (CC `0x129` payload on a post-Clear POST), which enables FUM update-mode experiments and is the trigger/sync for A1 - but auth != dump (write-only pipeline), so it is a prerequisite for (2), not a dump by itself.

**Net.** The host-side / offline avenue list is exhausted and re-confirmed this session; a plaintext dump of this unit requires one of the four user-side hardware/board steps above. The complete encrypted firmware record (every published version) is already in `out/firmware/` - what the TPM would decrypt and run; only the internal key stands between it and plaintext, and that key is reachable solely by physical means.
## 10.112 ECSCHNORR nonce bias on 7.2.2.0 is exactly one bit (MSB), below the lattice-recovery threshold (2026-12-23)

**Trigger.** Closing the exploitability question §10.105 left open. That audit reported only the single top-bit fraction (1000/1000) and inferred "not a practical key-recovery path per the published lattice results." This round measures the full high-bit structure and tests recovery directly. Tool: `tools/ecschnorr_nonce_lattice.py` (offline; recomputes `k = (s - r*d) mod n` from the dataset's recorded private key across both 7.2.2.0 machine dirs, 2000 nonces per curve). The forced-MSB structure is itself the proof the recomputation is correct: a wrong algebra would give MSB≈0.5, not 1000/1000 (p < 2^-1000), independent of the chip's non-standard hash convention (§10.110).

**Per-bit profile (confirmed).** On both P256 and P384 the top bit is set in 2000/2000 nonces (binomial z = 44.7); every lower bit is uniform (no bit reaches |z| > 4 over the top 24; the largest residual is z = 3.0 at P384 bit 372, within multiple-testing noise across 2*24 bits). Consecutive fully-fixed top bits = **exactly 1** on each curve. Range: every nonce lies in `[2^(L-1), n)` with the lower L-1 bits uniform and **zero duplicates** (P256 min `0x8008...`, max `0xfffef7...`). So the generator is "set MSB=1, draw the remaining L-1 bits uniformly, reject if >= n" - a constant-length-scalar countermeasure (SA-002 class), leaking exactly one bit per signature, not a short-nonce or multi-bit bias.

**Lattice threshold (self-test, confirmed on a toy ~2^60 modulus, plain LLL).** An integer-LLL HNP(MSB) solver (float GSO; recovery validated by the nonce-range test, not by guessing coordinate roles) recovers the synthetic private key at leakage >= 4 bits (leak=8/m=14 and leak=4/m=24: key recovered, all signatures matched) and **fails at <= 2 bits** (leak=2/m=40 and leak=1/m=50: wrong key, only ~random-fraction matches). The chip's 1-bit leakage sits below this threshold. The real 256-/384-bit case is not run: a float-GSO LLL cannot hold 2^512-scale lattice entries in a 53-bit mantissa, and a 1-bit-leak HNP needs m >~ L signatures (dim ~ 257/385), beyond pure-Python LLL - which is itself part of why no in-reach lattice attack exists.

**Bleichenbacher bound (analytic + empirical).** The MSB-forced distribution has a large Fourier bias: analytic `|E[e^{2pi i k/n}]| = 2/pi = 0.6366`, empirical `0.6387` (phase -pi/2) on the 2000 real P256 nonces. A single bias peak this large is trivially detectable, so Bleichenbacher's FFT method is the only avenue not closed by the lattice result - but it needs either a 2^255-point DFT (infeasible) or a range-reduction phase that consumes far more signatures than exist here; published single-bit-nonce-bias Bleichenbacher attacks use ~2^22-2^29 signatures, versus the ~2^11 (2000) in this dataset, 3-4 orders of magnitude short.

**Verdict.** The 7.2.2.0 ECSCHNORR nonce bias is a genuine but exactly-one-bit MSB leak with no duplicates. It is not a practical key-recovery path on the available data: lattice methods are below threshold (demonstrated) and Bleichenbacher is signature-starved (bounded). This confirms offline, rather than merely cites, TPMScan's "certification gap, not practical recovery" classification, and sharpens §10.105 (which had only the top-bit fraction and an inferred verdict). ECDSA nonces on this firmware remain unbiased (§10.105), so this is ECSCHNORR-specific. Goal check: ECC side-channel material, not a firmware-read path; the dump objective is unchanged.

## 10.111 B4 resolved (offline): TPM2_Duplicate needs the DUP role (policy session), full Duplicate->Import->Load chain produced (2026-12-23)

**Trigger.** Continuing B4 offline (no chip, no root, no device) via `tools/b4_import.py --preflight`, which drives libtpms 0.9.2 in-process through the a5 chassis. The open question was the `Duplicate` session form: every single-session attempt had failed (PW/HMAC attrs=0 -> `AUTH_TYPE`, HMAC+decrypt+NULL -> `SYMMETRIC`, HMAC+decrypt+AES-CFB -> `AUTH_TYPE`, §10.94).

**Root cause (confirmed on libtpms, 0x14B).** `TPM2_Duplicate` authorizes the object with the **DUP role**, which is *never* satisfiable by a password or plain HMAC session - only by a **policy session** whose policyDigest matches the object's `authPolicy`. Every earlier attempt created the child with an **empty** `authPolicy`, so duplication was unauthorizable by construction: no session form could ever match an absent policy. That is why the error was always `AUTH_TYPE` (wrong auth type for the command), not a parameter error.

**Accepted form (reproducible in one command).**
- Child created with `authPolicy = SHA256(0x00*32 || TPM_CC_PolicyCommandCode(0x16C) || TPM_CC_Duplicate(0x14B))` = `bef56b8c1cc84e11edd717528d2cd99356bd2bbf8f015209c3f84aeeaba8e8a2`, template `0x40060` (fixedTPM=0, fixedParent=0, sensitiveDataOrigin, userWithAuth, sign).
- `StartAuthSession` as a **policy** session (`sessionType=TPM_SE_POLICY=0x01`), SHA-256, symmetric NULL.
- `TPM2_PolicyCommandCode(session, TPM_CC_Duplicate)` -> SUCCESS; the session's digest now equals the child's `authPolicy`.
- `TPM2_Duplicate` with that policy session in the auth area (empty HMAC field, continueSession=0) -> **SUCCESS**. Password session on the same object still returns `AUTH_TYPE`, confirming the role requirement.

**Full offline chain produced (the actual B4 deliverable).** Duplicating the child to a real new parent P (not `TPM_RH_NULL`) yields `duplicate=204 B` and `outSymSeed=256 B` (RSA-2048 OAEP-wrapped seed). `TPM2_Import` under P accepts `{encryptionKey=empty, objectPublic, duplicate, inSymSeed, symmetricAlg=NULL}` and returns `outPrivate=222 B`; `TPM2_Load` of that blob under P succeeds. So `Duplicate -> Import -> Load` is accepted end to end, and a real Import blob now exists for the next step.

**Consequence.** B4's offline half is closed. The live remainder (A6 cancel-sweep on `TPM2_Import`) now has a concrete, well-formed Import command to replay; it is a state-changing send and stays behind per-action authorization and the no-reboot constraint. No target hypothesis was tested here; libtpms is a reference oracle, not the NPCT75x - the chip may differ on the DUP-role check, which is exactly what the live sweep would measure.

## 10.110 ECDAA signatures from 7.2.2.0 fail the verification equation under every standard hash convention (2026-12-21)

**Scope.** Offline EC arithmetic on the TPMScan dataset's ECDAA P-256 rows (1000 signatures with `digest`, `r`, `s`, private key, public point and nonce point). No TPM access.

**Code validation first.** A pure-Python P-256 implementation reproduces `private_key * G == public_key` for 1000/1000 rows, and both the public key and the recorded nonce point lie on the curve. The arithmetic is therefore trustworthy.

**Test.** For ECDAA, `s = k + c*x (mod n)` with `c` a hash of the commit `r` and the digest `e`, so `k = s - c*x` must satisfy `k*G == nonce_point`. Four conventions were tried: `SHA256(r||e)`, `SHA256(e||r)`, `SHA256(TPM2B(r)||TPM2B(e))`, `SHA256(r||TPM2B(e))`, each reduced mod n.

**Result.**
```
H(r||e)            nonce-point matches: 0/1000
H(e||r)            nonce-point matches: 0/1000
H(2b(r)||2b(e))    nonce-point matches: 0/1000
H(r||2b(e))        nonce-point matches: 0/1000
```
No convention reproduces the nonce point: the ECDAA signatures produced by 7.2.2.0 are invalid under the standard equations, independently reproducing TPMScan's published claim (they note it may comply with a revision they could not find). Functional defect only - invalid signatures fail closed - not a key-recovery or firmware-read path.

## 10.109 BIOS FV2 scan for TPM command constants: no vendor constants; standard-CC hits are x86 rel32 false positives (2026-12-21)

**Scope.** Offline scan of the stored BIOS segments (`opencode/bios/segments/FV*.bin`) for little-endian TPM command constants: MMIO base `0xFED40000`, vendor codes `0x20000200/202/204/211/212/213/214/216`, and standard codes `0x12F/0x141/0x179/0x17B/0x161/0x162/0x129`.

**Result.** `FV2_main.bin` (7.33 MB) is the only segment with hits. There are **zero** hits for the MMIO base and for every vendor code. The standard-code hits (e.g. `0x12F` at 0x50BC98, `0x179` at 0x514983) are false positives: inspecting each site shows the four bytes are the rel32 immediate of an x86 `call`/`jmp` (`e8 2f 01 00 00`, `e9 79 01 00 00`), not a TPM command reference. Small command codes are indistinguishable from short branch displacements by raw search.

**Interpretation.** No evidence of a BIOS-side TPM vendor/debug interface beyond what is already known (the AMI FMP driver's `0x93` auth-write helper and the DevCap updater). A disassembly-level search would be needed to say anything about the standard TCG field-upgrade code, and that code is the public EDK2 implementation anyway. Negative for the backdoor question.

## 10.108 B7 chip differential executed (authorized risk probe): context integrity is strictly verified (2026-12-21)

**Authorization.** User: "go for risk bearing probe" - explicit go for the §10.99 chip differential, accepting the wedge/S3 risk. Harness `tools/b7_context_tamper.py --live` (raw TIS loc0; sim reference rerun first and identical). One module-load session; no locality beyond 0; no state-changing TPM command.

**Result (evidence `out/b7_session_20261221/`).** ContextSave of an RSA-2048 owner primary yields a 1794-byte blob (`seq=1, savedHandle=0x80000000, hierarchy=0x40000001`). The untouched blob reloads (control, handle 0x80000001, flushed). Every mutant is rejected:
- `sequence ± 1`, `hierarchy -> PLATFORM/NULL`, all 14 single-bit flips inside the blob, truncation by 1 and extension by 1: `0x1DF INTEGRITY(parameter 1)`;
- `savedHandle -> 0`: `0x1C4 VALUE(parameter 1)`;
- first-byte flip: `0x95 SIZE`.
No mutant loaded, no transport stall, no abort. Baselines byte-identical afterwards; module unloaded, abrmd restarted, `tpm_re recover --check-only` healthy. No S3 needed.

**Interpretation.** The chip verifies the context blob's integrity before parsing or trusting saved state, exactly like the reference. Unlike the SA-006 Name path, context handling does not reuse unverified state. Negative for this backdoor class. The context blob is encrypted and integrity-protected, so it is not a firmware read path either.

## 10.107 TPMScan dataset: no shared-prime or ROCA weakness in 7000 Nuvoton RSA keys (2026-12-21)

**Scope.** Offline check of every `Keygen:RSA_2048.csv` in the cloned dataset (7 NTC firmware versions, 1000 keys each). Columns are `n, e, p, d, duration`, so each key's full factorisation is available.

**Result.**
- 7000 keys, all exponent 65537, all `p` and `q = n/p` exactly 1024 bits and dividing `n`.
- **Zero duplicate prime factors** across all 14,000 factors (p and q of every key, all versions pooled). Two RSA moduli share a prime iff a factor value repeats, so this is an exact shared-prime test: no pair of Nuvoton keys is co-factorable.
- `n mod 11` takes every residue 1-10, so no ROCA fingerprint.

**Interpretation.** Nuvoton's TPM RSA key generation shows no RNG-repeat or ROCA-style backdoor in this dataset. Negative result; it does not touch the firmware readout question.

## 10.106 TPMScan dataset cross-checks: command set identical across units, no key or nonce-point reuse (2026-12-21)

**Scope.** Offline checks on the cloned dataset (same source as §10.105), all NTC firmware versions where present.

**Command set.** The `commandIndex` values in `Capability_commands.txt` for NTC 7.2.2.0, normalized (vendor entries are stored as `0x200..0x216`; wire codes are `0x20000000 | idx`), are exactly the 113 codes in our own census (`out/probe_20261209/tpm-dossier.json`): sets equal, no additions, no omissions. The same firmware exposes the same command surface on another unit.

**Key generation has no bias.** `Keygen:ECC_0x0003.csv` private keys (TPM-generated): on 7.2.2.0, 508/1000 have the top bit set, minimum bit length 246, zero duplicates - indistinguishable from uniform. No NTC version shows a forced MSB in generated keys, so the ECSCHNORR nonce MSB forcing (§10.105) is specific to nonce generation, not a global RNG defect.

**No nonce-point reuse.** ECDAA nonce points (P-256, P-384, BN-256) are 1000/1000 unique per file, and no nonce point occurs across algorithms. Combined with the zero duplicate recomputed ECDSA/ECSCHNORR nonces (§10.105), no nonce-reuse key-recovery path exists in this dataset.

**Goal check.** These are chip-crypto validations, not a firmware read path; the dump objective is unchanged.

## 10.105 TPMScan dataset mined offline: ECSCHNORR nonce MSB is forced on 7.2.2.0, no ECDSA timing left (2026-12-21)

**Trigger.** The user made the TPMScan artifact available at `~/code/tpmscan-artifact`. Its `tpmscan-dataset` submodule (1.3 GB, cloned from `crocs-muni/tpmscan-dataset`) contains per-machine CSVs from `tpm2-algtest` that include, for each ECC signature, the digest, `signature_r/s`, the **private key**, the nonce point and the measured duration. That makes the nonces recomputable offline: `k = s^-1(e + r x) mod n` (ECDSA), `k = s - r x mod n` (ECSCHNORR).

**Tool.** `tools/tpmscan_dataset_audit.py [DATASET_ROOT]` walks the dataset, recomputes `k`, and reports per version/algorithm/curve: top-bit fraction, minimum nonce bit length, duplicate-nonce count, median duration, Pearson correlation of duration with the nonce's top 32 bits, and median duration for top-bit 1 vs 0. Output kept at `/tmp/opencode/tpmscan_audit.txt`.

**NTC rows (excerpt, 1000 signatures each).**

| version | alg | curve | top bit 1 | min bits | dur med (ms) | corr |
|---|---|---|---|---|---|---|
| 1.3.0.1 | ECSCHNORR | P256 | 492/1000 | 248 | 61.98 | **+0.710** |
| 1.3.2.8 | ECSCHNORR | P256 | 493/1000 | 247 | 62.98 | **+0.593** |
| 7.2.0.1 | ECDSA | P384 | 482/1000 | 371 | 36.00 | +0.240 |
| 7.2.1.0 | ECSCHNORR | P384 | 496/1000 | 375 | 33.75 | +0.386 |
| **7.2.2.0** | **ECSCHNORR** | **P256** | **1000/1000** | **256** | 52.00 | +0.033 |
| **7.2.2.0** | **ECSCHNORR** | **P384** | **1000/1000** | **384** | 94.00 | -0.041 |
| **7.2.2.0** | ECDSA | P256 | 509/1000 | 247 | 56.85 | -0.023 |
| **7.2.2.0** | ECDSA | P384 | 516/1000 | 375 | 108.997 | -0.033 |

**Interpretation.** On our exact firmware 7.2.2.0 the ECSCHNORR nonce always has its top bit set (1000/1000, minimum bit length equal to the full curve order length), while ECDSA nonces are unbiased. No other NTC version shows this. It is consistent with a constant-length scalar-multiplication mitigation for SA-002 (force the MSB so the scalar length no longer varies), which would also explain why the strong timing correlations of 1.3.x (+0.59/+0.71) and the P-384 dependencies of 7.2.0.1/7.2.1.0 (+0.2/+0.39) are gone here (|corr| <= 0.04). The residual is the one-bit bias TPMScan reported: a certification gap, not a practical key-recovery path per the published lattice results. Caveat: durations are measured through the OS/abrmd stack, so near-zero correlation bounds the leak above the noise floor but does not prove constant time.

**Goal check.** This is ECC-key side-channel material, not a firmware read path; the firmware-dump objective is unchanged.

## 10.104 Internet research sweep II: TPMScan on NPCT75x 7.2.2.0 and the TPM-attack literature (2026-12-21)

**Trigger.** User: "research more internet on TPM RE". This sweep targeted published TPM reverse-engineering and attack work; the full TPMScan paper was downloaded and searched locally (`/tmp/opencode/tpmscan.txt` from the TCHES 2024 PDF).

**TPMScan (Svenda et al., TCHES 2024) - our exact chip and firmware.** The study covered 78 TPM versions from 6 vendors. **NTC 7.2.2.0 is one of only two chips for which they collected orders-of-magnitude more data** (248 managed university computers plus volunteers), so its statements about our firmware are backed by a large sample:
- **ECSCHNORR nonce MSB is always 1** on 7.2.2.0 - a static bias of one bit ("too little to practically attack schemes on 256-bit curves", but a clear implementation-testing/certification gap; their note specifically cites Nuvoton's ANSSI-CC-2020/21 certificate for 7.2.2.0).
- **ECDAA signatures from 7.2.2.0 do not validate under any published TCG revision** they checked.
- **"Impossible MSB was detected for the Nuvoton 7.2.2.0 version"** in the Endorsement Key analysis: the EK modulus MSB was never observed from on-chip RSA generation, so the EK was likely generated externally (HSM) and injected - consistent with our Nuvoton-signed EK certificate.
- Timing: they observed ECC timing dependence on Nuvoton firmware, including 7.2.0.1 ECDSA plus keygen/ECSCHNORR/ECDAA on NIST P-384, and older 1.3.x leaks outside ECDSA. No ECDSA timing leak is reported for 7.2.2.0, consistent with SA-002 being fixed there.
The TPMScan artifact (raw data, `crocs-muni/tpmscan-artifact`, IACR artifact a17) is public and could be mined offline for the NTC 7.2.2.0 samples as a follow-up.

**Other prior work verified in the sweep.**
- **TPM-Fail** (2019): ECDSA nonce leakage via timing on Intel fTPM and STM dTPM; Nuvoton 1.3.2.8 was the constant-time-for-ECDSA outlier.
- **Quarkslab, CVE-2023-1017/1018** (2023): the TPM firmware updates they could obtain were encrypted, and hardware TPMs provide no debugging/monitoring interface - the same observability wall documented here.
- **faulTPM** (2023): voltage fault injection into AMD's fTPM via the AMD-SP - full TPM state compromise, but fTPM-specific and hardware-intensive.
- **ESP32-V3 firmware-encryption break** (eprint 2023/090): power side-channel on the AES accelerator recovers the firmware-encryption key - the closest published analogue of this project's A1 avenue, requiring a physical measurement setup.
- **Raelize "There Will Be Glitches"** (2018): voltage glitching to bypass debug locks and extract MCU firmware - hardware.
- **BSI study on TPM 2.0 FDE** (2024) and the Intel-DCI BitLocker forensic paper: bus/debug-host attacks on key release, not on-die firmware readout.

**Applicability.** None of this yields a host-side read path for NPCT75x firmware; every successful firmware-key recovery in the literature is a physical side-channel/glitch attack. TPMScan adds chip-specific facts (nonce bias, invalid ECDAA, likely injected EK) and an offline artifact worth analyzing. The dump remains blocked on hardware, as `BLOCKERS.md` records.

## 10.103 Internet prior-art sweep: no public NPCT75x firmware dump/decryption (2026-12-21)

**Trigger.** User: "search the internet for previous work." Searches covered NPCT75x firmware extraction/decryption, Nuvoton TPM update keys, TPM firmware dump/JTAG, and the VRT0010 advisory. Only load-bearing results were admitted, and the two GitHub sources were fetched directly.

**Public prior art found.**
- `fishilico/tpm-firmware` (analysis of TPM firmware updates, Dell TPM 1.2/2.0 samples): "all the updates seen so far seem to be encrypted or compressed with an unknown algorithm (the entropy of their contents is high)". No decryption method is published; it confirms the opaque-payload situation is general, not NPCT75x-specific.
- `NoobieDog/TPM-Sniffing` (bus-capture index for BitLocker/LUKS key recovery): rows for NPCT650/NPCT750/NPCT760 machines describe clipping the SPI bus or the BIOS flash chip to sniff TPM traffic. That recovers keys in transit, not on-die firmware; the table documents no NPCT75x debug header. Our unit is LPC-attached, so the SPI-clip method does not even apply.
- Nuvoton advisory index and the 2026 CC Security Target Lite for NPCT7xx (7.2.5.1): no maintenance interface, upgradeable software is ECDSA P-384-verified and never exposed in plaintext. The ST also states the internal firmware version is reported through `TPM_PT_VENDOR_STRING_3`.

**What this changes.** Nothing on the dump path: no public tool, key or technique for NPCT75x firmware extraction exists; public work agrees the payloads are encrypted and the debug interface is absent. The bus-sniffing ecosystem targets keys in transit and needs a hardware capture front end, which this host lacks.

**What it suggests.** Only hardware-assisted routes remain (SPI/LPC capture, chip-off, EM/fault), matching `BLOCKERS.md`. No host-side step is added.

## 10.102 Dispatch map completed for read-only standard commands; public-only object oracle dead end (2026-12-21)

**Hidden standard commands.** With invalid handles (no state can change), the remaining standard commands absent from the advertised list were probed: `EncryptDecrypt` (0x164), `EncryptDecrypt2` (0x193), `CertifyX509` (0x197) - all `0x143 TPM_RC_COMMAND_CODE`, joining `FirmwareRead` (0x179) and `AC_GetCapability` (0x194) (§10.98). Every missing standard command that could be probed read-only is not dispatched. The unprobed remainder are state-changing by definition (`PCR_SetAuthPolicy/Value`, `FieldUpgrade*`, `SetAlgorithmSet`, `ACT_SetTimeout`) or need a valid object (`AC_Send`, `Policy_AC_SendSelect`).

**Stale sensitive-key oracle - dead end (offline, libtpms).** To test whether a reused slot leaks stale *key material*, the plan was to load a public-only external object into a flushed key's slot and observe whether a private operation reuses the old private part. Public-only RSA objects do load (`LoadExternal` with empty inPrivate, attrs 0x420/0x440), but `Sign` on them fails `0x12F AUTH_UNAVAILABLE` before any key use - the object has no sensitive area, so the oracle cannot be driven. KEYEDHASH external objects with a sensitive area are rejected by libtpms's LoadExternal validation (`TYPE(p1)`, `SCHEME(p2)` or `KEY_SIZE(p1)` depending on scheme/key size/unique). No chip command was sent for this sub-test; the negative is reference-only.

**Hygiene.** The live session (loc0, default-safe commands only) left baselines byte-identical; module unloaded, abrmd restarted, TPM healthy, no reboot. Evidence: `out/ro_session_20261218/ro_run7.txt`, `ro_session_run7.jsonl`.

## 10.101 B14: no stale session state across session-slot reuse (2026-12-21)

**Motivation.** B13 (§10.100) showed object slots do not leak authValue/attributes. The parallel question for session slots: after a session is flushed, does the next session in the same slot inherit nonce/key state? If yes, an attacker could forge HMACs for a session they do not own.

**Harness.** `tools/b14_session_stale.py` (`--sim` libtpms, `--live` raw TIS loc0). One session at a time: StartAuthSession S1 (nonceCaller N1, nonceTPM1) -> FlushContext -> StartAuthSession S2 (N2, nonceTPM2) -> three `CreatePrimary(OWNER, ECC P-256)` attempts differing only in the HMAC inputs: S1's flushed handle, S2's handle with S1's nonces, S2's handle with S2's nonces.

**Result (identical chip and libtpms; evidence `out/b14_session_20261221/`).**
```
slot reuse: S1=0x2000000 S2=0x2000000 same=True
nonceTPM fresh: True
CreatePrimary on flushed S1 handle  rc=0x9A2 BAD_AUTH (session 1)
CreatePrimary on S2, S1 nonces      rc=0x9A2 BAD_AUTH (session 1)
CreatePrimary on S2, S2 nonces      rc=0x000 SUCCESS (control)
```
The control succeeding on the same S2 handle proves the stale rejection is about the nonces, not a dead session; nonceTPM is fresh per session even in the reused slot.

**Interpretation.** No stale session state on FW 7.2.2.0. Combined with B13, the SA-006 stale-Name defect remains isolated to the ActivateCredential credential-integrity path. Live session used transient ECC primaries only; baselines byte-identical afterwards, module unloaded, abrmd restarted, no reboot.

## 10.100 B13: stale authValue/attributes do not survive slot reuse (SA-006 does not generalize) (2026-12-21)

**Motivation.** SA-006/VRT0010 (§10.90) showed a stale object *Name* is trusted from a reused transient slot. The obvious next question for the "backdoor" goal: do a stale *authValue* or stale *objectAttributes* survive slot reuse too? Either would be a far more powerful backdoor.

**Harness.** `tools/b13_stale_state.py`, with `--sim` (libtpms 0.9.2) and `--live` (raw TIS loc0). Transient objects only: CreatePrimary storage parent, Create + Load two keys into the same slot (verified: both at 0x80000001 in every phase), FlushContext between them, password sessions only (no StartAuthSession), no NV, no policy, no vendor command. Live run: one module-load session, cleanup verified (module unloaded, abrmd active, baselines byte-identical 213/204/216, `tpm_re recover --check-only` healthy). No reboot.

**A - stale authValue.** key1 with auth A loaded and flushed; key2 with auth B loaded into the same slot:
- `HMAC(key2)` with auth B: rc=0 (control, both firmwares);
- with auth A: `0x9A2 BAD_AUTH` on **both** chip and libtpms;
- with random auth C: `0x9A2 BAD_AUTH` on both.

**B - stale attributes.** RSA sign key loaded and flushed; RSA decrypt-only key loaded into the same slot; `Sign` on it: `0x19C KEY(handle 1)` on the chip, same on libtpms. Rejected - no sign capability inherited.

**Interpretation.** The SA-006 defect is specific to the Name used by ActivateCredential's credential integrity path; it does not extend to the loaded object's authValue or attributes. Slot reuse overwrites those fields correctly on FW 7.2.2.0. Negative for this backdoor class.

**C - stale hierarchy seed (added later the same day).** Primaries are deterministic from (hierarchy seed, template), so a leaked seed is observable as equal public areas. Endorsement primary created and flushed, owner primary created into the same slot, endorsement primary again: slot `0x80000000` in all three; the two endorsement primaries are byte-identical (determinism control) and the owner primary differs. No seed leak across primary slot reuse - hierarchy isolation holds. (Only CreatePrimary was sent; transient slots only, baselines unchanged, no reboot.)

## 10.99 B7 offline: context-blob tamper differential vs libtpms (2026-12-21)

**Motivation.** SA-006/VRT0010 (§10.90) showed this TPM family can trust stale, unverified state across object-slot reuse. A context blob is the other place where saved state must be integrity-checked before it is trusted. Harness: `tools/b7_context_tamper.py` (libtpms 0.9.2 in-process; no chip code, no root).

**Reference result.** ContextSave of an RSA-2048 owner primary yields `sequence=1, savedHandle=0x80000000, hierarchy=0x40000001, contextBlob=1240 B`. The untouched blob reloads (control, new handle 0x80000001, flushed after). Every mutant is rejected:
- `sequence ± 1`, `hierarchy -> PLATFORM/NULL`, blob truncated by 1, blob + 1 zero byte: `0x1DF INTEGRITY(parameter 1)`;
- `savedHandle -> 0`: `0x1C4 VALUE(parameter 1)`;
- flip of bit 0 of the first blob byte: `0x95 SIZE` (the first field is length/version-like);
- 14 single-bit flips spread over the blob (including the last two bytes): all `0x1DF INTEGRITY(parameter 1)`.
So the reference verifies the blob integrity before parsing or using any saved state, and no mutant is accepted.

**Chip differential - pending, needs a decision.** The same mutations on the NPCT75x would test whether this firmware is as strict (the SA-006 precedent makes it a real question, not a formality). It needs a live session with transient objects only, but a tampered `ContextLoad` could in principle hit a parsing bug and wedge the TPM, so it is excluded under the standing no-reboot constraint. Mutation set is deliberately same-size to bound that risk if it is ever authorized.

## 10.98 Hidden read-only standard commands probed: FirmwareRead and AC_GetCapability are not dispatched (2026-12-21)

**Trigger.** Active firmware-dump goal resumed. The advertised COMMANDS list is not the full dispatch table: `0x20000212` (LockPreConfig) dispatches although it is not advertised (§10.1, §10.89). So a standard command absent from the census might still be implemented - and `TPM2_FirmwareRead` (0x179) is the read-only standard command whose whole purpose is returning firmware bytes during a field upgrade.

**Probe (read-only, loc0, default-safe framing).** `FirmwareRead` with sequenceNumber 0, 1 and 0xFFFFFFFF: `0x143 TPM_RC_COMMAND_CODE` for all three. `AC_GetCapability` (0x194) with AC handles 0x81000000 and 0x81000001: also `0x143`. The response is the standard "command code not implemented" code, not an authorization failure, so this is a dispatch-table negative: the firmware does not implement FirmwareRead (no read-back primitive even hidden) and exposes no Attached Component interface.

**Hygiene.** Only read-only commands; pre/post baselines byte-identical (`213 ffffa700...aaaa`, `204 0200001a`, `216` empty); module unloaded, abrmd restarted, `tpm_re recover --check-only` healthy. No reboot. Evidence: `out/ro_session_20261218/ro_session_run4.jsonl`, `run5.jsonl`.

**Net.** The last plausible in-band firmware-read command is absent, hidden or not. The dump objective remains blocked on hardware or the no-reboot constraint exactly as `BLOCKERS.md` records.

## 10.97 CRB round trip (2026-12-18): switch, read-only census, switchback - no new surface

**Trigger.** User: "but we can switch to crb". Correct - `0x20000214` selector `0x02` (TIS->CRB) and `0x01` (CRB->TIS) are documented reversible switches, so this pass needed no locality claim and no reboot. Harness: `tools/crb_ro_session.py`; evidence `out/crb_session_20261221/`.

**Round trip.** TIS loc0: `214/0x02` -> rc=0. In CRB mode, default-safe commands were sent through the CRB command path at loc0 (`cmd_pa = rsp_pa = 0xFED40080`, size 0x800): `0x20000213`, `0x20000204`, `0x20000216`, `GetCapability(ALGS)` - all rc=0 with payloads byte-identical to their TIS responses. Then `214/0x01` over CRB -> rc=0, and raw-TIS baselines afterwards are byte-identical (`213 ffffa700...aaaa`, `204 0200001a`, `216` empty). Interface back, no wedge.

**CRB register census (read-only).** loc0: `loc_state=0x81` (VALID, owner 0), `intf_id=0x01027911` (CRB selector), `intf_id2=0x00fc1050` (DID_VID). loc1-4: `loc_state=0xFFFFFFFF`; their blocks were only read, never requested - locality 4 in particular was never written. The full 0x5000 window in CRB mode contains 44 non-FF bytes, all at documented offsets (`loc_state`, `intf_id`, `intf_id2`, `cmd_size/cmd_pa`, `rsp_size/rsp_pa`). Descriptors read `cmd_size=rsp_size=0x800`, `cmd_pa=rsp_pa=0xFED40080`, matching the TIS-mode values and confirming again that they are fixed.

**Net.** CRB is a second interface to the same TPM: same commands, same data, same register file, no additional read primitive. Its only locality beyond TIS's reach is 4, which latches ownership and has no in-band exit (§10.56) - never requested. The firmware-dump objective is unchanged: no host-side read path exists.

## 10.96 Capability edge sweep + full MMIO dump: no over-read, no hidden register (2026-12-18)

**Trigger.** "Be creative" on the firmware-dump objective. Two host-side ideas that had not been tried: (1) the undocumented vendor queries might have semantics discoverable in host binaries instead of by blind probing; (2) GetCapability's property argument is a *starting value* walked by the implementation - an off-by-one or missing bound could return table memory past the documented entries. Both are read-only.

**Host-binary search for 0x20000204 / 0x20000216.** Little-endian code patterns across `opencode/`, `out/` and `tools/`: the only hits are this repo's own Python bytecode. No Nuvoton driver, DevCap package, BIOS component or updater references either code. `0x20000211` appears only in the DevCap driver/scripts (as expected). The two queries are not used by any host software, so their semantics cannot be recovered statically from the host side.

**Capability edge sweep (read-only, one loc0 session).** `tools/ro_session.py` now probes each capability just past its last known entry and at sentinels (`0xFFFF`, `0xFFFFFFFF`, `0xFFFFFFF0`):
- vendor properties: exactly 3 entries (0, 1, 2); property 0x3 and above return count 0 - no over-read;
- COMMANDS: property 0x20000215 returns 0x20000216, property 0x20000216 returns itself, 0x20000217 and above return count 0 - the table ends cleanly at the last vendor code;
- ALGS at 0xFFFF/0xFFFFFFFF: count 0; ECC curves at 0xFFFF: count 0; TPM properties at 0x12F/0x400/0xFFFFFFF0: count 0; PCR properties at 0xFFFF: count 0;
- HANDLES at 0xFFFFFFFF: clean `VALUE(parameter 2)` rejection; 0x40000000 returns the seven permanent handles (0x40000001/07/09/0A/0B/0C/0D), 0x80000000/0x81000000 empty, 0x0 returns PCR handles 0-23.
No response returned data outside the documented sets.

**PCR allocation clarified.** `GetCapability(TPM_CAP_PCRS)` reports selection `ffffff` for both the SHA1 and SHA256 banks, so all 24 PCRs are allocated; the 8-digest cap observed in §10.95 is a `PCR_Read` implementation limit, not an allocation limit.

**Full MMIO dump (20,480 B, read-only).** Exactly 27 bytes are non-FF, all at documented offsets: ACCESS (0xA1), INT_ENABLE (0x8F), INT_VECTOR (0x83), INTF_CAPS (0x30000697), STS+burst (0x04000084), INTF_ID (0x00086100), DID_VID (0x00fc1050), plus TPM_RID = 0x01 at 0xF04 and one vendor byte 0x00 at 0xF90. No hidden register or staging window beyond the register file already characterised (§10.85-10.86).

**Session hygiene.** Only default-safe commands were sent; no locality beyond 0; pre/post baselines byte-identical (`213 ffffa700...aaaa`, `204 0200001a`, `216` empty); module unloaded, abrmd restarted, `tpm_re recover --check-only` healthy. **No reboot.** Evidence: `out/ro_session_20261218/ro_session_run3.jsonl`.

**Net.** Both creative angles are negative. No backdoor surface was found in the capability interface or the MMIO register file, and the vendor-query semantics are not recoverable from host artifacts. The firmware-dump objective remains blocked exactly as `BLOCKERS.md` records: no-reboot constraint (localities/FUM/0x214) or physical hardware.

## 10.95 Read-only session (2026-12-18): live ALGS confirmed, B9 closed, debug PCRs locality-gated

**Scope.** One raw-MMIO TIS locality-0 session (`tools/ro_session.py`, committed): abrmd stopped, `tpmmmio` loaded, only the default-safe command set sent, module unloaded, abrmd restarted. No locality beyond 0, no 0x214, no FUM, **no reboot**. Pre/post vendor baselines (213 `ffffa700...aaaa`, 204 `0200001a`, 216 empty) are byte-identical, and `tpm_re recover --check-only` reports healthy afterwards. Evidence kept in `out/ro_session_20261218/` (JSONL log + GetRandom sample; `out/` survives in the working tree, unlike `/tmp`).

**Live ALGS re-dump.** 24 entries, exactly the set already stored in the Dec 9 census: `0x1, 0x4, 0x5, 0x6, 0x7, 0x8, 0xA, 0xB, 0xC, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1A, 0x1C, 0x20, 0x22, 0x23, 0x25, 0x40, 0x41, 0x43`. OAEP is present; CAMELLIA is not. The earlier CAMELLIA claim came from reading the raw decimal `26` as hex - it is decimal 26 = 0x1A ECDAA. Live and stored data now agree in full.

**B9 closed.** 1000 fresh `GetRandom(16)` samples, 1000 unique, pass all ten structural tests (`tools/b9_getrandom_struct.py`): duplicates 0, monobit p=0.16, runs p=0.79, longest run 19 vs 16.97 expected, byte chi-square p=0.072, serial correlation p=0.20, lag-XOR p=0.069, zero small-delta counter hits, autocorrelation p=0.53, min-entropy 7.506 bits/byte. No counter, CTR, repeat or bias structure at this depth. The sample is saved under `out/ro_session_20261218/`.

**PCR read - a real response quirk and the debug PCR gate.** A single request for all 24 PCRs returns only the first 8: the response selection is `ff0000` with 8 digests, i.e. the TPM silently caps the digest list at 8 per call (TPML_DIGEST entries are `TPM2B_DIGEST`, a 2-byte size each). Read in 8-PCR windows, SHA1/SHA256 PCRs 0-10 and 14 are nonzero, 16 and 23 are zero, and **PCRs 17-22 read as all-ones (`ff..ff`) at locality 0** - the TCG locality-gated debug PCRs, inaccessible from loc0. Reading them for real means claiming localities 1-3 (register B6), which the no-reboot constraint rules out. The SHA384 bank returns selection `000000` with zero digests in every window (reconfirms §10.89: bank advertised, no PCRs allocated).

**GetTestResult.** Response = `TPM2B_MAX_BUFFER` (size 0xE1 = 225) + `testResult` u32 = 0. The archived `gettestresult.bin` is exactly that 225-byte buffer. The u32 sequence inside changes between captures (a rolling record, tail constant); no firmware content.

## 10.94 B4 preflight (offline): Import-completion marshaling ground truth on libtpms (2026-12-18)

**Trigger.** Continuing register B4 offline (no TPM sends, no reboots). Harness: `tools/b4_import.py --preflight`, which drives libtpms 0.9.2 in-process through the a5 chassis. No chip code exists in it.

**Ground truth established (reproducible in one command).**
- **Response layout:** a SESSIONS response with no returned handle carries `parameterSize` u32 at +10 and parameters at +14 (`Create`); with a handle (`CreatePrimary`, `Load`) the handle is at +10 and `parameterSize` at +14. An earlier parse that assumed params at +10 corrupted the child public/private split.
- **`TPM_RC_RETRY` (0x922) is transient** on the first `Create` after startup: the identical command succeeds on retry. Harnesses must retry 0x922, not treat it as a template error.
- **Duplicable child template:** `0x40060` (fixedTPM=0, fixedParent=0, userWithAuth, sensitiveDataOrigin, sign) is accepted, as is `0x40472` (both fixed bits set); mixed forms (`0x40470`, `0x40462`, `0x40450`, `0x40440`) give `ATTRIBUTES`.
- **`Load` needs a session on libtpms:** without one it returns `AUTH_MISSING` (0x125); with a password session it succeeds.
- **`Duplicate` session form is unresolved:** password -> `AUTH_TYPE`; HMAC attrs=0 -> `AUTH_TYPE`; HMAC attrs=decrypt (0x20) with symmetric NULL -> `SYMMETRIC`; HMAC attrs=decrypt with AES-CFB -> `AUTH_TYPE`. No single-session form tried so far is accepted, so the next offline step is to find the form the TPM wants (salted/bound session, a second session, or correct CFB parameter handling) before a blob can be produced and fed to `Import`.

No target hypothesis was tested; nothing here is a chip observation.

## 10.93 Offline census reconciliation: stored raw probe JSON corrects ALGS and command claims (2026-12-18)

**Trigger.** Continuing the RE offline (no TPM sends). The two saved probe dossiers from 2026-12-09 (`out/probe_20261209/tpm-dossier.json`, `out/restore_20261209/tpm-dossier.json`; both `/dev/tpmrm0`, identity NTC / NPCT75x / FW 7.2.2.0) are chip-acquired raw census data that can arbitrate later prose claims without touching the chip.

**Integrity.** The two files are byte-different only in `generated` (12:44:39Z vs 12:57:44Z) and vendor property 1 (57305 → 57331); every other leaf is identical, including the full ALGS and COMMANDS sets. Either file is therefore a consistent snapshot.

**ALGS (corrects §10.89).** Exactly 24 algorithms, 6 B each: `0x1, 0x4, 0x5, 0x6, 0x7, 0x8, 0xA, 0xB, 0xC, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1A, 0x1C, 0x20, 0x22, 0x23, 0x25, 0x40, 0x41, 0x43`. Consequences: **OAEP (0x17) is present** (SA-007 discriminator is reachable in principle); SYMCIPHER (0x25) is present; SHA512 (0xD), TDES (0x3), XOR (0x9), SM2 (0x1B), ECMQV (0x1D), KDF2 (0x21), CBC (0x42), ECB (0x44) and CAMELLIA (0x26) are absent; KDF1_SP800_108 (0x22) is present. The §10.89 "present" line claims 24 entries but lists 31 IDs, and its "lacks" line contradicts itself; both are superseded by this raw set. One unknown ID, 0x000A with attributes 6 (symmetric+hash), is returned by the chip but has no TPM 2.0 algorithm definition.

**COMMANDS (corrects §10.89).** 113 entries, identical across both snapshots. The nine vendor codes are exactly `0x200, 0x201, 0x202, 0x203, 0x204, 0x211, 0x213, 0x214, 0x216` (raw confirmation of B1's conclusion). `0x12F FieldUpgradeStart` is absent. The §10.89 sentence "chip omits TPM_CC_ClockRateAdjust (0x12C)" mislabels the code: 0x12C is `PCR_SetAuthPolicy` (absent), while `ClockRateAdjust` is 0x130 and is present.

**Vendor prop1 cross-check (confirms B3 independently).** Dec 9 12:44:39Z → 57305; 12:57:44Z → 57331: +26 over 13 min 05 s = 13 steps of +2, i.e. one +2 step per 60.4 s. This is a second, earlier time window agreeing with the §10.89 batch-3 dense sampling (~62 s long-run). prop1 is a slow time-driven counter, not a command/session counter.

**Other values reconciled.** ECC curves `[3, 4, 16]` and exactly three NV indices (`0x01802006, 0x01C00002, 0x01C0000A`) match the dossier. `HR_LOADED_AVAIL` and `HR_TRANSIENT_AVAIL` both read 5 in the raw census while `ACTIVE_SESSIONS_MAX` advertises 64 - consistent with the §10.89 finding that the actual loaded-session limit is 5 (the census cannot by itself prove which pool enforces it; the live 6th-session `0x903` does). PCR bank selections are not stored in the JSON (only alg IDs 4/11/12), so the SHA384 zero-selection result still rests on the a9 session record.

## 10.92 Offline continuation under "no reboots": B9 structure suite + B2/B8 timing prep (2026-12-18)

**Trigger.** "Continue the RE, no reboots". No TPM command was sent this round: every deliverable is host-side and cannot wedge the chip, so no recovery (S3 or otherwise) can be needed. Two register-B items were built out: B9 (GetRandom structure) and B2/B8 (timing-oracle prep).

**B9 structure suite ready; archival sample lost.** `tools/b9_getrandom_struct.py` implements ten structural tests over equal-length samples: exact duplicates vs birthday expectation, NIST monobit/runs/longest-run, 256-bin byte chi-square, serial correlation, lag-XOR of consecutive samples, small-delta counter detection, Bonferroni-corrected autocorrelation (lags 1-64), and an SP800-90B-style min-entropy estimate. `--selftest` proves the suite classifies known streams correctly: true random and a SHA-256 hash chain pass; counter, repeated-block and 4-value streams are flagged by the expected tests (the autocorr test is now Bonferroni-corrected - an uncorrected 3/sigma threshold false-positived on the hash-chain control at lag 55). The libtpms 0.9.2 control (`--sim 1000`, in-process, no hardware) passes all ten tests (min-entropy 7.573 bits/byte). **The 1000x chip sample from §10.90 lived only in `/tmp/opencode` and is gone** (tmp cleanup); a fresh read-only GetRandom sample is the only missing piece to finish B9, and GetRandom is in the default-safe command set - no reboot risk.

**B2/B8 timing harness calibrated offline.** `tools/b2_timing.py` collects per-op durations against the libtpms chassis (round-robin class interleaving, discarded warm-up) and analyzes them with a label-permutation test on the mean difference (Bonferroni over pairs), two-sample KS, Cliff's delta, and an n80 power estimate. `--selftest`: 3/3 null trials show no signal, 3/3 planted 0.5-sigma shifts are detected. Calibration on libtpms at n=200/class: ECDSA P-256 Sign median 654 us (MAD 15.8 us), P-384 1227 us (MAD 33.1 us); RSA-2048 OAEP Decrypt ~3.0 ms for every class, no pair significant after correction. Calibration finding: **libtpms returns `0x101 FAILURE` for every padding-invalid OAEP ciphertext and 0 for valid ones** - an error-code oracle, not the timing oracle under test, so chip-side comparisons must be made within one rc class first. The n80 numbers are large because sd is outlier-dominated; MAD-based sigma is the right planning input.

**Census contradiction to resolve.** §10.89's corrected ALGS list includes 0x17 (OAEP) among the present algorithms, while the adjacent "chip lacks" line also lists 0x17. The present list is the corrected one (commit c49f08a); the lacks entry is a documentation error unless the census is re-read. This matters for SA-007 reachability, so a read-only `GetCapability(ALGS)` re-dump is scheduled in the next safe session.

**Next safe session (read-only only, no reboots).** 213/204/216 baselines, `GetCapability(ALGS)`, and 1000x `GetRandom(16)` logged with fsync. No state-changing command, no locality claims, no 0x214, no S3.

## 10.91 B12 executed: rowhammer-style MMIO burst via tpmmmio — no disturbance observed (2026-12-10)

**Trigger.** User-requested rowhammer-like hammering of the TPM MMIO region (0xFED40000) through `/dev/tpmmmio`, to see whether repeated same-address accesses induce bit flips. Harness: `tools/rowhammer_run.py` (fixes the staged draft's global-FD scope bug, log-after-close bug, and missing FIFO abort/module unload), TIS loc0 only, one module-load session, cleanup verified (module unloaded, abrmd active, `tpm_re recover --check-only` healthy). Only read-only vendor queries (213/204/216) were ever GO-executed; all burst writes stayed below GO (no command execution) and were aborted via the standard COMMAND_READY path.

**Identity snapshot (new).** `INTF_ID=0x00006100` (TIS selector 0, lock 0, CRB-capable), `DID_VID=0x00fc1050` at +0xF00. RID read 0xffffff01 (unreliable top byte; not used as a check).

**Phases.** P1 baselines (213/204/216 byte-identical to dossier) → **P2** literal staged loop: 100 sequential FIFO-port (+0x24) writes cycling `02 00 00 1a`, no GO — completed in ~1 ms, STS constant `0x8c` (VALID|DATA_EXPECT) on 100/100 reads, zero 0xFF transients; the aborting COMMAND_READY write cleared DATA_EXPECT (STS→`0x84`) but did not raise CMD_READY within 2 s — the normal send-path ready-write recovered it and 213 returned byte-identical. → **P3** 200 abort cycles (CMD_READY → 16 FIFO writes → abort; 3200 writes, 0.42 s): DID_VID constant at every 50-cycle check. → **P4** 200 proper `213` FIFO round trips: 200/200 byte-identical responses, median 4.46 ms (min 4.41, max 7.55). → **P5** 5000 DID_VID reads in 23 ms (~2×10⁵ reads/s): 0 mismatches, 0 all-0xFF reads. → **P6** final baselines byte-identical (raw and kernel check-only).

**Interpretation.** Negative result: no bit flips, no response corruption, no wedging at host-achievable burst rates (~10⁵ MMIO accesses/s). This is the expected outcome physically — the tpmmmio window is the LPC register file (0x5000 B), not DRAM; there are no DRAM rows to activate, host writes are posted LPC cycles that do not pace TPM-internal memory, and the FIFO port accepts bytes without GO into a staging buffer that COMMAND_READY discards. A true rowhammer would need a DRAM target (host RAM, a different attack surface) or voltage/clock glitching hardware, which this host lacks. **B12 closed as no-go without new hardware.**

## 10.90 B11 executed: SA-006/VRT0010 CONFIRMED — stale external-object Name survives slot reuse into ActivateCredential integrity (2026-12-10)

**Trigger.** SA-006 (High, CVE-2026-6726): NPCT7xx FW < 7.2.4.1 incl. this unit's 7.2.2.0 — falsified TPM keys via TCG VRT0010 object-slot reuse. Harnesses: `tools/b11_slotreuse.py` (v3) + `tools/b11_v4.py` (discriminators), TIS loc0 FIFO, one module-load session per run, cleanup verified both runs (baselines byte-identical: 213 `ffffa700fbff7ffffbfffffffbf0ffffaaaa`, 204 `0200001a`, 216 empty). Offline negative control: `/tmp/opencode/b11_sim_rehearse.py` vs libtpms 0.9.2 (A5 chassis).

**Marshaling ground truth established en route** (libtpms 0.9.2 descriptors + Part 3 spec, sim-verified before chip):
- `TPM2_LoadExternal` (0x167) params = `inPrivate TPM2B_SENSITIVE || inPublic TPM2B_PUBLIC || hierarchy`. Omitting inPrivate yields `SIZE(param 1)`. External public-only objects **must have scheme = TPM_ALG_NULL** (else `0x2d2 SCHEME(param 2)`), with fixedTPM/fixedParent/sensitiveDataOrigin CLEAR (used attrs 0x420 = userWithAuth|sign).
- `TPM2_HashSequenceStart` is **0x186** (0x182 is PCR_Extend — the initial AUTH_MISSING / VALUE(handle 1) detour on both chip and sim was PCR_Extend rejecting our frames). Params = `auth TPM2B_AUTH || hashAlg`; no session needed (rc=0 chip and sim).
- Sequence objects: nameAlg=NULL ⇒ session cpHash Name = Empty Buffer (both firmwares); `ReadPublic` on a seq handle → `0x184 VALUE(handle 1)`.

**Slot reuse.** LoadExternal(attacker-generated falsified RSA public) → FlushContext → HashSequenceStart reuses the freed slot — confirmed in both layouts: falsified at 0x80000002 (EK+AK loaded) and falsified loaded first at 0x80000000 (advisory-literal slot 0). Probe outcomes identical in both phases.

**Probe matrix** (cred bound by MakeCredential; AC ak = reused seq handle; two name inputs: blob-binding name / session-auth cpHash name):

| Test | blob name | cpHash name | chip 7.2.2.0 | libtpms 0.9.2 |
|---|---|---|---|---|
| ATTACK | falsified | falsified | `0x9a2 BAD_AUTH(s1)` | `0x9a2 BAD_AUTH(s1)` |
| PROBE | falsified | empty | **rc=0, secret recovered** | `0x1df INTEGRITY(p1)` |
| C3′ | empty | empty | `0x1df INTEGRITY(p1)` | rc=0, secret recovered |

**Interpretation.** Session cpHash uses the Empty Name on both firmwares (seq object, nameAlg NULL). Credential integrity/decryption name: **the chip uses the stale falsified Name** left in the reused slot; libtpms uses Empty. PROBE on chip therefore passes auth (empty cpHash — ATTACK's `BAD_AUTH` proves cpHash ≠ falsified) *and* integrity (stale falsified — C3′'s `INTEGRITY` failure proves integrity ≠ empty), returning the attacker-chosen credential: the VRT0010 primitive. A credential/attestation can thus be bound to a falsified AK this TPM never generated — fraudulent attestations per SA-006. **SA-006 confirmed present on FW 7.2.2.0** (both slot 0 and slot 2). C1 honest AC (real AK, same session) rc=0 with exact credential recovery validates the harness end-to-end. Fix per advisory: FW ≥ 7.2.4.1 (not applied; no update path attempted).

**Side finding — NPCT sessions-response layout.** ActivateCredential responses (186 B for a 32 B credential): `hdr(10) || parameterSize u32(=34) || params || authArea`, authArea entries **without** sessionHandle — `[nonceTPM TPM2B][attrs][hmac TPM2B]` ×2 = 69 B each (parsed exactly to end-of-buffer on 3/3 responses). The spec layout (authorizationSize first, handled entries before params) does **not** hold for this firmware's AC responses; the fixed offset‑14 parse (§10.88) is correct here. CreatePrimary responses differ (handle at +10, as a6 parses) — layout appears handle‑out‑dependent; mechanism TBD.

**B9 archival** (folded into the v3 session): 1000× GetRandom(16) — 1000/1000 returned, all unique (`/tmp/opencode/b11_slotreuse.json`). Offline structure tests (counter/CTR/repeat) remain pending.

## 10.89 A9 executed (partial): capability census + response-shape diff; prop1 and nonceTPM verdicts; new-avenues register B (2026-12-10)

**Trigger.** "Open new avenues, be creative" — audit of §10.79 found A3 (hashAlg siblings) still the only deliberately-open live thread. This round ran a read-only/transient batch (`/tmp/opencode/a9_probe.py`, `a9_probe2.py`; abrmd stopped, `tpmmmio` loaded, TIS loc0 FIFO, cleanup verified: module unloaded, abrmd active) plus offline shape-diff analysis vs libtpms 0.9.2 (A5 chassis, `tools/a5_diff.py`).

**Capability census (new complete data).**  
- **ALGS**: 24 entries, 6 B each. Present alg IDs: 0x1 (RSA), 0x3 (TDES), 0x4 (SHA1), 0x5 (HMAC), 0x6 (AES), 0x7 (MGF1), 0x8 (KEYEDHASH), 0x9 (XOR), 0xa (SHA256), 0xc (SHA384), 0xd (SHA512), 0x14 (RSASSA), 0x15 (RSAES), 0x16 (RSAPSS), 0x17 (OAEP), 0x18 (ECDSA), 0x19 (ECDH), 0x1a (ECDAA), 0x1b (SM2), 0x1c (ECSCHNORR), 0x1d (ECMQV), 0x20 (KDF1_SP800_56A), 0x21 (KDF2), 0x23 (ECC), 0x25 (SYMCIPHER), 0x26 (CAMELLIA), 0x40 (CTR), 0x41 (OFB), 0x42 (CBC), 0x43 (CFB), 0x44 (ECB).  
  *Differences from libtpms*: chip lacks alg IDs 0x2 (HMAC), 0x3 (TDES), 0x17 (OAEP), 0x21 (KDF2), 0x25 (SYMCIPHER), 0x26 (CAMELLIA), 0x42 (CBC); libtpms advertises 8 curves (0x3, 0x4, 0x10, 0x1c, 0x1d, 0x1e, 0x1f, 0x20) vs chip's 3 (0x3, 0x4, 0x10).
  **Correction (§10.93):** both ALGS lines above are unreliable. The stored raw census (`out/probe_20261209/tpm-dossier.json`, identical in the restore copy) lists exactly 24 algs: 0x1, 0x4, 0x5, 0x6, 0x7, 0x8, 0xA, 0xB, 0xC, 0x14, 0x15, 0x16, **0x17 (OAEP)**, 0x18, 0x19, 0x1A, 0x1C, 0x20, 0x22, 0x23, 0x25, 0x26, 0x40, 0x41, 0x43. OAEP, SYMCIPHER and CAMELLIA are present; SHA512, TDES, XOR, SM2, ECMQV, KDF2, CBC and ECB are absent; KDF1_SP800_108 (0x22) is present. The "present" line lists 31 IDs while claiming 24, and the "lacks" line contradicts it.  
- **COMMANDS**: first page 32 entries byte‑identical to libtpms, including per‑command attribute bits in the upper half (e.g. 0x0440011F NV_UndefineSpaceSpecial). Chip omits TPM_CC_ClockRateAdjust (0x12C) from the first page. **Upper bits are spec‑conformant** — identical on the reference — falsifying the “Nuvoton marshaling quirk” hypothesis.
  **Correction (§10.93):** 0x12C is PCR_SetAuthPolicy, not ClockRateAdjust (0x130). The raw census has ClockRateAdjust (0x130) present and PCR_SetAuthPolicy (0x12C) absent, as is FieldUpgradeStart (0x12F).  
- **ECC_CURVES**: 3 entries, 2 B curveIDs: NIST_P256 (0x0003), NIST_P384 (0x0004), BN_P256 (0x0010). Byte‑conformant with the reference; libtpms advertises 8 curves.  
- **PCRS**: 3 banks — SHA1 (PCRs 0‑23), SHA256 (0‑23), **SHA384 with a zeroed selection** (`000c 03 000000`). No SHA512 bank. Live check: `PCR_Read`(SHA384, PCR0) → rc 0x1C4 (CAPABILITY): bank advertised but no PCRs allocated.  
- **TPM_PROPERTIES**: 46, 0x100‑0x12E minus 0x115 (values in `/tmp/opencode/a9_probe2.json`). Headlines: FW1 7.2.2.0 (0x70002), FW2 2.0.0.0, `TOTAL_COMMANDS=113` = `LIBRARY_COMMANDS=104` + **`VENDOR_COMMANDS=9`** (libtpms 110 + 0), `ACTIVE_SESSIONS_MAX=64` (**but actual loaded‑session limit = 5**, 6th → `0x903 SESSION_MEMORY`; batch 3), `MAX_DIGEST=48` (SHA‑384), `CLOCK_UPDATE=0x400000` (libtpms 0x1000), `MAX_COMMAND/RESPONSE_SIZE=0x800`, `CONTEXT_GAP_MAX=0xFF`.  
- **PP_COMMANDS** = [0x12D ClearControl]; **AUDIT_COMMANDS** = [0x140 HashSequence]; caps 0x9/0xA/0xB/0xC unsupported (rc 0x2C4 VALUE / 0x1C4 CAPABILITY). NV indices not enumerable via GetCapability on this firmware — NV census already closed (§10.43: exactly 3 indices).

**Response-shape diff (A5 follow‑up, offline).** A5 diffed return codes only. This round diffed full GetCapability response bytes chip‑vs‑libtpms for caps 0‑8, 0x100: format identical everywhere; divergences are supported‑set only (TDES absent, SHA384 PCR bank zeroed + no SHA512 bank, 3 vs 8 ECC curves, 104 vs 110 library commands, one PCR_PROPERTIES byte for PCR8: chip 0xF1 vs sim 0x81). The sole rc divergence remains cap 0x100 (vendor property), reconfirmed here (sim 0x1C4 CAPABILITY).

**prop1 oracle — hypothesis refined then falsified (batch 3).** Vendor prop1 read flat at 60301 across: 5 s idle ×2, 20× ReadClock, 20× GetCapability, 10× StartAuthSession+FlushContext, 20× GetRandom (batch 1), and across SelfTest (batch 2). Per‑command and per‑second ticking are **disproved**. Between batch 1’s last sample (60301) and batch 2’s first (60305) it advanced +4 during which 60 further StartAuthSession+Flush pairs ran (10 had produced no tick in Phase 2); that suggested **≈1 tick per 16 session creations** — **falsified by batch 3** (see addendum): 58 successful creations and 58 flushes produced **zero** ticks, while a 5 s idle produced +2. prop1 is a slow time‑driven counter (≈60 s period, steps of +2, always odd), not a session counter.

**nonceTPM — no weakness.** 60 StartAuthSession samples: all handles 0x02000000 (lowest‑free after flush), all 32 B and unique, no monotonic/low‑entropy byte position, no SHA256(nonceCaller) ≠ nonceTPM in 60/60. Session nonce generation looks properly random at this depth. Avenue closed unless a structural test (e.g. CTR‑detection over ≥2^20 samples) is ever funded.

⚡ **Interrupt.** The census initially looked like marshaling quirks (COMMANDS upper bits, 2‑byte ECC entries). Byte‑diff vs the reference falsified both in one step — a reminder that “looks nonstandard” ≠ “is nonstandard” without the reference in hand. The same discipline is why B1 (below) diffs shapes, not just codes.

**New‑avenues register B** (A0–A8 in §10.79; A3 unchanged, still needs an explicit go — wedge risk):

| # | Avenue | Cheapest test | Gate |
|---|---|---|---|
| B1 | ~~Complete COMMANDS enumeration~~ **EXECUTED (batch 3, §10.89 addendum): 113 entries = 104 library + 9 vendor; vendor CCs = 0x200, 0x201, 0x202, 0x203, 0x204, 0x211, 0x213, 0x214, 0x216. 0x212 and 0x2000012f alias are NOT counted. Closed.** | done | read‑only |
| B2 | ECC sign timing (Minerva / TPM‑FAIL class): P256/P384 present, ECC EK exists, ECDSA advertised. Create ECC AK (transient), many Sign ops, host‑side duration distribution (CRB invoke poll / TIS FIFO timing); test scalar‑dependent timing statistically | offline harness + noise calibration vs libtpms first | transient key; flush after |
| B3 | ~~prop1 ≈ session‑count ÷ 16~~ **EXECUTED (batch 3+3b, §10.89 addendum): DISPROVED — 58 creates + 58 flushes → 0 ticks; prop1 is a slow (~60 s) +2‑step time counter. Closed.** | done | read‑only/transient |
| B4 | Import completion: valid Import blob via chip’s own Duplicate (duplicable child → duplicate to RH_NULL newParent → Import under storage parent → Load), then the original A6 cancel‑sweep on Import | offline marshaling vs libtpms first (§10.88 AC roles) | transient objects only |
| B6 | TIS localities 1–3: claim loc1/2/3 pages (+0x1000/+0x2000/+0x3000), GetCapability + PCR_Read of locality PCRs (debug PCRs 17–23 per locality). **Loc4 never** (§10.56 latch) | one MMIO session | medium‑low; wedge→S3; needs explicit go |
| B7 | State persistence: HMAC session + loaded object across S3 (reuse post‑resume without re‑auth); ContextSave/Load tamper differential vs libtpms | ContextSave part offline‑first; S3 part needs go | S3‑adjacent |
| B8 | RSA private‑op timing oracle: AC duration was rock‑stable 73.6 ms (±0.05 ms, n=3 — suspiciously quantized); widen to Sign/Decrypt duration‑vs‑input distributions (OAEP reject timing) | fold measurement into B2 session | transient key |
| B9 | GetRandom structure: 1000× GetRandom(16) archival sample **COLLECTED (§10.90, v3 session: 1000/1000 returned, all unique, `/tmp/opencode/b11_slotreuse.json`)** + offline structure tests (counter/CTR/repeat) still pending | offline tests | read‑only |
| B11 | ~~SA‑006 falsified‑key slot‑reuse (VRT0010)~~ **EXECUTED (§10.90): CONFIRMED vulnerable on FW 7.2.2.0 — PROBE (falsified‑bound blob, empty‑name auth) recovers secret via reused seq slot; libtpms mirror‑image. Closed.** | done | transient objects only |
| B12 | Rowhammer-style MMIO burst via tpmmmio (same-address FIFO/STS hammer + read hammer, GO never sent for burst bytes) | **EXECUTED (§10.91): no disturbance — 200/200 byte-identical 213 responses, DID_VID constant over 5000 reads, baselines identical. MMIO window is an LPC register file, not DRAM. Closed (needs glitching/DRAM hardware; none available).** | done | read-only queries only |

Pruned explicitly: “COMMANDS attribute bits decode” (B9 draft) — closed by the byte‑identical diff; numeric PCR8 PCR_PROPERTIES byte diff (0xF1 vs 0x81) parked as Frontier trivia. Parked behind A2 auth: FUM chosen‑ciphertext oracle (per‑chunk decrypt is live before commit signature check, §10.64/§10.71 — only reachable in update mode). Parked on hardware: cross‑unit/variant comparison (vendor command count 9 hints at firmware‑variant surface differences).

**Classification.** Runnable now (read‑only/transient): B1, B3, B9, B2/B8 offline prep. Needs explicit go: B6 (locality claims), B7 S3 part, A3. Needs offline build‑out first: B4, B2 live part.
Everything else remains as §10.79 classified it.

**Addendum (same day): web verification sweep — advisories change two register priorities and close one generalization.**

A parallel web‑research pass returned a mixed bag (real wolfTPM SPDM‑for‑NPCT75x support welded to ST33 firmware‑update material from a different vendor). Every load‑bearing claim was re‑verified against primary sources (wolfSSL/wolfTPM GitHub API + `src/spdm/README.md`; nuvoton.com SA‑002…SA‑007; NVD CVE‑2020‑25082) before admission here; unverified residue was discarded.

*Advisory applicability to this unit (FW 7.2.2.0):*

| Advisory | Issue | Affected | This unit |
|---|---|---|---|
| SA‑002 / CVE‑2020‑25082 | ECC (ECDSA/EC‑SCHNORR/ECDAA) timing key extraction | NPCT75x FW < 7.2.2.0 | **Fixed in our exact FW** |
| SA‑004 / CVE‑2026‑6923 | ECDH key side‑channel (uSec) | NPCT7xx FW < 7.2.4.0 | **Affected** |
| SA‑005 / CVE‑2025‑2884 | OOB read DoS | NPCT7xx FW < 7.2.4.1 | Affected; probed §10.77 (rejected) |
| SA‑006 / CVE‑2026‑6726 | Falsified TPM keys → fraudulent attestations (TCG VRT0010, reference‑code bug) | NPCT7xx FW < 7.2.4.1 and 7.2.5.0 | **Affected, High** |
| SA‑007 / CVE‑2026‑6727 | RSA OAEP decryption timing (TCG VRT0011, reference‑code bug) | NPCT7xx FW < 7.2.3.0 | **Affected** |
| SA‑003 / CVE‑2023‑1017 | OOB write DoS | NPCT65x FW 1.3.x | Different chip — closed by scope |
| SA‑001 / CVE‑2021‑32015 | NV unauthorized access | NPCT75x TPM 1.2 FW 7.4.0.0 | Different mode — closed by scope |

*SPDM (wolfTPM, verified in primary README):* NPCT75x does ship an SPDM responder (TCG Binding, identity‑key P‑384 mode, AES‑256‑GCM secured channel; wolfTPM ≥ v4.0.0 supports it with hardware CI). Enabling is one‑time and persistent via the **`NTC2_PreConfig`** vendor command — i.e. our 0x20000211. On this unit that door is doubly gated (isLocked=0xaa per 10.1 + unknown PLATFORM authValue per 10.76), so the §10.81 local closure stands with the mechanism now understood.

**Raw Census Data (A9 batches 1–2, condensed)**

| Item | Value / Observation |
|---|---|
| `GetCapability` caps 0‑8, 0x100 | All rc=0 except cap 0x100 (sim 0x1C4 CAPABILITY, chip ok) |
| `ALGS` | 24 entries × 6 B (algID u16 + props u32) |
| `ECC_CURVES` | 3 entries: 0x0003 (NIST_P256), 0x0004 (NIST_P384), 0x0010 (BN_P256) |
| `PCRS` banks | SHA1 (0‑23), SHA256 (0‑23), SHA384 (selection 0x000000), no SHA512 bank |
| `PCR_Read`(SHA384, 0) | rc 0x1C4 (CAPABILITY) — bank advertised, zero PCRs |
| `TPM_PROPERTIES` (46) | 0x100 FAMILY = 0x322e3000 (“2.0”); 0x105 MANUFACTURER = “NTC”; 0x106 = “NPCT”; 0x107 = “75x”; 0x10b FIRMWARE_VERSION_1 = 0x70002 (7.2.2.0); 0x129 TOTAL_COMMANDS = 0x71 (113) = LIBRARY 104 + VENDOR 9; 0x12a LIBRARY_COMMANDS = 0x68 (104); 0x12b VENDOR_COMMANDS = 0x9; 0x12e MAX_CAP_BUFFER = 0x400 |
| `PP_COMMANDS` | [0x12D ClearControl] |
| `AUDIT_COMMANDS` | [0x140 HashSequence] |
| NV indices | Exactly 3: 0x01802006, 0x01C00002 (RSA EK cert), 0x01C0000A (ECC EK cert) |
| Vendor prop0 / prop2 | 0x00000000 / 0x00006060 (prop1 is activity counter) |
| prop1 timeline | 60301 flat through batch 1 Phase 2 (idle, 20×ReadClock, 20×GetCapability, 10×StartAuth+Flush, 20×GetRandom); batch 2 SelfTest also flat; +4 between batches; batch 3: 58 creates + 58 flushes → **0 ticks**; 5 s idle → +2; batch 3b dense sampling (46 × ~1.8 s over 81.5 s): exactly one +2 step. prop1 is always odd; steps are +2; long‑run batch1→batch3 Δ=+310 over ~2.7 h ≈ 1 step / ~62 s. **≈1 tick per 16 sessions DISPROVED** |
| Loaded‑session limit (batch 3) | **5** simultaneous sessions (handles 0x02000000–0x02000004); 6th `StartAuthSession` → `0x903 SESSION_MEMORY`; flush one frees a slot (create succeeds again). Advertised `ACTIVE_SESSIONS_MAX=64` is **not** the actual limit |
| `nonceTPM` samples (60) | All handles 0x02000000; all 32 B unique; no monotonic/low‑entropy pattern; SHA256(nonceCaller) ≠ nonceTPM in 60/60 |
| `ReadClock` | CC 0x181 (0x17E is PCR_Read) |
| `GetCapability`(CAP_HANDLES) | `moreData || capability(echoed) || count || handles` |
| Session HMAC | unbound sessionKey empty; HMAC key = entity authValue (empty); `HMAC(cpHash || nonceCallerCmd || lastNonceTPM || 0x01)` |

**Batch 3 addendum (same day, one module‑load session; B1 + B3).** `/tmp/opencode/a9_batch3.py` + `a9_batch3b.py` (abrmd stopped, `tpmmmio` loaded, TIS loc0 FIFO, cleanup verified: module unloaded, abrmd active, baselines byte‑identical 213/204/216).

*B1 — vendor CC set identified.* Correct COMMANDS paging (next property = `(last & 0xFFFF)+1` for library CCs, `last+1` for vendor) enumerated **113 entries = 104 library + 9 vendor** in 4 pages. The 9 vendor command codes are exactly **0x200, 0x201, 0x202, 0x203, 0x204, 0x211, 0x213, 0x214, 0x216** (full values 0x20000200…0x20000216; attrs upper bits 0x22 on 0x200/0x211, 0x20 on the rest). Of the 11 historically probed candidates, **0x20000212 (LockPreConfig) and the 0x2000012f FieldUpgradeStart alias are NOT counted** — consistent with 0x212 being a PreConfig sub‑operation rather than a standalone CC, and 0x12f being an alias of 0x200. Closes the "which 9" question; B1 **done**.

*B3 — prop1 session hypothesis falsified; timing characterised.* Counted spans (script `a9_batch3.py`): baseline 60615; 16‑create‑only span (5 succeeded, rest `SESSION_MEMORY`); flush; 16 create+flush pairs; 32 create+flush pairs; 32‑create‑only span (5 succeeded); flush — **prop1 flat at 60615 through all of it** (~58 successful creations, ~58 flushes, 0 ticks). Then a 5 s idle produced **+2** (60617). Dense follow‑up (`a9_batch3b.py`, 46 samples over 81.5 s, each also reading `ReadClock`): prop1 = 60617 flat, then exactly one **+2** step at t≈39.9 s (60619), flat thereafter. Long‑run: batch 2’s 60305 → batch 3 baseline 60615 = +310 (155 steps) over ≈2.7 h → one +2 step per ≈62 s. prop1 is **always odd** at every sample (60301, 60305, 60615, 60617, 60619) — consistent with `(counter << 1) | 1` or a +2‑per‑tick counter. Conclusion: prop1 is a slow time‑driven counter (period ≈60 s), **not** a command/session counter. The batch‑1 "+4 during 60 sessions" was two ordinary time ticks landing in that window. B3 **closed, hypothesis disproved** (see HYPOTHESES).

*New observation — loaded‑session limit is 5, not 64.* `StartAuthSession` succeeds 5 times (handles 0x02000000–0x02000004); the 6th returns `0x903 TPM_RC_SESSION_MEMORY`. Flushing one frees a slot immediately. This contradicts the advertised `TPM_PT_ACTIVE_SESSIONS_MAX = 64` (0x111): the firmware enforces a much smaller session pool. Practical consequence for all future harnesses: never hold >5 sessions; create+flush sequentially (as a9/a6 do) is safe.

EOF