# BLOCKERS

Current state of what cannot proceed on the NPCT75x reverse-engineering
target, why, and what would unblock it. Last updated 2026-12-23.

**Standing constraint (2026-12-18): no reboots.** Anything whose failure mode
needs an S3 suspend/resume recovery (`python3 -m tpm_re recover`) is out of
scope until that constraint is lifted. Read-only work is unaffected.

## Decisions requested

1. **Allow S3 recovery for one session?** Would unblock locality 1-3 debug
   PCR reads (B6), the last unexplored interface corner. (The context-blob
   tamper differential was authorized and completed on 2026-12-21, §10.108.)
2. **Provide extraction hardware?** Chip programmer / EM probe / LPC capture
   is the only path that can actually read the on-die firmware.
3. **Authorize an update-path experiment?** FUM work needs PLATFORM auth and
   is state-changing; it cannot dump firmware but would test the SA-006 fix
   path and the chosen-ciphertext oracle.
4. **Restore the full dossier?** `knowledge/NPCT75x.md` was truncated by
   commit `c49f08a`; §1-10.88 survive only in git history.
5. **Authorize one named gated probe: `TPM2_FieldUpgradeData` dispatch test?**
   Exact wire command `80 01 00 00 00 0c 00 00 01 41 00 00` (CC `0x141`,
   empty `TPM2B_MAX_BUFFER`), raw TIS locality 0 via `tpmmmio`. Expected if
   not dispatched: `rc=0x143 TPM_RC_COMMAND_CODE`, no state change. If
   dispatched it may enter the manufacturer field-upgrade path (state-changing
   by spec). Recovery if it wedges: S3 suspend/resume via
   `sudo python3 -m tpm_re recover`, which needs the no-reboot constraint
   lifted for this session. §10.102 lists the unprobed standard command
   family (`FieldUpgrade*`, `PCR_SetAuthPolicy/Value`, `SetAlgorithmSet`,
   `ACT_SetTimeout`).

## 1. Live chip access

| Blocker | What it blocks | Unblock condition |
| --- | --- | --- |
| No authorized raw-MMIO session | B2/B8 timing collection (ECDSA Sign, RSA OAEP Decrypt), SA-004/SA-007 discriminators | Explicit go for one session: stop `tpm2-abrmd`, `insmod tools/tpm_mmio/tpmmmio.ko`, run, unload, restart abrmd. Read-only/transient only. |
| "No reboots" constraint | B6 (locality 1-3 claims: medium-low risk, wedge -> S3), A3 (hashAlg siblings, wedge risk), B7 chip tamper differential, any FUM work | Lift the no-reboot constraint for the specific session, or accept S3 as recovery. S3 is a suspend, not a reboot, but it is the recovery path the constraint rules out. |
| Per-action authorization rule (AGENTS.md hard rule 1) | State-changing and vendor commands by default | Explicit authorization naming the exact command. Never: locality 4, `0x20000214` selectors, crafted `0x20000202` chunks, `0x20000212` LockPreConfig. |

## 2. Authentication / update path

| Blocker | What it blocks | Unblock condition |
| --- | --- | --- |
| PLATFORM authValue unknown (runtime-only, not in NVAR/efivars/AIP/SPI dump; §10.38-10.39, §10.76) | `NTC2_PreConfig` (0x20000211) and thus the SPDM enable path; platform-hierarchy policy route is closed (`AUTH_UNAVAILABLE` vs `BAD_AUTH`) | LPC bus capture of a post-Clear POST, or firmware analysis of the DXE code that installs it. No capture hardware. |
| PreConfig locked (`CFG_STRUCT` isLocked=0xaa, §10.1) | Same as above, even with the authValue | One-way lock: only a chip that was never locked could be configured. Not recoverable. |
| No firmware update path attempted | Applying FW >= 7.2.4.1 to fix SA-006/VRT0010 (confirmed present, §10.90) and the other advisories | A legitimate Lenovo/Nuvoton update run; not attempted (would be a state-changing FUM sequence under the hard rules). |
| FUM chosen-ciphertext oracle parked behind A2 auth | Per-chunk decrypt is live before the commit signature check, but only reachable in update mode | Update mode, i.e. the row above, plus explicit authorization. |

## 3. Offline work

| Blocker | What it blocks | Unblock condition |
| --- | --- | --- |
| ~~B9 archival sample lost~~ **Resolved 2026-12-18**: fresh read-only GetRandom(16) sample (1000x) passes all ten structural tests; sample kept in `out/ro_session_20261218/` (§10.95) | - | - |
| ~~B4 `Duplicate` session form unresolved~~ **Resolved 2026-12-23**: `Duplicate` needs the DUP role - a policy session satisfying the object's `authPolicy` (`PolicyCommandCode(Duplicate)`); password/HMAC always `AUTH_TYPE`. Full offline `Duplicate -> Import -> Load` accepted, 222 B Import blob produced (§10.111, `tools/b4_import.py --preflight`) | - | - |
| B4 live remainder: A6 cancel-sweep on `TPM2_Import` not run | The live half of B4 (does the chip cancel/accept the Import blob mid-flight) | Per-action authorization for a state-changing `TPM2_Import` send + lift/accept the no-reboot constraint (wedge risk). The offline Import command is now well-formed and ready to replay. |
| ~~B7 chip differential not authorized~~ **Resolved 2026-12-21**: authorized risk probe executed; context integrity strictly verified, no mutant accepted, no wedge (§10.108) | - | - |
| ~~Capability space 0x0D..0xFF / 0x101..0x120 unprobed; advertised RO commands ECC_Parameters/Hash/TestParms never sent live~~ **Resolved 2026-12-23**: `tools/ro_cap_sweep.py` loc0 read-only sweep — only caps `0x00`-`0x08` and `0x100` supported; `ECC_Parameters`/`Hash`/`TestParms` return standard values; baselines byte-identical (§10.115) | - | - |
| ~~Lenovo 7.2.5.1 LVFS capsule UEFI drivers unexamined~~ **Resolved 2026-12-23**: `tools/lvfs_fmp_audit.py` audits `NuvotonFwManagementDxe.efi` (FMP provider; `GetImage`/`EraseCapsule`/`WriteCapsule` are `EFI_UNSUPPORTED` stubs; uses direct TIS `0xFED40000` + FUM setup/erase/write/commit, `GetCapability`, vendor `0x20000204`, SetPrimaryPolicy + PolicyCommandCode(0x20000200)) and `NuvotonFmpDevice.efi` (the `TPMD` "firmware backup" is a copy of the capsule RAW DevCap script via SPI ports `0x1618/0x161C` or `0x598/0x59C`, not a TPM readback). No read-back path (§10.114) | - | - |
| Knowledge dossier truncated: commit `c49f08a` deleted 4810 lines from `knowledge/NPCT75x.md`; the full §1-10.88 dossier survives only in git history (`git show c49f08a^:knowledge/NPCT75x.md`) | Cross-referencing older findings; AGENTS.md still points at older sections | User decision to restore/merge the full dossier with the newer sections. |

## 4. Hardware

**Firmware-dump extraction runbook (consolidated §10.113):** host-side/offline
avenues are exhausted and re-confirmed 2026-12-23 (cross-version keystream reuse
re-verified closed; no public key/decap). The only paths that can dump this
unit are user-side: (1) board inspection for an external SPI/I²C flash or test
pads around the NPCT75x (QFN-32, zero risk, do first); (2) A1 DPA/EM to recover
the family-global AES key; (3) chip-off/in-circuit flash read (flash map
`0x8A000-0xC0FFF`, 0x37000 B); (4) A2 LPC tap for PLATFORM auth (A1 prerequisite,
not itself a dump). The complete encrypted image set is already in
`out/firmware/`; only the internal key, reachable solely by physical means,
stands between it and plaintext.

| Blocker | What it blocks | Unblock condition |
| --- | --- | --- |
| No glitching / EM / chip-off equipment | DPA/EM against the FUM AES-CTR decrypt (A1), fault injection, on-die flash extraction | Physical hardware (shunt/EM probe, oscilloscope/ChipWhisperer, programmer). B12 already closed as no-go without it. |
| No LPC capture hardware | PLATFORM authValue capture (A2), post-Clear POST observation | LPC logic analyzer / sigrok-capable capture. |
| No second NPCT75x unit/variant | Cross-unit comparison and firmware-variant surface differences | Another unit. |
