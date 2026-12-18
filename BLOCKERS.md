# BLOCKERS

Current state of what cannot proceed on the NPCT75x reverse-engineering
target, why, and what would unblock it. Last updated 2026-12-18.

**Standing constraint (2026-12-18): no reboots.** Anything whose failure mode
needs an S3 suspend/resume recovery (`python3 -m tpm_re recover`) is out of
scope until that constraint is lifted. Read-only work is unaffected.

## 1. Live chip access

| Blocker | What it blocks | Unblock condition |
| --- | --- | --- |
| No authorized raw-MMIO session | Everything live: B9 completion (GetRandom sample), B2/B8 timing collection (ECDSA Sign, RSA OAEP Decrypt), SA-004/SA-007 discriminators | Explicit go for one session: stop `tpm2-abrmd`, `insmod tools/tpm_mmio/tpmmmio.ko`, run, unload, restart abrmd. Read-only/transient only. |
| "No reboots" constraint | B6 (locality 1-3 claims: medium-low risk, wedge -> S3), A3 (hashAlg siblings, wedge risk), B7 (S3-persistence is inherently S3), any FUM work | Lift the no-reboot constraint for the specific session, or accept S3 as recovery. S3 is a suspend, not a reboot, but it is the recovery path the constraint rules out. |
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
| B9 archival sample lost: the 1000x GetRandom(16) data lived only in `/tmp/opencode/b11_slotreuse.json` and was cleaned up | The chip-side verdict of B9; the suite itself is ready and self-tested (`tools/b9_getrandom_struct.py`) | One read-only GetRandom session (no reboot risk), or any archived copy of the JSON. |
| B4 `Duplicate` session form unresolved: PW -> AUTH_TYPE, HMAC attrs=0 -> AUTH_TYPE, decrypt+NULL -> SYMMETRIC, decrypt+AES-CFB -> AUTH_TYPE (`tools/b4_import.py --preflight`) | Offline Import-completion marshaling, then the Import cancel-sweep | Find the accepted session form (salted/bound session, second session, or correct CFB parameter handling). |
| Knowledge dossier truncated: commit `c49f08a` deleted 4810 lines from `knowledge/NPCT75x.md`; the full §1-10.88 dossier survives only in git history (`git show c49f08a^:knowledge/NPCT75x.md`) | Cross-referencing older findings; AGENTS.md still points at older sections | User decision to restore/merge the full dossier with the newer sections. |

## 4. Hardware

| Blocker | What it blocks | Unblock condition |
| --- | --- | --- |
| No glitching / EM / chip-off equipment | DPA/EM against the FUM AES-CTR decrypt (A1), fault injection, on-die flash extraction | Physical hardware (shunt/EM probe, oscilloscope/ChipWhisperer, programmer). B12 already closed as no-go without it. |
| No LPC capture hardware | PLATFORM authValue capture (A2), post-Clear POST observation | LPC logic analyzer / sigrok-capable capture. |
| No second NPCT75x unit/variant | Cross-unit comparison and firmware-variant surface differences | Another unit. |
