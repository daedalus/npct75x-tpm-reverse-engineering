# AGENTS.md — NPCT75x TPM reverse-engineering repo

Reverse-engineering dossier and offline toolkit for the Nuvoton NPCT75x
discrete TPM 2.0 (this machine: LPC-attached `MSFT0101:00`, firmware 7.2.2.0).
Main knowledge base: `knowledge/NPCT75x.md` (§-numbered findings; latest §10.82).
Audit trail of hypotheses: `HYPOTHESES.csv` (append-only, 4 columns:
hypothesis, method, verdict, note). Python package: `tpm_re/` (CLI:
`python3 -m tpm_re <subcommand>`). Tests: `tests/` — run
`python3 -m pytest tests/` before committing (baseline: 120+ passed).

## HARD RULES — TPM safety (read before any live probe)

1. **Never send state-changing TPM/FUM/policy/vendor commands without explicit,
   per-action user authorization naming the exact command.** Read-only probes
   (`GetCapability`, `ReadClock`, `GetTestResult`, NV reads of `NO_DA` indices,
   vendor queries `0x20000204`/`0x20000213`/`0x20000216`) are the default-safe set.
2. **Known-dangerous codes — do not send without explicit authorization:**
   - `0x20000200`–`0x20000203` field-upgrade (setup/erase/write/commit);
     never send crafted/short `0x20000202` chunks (16-byte params wedged the chip).
   - `0x20000211` PreConfig (needs PLATFORM authValue — unknown; state-changing).
   - `0x20000212` LockPreConfig (one-way: locks `CFG_STRUCT` forever).
   - `0x20000214` selectors `0x01`/`0x02` (PTP interface-select: `0x02`
     switches TIS→CRB, so the TIS driver sees a dead chip; `0x01` switches
     CRB→TIS — both confirmed §10.53/§10.55, switchback also clears
     `INTF_ID` lock bit19; other 254 selectors `0x143`). **CRB locality 4
     must never be requested** (§10.56): it latches owner=4 with no
     in-band exit (CMD_READY/ctrl_start/relinquish all unserviced) — S3
     is the only way out.
   - `0x2000012f` FieldUpgradeStart alias.
   - Any `Policy*`/`HierarchyChangeAuth`/NV-define sequence that alters auth state.
3. **Offline-first.** Exhaust host-side sources (binaries, scripts, public
   sources) before proposing any live send. When a live send is proposed, state
   the exact command, expected effect, and recovery path — then wait for
   explicit authorization for that action.
4. **No stdout pipes for probe logs.** A broken pipe once destroyed an entire
   sweep's results (§10.15). Log to a file, flush/fsync per record.
5. **Bypass the kernel entirely — always (standing directive 2026-12-09,
   §10.82).** No TPM command bytes travel `/dev/tpm0`, `/dev/tpmrm0`,
   `tpm2-abrmd`, or the ESYS/`tpm2_tools` path. All live sends go raw:
   stop `tpm2-abrmd`, load `tools/tpm_mmio/tpmmmio.ko`, drive locality 0
   FIFO bytewise honouring STS (`tools/tpm_mmio/locprobe.py` pattern),
   relinquish, unload, restart abrmd. Rationale: kernel mediation cost a
   full round of ambiguity (§10.78→§10.81) and hides STS/locality state.
   Sole exception: `tpm_re recover`'s built-in pre/post health probe
   (recovery tooling, not probe traffic) and the S3 suspend itself
   (power management, not TPM traffic).

## TPM wedge recovery (S3 suspend/resume)

**Symptoms:** writes to `/dev/tpmrm0` return `EINVAL` or `EPIPE` (`BrokenPipeError`),
reads time out; `tpm2_*` tools fail. Known triggers: `0x20000214` selector `0x02`
(switches the TPM to the CRB interface, which `tpm_tis` cannot drive — the chip
is alive, see §10.53; raw MMIO then shows CRB layout, `INTF_ID` type=1),
malformed FUM setup/write (§10.15, §10.51).

**Recovery (proven 2026-11-20 and 2026-12-09, no reboot needed):**

```bash
sudo python3 -m tpm_re recover            # package entry point
sudo python3 tools/tpm_recover.py         # equivalent shim
python3 -m tpm_re recover --check-only    # probe health only (no root, no suspend)
```

**Alternative for the `214/0x02` case only (§10.55):** if raw-MMIO tooling is
already loaded (`tools/tpm_mmio/`), sending `214` selector `0x01` via CRB
loc0 switches back to TIS with no suspend (confirmed 2026-12-09, baseline
identical; `INTF_ID` lock bit19 reads 0 afterwards — **unless CRB loc4 is
latched** (owner=4), in which case no in-band exit exists and S3 is the
only recovery, §10.56). Still a state-changing vendor send — needs the
same per-action authorization; S3 remains the default recovery (works for
all wedge causes, no extra tooling, and restores lock=1 — §10.56).

Implementation: `tpm_re/recover.py`. It (1) probes the baseline below,
(2) verifies the platform device is still bound and `deep` is the selected
`mem_sleep` mode, (3) arms an RTC wakealarm (default +30 s), (4) suspends to
RAM (`echo mem > /sys/power/state`), (5) polls health after resume.

**Caveats:**
- **Unbound device ⇒ S3 cannot help.** If `/sys/bus/platform/drivers/tpm_tis/`
  no longer lists `MSFT0101:00` (first Nov incident), only external hardware
  restoration works. The tool refuses early in this case.
- **Shallow sleep won't work.** `s2idle` resume was never proven to reset the
  TPM; the tool requires `[deep]` selected in `/sys/power/mem_sleep`
  (override only with `--allow-shallow`, at your own risk).
- The `0x02`-selector effect is volatile: verified byte-identical baseline
  after recovery (see §10.51). Persistent side effects have never been
  observed from a recovered wedge.
- Never improvise alternatives: no PPI ops (`transition_action` = Reboot;
  guessing can select TPM Clear), no module reload, no `/dev/mem` MMIO pokes
  (`CONFIG_STRICT_DEVMEM` blocks them anyway).

**Healthy baseline (this unit, for verification):**

| check | expected |
| --- | --- |
| `0x20000213` GetConfig | rc=0x000, `ffffa700fbff7ffffbfffffffbf0ffffaaaa` |
| `0x20000204` bare | rc=0x000, `0200001a` |
| `0x20000216` | rc=0x000, empty |
| vendor prop 0 / 2 | `0x00000000` / `0x00006060` (prop 1 is an activity counter — it ticks) |

## Workflow conventions

- New findings go in `knowledge/NPCT75x.md` as the next `§10.x`; verdicts on
  hypotheses (confirmed/disproved/supported) appended to `HYPOTHESES.csv`.
  Corrections to older sections are added inline as **Correction (§x.y)**
  notes, preserving history.
- Firmware images in `out/` are gitignored; extracted payloads are referenced
  by SHA-256 in the dossier.
- Scratch/third-party material under `opencode/` is untracked by design —
  do not commit it. Tracked tooling lives in `tpm_re/` (+ `tools/` shims).
- Run the full test suite before every commit; commit docs and code
  separately when both change.
