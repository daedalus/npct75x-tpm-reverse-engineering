# tpm_crbmm — patched `tpm_crb` for MEMORY_MAPPED NPCT75x in CRB mode

Out-of-tree build of Debian `linux-6.12.118` `drivers/char/tpm/tpm_crb.c`
(+ its in-tree `tpm.h`) with a few contained patches so the kernel CRB
driver can take over this machine's NPCT75x (`MSFT0101:00`, ACPI start
method 6 MEMORY_MAPPED, `control_address = 0`) **while the chip's INTF_ID
actually selects CRB** (`214` selector `0x02`, §10.53). Developed and
live-tested 2026-12-09 (§10.57–§10.62); findings there are authoritative.

## Why stock `tpm_crb` cannot do this

1. `crb_acpi_add()` refuses `ACPI_TPM2_MEMORY_MAPPED` outright
   (`-ENODEV`, "Should the FIFO driver handle this?").
2. Even past that, `crb_map_io()` requires `control_address` inside an
   ACPI memory resource; this firmware publishes `control_address = 0`.
3. Upstream master still refuses method 6 in `crb_acpi_probe()`
   (re-verified against torvalds/master 2026-12-09 — master has since
   converted to a platform driver but the probe still returns `-ENODEV`
   for MEMORY_MAPPED; the MEMORY_MAPPED branches in its `crb_map_io()`/
   `crb_send()` remain unreachable).

## The patches (marker comments in `tpm_crb.c`)

1. **Accept MEMORY_MAPPED in probe** — remove the `-ENODEV` early-exit;
   gating moves to patch 2's INTF_ID check.
2. **`crb_map_io()`**:
   - If `start_method == MEMORY_MAPPED && control_address == 0`, treat the
     first ACPI memory resource as the CRB locality directory: head at
     resource base, tail at `base + sizeof(struct crb_regs_head)` (0x40).
   - **INTF_ID gate before requesting locality:** read the low u32 of
     `intf_id` (offset 0x30; `ioread64` is not exported on x86) and proceed
     only if type bits 0–3 == 1 (CRB) **and** selector bits 17–18 == 1.
     Otherwise return `-ENODEV` so a TIS-selected device stays with
     `tpm_tis`. This makes the module safe to leave loadable: it binds the
     ACPI device only when CRB is already selected.
3. **Distinct driver name** `tpm_crbmm` (the stock `tpm_crb` ACPI driver
   is builtin/registered; same name would collide).
4. **v3+ (`crb_send()`, §10.59/§10.61):** on the MEMORY_MAPPED path,
   issue CMD_READY before every invoke (stock does this only for
   Pluton). Fixes the post-SelfTest bootstrap timeout (see Live
   results). An earlier v3 also raised the GetCapability poll budget
   to 15 s; the round-8 bisect showed it inert and it was dropped.
5. **v4 (`crb_request_locality()`, §10.62):** stateless INTF_ID
   re-check before every locality request (MEMORY_MAPPED loc0 only).
   Core resume is a no-op, but this firmware resets to TIS across S3
   (§10.56/§10.60); the re-check turns post-resume stale-bound
   failures into immediate `-ENODEV` with a clear warn (9 ms) instead
   of opaque `requestAccess` timeouts (0.4 s), and auto-recovers if
   CRB is re-selected while bound. No PM callback needed.

Buffer descriptors are *read* from the chip (firmware/BIOS programmed
`cmd_pa = rsp_pa = 0xFED40080`, size `0x800`) and mapped as MMIO — exactly
like the BIOS dispatcher (§10.54). The driver does not allocate RAM
buffers for this path.

## Build

```bash
sudo apt-get install -y linux-headers-$(uname -r)   # exact version matters
make -C tools/tpm_crbmm                              # KDIR overridable
# -> tpm_crbmm.ko, vermagic must match the running kernel
```

Sources are Debian 6.12.118 (`apt-get source linux`); do not build against
upstream-master `tpm_crb.c` (post-6.12 APIs differ; modpost will fail).

## Live test results (§10.57–§10.62, 2026-12-09)

Sequence: `214/0x02` → unbind `tpm_tis` → `insmod tpm_crbmm.ko` → tests →
`rmmod` → `214/0x01` via raw-MMIO loc0 → rebind `tpm_tis`.

- Probe passed the INTF_ID gate (`INTF_ID=0x1027911`) and mapped CRB in
  every round.
- **v1/v2 bootstrap caveat (fixed in v3):** SelfTest succeeded, but the
  next bootstrap command — `tpm2_get_cc_attrs_tbl`'s GetCapability
  (750 ms TPM_MEDIUM budget) — timed out → core flagged "TPM in field
  failure mode", no `tpmrm` node. Subsequent commands through the same
  driver worked perfectly (full properties, vendor `213`/`204`/`216`
  exact; steady-state paged GetCapability 26 ms). A warm-up variant
  (v2, sacrificial pre-bootstrap invokes at ~1 ms each) did **not** help
  — the slow invoke is specifically the first one *after SelfTest*
  (§10.58). ("Disabling hwrng" in dmesg is the unrelated upstream AMD
  quirk.)
- **v3 (current source lineage, §10.59):** `crb_send()` issues CMD_READY
  before every invoke on the MEMORY_MAPPED path (timing-logged when
  slow; failures tolerated). Bootstrap is completely clean: no timeout,
  no field-failure flag, no slow CMD_READY logs (all ≤20 ms; whole probe
  ~8 ms), `/dev/tpm1` **and** `/dev/tpmrm1` registered, and GetCapability
  + vendor baselines exact through the resource manager. The CMD_READY
  *write* evidently re-arms the firmware after SelfTest (the poll itself
  returns immediately).
- **v3a bisect (§10.61, round 8):** v3 as first shipped also raised the
  GetCapability poll budget to 15 s. Round 8 dropped the bump
  (CMD_READY-only variant): bootstrap still completely clean (probe
  ~8 ms, `tpmrm1` registered, 113-command GetCapability + vendor exact).
  The bump was inert and has been **removed** from the shipped source;
  the current `tpm_crb.c` is v3a (comment-only difference from the
  live-tested module, rebuilt clean).
- **Gate exercise (§10.60/§10.61):** the INTF_ID refusal was live-tested
  in round 8 by unbinding `tpm_tis` without switching: probe logged
  `INTF_ID=0x86100 does not select CRB; refusing` and failed `-ENODEV`
  with no locality write (gate precedes `__crb_request_locality`); chip
  untouched, rebind immediate. (With `tpm_tis` bound, probe fails even
  earlier on the MMIO resource claim, §10.60.)
- **v4 S3 behaviour (§10.62, round 9):** with v4 bound across a
  deliberate S3, the TPM again reset to TIS (`INTF_ID=0x00086100`), but
  the first post-resume command now failed in **9 ms** with
  `INTF_ID=0x86100 no longer selects CRB (post-S3 reset?); failing
  fast` (×2, ratelimited) and userspace `ENODEV` — no
  `requestAccess timed out` lines. Normal-path regression: none
  (silent when CRB selected; bootstrap ~9 ms; getcap + vendor exact).
- After `rmmod` + switchback + `tpm_tis` rebind, the chip may renumber to
  `/dev/tpm1` + `/dev/tpmrm1` (see §10.57; `tpm_re` transport now falls
  back to globbing `tpmrm[0-9]*`).

## Safety

- Loading is harmless while the chip selects TIS: the INTF_ID gate makes
  probe return `-ENODEV` before touching locality registers.
- Probe/bootstrap sends standard core init only (GetCapability/SelfTest;
  `TPM2_Startup` only if the TPM reports uninitialized).
- Any live round (switch/unbind/bind) still needs per-action authorization
  per `AGENTS.md`; fallbacks are raw-MMIO switchback and S3 (§10.55/§10.56).
