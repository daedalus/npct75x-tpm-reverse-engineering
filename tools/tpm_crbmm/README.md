# tpm_crbmm — patched `tpm_crb` for MEMORY_MAPPED NPCT75x in CRB mode

Out-of-tree build of Debian `linux-6.12.118` `drivers/char/tpm/tpm_crb.c`
(+ its in-tree `tpm.h`) with three patches so the kernel CRB driver can
take over this machine's NPCT75x (`MSFT0101:00`, ACPI start method 6
MEMORY_MAPPED, `control_address = 0`) **while the chip's INTF_ID actually
selects CRB** (`214` selector `0x02`, §10.53). Developed and live-tested
2026-12-09 (§10.57); findings there are authoritative.

## Why stock `tpm_crb` cannot do this

1. `crb_acpi_add()` refuses `ACPI_TPM2_MEMORY_MAPPED` outright
   (`-ENODEV`, "Should the FIFO driver handle this?").
2. Even past that, `crb_map_io()` requires `control_address` inside an
   ACPI memory resource; this firmware publishes `control_address = 0`.
3. Upstream master still refuses method 6 in `crb_acpi_probe()`.

## The three patches (marker comments in `tpm_crb.c`)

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

## Live test result (§10.57, 2026-12-09)

Sequence: `214/0x02` → unbind `tpm_tis` → `insmod tpm_crbmm.ko` → tests →
`rmmod` → `214/0x01` via raw-MMIO loc0 → rebind `tpm_tis`.

- Probe passed the INTF_ID gate (`INTF_ID=0x1027911`), mapped CRB, and
  registered `/dev/tpm1` (no `tpmrm` — bootstrap failure skipped RM setup).
- **Bootstrap caveat:** the first core command (`tpm2_get_timeouts`'s
  GetCapability) timed out at ~750 ms → core flagged "TPM in field failure
  mode" and disabled hwrng. Subsequent commands through the same driver
  worked perfectly: `tpm2_getcap properties-fixed` (full NTC/NPCT75x
  properties) and vendor `213`/`204`/`216` all returned exact baselines.
  The 750 ms first-command timeout appears to be a cold-CRB-invoke latency
  issue, not a mapping/protocol error.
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
