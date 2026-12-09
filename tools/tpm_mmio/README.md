# tpm_mmio — raw TIS/CRB MMIO access to the NPCT75x

Userspace window onto the LPC TPM's MMIO range (`0xFED40000`, 0x5000 bytes),
plus Python probes for TIS localities and the CRB command buffer.
Developed for the §10.53 interface-select experiment (`214/0x02` switches
PTP TIS→CRB); see `knowledge/NPCT75x.md` §10.53.

## Why a kernel module

- `/dev/mem` is blocked by `CONFIG_STRICT_DEVMEM` even for root (`EPERM`).
- The platform device (`MSFT0101:00`) exposes no sysfs `resource0`.
- `tpmmmio.c` therefore does the minimum: `ioremap(FED40000)` behind a
  bounded read/write char device `/dev/tpmmmio` (0600, root). All protocol
  logic lives in the Python probes. The module is unsigned — loading it
  taints the kernel; unload it when done (`sudo rmmod tpmmmio`).

## Build & load

```bash
sudo apt-get install -y linux-headers-$(uname -r)   # if not present
make -C tools/tpm_mmio          # builds against the running kernel
sudo insmod tools/tpm_mmio/tpmmmio.ko
ls -l /dev/tpmmmio
```

## Probes (root; stop `tpm2-abrmd` first to avoid contention)

```bash
sudo systemctl stop tpm2-abrmd
sudo python3 tools/tpm_mmio/locprobe.py all   # TIS: regs + raw-FIFO 213 per locality 0-4
sudo python3 tools/tpm_mmio/crb_probe.py 0    # CRB: stage 213 in buffer, invoke, read resp
sudo python3 tools/tpm_mmio/crb2_dump.py x    # read-only MMIO dump (any mode)
sudo python3 tools/tpm_mmio/crb2_char.py 0 getcapven 213 214sel01  # CRB round-2 probe
sudo python3 tools/tpm_mmio/crb2_loc4.py --i-understand-loc4-may-latch  # CRB loc4 probe (§10.56)
sudo systemctl start tpm2-abrmd               # when finished
```

`locprobe.py` mirrors the kernel's `tpm_tis_send_data` bytewise
(ready-handshake → FIFO bytes → GO → DATA_AVAIL). `crb_probe.py` mirrors
`tpm_crb` (REQUEST_ACCESS → CMD_READY → buffer → START_INVOKE → response).
`crb2_char.py` mirrors AMI DXE's CRB helpers (§10.55): assigned-check
including the `loc_state` owner field (bits 2–4), `ctrl_sts` ERROR check,
pre-invoke `ctrl_start`-clear wait, GO_IDLE after the response, and it
refuses locality 4 outright. Its `214sel01` key sends `214` selector
`0x01` (the CRB→TIS switchback) — a state-changing vendor command, only
with explicit per-action authorization.

## Safety

- Raw MMIO writes talk to the TPM *below* the kernel driver. Respect
  `AGENTS.md`: no state-changing TPM/vendor commands without explicit
  per-action authorization — that includes `214` selectors, however sent.
- **Do not probe CRB locality 4** (§10.56, definitive): merely requesting
  it grants and latches owner=4 (`loc_state=0x93` on all localities);
  its CMD_READY and ctrl_start are never serviced, relinquish is
  ineffective, and even a `214/0x01` switchback invoked via loc4 is
  ignored. There is **no in-band exit** from the loc4 latch — only a TPM
  reset (S3). CRB localities 0–3 are fine. `crb2_loc4.py` is the guarded
  characterisation probe (explicit flag required; its
  `--invoke-despite-ready-timeout` mode needs its own per-action
  authorization naming the exact command).
- A TPM left in CRB mode looks dead to `tpm_tis`. Two ways back (§10.55):
  send `214` selector `0x01` via CRB loc0 with this tooling (confirmed
  working, no suspend needed — **unless loc4 is latched**, see above), or
  `sudo python3 -m tpm_re recover` (S3; also restores `INTF_ID` lock=1,
  §10.56). Unload the module afterwards.
