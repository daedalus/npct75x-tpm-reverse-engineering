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
sudo systemctl start tpm2-abrmd               # when finished
```

`locprobe.py` mirrors the kernel's `tpm_tis_send_data` bytewise
(ready-handshake → FIFO bytes → GO → DATA_AVAIL). `crb_probe.py` mirrors
`tpm_crb` (REQUEST_ACCESS → CMD_READY → buffer → START_INVOKE → response).

## Safety

- Raw MMIO writes talk to the TPM *below* the kernel driver. Respect
  `AGENTS.md`: no state-changing TPM/vendor commands without explicit
  per-action authorization — that includes `214` selectors, however sent.
- **Do not probe CRB locality 4**: its CMD_READY never clears on this
  firmware and the attempt latched a CRB error state (`loc_state=0x93`,
  tail registers stop decoding; §10.53). CRB localities 0–3 are fine.
- A TPM left in CRB mode looks dead to `tpm_tis`; recover with
  `sudo python3 -m tpm_re recover` (S3). Unload the module afterwards.
