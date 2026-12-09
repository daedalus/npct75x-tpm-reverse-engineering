"""Recover a wedged NPCT75x TPM with one S3 suspend/resume cycle.

This encodes the procedure that worked on 2026-11-20 (knowledge/NPCT75x.md
§10.15) and again on 2026-12-09 during the ``0x20000214`` selector sweep
(§10.51).  A wedge shows up as ``EINVAL``/``EPIPE`` on writes to ``/dev/tpm*``
and read timeouts; the platform device is still bound, so the ``tpm_tis``
driver's resume callback re-initialises the TIS interface without a reboot.

What recovery does
------------------

1. Probe three known read-only vendor commands and compare with the live
   baseline captured on this machine.  If they already match, do nothing.
2. Verify the platform device is still bound and that suspend-to-RAM with
   ``deep`` sleep is the selected ``mem_sleep`` mode.  If the device has
   disappeared, S3 cannot help -- external hardware restoration is the only
   known route.  (Shallow ``s2idle`` resume does not power-cycle the TPM
   interface, so ``deep`` is required; both successful recoveries used it.)
3. Arm a RTC wakealarm, then suspend to RAM (``mem``) and wait for resume.
4. Poll the baseline probe until the TPM answers again (or a deadline), and
   report whether it recovered.

What recovery never does
------------------------

* No erase/write/commit, no ``0x2000012f``/``0x20000211``, no DevCap replay.
* No PPI request (``transition_action`` is ``2: Reboot``, and guessing an op
  code can select ``TPM Clear``).
* No reboot, no power cycle, no module unload/rebind, no /dev/mem poking
  (blocked by ``CONFIG_STRICT_DEVMEM`` anyway).

The RTC alarm is mandatory: without a wake source the machine would stay
suspended until physical intervention.  The alarm is armed and verified
before writing to ``/sys/power/state``.

Entry points: ``python3 -m tpm_re recover`` (see ``tpm_re/cli.py``) or the
standalone shim ``sudo python3 tools/tpm_recover.py``.
"""

from __future__ import annotations

import argparse
import re
import time
from pathlib import Path

from .transport import DeviceTransport, TransportError
from .vendor_probe import send_vendor

# Read-only commands with fixed responses observed on the healthy NPCT75x
# (knowledge/NPCT75x.md §10.15/§10.51).  A wedge makes all of them time out,
# error, or mismatch.  These bytes are this machine's configuration baseline;
# on a differently-configured unit only responsiveness (rc=0), not the exact
# 0x20000213 payload, should be treated as the health signal.
BASELINE: dict[int, bytes] = {
    0x20000204: bytes.fromhex("0200001a"),
    0x20000213: bytes.fromhex("ffffa700fbff7ffffbfffffffbf0ffffaaaa"),
    0x20000216: b"",
}

DEFAULT_DEVICE = "MSFT0101:00"
POWER_STATE = Path("/sys/power/state")
POWER_MEM_SLEEP = Path("/sys/power/mem_sleep")
RTC_ALARM = Path("/sys/class/rtc/rtc0/wakealarm")
DRIVER_DIR = Path("/sys/bus/platform/drivers/tpm_tis")

DEFAULT_ALARM_DELAY_S = 30
DEFAULT_RESUME_TIMEOUT_S = 60.0


class RecoveryError(RuntimeError):
    """A precondition failed; no suspend was attempted."""


def probe_health(path: str | None = None,
                 timeout_s: float = 5.0) -> tuple[bool, list[str]]:
    """Return ``(healthy, observations)`` from the three baseline commands.

    Any transport error (``BrokenPipeError``, ``EINVAL``, timeout, ...) counts
    as unhealthy.  The caller may run this without root as long as it can open
    ``/dev/tpmrm0``.
    """
    observations: list[str] = []
    healthy = True
    try:
        with DeviceTransport(path=path, timeout_s=timeout_s) as tpm:
            for cc, expected in BASELINE.items():
                try:
                    result = send_vendor(tpm, cc)
                except Exception as exc:  # noqa: BLE001 - any failure means wedge
                    healthy = False
                    observations.append(
                        f"0x{cc:08X}: ERROR {type(exc).__name__}: {exc}"
                    )
                    continue
                match = result.rc == 0 and result.params == expected
                healthy &= match
                observations.append(
                    f"0x{cc:08X}: rc=0x{result.rc:03X} "
                    f"params={result.params.hex() or '<empty>'} "
                    f"{'OK' if match else 'MISMATCH (expected ' + expected.hex() + ')'}"
                )
    except TransportError as exc:
        healthy = False
        observations.append(f"transport: {exc}")
    return healthy, observations


def wait_healthy(path: str | None = None, timeout_s: float = 5.0,
                 deadline_s: float = DEFAULT_RESUME_TIMEOUT_S,
                 interval_s: float = 1.0) -> tuple[bool, list[str], int]:
    """Poll :func:`probe_health` until healthy or the deadline passes.

    Each attempt opens a fresh transport: after resume the old fd may be
    stale.  Returns ``(healthy, observations, attempts)``.
    """
    start = time.monotonic()
    attempts = 0
    observations: list[str] = []
    while True:
        attempts += 1
        healthy, observations = probe_health(path, timeout_s)
        if healthy:
            return True, observations, attempts
        if time.monotonic() - start >= deadline_s:
            return False, observations, attempts
        time.sleep(interval_s)


def mem_sleep_selection() -> str | None:
    """Return the bracketed (selected) entry of /sys/power/mem_sleep, or None."""
    if not POWER_MEM_SLEEP.exists():
        return None
    match = re.search(r"\[([^\]]+)\]", POWER_MEM_SLEEP.read_text())
    return match.group(1) if match else None


def check_preconditions(device: str, require_deep: bool = True) -> None:
    """Fail early if the platform device is gone or S3/deep is unavailable."""
    bound = DRIVER_DIR / device
    if not bound.exists():
        raise RecoveryError(
            f"platform device {device} is not bound to tpm_tis. "
            "S3 cannot recover a device that is no longer enumerated; "
            "external hardware restoration is required."
        )
    if not POWER_STATE.exists():
        raise RecoveryError(f"{POWER_STATE} missing: suspend support unavailable")
    if "mem" not in POWER_STATE.read_text().split():
        raise RecoveryError(f"'mem' is not a supported suspend state in {POWER_STATE}")
    if require_deep:
        selected = mem_sleep_selection()
        if selected is not None and selected != "deep":
            raise RecoveryError(
                f"{POWER_MEM_SLEEP} selects {selected!r}, not 'deep'. "
                "TPM reset on resume was proven only for deep sleep; "
                "shallow suspend may leave the TPM wedged. "
                "Select deep (echo deep:s2idle formatted list) or pass "
                "require_deep=False at your own risk."
            )
    if not RTC_ALARM.exists():
        raise RecoveryError(f"{RTC_ALARM} missing: cannot guarantee a wake source")


def arm_alarm(delay_s: int) -> int:
    """Clear, set and verify the RTC wakealarm; return the target epoch."""
    target = int(time.time()) + delay_s
    RTC_ALARM.write_text("0\n")
    RTC_ALARM.write_text(f"{target}\n")
    armed = RTC_ALARM.read_text().strip()
    if not armed or int(armed) != target:
        raise RecoveryError(
            f"RTC alarm verification failed: wrote {target}, read {armed!r}"
        )
    return target


def suspend_and_wait(delay_s: int, log=print) -> None:
    """Arm the alarm, suspend to RAM, and return once the system resumes."""
    target = arm_alarm(delay_s)
    log(f"[*] RTC wakealarm armed for epoch {target} (+{delay_s}s)")
    log("[*] suspending to mem; waiting for a wake source...")
    POWER_STATE.write_text("mem\n")
    # Writing to /sys/power/state blocks until resume.  An unknown wake source
    # may fire early; that is fine, we only care that we came back.
    log(f"[*] resumed at epoch {int(time.time())}")


def recover(*, device: str = DEFAULT_DEVICE, tcti: str | None = None,
            alarm_delay: int = DEFAULT_ALARM_DELAY_S,
            probe_timeout_s: float = 5.0,
            resume_timeout_s: float = DEFAULT_RESUME_TIMEOUT_S,
            force: bool = False, dry_run: bool = False,
            check_only: bool = False, require_deep: bool = True,
            log=print) -> dict:
    """Probe health and, if wedged (or ``force``), S3-recover. Returns a report.

    The report is JSON-friendly::

        {"healthy_before": bool, "action": "none"|"check-only"|"dry-run"|"suspend",
         "recovered": bool|None, "observations_before": [str],
         "observations_after": [str], "attempts_after": int, "exit_code": int}
    """
    if alarm_delay < 10:
        raise RecoveryError("--alarm-delay must be at least 10 seconds")
    log("[*] probing TPM health")
    healthy, observations = probe_health(tcti, probe_timeout_s)
    for line in observations:
        log(f"    {line}")
    log(f"[*] TPM is {'healthy' if healthy else 'WEDGED'}")
    report: dict = {
        "healthy_before": healthy,
        "observations_before": observations,
        "observations_after": [],
        "attempts_after": 0,
        "recovered": None,
        "action": "none",
        "exit_code": 0,
    }
    if check_only:
        report["action"] = "check-only"
        report["exit_code"] = 0 if healthy else 1
        return report
    if healthy and not force:
        log("[*] nothing to do; use --force to suspend anyway")
        return report
    import os
    if os.geteuid() != 0:
        log("root is required to suspend and set the RTC alarm; "
            "re-run with sudo (or use --check-only)")
        report["exit_code"] = 2
        return report
    check_preconditions(device, require_deep=require_deep)
    if dry_run:
        log("[*] dry run: would arm RTC alarm and suspend to mem")
        report["action"] = "dry-run"
        return report
    report["action"] = "suspend"
    suspend_and_wait(alarm_delay, log=log)
    log("[*] polling TPM health after resume")
    recovered, after, attempts = wait_healthy(
        tcti, probe_timeout_s, resume_timeout_s)
    for line in after:
        log(f"    {line}")
    report["observations_after"] = after
    report["attempts_after"] = attempts
    report["recovered"] = recovered
    if recovered:
        log("[+] TPM recovered")
        return report
    log("[!] TPM still wedged after S3; external hardware restoration "
        "is the remaining known route")
    report["exit_code"] = 1
    return report


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(
        description="Recover a wedged NPCT75x TPM via S3 suspend/resume")
    p.add_argument("--check-only", action="store_true",
                   help="probe TPM health and exit; never suspend")
    p.add_argument("--force", action="store_true",
                   help="suspend even if the TPM currently looks healthy")
    p.add_argument("--dry-run", action="store_true",
                   help="print the steps but do not suspend")
    p.add_argument("--device", default=DEFAULT_DEVICE,
                   help=f"platform device name (default: {DEFAULT_DEVICE})")
    p.add_argument("--alarm-delay", type=int, default=DEFAULT_ALARM_DELAY_S,
                   help=f"RTC wakealarm delay in seconds (default: {DEFAULT_ALARM_DELAY_S})")
    p.add_argument("--allow-shallow", action="store_true",
                   help="do not require deep sleep in mem_sleep (unproven; "
                        "shallow resume may not reset the TPM)")
    p.add_argument("--tcti", default=None,
                   help="TPM device path (default: auto-detect /dev/tpmrm0, /dev/tpm0)")
    p.add_argument("--timeout", type=float, default=5.0,
                   help="per-command probe timeout in seconds (default: 5)")
    p.add_argument("--resume-timeout", type=float,
                   default=DEFAULT_RESUME_TIMEOUT_S,
                   help=f"seconds to poll for health after resume "
                        f"(default: {DEFAULT_RESUME_TIMEOUT_S:g})")
    return p.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        report = recover(
            device=args.device, tcti=args.tcti,
            alarm_delay=args.alarm_delay, probe_timeout_s=args.timeout,
            resume_timeout_s=args.resume_timeout, force=args.force,
            dry_run=args.dry_run, check_only=args.check_only,
            require_deep=not args.allow_shallow)
    except RecoveryError as exc:
        print(f"[!] {exc}")
        return 1
    return int(report["exit_code"])


if __name__ == "__main__":
    raise SystemExit(main())
