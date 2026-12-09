"""Offline tests for the TPM recovery helper (no real suspend, no TPM)."""

import struct
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from tpm_re import recover as tpm_recover  # noqa: E402
from tpm_re.wire import ST_NO_SESSIONS, Response  # noqa: E402


def _response(params: bytes) -> Response:
    raw = struct.pack(">HII", ST_NO_SESSIONS, 10 + len(params), 0) + params
    return Response(tag=ST_NO_SESSIONS, size=len(raw), rc=0,
                    params=params, auth_area=b"", raw=raw)


class FakeTransport:
    """Minimal DeviceTransport stand-in keyed by command code."""

    def __init__(self, replies: dict[int, bytes], error: Exception | None = None):
        self.replies = replies
        self.error = error

    def __enter__(self):
        return self

    def __exit__(self, *exc_info):
        return False

    def transceive(self, command: bytes) -> Response:
        if self.error is not None:
            raise self.error
        cc = struct.unpack(">I", command[6:10])[0]
        return _response(self.replies.get(cc, b""))


class ProbeHealthTests(unittest.TestCase):
    def test_baseline_is_healthy(self):
        with mock.patch.object(tpm_recover, "DeviceTransport",
                               return_value=FakeTransport(tpm_recover.BASELINE)):
            healthy, lines = tpm_recover.probe_health()
        self.assertTrue(healthy)
        self.assertEqual(len(lines), 3)
        self.assertTrue(all("OK" in line for line in lines))

    def test_mismatched_response_is_wedged(self):
        bad = dict(tpm_recover.BASELINE)
        bad[0x20000213] = b"\x00" * 18
        with mock.patch.object(tpm_recover, "DeviceTransport",
                               return_value=FakeTransport(bad)):
            healthy, lines = tpm_recover.probe_health()
        self.assertFalse(healthy)
        self.assertIn("MISMATCH", " ".join(lines))

    def test_transport_error_is_wedged(self):
        boom = BrokenPipeError(32, "Broken pipe")
        with mock.patch.object(tpm_recover, "DeviceTransport",
                               return_value=FakeTransport({}, error=boom)):
            healthy, lines = tpm_recover.probe_health()
        self.assertFalse(healthy)
        self.assertTrue(any("BrokenPipeError" in line for line in lines))

    def test_open_failure_is_wedged(self):
        with mock.patch.object(
            tpm_recover, "DeviceTransport",
            side_effect=tpm_recover.TransportError("no device"),
        ):
            healthy, lines = tpm_recover.probe_health()
        self.assertFalse(healthy)
        self.assertTrue(any("no device" in line for line in lines))


class AlarmTests(unittest.TestCase):
    def test_arm_alarm_sets_and_verifies(self):
        with tempfile.TemporaryDirectory() as td:
            alarm = Path(td) / "wakealarm"
            alarm.write_text("")
            with mock.patch.object(tpm_recover, "RTC_ALARM", alarm):
                target = tpm_recover.arm_alarm(120)
            self.assertEqual(alarm.read_text().strip(), str(target))

    def test_arm_alarm_rejects_bad_write(self):
        class Stub:
            def write_text(self, value):
                pass  # ignore the write

            def read_text(self):
                return ""

        with mock.patch.object(tpm_recover, "RTC_ALARM", Stub()):
            with self.assertRaises(tpm_recover.RecoveryError):
                tpm_recover.arm_alarm(120)


class ArgsTests(unittest.TestCase):
    def test_defaults(self):
        args = tpm_recover.parse_args([])
        self.assertEqual(args.alarm_delay, 30)
        self.assertFalse(args.check_only)
        self.assertFalse(args.force)
        self.assertFalse(args.dry_run)
        self.assertFalse(args.allow_shallow)


def _fake_sysfs(td: str, mem_sleep_text: str, bind_device: bool = True):
    """Create state/mem_sleep/wakealarm/driver-dir files under td."""
    td = Path(td)
    state = td / "state"
    state.write_text("freeze mem disk\n")
    sleep = td / "mem_sleep"
    sleep.write_text(mem_sleep_text)
    alarm = td / "wakealarm"
    alarm.write_text("")
    drv = td / "tpm_tis"
    drv.mkdir()
    if bind_device:
        (drv / "MSFT0101:00").mkdir()
    return state, sleep, alarm, drv


class PreconditionTests(unittest.TestCase):
    def _patched(self, td, mem_sleep_text, bind_device=True):
        state, sleep, alarm, drv = _fake_sysfs(td, mem_sleep_text, bind_device)
        return (
            mock.patch.object(tpm_recover, "POWER_STATE", state),
            mock.patch.object(tpm_recover, "POWER_MEM_SLEEP", sleep),
            mock.patch.object(tpm_recover, "RTC_ALARM", alarm),
            mock.patch.object(tpm_recover, "DRIVER_DIR", drv),
        )

    def test_deep_selected_ok(self):
        with tempfile.TemporaryDirectory() as td:
            p = self._patched(td, "s2idle [deep]\n")
            with p[0], p[1], p[2], p[3]:
                tpm_recover.check_preconditions("MSFT0101:00")  # must not raise

    def test_shallow_selected_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            p = self._patched(td, "[s2idle] deep\n")
            with p[0], p[1], p[2], p[3]:
                with self.assertRaises(tpm_recover.RecoveryError):
                    tpm_recover.check_preconditions("MSFT0101:00")
                # ...but explicitly allowed when require_deep=False
                tpm_recover.check_preconditions("MSFT0101:00",
                                                require_deep=False)

    def test_unbound_device_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            p = self._patched(td, "s2idle [deep]\n", bind_device=False)
            with p[0], p[1], p[2], p[3]:
                with self.assertRaises(tpm_recover.RecoveryError):
                    tpm_recover.check_preconditions("MSFT0101:00")


class WaitHealthyTests(unittest.TestCase):
    def test_polls_until_healthy(self):
        seq = [(False, ["wedged"]), (False, ["wedged"]), (True, ["ok"])]
        with mock.patch.object(tpm_recover, "probe_health",
                               side_effect=seq), \
                mock.patch("time.sleep", return_value=None):
            healthy, lines, attempts = tpm_recover.wait_healthy(
                deadline_s=60.0, interval_s=0.01)
        self.assertTrue(healthy)
        self.assertEqual(attempts, 3)
        self.assertEqual(lines, ["ok"])

    def test_deadline_expires(self):
        with mock.patch.object(tpm_recover, "probe_health",
                               return_value=(False, ["wedged"])), \
                mock.patch("time.sleep", return_value=None):
            healthy, _, attempts = tpm_recover.wait_healthy(
                deadline_s=0.0, interval_s=0.01)
        self.assertFalse(healthy)
        self.assertEqual(attempts, 1)


class RecoverOrchestrationTests(unittest.TestCase):
    def test_healthy_does_nothing(self):
        with mock.patch.object(tpm_recover, "probe_health",
                               return_value=(True, ["ok"])):
            rep = tpm_recover.recover(log=lambda *a: None)
        self.assertEqual(rep["action"], "none")
        self.assertEqual(rep["exit_code"], 0)
        self.assertTrue(rep["healthy_before"])

    def test_check_only_wedged(self):
        with mock.patch.object(tpm_recover, "probe_health",
                               return_value=(False, ["wedged"])):
            rep = tpm_recover.recover(check_only=True, log=lambda *a: None)
        self.assertEqual(rep["action"], "check-only")
        self.assertEqual(rep["exit_code"], 1)

    def test_wedged_recovers_via_suspend(self):
        seq = iter([(False, ["wedged"]), (True, ["ok"])])
        with mock.patch.object(tpm_recover, "probe_health",
                               side_effect=lambda *a, **k: next(seq)), \
                mock.patch.object(tpm_recover, "check_preconditions",
                                  return_value=None), \
                mock.patch.object(tpm_recover, "suspend_and_wait",
                                  return_value=None), \
                mock.patch("os.geteuid", return_value=0), \
                mock.patch("time.sleep", return_value=None):
            rep = tpm_recover.recover(log=lambda *a: None)
        self.assertEqual(rep["action"], "suspend")
        self.assertTrue(rep["recovered"])
        self.assertEqual(rep["exit_code"], 0)


if __name__ == "__main__":
    unittest.main()
