"""Offline tests for DeviceTransport device selection (no real TPM)."""

import sys
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from tpm_re import transport as tpm_transport  # noqa: E402


class SelectTests(unittest.TestCase):
    def _select(self, existing, globbed):
        def fake_glob(pattern):
            return list(globbed.get(pattern, []))

        with mock.patch.object(tpm_transport.os.path, "exists",
                               side_effect=lambda p: p in existing), \
             mock.patch.object(tpm_transport.glob, "glob",
                               side_effect=fake_glob):
            return tpm_transport.DeviceTransport._select()

    def test_preferred_tpmrm0(self):
        self.assertEqual(self._select({"/dev/tpmrm0"}, {}), "/dev/tpmrm0")

    def test_renumbered_tpmrm_fallback_lowest_first(self):
        existing = {"/dev/tpmrm2", "/dev/tpmrm1", "/dev/tpm1"}
        globbed = {
            "/dev/tpmrm[0-9]*": ["/dev/tpmrm2", "/dev/tpmrm1"],
            "/dev/tpm[0-9]*": ["/dev/tpm1"],
        }
        self.assertEqual(self._select(existing, globbed), "/dev/tpmrm1")

    def test_raw_fallback(self):
        existing = {"/dev/tpm3"}
        globbed = {
            "/dev/tpmrm[0-9]*": [],
            "/dev/tpm[0-9]*": ["/dev/tpm3"],
        }
        self.assertEqual(self._select(existing, globbed), "/dev/tpm3")

    def test_no_device_raises(self):
        with self.assertRaises(tpm_transport.TransportError):
            self._select(set(), {})


if __name__ == "__main__":
    unittest.main()
