import struct
import sys
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))
sys.path.insert(0, str(REPO / "tools"))

import ro_cap_sweep as sweep  # noqa: E402


class CommandEncodingTests(unittest.TestCase):
    def test_cc_header(self):
        cmd = sweep.cc(0x17A, b"\x00\x00\x00\x01")
        self.assertEqual(cmd[:10],
                         struct.pack(">HII", 0x8001, 14, 0x17A))
        self.assertEqual(cmd[10:], b"\x00\x00\x00\x01")

    def test_cc_with_handles(self):
        cmd = sweep.cc(0x173, handles=b"\x80\x00\x00\x00")
        self.assertEqual(cmd[:10],
                         struct.pack(">HII", 0x8001, 14, 0x173))
        self.assertEqual(cmd[10:], b"\x80\x00\x00\x00")

    def test_default_safe_vendor_set(self):
        self.assertEqual(sweep.DEFAULT_SAFE,
                         {0x20000204, 0x20000213, 0x20000216})
        # FUM/state-changing vendor codes must never be in the safe set
        for cc in (0x20000200, 0x20000201, 0x20000202, 0x20000203,
                    0x20000211, 0x20000212, 0x20000214, 0x2000012F):
            self.assertNotIn(cc, sweep.DEFAULT_SAFE)

    def test_vendor_rejects_non_safe_code_before_io(self):
        with self.assertRaises(AssertionError):
            sweep.vendor(0x20000202)

    def test_import_does_not_open_device(self):
        self.assertIsNone(sweep.FD)
        self.assertIsNone(sweep._logf)

    def test_baseline_sequence(self):
        self.assertEqual(sweep.VENDOR_BASELINE,
                         (0x20000213, 0x20000204, 0x20000216))


if __name__ == "__main__":
    unittest.main()
