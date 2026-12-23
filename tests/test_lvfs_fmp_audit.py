import struct
import sys
import unittest
import uuid
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))
sys.path.insert(0, str(REPO / "tools"))

import lvfs_fmp_audit as audit  # noqa: E402


class SegmentWalkTests(unittest.TestCase):
    def test_walks_multi_segment_stream(self):
        def cmd(cc, payload=b""):
            size = 10 + len(payload)
            return struct.pack(">HII", 0x8001, size, cc) + payload

        stream1 = cmd(0x20000200, b"setup") + cmd(0x20000202, b"chunk")
        stream2 = cmd(0x20000200, b"old")
        body = (b"\xd9\x01" + struct.pack(">H", 1)
                + struct.pack(">I", len(stream1)) + stream1
                + b"\xd9\x01" + struct.pack(">H", 2)
                + struct.pack(">I", len(stream2)) + stream2)
        segs = audit.walk_devcap_segments(body)
        self.assertEqual([s["index"] for s in segs], [1, 2])
        self.assertTrue(all(s["complete"] for s in segs))
        self.assertEqual(segs[0]["commands"], 2)
        self.assertEqual(segs[0]["counts"],
                         {"0x20000200": 1, "0x20000202": 1})
        self.assertEqual(segs[1]["commands"], 1)

    def test_stops_on_bad_magic(self):
        self.assertEqual(audit.walk_devcap_segments(b"\x00" * 32), [])


class TemplateScanTests(unittest.TestCase):
    def test_finds_vendor_and_standard_templates(self):
        cmd1 = struct.pack(">HII", 0x8001, 22, 0x0000017A) + b"\x00" * 12
        cmd2 = struct.pack(">HII", 0x8001, 10, 0x20000204)
        blob = b"\xff" * 8 + cmd1 + b"\xff" + cmd2 + b"\xff" * 8
        found = audit.scan_tpm_templates(blob, 0, len(blob))
        self.assertEqual([(t["cc"], t["size"], t["offset"]) for t in found],
                         [(0x0000017A, 22, 8), (0x20000204, 10, 31)])


class RealArtifactTests(unittest.TestCase):
    LVFS = REPO / "opencode" / "lvfs"

    def setUp(self):
        if not (self.LVFS / audit.CAPSULE_NAME).is_file():
            self.skipTest("Lenovo 7.2.5.1 LVFS capsule not present")

    def test_capsule_inventory_and_driver_match(self):
        cap = self.LVFS / audit.CAPSULE_NAME
        fwm = self.LVFS / audit.FWM_NAME
        fmp = self.LVFS / audit.FMP_NAME
        info = audit.audit_capsule(cap, fwm, fmp)
        self.assertEqual(info["size"], 774144)
        self.assertEqual(info["fv"]["filesystem_guid"],
                         "8c8ce578-8a3d-4f1c-9935-896185c32dd3")
        self.assertEqual(len(info["files"]), 4)
        self.assertEqual([f["type"] for f in info["files"]],
                         [0xF0, 0x01, 0x07, 0x07])
        self.assertEqual(info["files"][2]["matches"], audit.FWM_NAME)
        self.assertEqual(info["files"][3]["matches"], audit.FMP_NAME)
        self.assertEqual([s["index"] for s in info["segments"]],
                         [1, 2, 4])
        self.assertTrue(all(s["commands"] == 257
                            and s["complete"] for s in info["segments"]))

    def test_fmp_protocol_has_no_getimage(self):
        info = audit.audit_fw_management(self.LVFS / audit.FWM_NAME)
        self.assertEqual(len(info["fmp_tables"]), 1)
        funcs = info["fmp_tables"][0]["functions"]
        self.assertTrue(funcs["GetImage"]["unsupported_stub"])
        self.assertTrue(funcs["EraseCapsule"]["unsupported_stub"])
        self.assertTrue(funcs["WriteCapsule"]["unsupported_stub"])
        self.assertFalse(funcs["GetImageInfo"]["unsupported_stub"])
        self.assertFalse(funcs["SetImage"]["unsupported_stub"])
        self.assertFalse(funcs["CheckImage"]["unsupported_stub"])
        ccs = {t["cc"] for t in info["tpm_templates"]}
        self.assertTrue({0x17A, 0x20000204, 0x165} <= ccs)
        self.assertEqual(len(info["timeout_table"]), 19)
        self.assertEqual([e["cc"] for e in info["timeout_table"][-3:]],
                         [0x20000202, 0x20000203, 0x20000201])
        self.assertTrue(all(info["code_immediates"].values()))
        guids = {g[1]: g[2] for g in info["guids"]}
        self.assertIn("86c77a67-0b97-4633-a187-49104d0685c7", guids)
        self.assertIn("607f766c-7455-42be-930b-e4d76db2720f", guids)
        self.assertIn("f541796d-a62e-4954-a775-9584f61b9cdd", guids)

    def test_fmp_device_backup_constants(self):
        info = audit.audit_fmp_device(self.LVFS / audit.FMP_NAME)
        self.assertEqual(info["backup_header"]["vendor"], "NTC")
        self.assertEqual(info["backup_header"]["version_field_1"], 0x00070002)
        self.assertEqual(info["backup_header"]["version_field_2"], 0x00050000)
        self.assertEqual(info["spi_ports"]["amd_port_immediate_offsets"],
                         [0xFF4])
        strings = [s for _, s in info["utf16_strings"]]
        self.assertIn("Writing TPM Firmware Backup...Please do not power off!",
                      strings)
        self.assertIn("Reading TPM Firmware Backup...Please do not power off!",
                      strings)
        self.assertIn("Updating TPM Firmware...Please do not power off!",
                      strings)
        guids = {g[1] for g in info["guids"]}
        self.assertIn("86c77a67-0b97-4633-a187-49104d0685c7", guids)
        self.assertIn("0eb9bda9-3010-493a-a6a8-b5e80eddf870", guids)

    def test_report_contains_verdicts(self):
        report = audit.build_report(self.LVFS)
        self.assertIn("GetImage      -> 0x19e3  "
                      "returns_EFI_UNSUPPORTED=True", report)
        self.assertIn("'NTC' @0x3ab4  version_field_1=0x00070002", report)
        self.assertIn("PolicyCommandCode_arg_0x20000200", report)


if __name__ == "__main__":
    unittest.main()
