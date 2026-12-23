import hashlib
import sys
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))
sys.path.insert(0, str(REPO / "tools"))

import fw_sig_recover as sig  # noqa: E402


class EcRecoveryTests(unittest.TestCase):
    def test_generator_on_curve(self):
        self.assertTrue(sig.is_on_curve(sig.GX, sig.GY))

    def test_selftest_recovers_and_verifies(self):
        self.assertTrue(sig.selftest())

    def test_wrong_key_digest_rejected(self):
        priv = int("123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDE", 16)
        z = int.from_bytes(hashlib.sha256(b"npct75x selftest").digest(), "big")
        nonce = int("0FEDCBA9876543210FEDCBA9876543210FEDCBA9876543210FEDCBA987654321", 16)
        r, s = sig._make_signature(priv, z, nonce)
        q = sig.to_affine(sig._jmul(priv, sig.G))
        self.assertTrue(sig.verify_ecdsa(q, r, s, z))
        self.assertFalse(sig.verify_ecdsa(q, r, s, z ^ 1))
        self.assertIn(q, sig.recover_public_keys(r, s, z))
        self.assertNotIn(q, sig.recover_public_keys(r, s, z ^ 1))

    def test_invalid_rs_rejected(self):
        self.assertEqual(sig.recover_public_keys(0, 1, 1), [])
        self.assertEqual(sig.recover_public_keys(sig.N, 1, 1), [])


class CapsuleTests(unittest.TestCase):
    CAP = REPO / "opencode" / "lvfs" / "N4OCZNTC7251.cap"

    def setUp(self):
        if not self.CAP.is_file():
            self.skipTest("Lenovo 7.2.5.1 LVFS capsule not present")

    def test_segments_and_signature_lengths(self):
        segs = sig.parse_segments(self.CAP.read_bytes())
        self.assertEqual([s["index"] for s in segs], [1, 2, 4])
        self.assertEqual([s["commands"] for s in segs], [257, 257, 257])
        self.assertEqual([(len(s["sblob"]), len(s["cblob"])) for s in segs],
                         [(256, 256), (96, 96), (96, 96)])
        # The 96-byte blobs are not raw P-384 public points.
        for s in segs[1:]:
            self.assertFalse(sig._blob_is_point(s["sblob"]))
            self.assertFalse(sig._blob_is_point(s["cblob"]))

    def test_candidate_messages_nonempty(self):
        capsule = self.CAP.read_bytes()
        segs = sig.parse_segments(capsule)
        raw_body = sig.raw_devcap_body(capsule)
        msgs = sig.candidate_messages(segs[1], capsule, raw_body)
        self.assertGreater(len(msgs), 700)
        self.assertIn("manifest", msgs)
        self.assertIn("commit_no_blob", msgs)
        self.assertIn("wire_setup", msgs)
        self.assertIn("raw_body", msgs)
        self.assertIn("cc_handle_setup", msgs)
        self.assertIn("tpm2b_manifest", msgs)

    def test_parse_setup_layout(self):
        segs = sig.parse_segments(self.CAP.read_bytes())
        first = sig.parse_setup(segs[0]["setup"])
        self.assertEqual(first["new_version"], "07020501")
        self.assertEqual(first["manifest_tag"], "0044")
        self.assertEqual(first["version_tag"], "0200")
        self.assertEqual(first["old_versions"],
                         ["07020401", "07020400", "07020301",
                          "07020300", "07020200", "07020100"])
        self.assertEqual(first["old_version_tags"], ["0200"])
        self.assertEqual(first["manifest_tail_hex"], "")
        self.assertEqual(first["blob_len"], 256)
        self.assertEqual((first["erase_start"], first["erase_size"]),
                         (0x8A000, 0x37000))
        second = sig.parse_setup(segs[1]["setup"])
        self.assertEqual(second["manifest_tag"], "0050")
        self.assertEqual(second["manifest_tail_hex"], "00000000")
        self.assertEqual(len(second["old_versions"]), 5)
        self.assertEqual(second["blob_len"], 96)
        third = sig.parse_setup(segs[2]["setup"])
        self.assertEqual(third["old_versions"], ["07020500"])
        self.assertEqual(third["manifest_tail_hex"], "00000000")

    def test_parse_setup_rejects_bad_manifest(self):
        with self.assertRaises(ValueError):
            sig.parse_setup(b"\x00\x00\x00\xff" + b"\x00" * 4)
        with self.assertRaises(ValueError):
            sig.parse_setup(b"\x00\x00\x00\x00" + b"\x00" * 4)


if __name__ == "__main__":
    unittest.main()
