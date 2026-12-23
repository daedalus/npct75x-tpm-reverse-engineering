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
        msgs = sig.candidate_messages(segs[1], capsule)
        self.assertGreater(len(msgs), 500)
        self.assertIn("manifest", msgs)
        self.assertIn("commit_no_blob", msgs)
        self.assertIn("wire_setup", msgs)


if __name__ == "__main__":
    unittest.main()
