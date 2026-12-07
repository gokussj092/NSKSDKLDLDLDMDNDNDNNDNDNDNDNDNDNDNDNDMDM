"""Differential contract: synthetic .ehi v2 (HTTP Injector 7.0.0 beta) profile.

The fixture is built by the inverse of the pure-Python v2 route
(scripts/android_ehi_v2_fixture.py): custom-deflate stored blocks,
XXTEA with the per-file delta/permutation, the custom AES-like and
ARX CTR stages, HMAC tag, shell with derived custom alphabet, and the
XOR field layer. All values are synthetic (example.org,
synthetic-user, test.invalid-style); no real profile or real key.
"""
import tempfile
import unittest
from pathlib import Path
from decoders.Python.HTTPINJECTOR import run
from scripts.android_ehi_v2_fixture import make, write


class EhiV2Tests(unittest.TestCase):
    def test_v2_pure_python_roundtrip(self):
        raw, expected = make()
        self.assertGreater(len(raw), 100)
        self.assertEqual((run(raw) + "\n").encode("utf-8"), expected)
        self.assertIn(b"example.org", expected)
        self.assertIn(b"synthetic-user", expected)
        self.assertIn(b"proxy_payload_ssh", expected)
        with tempfile.TemporaryDirectory() as folder:
            write(Path(folder))
            self.assertEqual((Path(folder) / "ehi-v2-synthetic.ehi").read_bytes(), raw)
            self.assertEqual((Path(folder) / "ehi-v2-synthetic.txt").read_bytes(), expected)

    def test_v2_one_char_plaintext_field_survives(self):
        # Mirrors the real 5_3 file: 1-char plaintext fields must be
        # kept as-is (the field layer returns None for them).
        raw, expected = make()
        self.assertIn(b"htrQuicRecvWindowSize", expected)
        self.assertIn(b"htrQuicRecvWindowSize: 8", run(raw).encode("utf-8"))
        self.assertIn(b"htrTc: 1", run(raw).encode("utf-8"))

    def test_v2_ciphertext_tampering_does_not_produce_success(self):
        raw, _ = make()
        tampered = bytearray(raw)
        tampered[-20] ^= 0x40
        self.assertIsNone(run(bytes(tampered)))

    def test_v2_truncated_file_fails_cleanly(self):
        raw, _ = make()
        self.assertIsNone(run(raw[:40]))
        self.assertIsNone(run(b""))


if __name__ == "__main__":
    unittest.main()
