"""Amber V2Ray 1.8.0 .amberv2ray files: synthetic fixtures through the real worker.

Fixtures are built with the decoder's own inverse (AES-256-GCM with the
static app key, 12-byte IV, ciphertext || 16-byte tag). All values are
fictitious (test.invalid); no live file bytes or decrypted credentials
are stored here.

Verified real (2026-12-06, local only, not stored here): 2 real
.amberv2ray files (VLESS sts.amberss.site:443, 3-day trial profiles)
decrypt with correct GCM tags. No live catalog is registered (the
GitHub repo the app polls returned 404/403); no amberv2ray:// text
scheme exists.
"""
import base64
import json
import unittest
from pathlib import Path

from Crypto.Cipher import AES

from cloud.workers.python import engine
from decoders.Python.apps.Amber_V2Ray import file_decoder

ROOT = Path(__file__).resolve().parents[1]


def locked_file(doc: dict, iv: bytes = bytes(range(12))) -> bytes:
    plaintext = json.dumps(
        {"amberv2ray": 1, "type": "xray", "profile": doc},
        ensure_ascii=False).encode("utf-8")
    cipher = AES.new(file_decoder.derive_key(), AES.MODE_GCM, nonce=iv)
    blob, tag = cipher.encrypt_and_digest(plaintext)
    return json.dumps({
        "amberv2ray_locked": 1,
        "iv": base64.b64encode(iv).decode(),
        "data": base64.b64encode(blob + tag).decode(),
    }).encode("utf-8")


def synthetic_profile() -> dict:
    return {
        "name": "SYNTHETIC - TEST",
        "protocol": "vless",
        "address": "test.invalid",
        "port": 443,
        "uuid": "00000000-0000-4000-8000-000000000000",
        "security": "tls",
        "network": "ws",
        "sni": "test.invalid",
        "path": "/vless",
        "active": True,
    }


class AmberV2RayFileTest(unittest.TestCase):
    def test_amberv2ray_round_trip(self):
        result = engine.decode_file("amberv2ray", locked_file(synthetic_profile()))
        self.assertEqual(result["status"], "success")
        structured = result["structuredJson"]
        self.assertEqual(structured["profile"]["name"], "SYNTHETIC - TEST")
        self.assertEqual(structured["profile"]["address"], "test.invalid")

    def test_amberv2ray_plain_export_accepted(self):
        plain = json.dumps(
            {"amberv2ray": 1, "type": "xray",
             "profile": synthetic_profile()}, ensure_ascii=False).encode("utf-8")
        result = engine.decode_file("amberv2ray", plain)
        self.assertEqual(result["status"], "success")
        self.assertEqual(result["structuredJson"]["profile"]["name"],
                         "SYNTHETIC - TEST")

    def test_amberv2ray_tampered_rejected(self):
        blob = bytearray(locked_file(synthetic_profile()))
        blob[-1] ^= 0xFF
        with self.assertRaises(engine.DecodeFailure):
            engine.decode_file("amberv2ray", bytes(blob))

    def test_amberv2ray_garbage_rejected(self):
        with self.assertRaises(engine.DecodeFailure):
            engine.decode_file("amberv2ray", b"not an amberv2ray file")

    def test_amberv2ray_wrong_shape_rejected(self):
        with self.assertRaises(engine.DecodeFailure):
            engine.decode_file("amberv2ray", b'{"foo": 1}')


if __name__ == "__main__":
    unittest.main()
