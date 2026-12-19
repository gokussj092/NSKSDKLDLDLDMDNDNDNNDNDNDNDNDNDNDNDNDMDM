"""Surya Tunnel 1.7 .sa/.st files (update of CAT 106): engine wiring, synthetic only.

The .sa suffix is byte-identical in format to the .st V3 files
(SPN1 + 0x03 + salt + nonce + AES-256-GCM, same key); only the
suffix is new. These tests prove the C8 registration actually
routes .sa bytes through the existing Surya file_decoder.py,
including the SPW1 password flow. No real sample, no real
credential, no live host: the profile below is synthetic
(TEST-NET host, test values only).
"""
import base64
import hashlib
import json
import os
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "cloud/workers/python"))

from engine import DecodeFailure, decode_file  # noqa: E402
from decoders.Python.apps.Surya_Tunnel import surya_tunnel as surya  # noqa: E402

EXPORT = {
    "app": "SuryaVPN",
    "format": "suryavpn-config",
    "version": 1,
    "exportedAt": 1700000000000,
    "exportName": "synthetic-test",
    "profiles": [{
        "modeIndex": 0,
        "useWebSocket": True,
        "ignoreCertErrors": False,
        "accountName": "",
        "lockMode": "NONE",
        "host": "example.test",
        "port": 22,
        "username": "test-user",
        "password": "test-only",
        "sni": "",
        "payload": "",
        "proxyHost": "",
        "proxyPort": "",
        "tlsVersion": "",
        "wsPath": "",
        "proxyRawMode": False,
        "xrayLink": "",
        "customHeaders": "",
        "dns1": "",
        "dns2": "",
        "tlsEnabled": False,
        "proxyEnabled": False,
        "payloadEnabled": False,
        "enhancedEnabled": False,
        "slowDnsEnabled": True,
        "slowDnsNs": "203.0.113.53",
        "slowDnsPubKey": "00" * 32,
        "slowDnsResolver": "203.0.113.53:53",
        "slowDnsType": "auto",
        "slowDnsHcHandshake": True,
        "slowDnsSuryaperif": True,
    }],
}


def _v3_blob():
    return surya.config_encrypt_raw_v3(json.dumps(EXPORT).encode("utf-8"))


def _spw1_blob(password="secret"):
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    salt, siv = os.urandom(16), os.urandom(12)
    key = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 120000, 32)
    return surya.MAGIC_PW + salt + siv + AESGCM(key).encrypt(siv, _v3_blob(), surya.MAGIC_PW)


class SuryaSaEngineTests(unittest.TestCase):
    def test_sa_v3_decodes_via_engine(self):
        blob = _v3_blob()
        self.assertTrue(blob.startswith(b"SPN1\x03"))
        out = decode_file("sa", blob)
        self.assertFalse(out["isPartial"])
        profile = out["structuredJson"]["profiles"][0]
        self.assertEqual(profile["host"], "example.test")
        self.assertEqual(profile["port"], 22)
        self.assertEqual(profile["lockMode"], "NONE")
        self.assertTrue(profile["slowDnsEnabled"])
        self.assertTrue(profile["slowDnsHcHandshake"])
        self.assertTrue(profile["slowDnsSuryaperif"])
        self.assertTrue(out["structuredJson"]["decryptionStatus"]["complete"])

    def test_sa_spw1_password_flow(self):
        blob = _spw1_blob()
        self.assertTrue(blob.startswith(b"SPW1"))
        with self.assertRaises(DecodeFailure) as ctx:
            decode_file("sa", blob)
        self.assertEqual(ctx.exception.code, "PASSWORD_REQUIRED")
        with self.assertRaises(DecodeFailure) as ctx:
            decode_file("sa", blob, credentials={"password": "wrong"})
        self.assertEqual(ctx.exception.code, "AUTH_FAILED")
        out = decode_file("sa", blob, credentials={"password": "secret"})
        self.assertEqual(out["structuredJson"]["profiles"][0]["host"], "example.test")

    def test_short_keys_shc_ssp_and_sealed_honest(self):
        locked = base64.b64encode(surya.config_encrypt_raw_v3(
            json.dumps({"h": "example.test", "shc": True, "ssp": True}).encode())).decode()
        out = surya.parse_export({"profiles": [{"m": 0, "_l": locked}]})
        self.assertEqual(out["profiles"][0]["slowDnsHcHandshake"], True)
        self.assertEqual(out["profiles"][0]["slowDnsSuryaperif"], True)
        sealed = surya.parse_export({"profiles": [{"host": "example.test",
            "_locked": base64.b64encode(b"SPN1\x03" + b"\x00" * 60).decode()}]})
        self.assertFalse(sealed["decryptionStatus"]["complete"])
        self.assertEqual(sealed["decryptionStatus"]["sealedFields"], 1)
        self.assertIn("_locked", sealed["profiles"][0])

    def test_sa_garbage_rejected(self):
        with self.assertRaises(DecodeFailure):
            decode_file("sa", b"this is not a Surya file at all")


if __name__ == "__main__":
    unittest.main()
