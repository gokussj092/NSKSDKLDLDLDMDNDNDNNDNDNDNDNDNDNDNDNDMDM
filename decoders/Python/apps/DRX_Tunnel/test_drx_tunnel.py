#!/usr/bin/env python3
"""Tests DRX TUNNEL .drx (sinteticos, espejo exacto del APK 1.1).

La muestra real DRX4 de 2026-12-18 (2TRIALDRXSKY) pide la passphrase
del exportador, que no venia con el archivo: aqui se verifica su
sobre (version 4, 600000 iteraciones) y el PASSWORD_REQUIRED /
AUTH_FAILED, y el descifrado completo con vectores sinteticos
construidos igual que Option1ProfileTransfer.encrypt.
"""
import base64
import gzip
import hashlib
import json
import os
import pathlib
import struct
import unittest

from drx_tunnel import (AuthFailed, PasswordRequired, count_fields,
                        decode_text, decrypt_drx)

PROFILE = {
    "Format": "drx-option1-profile",
    "Version": 1,
    "ProfileName": "Trial",
    "ConfigVersion": "1.0",
    "Mode": 1,
    "Servers": [{"Name": "S1", "ServerIP": "203.0.113.7",
                 "ServerPort": "443", "ServerUser": "u",
                 "ServerPass": "p", "SNI": "example.com"}],
    "Networks": [{"Name": "N1", "Payload": "GET / HTTP/1.1[crlf]"}],
}
PASS = "correct horse battery"


def _encrypt_drx4(profile, password, iterations=600_000):
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    salt, iv = os.urandom(16), os.urandom(12)
    header = struct.pack(">BI", 4, iterations) + salt + iv
    key = hashlib.pbkdf2_hmac("sha256", password.encode(), salt,
                               iterations, 32)
    ct = AESGCM(key).encrypt(
        iv, gzip.compress(json.dumps(profile).encode()), header)
    return "DRX4:" + base64.b64encode(header + ct).decode()


def _encrypt_drx2(profile, password, prefix="DRX2:"):
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    salt, iv = os.urandom(16), os.urandom(12)
    key = hashlib.pbkdf2_hmac("sha1", password.encode(), salt, 200_000, 32)
    ct = AESGCM(key).encrypt(
        iv, gzip.compress(json.dumps(profile).encode()), None)
    return prefix + base64.b64encode(salt + iv + ct).decode()


class DrxTunnelTest(unittest.TestCase):
    def test_drx4_round_trip_complete(self):
        blob = _encrypt_drx4(PROFILE, PASS)
        result = decrypt_drx(blob, PASS)
        self.assertEqual(result, PROFILE)
        self.assertEqual(count_fields(result), count_fields(PROFILE))

    def test_drx2_and_skyvpn1_round_trip(self):
        for prefix in ("DRX2:", "SKYVPN1:"):
            blob = _encrypt_drx2(PROFILE, PASS, prefix)
            self.assertEqual(decrypt_drx(blob, PASS), PROFILE)

    def test_password_required_and_auth_failed(self):
        blob = _encrypt_drx4(PROFILE, PASS, iterations=100_000)
        with self.assertRaises(PasswordRequired):
            decrypt_drx(blob)
        with self.assertRaises(AuthFailed):
            decrypt_drx(blob, "wrong passphrase")

    def test_plain_json_profile(self):
        self.assertEqual(decrypt_drx(json.dumps(PROFILE)), PROFILE)

    def test_drx1_drx3_sealed_honest(self):
        for prefix, status in (("DRX1:", "sealed_app_bound"),
                               ("DRX3:", "sealed_paired_device")):
            blob = prefix + base64.b64encode(b"\x01" + b"\x00" * 60).decode()
            result = decrypt_drx(blob, PASS)
            self.assertTrue(result["sealed"])
            self.assertEqual(result["decryptionStatus"], status)
            self.assertEqual(result["fieldsDecrypted"], 0)

    def test_text_contract(self):
        blob = _encrypt_drx4(PROFILE, PASS, iterations=100_000)
        self.assertEqual(json.loads(decode_text(blob, PASS)), PROFILE)

    def test_real_sample_envelope(self):
        # Muestra real 2026-12-18: sobre DRX4 valido, passphrase ausente.
        sample = os.environ.get("DRX_SAMPLE")
        if not sample or not os.path.isfile(sample):
            self.skipTest("sin muestra real (DRX_SAMPLE)")
        text = pathlib.Path(sample).read_text(encoding="utf-8").strip()
        self.assertTrue(text.startswith("DRX4:"))
        raw = base64.b64decode(text[5:])
        self.assertEqual(raw[0], 4)
        self.assertEqual(struct.unpack(">I", raw[1:5])[0], 600_000)
        with self.assertRaises(PasswordRequired):
            decrypt_drx(text)


if __name__ == "__main__":
    unittest.main()
