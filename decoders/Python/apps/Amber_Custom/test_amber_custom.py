#!/usr/bin/env python3
"""Tests de AMBER CUSTOM (.rr).

- Round-trip sintetico: cifra un perfil y lo vuelve a descifrar.
- Archivo real: danaelssh-bababa.rr descifra y trae todos los campos.
- Rechazo: magic incorrecto, archivo corto y tag GCM corrupto.
"""
import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from amber_custom import (  # noqa: E402
    DecodeError, PasswordRequired, build_vless_link, decrypt_rr,
    derive_key, encrypt_rr,
)

REAL_RR = Path(__file__).resolve().parent.parent / "drive" / "danaelssh-bababa.rr"

SYNTHETIC = {
    "v": 1, "lockServer": True, "lockPayload": False,
    "expiryEpochMs": 0, "notesHtml": "",
    "profile": {
        "id": "", "name": "prueba-sintetica", "protocol": "vless",
        "server": "203.0.113.10", "port": 443,
        "credential": "11111111-2222-3333-4444-555555555555",
        "flow": "", "vmessSecurity": "auto", "alterId": 0,
        "security": "tls", "sni": "ejemplo.test", "fingerprint": "chrome",
        "alpn": "", "publicKey": "", "shortId": "", "spiderX": "/",
        "network": "ws", "path": "/vless", "host": "cdn.ejemplo.test",
        "serviceName": "", "sshUsername": "usuario", "sshTransport": "direct",
        "sshPayload": "GET / HTTP/1.1", "sshXPass": "", "sshProxy": "",
        "sshUdpgwPort": 7300, "sshPoolSize": 1, "sshEnhanced": False,
        "v2rayCustomPayload": False, "plaintext": True, "rrBlobBase64": "",
        "rrLockServer": False, "rrLockPayload": False, "rrExpiryEpochMs": 0,
        "rrNotesHtml": "", "xraySlipstream": False, "slipstreamDomain": "",
        "slipstreamResolver": "", "slipstreamAuthoritative": False,
        "slipstreamCongestion": "", "slipstreamKeepAlive": 0,
    },
}


class TestAmberCustom(unittest.TestCase):
    def test_derive_key_stable(self):
        self.assertEqual(
            derive_key().hex(),
            "0ea98fee4308217796b9fcb07833f076fff23e78961938bae7cfee071ac6c0ff")

    def test_roundtrip_synthetic(self):
        blob = encrypt_rr(SYNTHETIC)
        self.assertTrue(blob.startswith(b"RR01"))
        out = decrypt_rr(blob)
        self.assertEqual(out, SYNTHETIC)

    def test_real_file(self):
        if not REAL_RR.exists():
            self.skipTest("archivo real no presente")
        data = decrypt_rr(REAL_RR.read_bytes())
        self.assertEqual(data["v"], 1)
        profile = data["profile"]
        self.assertEqual(profile["name"], "danaelssh-bababa")
        self.assertEqual(profile["protocol"], "vless")
        self.assertEqual(
            profile["server"], "s3tmolppd01.s3.ap-southeast-1.amazonaws.com")
        self.assertEqual(profile["port"], 80)
        self.assertEqual(
            profile["credential"], "e8303d02-131f-4440-b1fa-81abbc15a142")
        self.assertEqual(profile["network"], "ws")
        self.assertEqual(profile["path"], "/vless")
        self.assertEqual(profile["host"], "d1n25gxhpkdmmt.cloudfront.net")

    def test_vless_link(self):
        link = build_vless_link(SYNTHETIC["profile"])
        self.assertTrue(link.startswith("vless://11111111-2222-3333-4444-555555555555@203.0.113.10:443?"))
        self.assertIn("sni=ejemplo.test", link)

    def test_rr02_roundtrip(self):
        import hashlib
        import os

        from cryptography.hazmat.primitives.ciphers.aead import AESGCM

        salt, nonce = os.urandom(16), os.urandom(12)
        key = hashlib.pbkdf2_hmac(
            "sha256", b"clave-de-prueba", salt, 150000, 32)
        plain = json.dumps(SYNTHETIC).encode()
        blob = b"RR02" + salt + nonce + AESGCM(key).encrypt(
            nonce, plain, b"RR02-AMBER-CONFIG-V2")
        self.assertEqual(decrypt_rr(blob, password="clave-de-prueba"), SYNTHETIC)
        with self.assertRaises(PasswordRequired):
            decrypt_rr(blob)
        with self.assertRaises(DecodeError):
            decrypt_rr(blob, password="incorrecta")

    def test_bad_magic(self):
        with self.assertRaises(DecodeError):
            decrypt_rr(b"XXXX" + b"\x00" * 40)

    def test_too_short(self):
        with self.assertRaises(DecodeError):
            decrypt_rr(b"RR01\x00\x01\x02")

    def test_tampered_tag(self):
        blob = bytearray(encrypt_rr(SYNTHETIC))
        blob[-1] ^= 0xFF
        with self.assertRaises(DecodeError):
            decrypt_rr(bytes(blob))


if __name__ == "__main__":
    unittest.main()
