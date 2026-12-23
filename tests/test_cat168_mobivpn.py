"""CAT 168: MobiVPN mobi:// v1/v2/v3 synthetic complete.

Guruz/CrissenHz/B Shield are repeats (no decoder change);
ATR TUNNEL is not integrated in this tanda.
"""
import base64
import gzip
import hashlib
import json
import struct
import unittest

from Crypto.Cipher import AES

from decoders.Python import juanscript
from decoders.Python.apps.MobiVPN import MobiVPN

DOC = {"server": "mobi.example", "port": 443, "user": "u", "pass": "p"}


def _container(plain, password):
    salt, nonce = bytes(range(16)), bytes(range(12))
    key = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 120000, dklen=32)
    ct, tag = AES.new(key, AES.MODE_GCM, nonce=nonce).encrypt_and_digest(plain)
    return struct.pack(">I", 16) + salt + struct.pack(">I", 12) + nonce + ct + tag


def _b64u(raw):
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


class Cat168MobiVpn(unittest.TestCase):
    def test_v2_v3_gzip(self):
        for version, password in (
            (2, juanscript.DEFAULT_PASSWORD),
            (3, juanscript.DEFAULT_PASSWORD + "|device-lock-v3"),
        ):
            payload = _b64u(
                _container(gzip.compress(json.dumps(DOC).encode()), password)
            )
            code = (
                f"mobi://{version}:{payload}."
                + hashlib.sha256(payload.encode()).hexdigest()[:16]
            )
            self.assertEqual(json.loads(juanscript.run(code.encode())), DOC)
            self.assertEqual(json.loads(MobiVPN.run(code.encode())), DOC)

    def test_v1_legacy(self):
        inner = base64.b64encode(
            _container(json.dumps(DOC).encode(), juanscript.DEFAULT_PASSWORD)
        ).decode()
        payload = _b64u(inner.encode())
        code = f"mobi://{payload}." + hashlib.sha512(payload.encode()).hexdigest()
        self.assertEqual(json.loads(juanscript.run(code.encode())), DOC)

    def test_bad_checksum_rejected(self):
        self.assertIsNone(juanscript.run(b"mobi://2:AAAA.0000000000000000"))
        self.assertIsNone(juanscript.run(b"mobi://3:AAAA.0000000000000000"))


if __name__ == "__main__":
    unittest.main()
