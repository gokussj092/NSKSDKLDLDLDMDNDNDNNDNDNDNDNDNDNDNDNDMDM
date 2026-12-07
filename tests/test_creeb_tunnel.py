"""CreebTunnel 2.6 cloud catalog + .cret files: synthetic fixtures through the real worker.

Fixtures are built with the app's own inverse (AES-256-CBC key
SHA-256 of the UPPERCASE hex of "shan", IV 0 -> Base64 -> invisible-hex
Z5 alphabet), exactly as Creeb_Tunnel_archivos._self_test does. All
values are fictitious (test.invalid); no live catalog bytes or
decrypted credentials are stored here.

Live status (2026-12-03): the MTK URL is verified by construction but
the download was never confirmed from a normal network; the bundled
MtkNEw 1.0.2 (12 servers + 10 networks) opens 100%. The 10 sealed
"shanz" fields are out of scope here: the key is not in the APK.
"""
import base64
import hashlib
import json
import unittest
from pathlib import Path

from Crypto.Cipher import AES
from Crypto.Util.Padding import pad

from cloud.workers.python import engine
from decoders.Python.apps.Creeb_Tunnel.Creeb_Tunnel import NIBBLE_ALPHABET

ROOT = Path(__file__).resolve().parents[1]


def z5_wrap(doc: dict, *, watermark: bool = False) -> bytes:
    """One Z5 layer around a JSON doc (the live-response shape)."""
    plain = json.dumps(doc, ensure_ascii=False).encode("utf-8")
    key = hashlib.sha256(b"7368616E").digest()
    ct = AES.new(key, AES.MODE_CBC, bytes(16)).encrypt(pad(plain, 16))
    b64 = base64.b64encode(ct).decode("ascii")
    z5 = "".join(NIBBLE_ALPHABET[(b >> 4) & 0xF] + NIBBLE_ALPHABET[b & 0xF]
                 for b in b64.encode("ascii"))
    if watermark:
        z5 = "Telegram@noob_xman" + z5
    return z5.encode("utf-8")


def synthetic_mtk() -> dict:
    return {
        "FileName": "MtkNEw",
        "Version": "1.0.2",
        "ReleaseNotes": "synthetic fixture",
        "contactSupport": "test.invalid",
        "config_url": "https://test.invalid/config",
        "account_api": "https://test.invalid/account",
        "cloud_get_api": "https://test.invalid/get",
        "cloud_post_api": "https://test.invalid/post",
        "Servers": [{
            "Name": "SG-TEST", "serverType": "OpenVPN",
            "ServerIP": "test.invalid", "ServerPort": 443,
            "Username": "synthetic-user", "Password": "synthetic-pass",
        }],
        "HTTPNetworks": [{
            "PayloadName": "TEST", "Payload": "GET / HTTP/1.1",
            "ServerIP": "test.invalid",
        }],
    }


class CreebTunnelCatalogTest(unittest.TestCase):
    def test_raw_json_catalog(self):
        doc = synthetic_mtk()
        result = engine.decode_provider_catalog(
            "creeb-tunnel", json.dumps(doc).encode("utf-8"))
        self.assertEqual(result["status"], "success")
        self.assertEqual(result["providerId"], "creeb-tunnel")
        self.assertFalse(result["isPartial"])
        structured = result["structuredJson"]
        self.assertEqual(structured["FileName"], "MtkNEw")
        self.assertEqual(structured["Version"], "1.0.2")
        self.assertEqual(len(structured["Servers"]), 1)
        self.assertEqual(len(structured["HTTPNetworks"]), 1)
        # Vendor endpoints are stripped from the result (no download APIs).
        for key in ("config_url", "account_api", "cloud_get_api",
                    "cloud_post_api"):
            self.assertNotIn(key, structured)

    def test_z5_wrapped_catalog(self):
        doc = synthetic_mtk()
        result = engine.decode_provider_catalog(
            "creeb-tunnel", z5_wrap(doc))
        self.assertEqual(result["status"], "success")
        self.assertEqual(result["structuredJson"]["FileName"], "MtkNEw")
        self.assertEqual(len(result["structuredJson"]["Servers"]), 1)

    def test_z5_wrapped_catalog_with_watermark(self):
        doc = synthetic_mtk()
        result = engine.decode_provider_catalog(
            "creeb-tunnel", z5_wrap(doc, watermark=True))
        self.assertEqual(result["status"], "success")
        self.assertEqual(result["structuredJson"]["FileName"], "MtkNEw")

    def test_empty_input_rejected(self):
        with self.assertRaises(engine.DecodeFailure):
            engine.decode_provider_catalog("creeb-tunnel", b"")

    def test_garbage_rejected(self):
        with self.assertRaises(engine.DecodeFailure):
            engine.decode_provider_catalog("creeb-tunnel", b"not a catalog")


class CreebTunnelFileTest(unittest.TestCase):
    def test_cret_round_trip(self):
        doc = {"FileName": "shanz", "Version": "1.1",
               "Servers": [{"Name": "test", "ServerIP": "test.invalid"}]}
        result = engine.decode_file("cret", z5_wrap(doc))
        self.assertEqual(result["status"], "success")
        # The file decoder wraps the config under "config".
        structured = result["structuredJson"]["config"]
        self.assertEqual(structured["FileName"], "shanz")

    def test_cret_plain_json_accepted(self):
        doc = {"FileName": "shanz", "Version": "1.1", "Servers": []}
        result = engine.decode_file("cret", json.dumps(doc).encode("utf-8"))
        self.assertEqual(result["status"], "success")


if __name__ == "__main__":
    unittest.main()
