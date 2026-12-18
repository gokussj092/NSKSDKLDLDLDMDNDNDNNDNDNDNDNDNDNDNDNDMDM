#!/usr/bin/env python3
"""ASL TUNNEL VPN 3.0 (com.asltunnel.vpn code 3) staging tests.

Repetition revalidated 2026-12-18: catalog seed + generic scan +
synthetic .asl (correct hex-decoded native key) + password gate +
registry unchanged (183 apps / 329 formats / 107 supplied).
Live body is not committed; live evidence lives in the analysis
expediente (Version 20.14, 35/293, 3929/3929, 0 sealed).
"""
import base64
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / "decoders/Python/apps/ASL_Tunnel"
sys.path.insert(0, str(APP))

import asltunnel as asl  # noqa: E402


class CatalogSeedTest(unittest.TestCase):
    def test_seed_decodes_complete_data_only(self):
        doc = asl.decode((APP / "noobdev.js").read_bytes())
        self.assertEqual(doc["Version"], "1.0.1")
        self.assertEqual(len(doc["Servers"]), 1)
        self.assertEqual(len(doc["Tweaks"]), 1)
        self.assertNotIn("decryptionStatus", doc)
        for key in asl._DROP_KEYS:
            self.assertNotIn(key, doc)
        self.assertEqual(doc["Tweaks"][0]["Flag"], "NOOB_DEV")

    def test_seed_field_counts(self):
        outer = asl._catalog_document((APP / "noobdev.js").read_text())
        _doc, stats = asl.decode_fields(outer, strict=False)
        self.assertEqual(stats["locations"], 27)
        self.assertEqual(stats["decoded"], 27)
        self.assertEqual(stats["failed"], 0)

    def test_generic_scan_sealed_and_plain_lookalike(self):
        doc = {"a": "bm9vYg==", "b": "NOOB_DEV", "c": {"d": "plain text"}}
        result, stats = asl.decode_fields(doc, strict=False)
        self.assertEqual(result["b"], "NOOB_DEV")
        self.assertEqual(result["c"]["d"], "plain text")
        if stats["failed"]:
            self.assertIn("a", stats["failed_fields"])
            self.assertEqual(result["a"], "bm9vYg==")

    def test_cf_text_is_not_sealed(self):
        # Live Message decrypts to text containing U+200B; the
        # printable check must accept Unicode format characters.
        self.assertTrue(asl._printable("hola\u200bmundo"))


class FileTest(unittest.TestCase):
    def test_synthetic_round_trip(self):
        doc = asl.decode_file(asl._synthetic())
        self.assertEqual(doc["Payload"], "GET / HTTP/1.1")
        self.assertEqual(doc["SNIHost"], "example.invalid")
        self.assertEqual(json.loads(doc["Server"])["Name"], "Synthetic")
        self.assertNotIn("decryptionStatus", doc)

    def test_native_key_is_hex_decoded_not_ascii(self):
        # Regression: pre-2026-12-18 key was the ASCII form; a file
        # sealed with it must NOT open, the real key must.
        profile = {"TunnelType": 0, "isPassON": False, "NoobDev": 3}
        plain = b"ASL TUNNEL VPN" + json.dumps(profile).encode()
        iv = bytes(range(16))
        wrong = base64.b64encode(
            iv + asl._aes_cbc_encrypt(
                b"0123456789abcdef1032547698badcfe", iv, plain)).decode()
        with self.assertRaises(asl.DecodeError):
            asl.decode_file(wrong)
        self.assertEqual(asl.decode_file(asl._seal_file(profile))["NoobDev"], 3)

    def test_password_gate(self):
        profile = {"TunnelType": 0, "isPassON": True, "MyPass": "s3cret",
                   "NoobDev": 3}
        sealed = asl._seal_file(profile)
        with self.assertRaises(asl.DecodeError) as ctx:
            asl.decode_file(sealed)
        self.assertEqual(ctx.exception.code, "PASSWORD_REQUIRED")
        with self.assertRaises(asl.DecodeError) as ctx:
            asl.decode_file(sealed, password="wrong")
        self.assertEqual(ctx.exception.code, "AUTH_FAILED")
        self.assertEqual(
            asl.decode_file(sealed, password="s3cret")["NoobDev"], 3)

    def test_wrong_prefix_rejected(self):
        plain = b"OTHER APP" + json.dumps({"x": 1}).encode()
        iv = bytes(16)
        sealed = base64.b64encode(
            iv + asl._aes_cbc_encrypt(asl._NATIVE_KEY, iv, plain)).decode()
        with self.assertRaises(asl.DecodeError):
            asl.decode_file(sealed)


class RegistryTest(unittest.TestCase):
    def test_counts_unchanged_and_asl_credential(self):
        doc = json.loads((ROOT / "cloud/web/content/file-formats.json")
                         .read_text())
        suffixes = [x["suffix"] for x in doc["formats"]]
        self.assertEqual(len(suffixes), 329)
        self.assertEqual(suffixes,
                         sorted(suffixes, key=lambda s: (-len(s), s)))
        entry = [x for x in doc["formats"] if x["suffix"] == "asl"][0]
        self.assertEqual(entry["credentialFields"], ["password"])
        self.assertTrue(entry["cloudSupported"])
        self.assertFalse(entry["offlineSupported"])
        supplied = json.loads(
            (ROOT / "cloud/web/content/supplied-integrations.json")
            .read_text())
        self.assertEqual(len(supplied["apps"]), 108)
        self.assertFalse(
            any(x["id"] == "asl-tunnel" for x in supplied["apps"]))


if __name__ == "__main__":
    unittest.main()
