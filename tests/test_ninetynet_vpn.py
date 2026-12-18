#!/usr/bin/env python3
"""90NET VPN 3.0 (com.ninetynetvpn.org code 30) staging tests.

Catalog seed + generic scan + synthetic .90net + registry/order.
Live body is not committed; live evidence lives in the analysis
expediente (Version 4.0.64, 37/115, 1820/1820, 0 sealed).
"""
import base64
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / "decoders/Python/apps/NinetyNet_VPN"
sys.path.insert(0, str(APP))

import NinetyNet_VPN as cat  # noqa: E402
import NinetyNet_VPN_archivos as fil  # noqa: E402


class CatalogSeedTest(unittest.TestCase):
    def test_seed_decodes_complete_data_only(self):
        doc = cat.decode((APP / "noobdev.js").read_bytes())
        self.assertEqual(doc["Version"], "1.0.1")
        self.assertEqual(len(doc["Servers"]), 1)
        self.assertEqual(len(doc["Tweaks"]), 1)
        self.assertNotIn("decryptionStatus", doc)
        for key in cat._DROP_KEYS:
            self.assertNotIn(key, doc)
        # Plain Flag survives; sealed-looking fields opened.
        self.assertEqual(doc["Tweaks"][0]["Flag"], "NOOB_DEV")

    def test_seed_field_counts(self):
        outer = cat._outer_document((APP / "noobdev.js").read_text())
        _doc, stats = cat.decode_fields(outer, strict=False)
        self.assertEqual(stats["locations"], 29)
        self.assertEqual(stats["decoded"], 29)
        self.assertEqual(stats["failed"], 0)

    def test_generic_scan_sealed_and_plain_lookalike(self):
        doc = {"a": "bm9vYg==", "b": "NOOB_DEV", "c": {"d": "plain text"}}
        result, stats = cat.decode_fields(doc, strict=False)
        # "bm9vYg==" is Base64-shaped; if it does not open it must stay
        # encoded and be reported, never dropped or invented.
        self.assertEqual(result["b"], "NOOB_DEV")
        self.assertEqual(result["c"]["d"], "plain text")
        if stats["failed"]:
            self.assertIn("a", stats["failed_fields"])
            self.assertEqual(result["a"], "bm9vYg==")

    def test_decrypted_b64_lookalike_not_rescanned(self):
        # Seed Username decrypts to a Base64-shaped plain value; it
        # must not be treated as a second envelope (regression).
        doc = cat.decode((APP / "noobdev.js").read_bytes())
        self.assertTrue(doc["Servers"][0]["Username"])
        self.assertNotIn("decryptionStatus", doc)


class FileTest(unittest.TestCase):
    def test_synthetic_round_trip(self):
        doc = fil.decode(fil._synthetic())
        self.assertEqual(doc["Payload"], "GET / HTTP/1.1")
        self.assertEqual(doc["SNIHost"], "example.invalid")
        self.assertEqual(json.loads(doc["Server"])["Name"], "Synthetic")
        self.assertNotIn("decryptionStatus", doc)

    def test_password_gate(self):
        profile = {"TunnelType": 0, "isPassON": True, "MyPass": "s3cret",
                   "NoobDev": 30}
        plain = b"90NET VPN" + json.dumps(profile).encode()
        iv = bytes(range(16))
        sealed = base64.b64encode(
            iv + fil._aes_cbc_encrypt(fil._NATIVE_KEY, iv, plain)).decode()
        with self.assertRaises(fil.DecodeError) as ctx:
            fil.decode(sealed)
        self.assertEqual(ctx.exception.code, "PASSWORD_REQUIRED")
        with self.assertRaises(fil.DecodeError) as ctx:
            fil.decode(sealed, password="wrong")
        self.assertEqual(ctx.exception.code, "AUTH_FAILED")
        self.assertEqual(fil.decode(sealed, password="s3cret")["NoobDev"], 30)

    def test_wrong_prefix_rejected(self):
        plain = b"OTHER APP" + json.dumps({"x": 1}).encode()
        iv = bytes(16)
        sealed = base64.b64encode(
            iv + fil._aes_cbc_encrypt(fil._NATIVE_KEY, iv, plain)).decode()
        with self.assertRaises(fil.DecodeError):
            fil.decode(sealed)


class RegistryTest(unittest.TestCase):
    def test_supplied_entry(self):
        doc = json.loads((ROOT / "cloud/web/content/supplied-integrations.json")
                         .read_text())
        self.assertEqual(len(doc["apps"]), 107)
        entry = [x for x in doc["apps"] if x["id"] == "90net-vpn"]
        self.assertEqual(len(entry), 1)
        entry = entry[0]
        self.assertEqual(entry["package"], "com.ninetynetvpn.org")
        self.assertEqual(entry["versionCode"], 30)
        self.assertEqual(entry["catalogState"], "CONNECTED")
        self.assertEqual(entry["extensions"], ["90net"])
        self.assertEqual(entry["textPrefixes"], [])
        self.assertEqual(len(entry["requests"]), 1)
        self.assertEqual(entry["requests"][0]["method"], "GET")

    def test_file_format_canonical_order(self):
        doc = json.loads((ROOT / "cloud/web/content/file-formats.json")
                         .read_text())
        suffixes = [x["suffix"] for x in doc["formats"]]
        self.assertEqual(len(suffixes), 329)
        self.assertEqual(suffixes,
                         sorted(suffixes, key=lambda s: (-len(s), s)))
        entry = [x for x in doc["formats"] if x["suffix"] == "90net"][0]
        self.assertEqual(entry["credentialFields"], ["password"])
        self.assertTrue(entry["cloudSupported"])
        self.assertFalse(entry["offlineSupported"])


if __name__ == "__main__":
    unittest.main()
