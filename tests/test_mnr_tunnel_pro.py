#!/usr/bin/env python3
"""MNR TUNNEL PRO 3.2 (com.mnrtunnel.udp code 36) staging tests.

Catalog seed + generic scan + synthetic imported file + registry.
Live body is not committed; live evidence lives in the analysis
expediente (Version 62.00, 17/30+83, 317/317, 0 sealed).
"""
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / "decoders/Python/apps/MNR_TUNNEL_PRO"
sys.path.insert(0, str(APP))

import MNR_TUNNEL_PRO as cat  # noqa: E402
import MNR_TUNNEL_PRO_archivos as fil  # noqa: E402


class CatalogSeedTest(unittest.TestCase):
    def test_seed_decodes_complete_data_only(self):
        doc = cat.decode((APP / "mtk.hs").read_bytes())
        self.assertEqual(doc["Version"], "50.57")
        self.assertEqual(len(doc["Servers"]), 5)
        self.assertEqual(len(doc["HTTPNetworks"]), 4)
        self.assertEqual(len(doc["SSLNetworks"]), 4)
        self.assertNotIn("decryptionStatus", doc)
        for key in cat._DROP_KEYS:
            self.assertNotIn(key, doc)

    def test_seed_field_counts(self):
        outer = cat._outer_document((APP / "mtk.hs").read_text())
        _doc, stats = cat.decode_fields(outer, strict=False)
        self.assertEqual(stats["locations"], 48)
        self.assertEqual(stats["decoded"], 48)
        self.assertEqual(stats["failed"], 0)

    def test_short_field_round_count(self):
        # Real short envelopes from the seed: only open with the
        # app's rounds = 6 + 52 // n (not 6 + 52 // (n + 1)).
        self.assertEqual(cat.show("O4hDUOQGeFGOhPNinh0IiA=="), "url")
        self.assertEqual(cat.show("JbhSyiEhjvI="), "1")
        self.assertEqual(cat.show(cat.hide("1")), "1")

    def test_generic_scan_sealed_and_plain_lookalike(self):
        sealed = "QUJDREVGR0hJSktMTU5PUA=="  # Base64-shaped, no open
        doc = {"a": sealed, "b": "true", "c": "8080",
               "d": {"e": "plain text"}}
        result, stats = cat.decode_fields(doc, strict=False)
        self.assertEqual(result["b"], "true")
        self.assertEqual(result["c"], "8080")
        self.assertEqual(result["d"]["e"], "plain text")
        self.assertEqual(stats["failed"], 1)
        self.assertIn("a", stats["failed_fields"])
        self.assertEqual(result["a"], sealed)

    def test_decoded_lookalike_not_rescanned(self):
        doc = {"x": cat.hide("true"), "y": cat.hide("[Default]")}
        result, stats = cat.decode_fields(doc, strict=False)
        self.assertEqual(result, {"x": "true", "y": "[Default]"})
        self.assertEqual(stats["failed"], 0)


class FileTest(unittest.TestCase):
    def test_synthetic_round_trip(self):
        doc = fil.decode(fil._synthetic())
        self.assertEqual(doc["Servers"][0]["ServerIP"],
                         "example.invalid")
        self.assertEqual(doc["Servers"][0]["Username"],
                         "synthetic-user")
        self.assertEqual(doc["Servers"][0]["AutoLogIn"], "true")
        self.assertEqual(doc["HTTPNetworks"][0]["SquidProxy"],
                         "[Default]")
        self.assertNotIn("decryptionStatus", doc)

    def test_plain_json_accepted(self):
        doc = fil.decode(json.dumps({"Version": "0.0", "Servers": []}))
        self.assertEqual(doc["Version"], "0.0")

    def test_wrong_envelope_rejected(self):
        with self.assertRaises(cat.DecodeError):
            fil.decode("QUJDREVGR0hJSktMTU5PUA==")


class RegistryTest(unittest.TestCase):
    def test_supplied_entry(self):
        inventory = json.loads(
            (ROOT / "cloud/web/content/supplied-integrations.json")
            .read_text())
        self.assertEqual(len(inventory["apps"]), 108)
        entry = [a for a in inventory["apps"]
                 if a["id"] == "mnr-tunnel-pro"]
        self.assertEqual(len(entry), 1)
        entry = entry[0]
        self.assertEqual(entry["package"], "com.mnrtunnel.udp")
        self.assertEqual(entry["versionCode"], 36)
        self.assertEqual(entry["catalogState"], "CONNECTED")
        self.assertEqual(entry["extensions"], [])
        self.assertEqual(entry["textPrefixes"], [])
        self.assertEqual(entry["requests"][0]["method"], "GET")
        self.assertTrue(entry["requests"][0]["url"].endswith(
            "/mnrprojson"))

    def test_sister_app_untouched(self):
        inventory = json.loads(
            (ROOT / "cloud/web/content/supplied-integrations.json")
            .read_text())
        ids = [a["id"] for a in inventory["apps"]]
        self.assertNotIn("mnr-tunnel-plus", ids)  # C0/C8, not supplied
        formats = json.loads(
            (ROOT / "cloud/web/content/file-formats.json").read_text())
        self.assertEqual(len(formats["formats"]), 329)
        suffixes = [f["suffix"] for f in formats["formats"]]
        self.assertIn("stp", suffixes)  # PLUS file route unchanged
        self.assertNotIn("mnrpro", suffixes)


if __name__ == "__main__":
    unittest.main()
