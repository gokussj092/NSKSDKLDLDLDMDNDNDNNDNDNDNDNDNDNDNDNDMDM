"""HTTP Tweak 1.8.24 (com.wyrhub.tun/652) — synthetic fixtures only.

Live verification 2026-12-18: public_servers.json 1233 B, 5/5 online,
37/37 leaf fields, 0 sealed; public_tweaks.json {}; bundled
config.ht (build 652) and live config.ht decrypt + re-encrypt
byte-identically with the 1.8.17 mode-2 tables (no rotation).
"""
import base64
import importlib.util
import json
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
APP = ROOT / "decoders/Python/apps/HTTP_Tweak"
sys.path.insert(0, str(APP))


def _load(name):
    spec = importlib.util.spec_from_file_location(name, APP / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


catalog = _load("HTTP_Tweak")
archivos = _load("HTTP_Tweak_archivos")
KEY = bytes.fromhex("c0a3b568b1722d4bcd8f5399c3a689ad")


class HttpTweakTest(unittest.TestCase):
    def test_catalog_synthetic_complete_data_only(self):
        doc = {"tunnel_types": {"ssh": {"name": "SSH"}},
               "servers": [{"id": "synthetic-1", "status": "online",
                            "extra_kept": {"nested": [1, 2]}}],
               "banner_ad": "ca-app-pub-0000000000000000/0000000000",
               "update_api": "https://example.invalid/update"}
        out = catalog.decode_catalog(json.dumps(doc))
        self.assertEqual(out["servers"][0]["extra_kept"], {"nested": [1, 2]})
        self.assertNotIn("banner_ad", out)
        self.assertNotIn("update_api", out)
        self.assertNotIn("decryptionStatus", out)
        self.assertEqual(catalog.decode_catalog(b"{}"), {})

    def test_file_round_trip_and_clean_result(self):
        cfg = {"name": "synthetic", "server": "example.org",
               "base": {"website": "https://example.invalid"},
               "api": {"config": {"fetch": "/v1/config"}},
               "source": "https://example.invalid/config.ht",
               "github": {"public_servers": "https://example.invalid/s"},
               "link": {"config_prefix": "httptweak://"}}
        text = archivos.encode_text(cfg, key=KEY)
        self.assertEqual(archivos.decode_text(text), cfg)
        self.assertEqual(archivos.encrypt_blob(cfg, key=KEY),
                         base64.b64decode(text))
        expected = {"name": "synthetic", "server": "example.org",
                    "link": {"config_prefix": "httptweak://"}}
        self.assertEqual(archivos.decode(text), expected)
        self.assertEqual(archivos.decode_link(
            archivos.encode_link(cfg, key=KEY)), expected)

    def test_generic_scan_and_sealed_reported(self):
        inner = archivos.encode_text({"host": "inner.example"}, key=KEY)
        sealed = base64.b64encode(bytes([6]) + bytes(32)).decode()
        doc = {"nested": inner, "json": '{"a": 1}', "sealed": sealed}
        out = archivos.decode(json.dumps(doc))
        self.assertEqual(out["nested"], {"host": "inner.example"})
        self.assertEqual(out["json"], {"a": 1})
        self.assertEqual(out["sealed"], sealed)
        self.assertEqual(out["decryptionStatus"],
                         {"complete": False, "unresolvedFields": 1,
                          "locations": ["sealed"]})

    def test_inventory(self):
        supplied = json.loads((ROOT / "cloud/web/content/"
                               "supplied-integrations.json").read_text())
        entry = [a for a in supplied["apps"] if a["id"] == "http-tweak"]
        self.assertEqual(len(entry), 1)
        self.assertEqual(entry[0]["package"], "com.wyrhub.tun")
        self.assertEqual(entry[0]["versionCode"], 652)
        self.assertEqual(entry[0]["versionName"], "1.8.24")
        self.assertEqual(entry[0]["catalogState"], "CONNECTED")
        formats = json.loads((ROOT / "cloud/web/content/"
                              "file-formats.json").read_text())["formats"]
        suffixes = [f["suffix"] for f in formats]
        self.assertIn("ht", suffixes)
        self.assertIn("htb", suffixes)
        text = json.loads((ROOT / "cloud/web/content/"
                           "text-formats.json").read_text())["formats"]
        self.assertIn("httptweak://", [f["prefix"] for f in text])
        self.assertTrue((APP / "HTTP_Tweak.png").is_file())
        self.assertTrue((APP / "manifest.json").is_file())


if __name__ == "__main__":
    unittest.main()
