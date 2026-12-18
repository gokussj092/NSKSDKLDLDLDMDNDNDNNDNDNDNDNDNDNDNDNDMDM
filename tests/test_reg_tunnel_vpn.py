"""REG Tunnel VPN v1.11.27.1/code 102: generic scan, .reg, registry."""
import base64
import hashlib
import importlib.util
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / "decoders/Python/apps/REG_Tunnel_VPN"


def load(name, filename):
    spec = importlib.util.spec_from_file_location(name, APP / filename)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


catalog = load("reg_catalog_test", "REG_Tunnel_VPN.py")
files = load("reg_files_test", "REG_Tunnel_VPN_archivos.py")

SALT = bytes(range(16))
NONCE = bytes(range(12))


def field_blob(plain):
    return catalog._encrypt_blob(
        plain.encode(), catalog.KEY_FIELD_NEW, SALT, NONCE,
        memory_kib=catalog.ARGON_MEMORY_KIB_NEW)


@unittest.skipUnless(catalog._FAST_CRYPTO,
                     "argon2-cffi/PyCryptodome required")
class RegTunnelVpnTest(unittest.TestCase):
    def test_generic_scan_opens_future_fields_and_reports_sealed(self):
        sealed = base64.b64encode(bytes(range(80))).decode()
        doc = {
            "Version": "9.99",
            "Servers": [{"Name": "s", "FutureField": field_blob("clear-1"),
                         "SlowDNSKey": "a" * 64,
                         "V2rayUUID": "x" * 76}],
            "Networks": [{"Name": "n",
                          "Nested": {"Deep": [field_blob("clear-2")]},
                          "Payload": sealed}],
        }
        out, stats = catalog.decode_fields(doc, workers=1, strict=False)
        self.assertEqual(out["Servers"][0]["FutureField"], "clear-1")
        self.assertEqual(out["Networks"][0]["Nested"]["Deep"][0], "clear-2")
        # Plain lookalikes are data, never reported sealed.
        self.assertEqual(out["Servers"][0]["SlowDNSKey"], "a" * 64)
        self.assertEqual(out["Servers"][0]["V2rayUUID"], "x" * 76)
        self.assertEqual(stats["locations"], 3)
        self.assertEqual(stats["unique"], 3)
        self.assertEqual(stats["decoded"], 2)
        self.assertEqual(stats["failed"], 1)
        self.assertEqual(stats["failed_fields"], ["Networks[0].Payload"])
        self.assertEqual(out["decryptionStatus"]["unresolvedFields"], 1)
        self.assertEqual(out["decryptionStatus"]["locations"],
                         ["Networks[0].Payload"])
        self.assertNotIn("_fieldStats", out)

    def test_synthetic_reg_file_round_trip(self):
        profile = {"Name": "perfil", "Payload": field_blob("payload-claro"),
                   "Extra": {"keep": [1, "ñ"]}}
        blob = files._encrypt_blob(
            json.dumps(profile, ensure_ascii=False).encode(),
            files.KEY_FIELD_NEW, SALT, NONCE,
            memory_kib=files.ARGON_MEMORY_KIB_NEW)
        marked = blob[:3] + "Q" + blob[3:]
        out, key = files.decode_with_key(marked)
        self.assertEqual(key, "K2N")
        self.assertEqual(out["Payload"], "payload-claro")
        self.assertEqual(out["Extra"], {"keep": [1, "ñ"]})
        self.assertNotIn("decryptionStatus", out)

    def test_bundled_asset_build_102(self):
        asset = (APP / "configfile.json").read_bytes()
        self.assertEqual(
            hashlib.sha256(asset).hexdigest(),
            "7175cecf8fa92bf8b89708f1d87c897c4d0f752b3b60e466eae01226c9c1d8c9")
        doc, key = catalog.decode_with_key(asset)
        self.assertEqual(key, "K2N")
        self.assertEqual(doc["Version"], "3.62")
        self.assertEqual(len(doc["Servers"]), 24)
        self.assertEqual(len(doc["Networks"]), 566)
        out, stats = catalog.decode_fields(doc, workers=4, strict=False)
        self.assertEqual(stats["locations"], 3)
        self.assertEqual(stats["decoded"], 0)
        self.assertEqual(stats["failed"], 3)
        self.assertEqual(stats["failed_fields"],
                         ["Networks[0].Payload", "Networks[0].SNI",
                          "Networks[0].V2rayConfig"])
        self.assertEqual(out["decryptionStatus"]["unresolvedFields"], 3)

    def test_registry_and_manifest_build_102(self):
        manifest = json.loads((APP / "manifest.json").read_text())
        self.assertEqual(manifest["versionCode"], 102)
        self.assertEqual(manifest["versionName"], "v1.11.27.1")
        self.assertEqual(manifest["catalog"]["liveVersion"], "3.96")
        self.assertEqual(manifest["catalog"]["liveServers"], 22)
        self.assertEqual(manifest["catalog"]["liveNetworks"], 573)
        self.assertEqual(manifest["catalog"]["embeddedVersion"], "3.62")
        self.assertFalse(manifest["files"]["realFileSampleVerified"])

        supplied = json.loads(
            (ROOT / "cloud/web/content/supplied-integrations.json")
            .read_text())["apps"]
        self.assertEqual(len(supplied), 108)
        entry = next(e for e in supplied if e["id"] == "reg-tunnel")
        self.assertEqual(entry["versionCode"], 102)
        self.assertEqual(entry["versionName"], "v1.11.27.1")
        self.assertEqual(entry["catalogState"], "CONNECTED")
        self.assertEqual(entry["extensions"], ["reg"])
        self.assertEqual(entry["textPrefixes"], [])
        self.assertEqual(entry["requests"][0]["url"],
                         "https://strongteam.co/api/regtunnelnew/")
        self.assertEqual(entry["requests"][0]["body"],
                         "hash=xsandokUpdatex")

        formats = json.loads(
            (ROOT / "cloud/web/content/file-formats.json")
            .read_text())["formats"]
        self.assertEqual(len(formats), 329)
        suffixes = [f["suffix"] for f in formats]
        self.assertEqual(
            suffixes,
            sorted(suffixes, key=lambda s: (-len(s), s)))
        reg = next(f for f in formats if f["suffix"] == "reg")
        self.assertEqual(reg["name"], "REG Tunnel VPN v1.11.27.1")


if __name__ == "__main__":
    unittest.main()
