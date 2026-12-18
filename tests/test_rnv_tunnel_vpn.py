"""RNV Tunnel VPN v1.11.27.1/code 103: file, catalog fields, registry."""
import base64
import hashlib
import importlib.util
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / "decoders/Python/apps/RNV_Tunnel_VPN"


def load(name, filename):
    spec = importlib.util.spec_from_file_location(name, APP / filename)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


catalog = load("rnv_catalog_test", "RNV_Tunnel_VPN.py")
files = load("rnv_files_test", "RNV_Tunnel_VPN_archivos.py")

SALT = bytes(range(16))
NONCE = bytes(range(12))


def field_blob(plain):
    return catalog._encrypt_blob(plain.encode(), catalog.KEY_BUNDLED_NEW,
                                 SALT, NONCE)


class RnvTunnelVpnTest(unittest.TestCase):
    def test_generic_scan_opens_future_fields_and_reports_sealed(self):
        sealed = base64.b64encode(bytes(range(80))).decode()
        doc = {
            "Version": "9.99",
            "Servers": [{"Name": "s", "FutureField": field_blob("clear-1"),
                         "SlowDNSKey": "a" * 64,
                         "V2rayUUID": "x" * 76}],
            "Networks": [{"Name": "n", "Nested": {"Deep": [field_blob("clear-2")]},
                          "Payload": sealed}],
        }
        out, stats = catalog.decode_fields(doc, workers=1)
        self.assertEqual(out["Servers"][0]["FutureField"], "clear-1")
        self.assertEqual(out["Networks"][0]["Nested"]["Deep"][0], "clear-2")
        # Plain lookalikes are data, never reported sealed.
        self.assertEqual(out["Servers"][0]["SlowDNSKey"], "a" * 64)
        self.assertEqual(out["Servers"][0]["V2rayUUID"], "x" * 76)
        self.assertEqual(stats["locations"], 3)
        self.assertEqual(stats["decoded"], 2)
        self.assertEqual(stats["failed"], 1)
        self.assertEqual(stats["failed_fields"], ["Networks[0].Payload"])
        self.assertEqual(out["decryptionStatus"]["unresolvedFields"], 1)
        self.assertNotIn("_fieldStats", out)

    def test_synthetic_rnv_file_round_trip(self):
        profile = {"Name": "perfil", "Payload": field_blob("payload-claro"),
                   "Extra": {"keep": [1, "ñ"]}}
        blob = files._encrypt_blob(
            json.dumps(profile, ensure_ascii=False).encode(),
            files.KEY_FILE_NEW, SALT, NONCE)
        out = files.decode(blob)
        self.assertEqual(out["Payload"], "payload-claro")
        self.assertEqual(out["Extra"], {"keep": [1, "ñ"]})
        self.assertNotIn("decryptionStatus", out)
        self.assertNotIn("_fieldStats", out)

    def test_registry_and_manifest_build_103(self):
        manifest = json.loads((APP / "manifest.json").read_text())
        self.assertEqual(manifest["versionCode"], 103)
        self.assertEqual(manifest["versionName"], "v1.11.27.1")
        self.assertEqual(manifest["catalog"]["liveVersion"], "4.33")
        self.assertEqual(manifest["catalog"]["embeddedVersion"], "3.62")
        self.assertEqual(manifest["catalog"]["embeddedServers"], 24)
        self.assertEqual(manifest["catalog"]["embeddedNetworks"], 566)
        self.assertFalse(manifest["files"]["realFileSampleVerified"])
        asset = (APP / "configfile.json").read_bytes()
        self.assertEqual(
            hashlib.sha256(asset).hexdigest(),
            "7175cecf8fa92bf8b89708f1d87c897c4d0f752b3b60e466eae01226c9c1d8c9")

        formats = json.loads(
            (ROOT / "cloud/web/content/file-formats.json").read_text())
        suffixes = [f["suffix"] for f in formats["formats"]]
        self.assertEqual(suffixes, sorted(suffixes, key=lambda s: (-len(s), s)))
        rnv = [f for f in formats["formats"] if f["suffix"] == "rnv"]
        self.assertEqual(rnv[0]["name"], "RNV Tunnel VPN v1.11.27.1")

        supplied = json.loads(
            (ROOT / "cloud/web/content/supplied-integrations.json").read_text())
        entry = [a for a in supplied["apps"] if a["id"] == "rnv-tunnel-vpn"][0]
        self.assertEqual(entry["versionCode"], 103)
        self.assertEqual(entry["versionName"], "v1.11.27.1")
        self.assertEqual(entry["catalogState"], "CONNECTED")
        self.assertEqual(entry["textPrefixes"], [])

        engine = (ROOT / "cloud/workers/python/engine.py").read_text()
        self.assertIn('"rnv": ("decoders/Python/apps/RNV_Tunnel_VPN/'
                      'RNV_Tunnel_VPN_archivos.py", "RNV Tunnel VPN v1.11.27.1")',
                      engine)


if __name__ == "__main__":
    unittest.main()
