"""Asly Tunnel VPN v1.0.8.9/code 126: file, catalog fields, registry."""
import base64
import importlib.util
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / "decoders/Python/apps/Asly_Tunnel_VPN"


def load(name, filename):
    spec = importlib.util.spec_from_file_location(name, APP / filename)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


catalog = load("asly_catalog_test", "Asly_Tunnel_VPN.py")
files = load("asly_files_test", "Asly_Tunnel_VPN_archivos.py")
SALT = bytes(range(16)); NONCE = bytes(range(12))
PW25 = b"ASLYTunnelVPN@ssword2026!"


def field_blob(plain):
    return catalog._encrypt_blob(plain.encode(), PW25, SALT, NONCE)


class AslyTunnelVpnTest(unittest.TestCase):
    def test_generic_scan_opens_future_fields_and_reports_sealed(self):
        sealed = base64.b64encode(bytes(range(80))).decode()
        doc = {"Version": "9.99",
               "Servers": [{"Name": "s", "FutureField": field_blob("clear-1"),
                            "SlowDNSKey": field_blob("dns-key-clear")}],
               "Networks": [{"Name": "n", "Nested": {"Deep": [field_blob("clear-2")]},
                             "Payload": sealed}]}
        out, stats = catalog.decode_fields(doc, workers=1)
        self.assertEqual(out["Servers"][0]["FutureField"], "clear-1")
        self.assertEqual(out["Servers"][0]["SlowDNSKey"], "dns-key-clear")
        self.assertEqual(out["Networks"][0]["Nested"]["Deep"][0], "clear-2")
        self.assertEqual(stats["locations"], 4)
        self.assertEqual(stats["decoded"], 3)
        self.assertEqual(stats["failed"], 1)
        self.assertEqual(stats["failed_fields"], ["Networks[0].Payload"])
        self.assertEqual(out["decryptionStatus"]["unresolvedFields"], 1)

    def test_synthetic_asly_file_round_trip(self):
        profile = {"Name": "perfil", "Payload": field_blob("payload-claro"),
                   "Extra": {"keep": [1, "ñ"]}}
        blob = files._encrypt_blob(json.dumps(profile, ensure_ascii=False).encode(),
                                   files.KEY_FILE, SALT, NONCE)
        out = files.decode(blob)
        self.assertEqual(out["Payload"], "payload-claro")
        self.assertEqual(out["Extra"], {"keep": [1, "ñ"]})
        self.assertNotIn("decryptionStatus", out)

    def test_manifest_and_live_counts(self):
        manifest = json.loads((APP / "manifest.json").read_text())
        self.assertEqual(manifest["package"], "org.aslytunnelvpn.xyz")
        self.assertEqual(manifest["versionCode"], 126)
        self.assertEqual(manifest["versionName"], "v1.0.8.9")
        self.assertEqual(manifest["catalog"]["liveVersion"], "3.14")
        self.assertEqual(manifest["catalog"]["liveServers"], 17)
        self.assertEqual(manifest["catalog"]["liveNetworks"], 559)
        self.assertEqual(manifest["catalog"]["liveFieldsOpen"], 692)
        self.assertEqual(manifest["catalog"]["liveFieldsSealed"], 0)
        self.assertFalse(manifest["files"]["realFileSampleVerified"])


if __name__ == "__main__":
    unittest.main()
