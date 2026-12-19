"""RA Tunnel Lite 1.4/code 14: catalog generic scan, sealed report, registry."""
import base64
import importlib.util
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / "decoders/Python/apps/RA_Tunnel"


def load(name, filename):
    spec = importlib.util.spec_from_file_location(name, APP / filename)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


catalog = load("ra_tunnel_catalog_test", "RA_Tunnel.py")
# Known-answer field envelope from the decoder self-test (a server name).
FIELD = "DSxdLHZQ43JDffh4pdyCZ621u8wcBJR4hIST+triAHpjNzKHbWKYAYrR4qnfC3Dx"


class RaTunnelLiteTest(unittest.TestCase):
    def test_generic_scan_opens_nested_and_reports_sealed(self):
        sealed = base64.b64encode(bytes(range(80))).decode()
        doc = {"Version": "460",
               "Servers": [{"Name": FIELD,
                            "V2Ray": {"V2RayHost": FIELD},
                            "SlowDNS": {"PubKey": sealed}}],
               "Networks": [{"ProxySettings": {"Squid": FIELD}}]}
        stats = {"leaves": 0, "strings": 0, "opened": 0,
                 "failed": 0, "failed_fields": []}
        out = catalog._decrypt_generic(doc, "$", stats)
        self.assertEqual(out["Servers"][0]["Name"], "CLOUDFLARE OVPN SERVER (01)")
        self.assertEqual(out["Servers"][0]["V2Ray"]["V2RayHost"],
                         "CLOUDFLARE OVPN SERVER (01)")
        self.assertEqual(out["Networks"][0]["ProxySettings"]["Squid"],
                         "CLOUDFLARE OVPN SERVER (01)")
        self.assertEqual(stats["opened"], 3)
        self.assertEqual(stats["failed"], 1)
        self.assertEqual(stats["failed_fields"], ["$.Servers[0].SlowDNS.PubKey"])

    def test_decode_selftest_vector_no_sealed(self):
        out = catalog.decode(catalog._SELFTEST_B64)
        self.assertEqual(out["Version"], "1")
        self.assertNotIn("decryptionStatus", out)

    def test_manifest_and_registry(self):
        manifest = json.loads((APP / "manifest.json").read_text())
        self.assertEqual(manifest["versionName"], "1.4")
        self.assertEqual(manifest["versionCode"], 14)
        self.assertEqual(manifest["catalog"]["version"], "460")
        self.assertEqual(manifest["catalog"]["servers"], 13)
        self.assertEqual(manifest["catalog"]["networks"], 182)
        supplied = json.loads(
            (ROOT / "cloud/web/content/supplied-integrations.json").read_text())
        entry = [a for a in supplied["apps"] if a["id"] == "ra-tunnel"]
        self.assertEqual(len(entry), 1)
        self.assertEqual(entry[0]["versionCode"], 14)
        self.assertIn("raw.githubusercontent.com", entry[0]["requests"][0]["url"])
        self.assertEqual(entry[0]["extensions"], [])
        self.assertEqual(entry[0]["textPrefixes"], [])


if __name__ == "__main__":
    unittest.main()
