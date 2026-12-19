"""TCx Tunnel Plus 1.0.15/code 115: file, text, catalog fields, registry.

Repeat revalidation 2026-12-18: same build already integrated as
FILE_ONLY (live catalog HTTP 404), synthetic .tcx/text verified, real
sample pending. No network in these tests.
"""
import base64
import importlib.util
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / "decoders/Python/apps/TCx_Tunnel"


def load(name, filename):
    spec = importlib.util.spec_from_file_location(name, APP / filename)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


catalog = load("tcx_catalog_test", "TCx_Tunnel.py")
files = load("tcx_files_test", "TCx_Tunnel_archivos.py")


def field_blob(plain):
    return files.encrypt_profile(plain)[len(files.SCHEME):]


class TcxTunnelPlusTest(unittest.TestCase):
    def test_generic_scan_opens_future_fields_and_reports_sealed(self):
        sealed = base64.b64encode(bytes(range(80))).decode()
        doc = {
            "Version": "9.99",
            "Servers": [{"Name": "s", "FutureField": field_blob("clear-1"),
                         "SlowDNSKey": "a" * 64,
                         "V2rayUUID": "123e4567-e89b-12d3-a456-426614174000"}],
            "Networks": [{"Name": "n",
                          "Nested": {"Deep": [field_blob("clear-2")]},
                          "Payload": sealed}],
            "DefUpdateURL": "https://example.invalid/update",
            "Banner_ID": "ca-app-pub-0000000000000000/0000000000",
        }
        out, stats = catalog.decode_fields(doc)
        self.assertEqual(out["Servers"][0]["FutureField"], "clear-1")
        self.assertEqual(out["Networks"][0]["Nested"]["Deep"][0], "clear-2")
        # Plain lookalikes are data, never mangled or reported sealed.
        self.assertEqual(out["Servers"][0]["SlowDNSKey"], "a" * 64)
        self.assertEqual(out["Servers"][0]["V2rayUUID"],
                         "123e4567-e89b-12d3-a456-426614174000")
        # Data-only result: download API / ad ID keys dropped.
        self.assertNotIn("DefUpdateURL", out)
        self.assertNotIn("Banner_ID", out)
        self.assertEqual(stats["locations"], 3)
        self.assertEqual(stats["decoded"], 2)
        self.assertEqual(stats["failed"], 1)
        self.assertEqual(stats["failed_fields"], ["Networks[0].Payload"])
        self.assertNotIn("_fieldStats", out)

    def test_catalog_body_synthetic_complete(self):
        body = field_blob(json.dumps({
            "Version": "1", "Servers": [{"Name": field_blob("srv")}],
            "Networks": [], "SSLNetworks": [],
            "Username": field_blob("user"), "Password": field_blob("pass"),
        }))
        out = catalog.decode(body)
        self.assertEqual(out["Servers"][0]["Name"], "srv")
        self.assertEqual(out["Username"], "user")
        self.assertEqual(out["Password"], "pass")
        self.assertNotIn("decryptionStatus", out)

    def test_synthetic_tcx_and_text_round_trip(self):
        profile = {"Name": "perfil", "Payload": field_blob("payload-claro"),
                   "isSetExpiry": False, "Expiry": "", "PIN": "",
                   "Extra": {"keep": [1, "ñ"]}}
        text = files.encrypt_profile(profile)
        self.assertTrue(text.startswith("tcxtunnelplus://"))
        for opened in (files.decrypt_text(text), files.decode(text.encode())):
            self.assertEqual(opened["Payload"], "payload-claro")
            self.assertEqual(opened["Extra"], {"keep": [1, "ñ"]})
            self.assertNotIn("decryptionStatus", opened)
        # custom_payload.json form: bare cipher of a JSON array.
        array_text = files.encrypt_profile([profile])
        opened = files.decrypt_text(array_text[len(files.SCHEME):])
        self.assertEqual(opened[0]["Payload"], "payload-claro")

    def test_sealed_profile_field_reported_not_dropped(self):
        sealed = base64.b64encode(bytes(range(80))).decode()
        profile = {"Name": "perfil", "Payload": sealed}
        opened = files.decrypt_text(files.encrypt_profile(profile))
        self.assertEqual(opened["Payload"], sealed)
        self.assertEqual(opened["decryptionStatus"]["unresolvedFields"], 1)
        self.assertEqual(opened["decryptionStatus"]["locations"], ["Payload"])

    def test_manifest_build_115_file_only(self):
        manifest = json.loads((APP / "manifest.json").read_text())
        self.assertEqual(manifest["package"], "org.tcx.tunnel.plus")
        self.assertEqual(manifest["versionCode"], 115)
        self.assertEqual(manifest["versionName"], "1.0.15")
        self.assertEqual(manifest["extensions"], ["tcx"])
        self.assertEqual(manifest["textPrefixes"], ["tcxtunnelplus://"])
        self.assertFalse(manifest["catalog"]["liveVerified"])
        self.assertEqual(manifest["catalog"]["liveStatus"], "dead_http_404")
        self.assertFalse(manifest["files"]["realFileSampleVerified"])
        self.assertTrue((APP / "TCx_Tunnel.png").is_file())
        self.assertTrue((APP / "README.md").is_file())

    def test_registry_build_115(self):
        formats_path = ROOT / "cloud/web/content/file-formats.json"
        if not formats_path.exists():
            self.skipTest("registry files not in this tree")
        formats = json.loads(formats_path.read_text())
        suffixes = [f["suffix"] for f in formats["formats"]]
        self.assertEqual(suffixes, sorted(suffixes, key=lambda s: (-len(s), s)))
        tcx = [f for f in formats["formats"] if f["suffix"] == "tcx"]
        self.assertEqual(len(tcx), 1)
        self.assertEqual(tcx[0]["name"], "TCx Tunnel Plus 1.0.15")

        supplied = json.loads(
            (ROOT / "cloud/web/content/supplied-integrations.json").read_text())
        entry = [a for a in supplied["apps"] if a["id"] == "tcx-tunnel-plus"][0]
        self.assertEqual(entry["package"], "org.tcx.tunnel.plus")
        self.assertEqual(entry["versionCode"], 115)
        self.assertEqual(entry["versionName"], "1.0.15")
        self.assertEqual(entry["catalogState"], "FILE_ONLY")
        self.assertEqual(entry["extensions"], ["tcx"])
        self.assertEqual(entry["textPrefixes"], ["tcxtunnelplus://"])
        self.assertEqual(entry["requests"], [])

        text_formats = json.loads(
            (ROOT / "cloud/web/content/text-formats.json").read_text())
        prefixes = [f for f in text_formats["formats"]
                    if f["prefix"] == "tcxtunnelplus://"]
        self.assertEqual(len(prefixes), 1)
        self.assertEqual(prefixes[0]["suffix"], "tcx")


if __name__ == "__main__":
    unittest.main()
