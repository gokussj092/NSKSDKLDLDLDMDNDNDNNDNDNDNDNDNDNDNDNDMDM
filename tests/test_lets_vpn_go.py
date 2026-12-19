"""Lets VPN Go 1.7/code 17: generic scan, .js/.rj/text, registry.

Repetition revalidated 2026-12-18 (same build as already
integrated): live catalog Version 655, 43 servers / 196 networks,
1490/1490 field envelopes open, 0 sealed. No real exported
.js/.rj sample or real letsvpngo:// link yet (synthetic only).
No cloud route; the live catalog is a public GET, so no
phone-downloaded catalog is needed from the operator.
"""
import base64
import hashlib
import importlib.util
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / "decoders/Python/apps/Lets_VPN_Go"


def load(name, filename):
    spec = importlib.util.spec_from_file_location(name, APP / filename)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


catalog = load("lets_vpn_go_catalog_test", "Lets_VPN_Go.py")
files = load("lets_vpn_go_files_test", "Lets_VPN_Go_archivos.py")


class LetsVpnGoTest(unittest.TestCase):
    def test_generic_scan_opens_future_fields_and_reports_sealed(self):
        sealed = base64.b64encode(bytes(range(48))).decode()
        doc = {
            "Version": "655",
            "Servers": [{"Name": catalog.encode_main("VIP 01"),
                         "FutureField": catalog.encode_special(
                             "future.example"),
                         "FutureCred": catalog.encode_sensitive("u-future"),
                         "PubKey": "a" * 64,
                         "UUID": "x" * 8 + "-" + "y" * 27,
                         "Port": "8080", "Obfs": "ovpn", "Empty": ""}],
            "Networks": [{"Payload": sealed,
                          "Nested": {"Deep": [
                              catalog.encode_main("deep")]}}],
        }
        out, stats = catalog.decode_fields(doc)
        self.assertEqual(out["Servers"][0]["Name"], "VIP 01")
        self.assertEqual(out["Servers"][0]["FutureField"],
                         "future.example")
        self.assertEqual(out["Servers"][0]["FutureCred"], "u-future")
        self.assertEqual(out["Networks"][0]["Nested"]["Deep"][0], "deep")
        # Plain lookalikes are data, never reported sealed.
        self.assertEqual(out["Servers"][0]["PubKey"], "a" * 64)
        self.assertEqual(out["Servers"][0]["Port"], "8080")
        self.assertEqual(stats["locations"], 5)
        self.assertEqual(stats["decoded"], 4)
        self.assertEqual(stats["failed"], 1)
        self.assertEqual(stats["failed_fields"], ["Networks[0].Payload"])
        self.assertEqual(out["Networks"][0]["Payload"], sealed)
        self.assertNotIn("decryptionStatus", out)

    def test_decode_catalog_body_and_sealed_status(self):
        sealed = base64.b64encode(bytes(range(48))).decode()
        body = catalog.encode_main(json.dumps({
            "Version": "655", "Servers": [],
            "Networks": [{"Payload": sealed}],
        }))
        out = catalog.decode(body.encode())
        self.assertEqual(out["Version"], "655")
        self.assertEqual(out["Networks"][0]["Payload"], sealed)
        self.assertEqual(out["decryptionStatus"]["complete"], False)
        self.assertEqual(out["decryptionStatus"]["unresolvedFields"], 1)
        self.assertEqual(out["decryptionStatus"]["locations"],
                         ["Networks[0].Payload"])

    def test_synthetic_file_and_text_round_trip(self):
        profile = {"Server": {"Name": "Test",
                              "ServerIPHost": "host.example",
                              "Username": "user-test",
                              "Password": "pass-test"},
                   "Network": {"Name": "Red",
                               "SNIHost": "sni.example",
                               "Payload": "GET / HTTP/1.1\r\n\r\n"},
                   "isSetExpiry": False, "Lock": False}
        enc = files._encrypt_object(profile)
        link = files.SCHEME + files.encode_main(json.dumps(enc))
        self.assertEqual(files.decode_input(link), profile)
        self.assertEqual(files.decode_input(link[len(files.SCHEME):]),
                         profile)
        doc = {"Version": "655", "Servers": [profile["Server"]],
               "Networks": [profile["Network"]],
               "Username": "doc-user", "Password": "doc-pass",
               "Notes": "nota"}
        blob = files.encode_main(json.dumps(files._encrypt_object(doc)))
        self.assertEqual(files.decode_input(blob), doc)
        self.assertEqual(json.loads(files.run(blob.encode())), doc)
        self.assertFalse(files.WARNINGS)

    def test_manifest_and_icon_build_17(self):
        manifest = json.loads((APP / "manifest.json").read_text())
        self.assertEqual(manifest["package"], "smith.vpn.ko.ni.pro")
        self.assertEqual(manifest["versionCode"], 17)
        self.assertEqual(manifest["versionName"], "1.7")
        self.assertEqual(manifest["catalog"]["version"], 655)
        self.assertEqual(manifest["catalog"]["servers"], 43)
        self.assertEqual(manifest["catalog"]["networks"], 196)
        self.assertFalse(manifest["files"]["realSampleVerified"])
        self.assertFalse(manifest["realSampleVerified"])
        self.assertEqual(manifest["extensions"], ["js", "rj"])
        self.assertEqual(manifest["textPrefixes"], ["letsvpngo://"])
        icon = (APP / "Lets_VPN_Go.png").read_bytes()
        self.assertEqual(
            hashlib.sha256(icon).hexdigest(),
            "0873e445de0976a89bb37ebdf845cec6decaecd6ef38a0792816f7d96eeac52f")

    def test_registry_build_17(self):
        formats_path = ROOT / "cloud/web/content/file-formats.json"
        if not formats_path.exists():
            self.skipTest("registry files not in this tree")
        formats = json.loads(formats_path.read_text())
        suffixes = [f["suffix"] for f in formats["formats"]]
        self.assertEqual(len(suffixes), 332) # CAT 146: +cld/rlb/mhr
        self.assertEqual(suffixes,
                         sorted(suffixes, key=lambda s: (-len(s), s)))
        self.assertEqual(
            len([f for f in formats["formats"]
                 if f["suffix"] == "letsvpngo"]), 1)

        supplied = json.loads(
            (ROOT / "cloud/web/content/supplied-integrations.json")
            .read_text())
        self.assertEqual(len(supplied["apps"]), 110) # CAT 146: +safe-tunnel-vpn/cloud-custom
        entry = [a for a in supplied["apps"]
                 if a["id"] == "lets-vpn-go"][0]
        self.assertEqual(entry["package"], "smith.vpn.ko.ni.pro")
        self.assertEqual(entry["versionCode"], 17)
        self.assertEqual(entry["versionName"], "1.7")
        self.assertEqual(entry["catalogState"], "CONNECTED")
        self.assertEqual(entry["extensions"], ["js", "rj"])
        self.assertEqual(entry["textPrefixes"], ["letsvpngo://"])
        self.assertEqual(entry["requests"][0]["method"], "GET")
        self.assertIn("TkMasterc/LetsVPN", entry["requests"][0]["url"])

        text_formats = json.loads(
            (ROOT / "cloud/web/content/text-formats.json").read_text())
        prefixes = {f["prefix"] for f in text_formats["formats"]
                    if f.get("suffix") == "lets-vpn-go"}
        self.assertEqual(prefixes, {"letsvpngo://"})

        engine = (ROOT / "cloud/workers/python/engine.py").read_text()
        self.assertIn(
            '"letsvpngo": ("decoders/Python/apps/Lets_VPN_Go/'
            'Lets_VPN_Go_archivos.py", "Lets VPN Go 1.7")', engine)
        self.assertIn('"lets-vpn-go",', engine) # CAT 146: tuple grew


if __name__ == "__main__":
    unittest.main()
