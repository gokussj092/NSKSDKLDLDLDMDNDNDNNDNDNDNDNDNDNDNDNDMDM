"""OSP Tunnel 3.7/code 37: generic scan, .osp/text, registry.

Repetition revalidated 2026-12-18 (same build as already
integrated): live catalog Version 41.51, 74 servers / 615
networks, 4704/4704 field envelopes open, 0 sealed. No real
exported .osp sample or real osptunnel:// link yet (synthetic
round-trip only).
"""
import base64
import hashlib
import importlib.util
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / "decoders/Python/apps/OSP_Tunnel"


def load(name, filename):
    spec = importlib.util.spec_from_file_location(name, APP / filename)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


catalog = load("osp_tunnel_catalog_test", "OSP_Tunnel.py")
files = load("osp_tunnel_files_test", "OSP_Tunnel_archivos.py")


class OspTunnelTest(unittest.TestCase):
    def test_generic_scan_opens_future_fields_and_reports_sealed(self):
        sealed = base64.b64encode(bytes(range(48))).decode()
        doc = {
            "Version": "41.51",
            "Servers": [{"Name": catalog.encrypt_mode0("VIP 01".encode()),
                         "FutureField": catalog.encrypt_mode1(
                             b"future.example"),
                         "PubKey": "a" * 64,
                         "UUID": "x" * 8 + "-" + "y" * 27,
                         "Port": "8080", "Obfs": "ovpn"}],
            "Networks": [{"Payload": sealed,
                          "Nested": {"Deep": [
                              catalog.encrypt_mode2(b"deep-user")]}}],
        }
        out, stats = catalog.decode_fields(doc)
        self.assertEqual(out["Servers"][0]["Name"], "VIP 01")
        self.assertEqual(out["Servers"][0]["FutureField"],
                         "future.example")
        self.assertEqual(out["Networks"][0]["Nested"]["Deep"][0],
                         "deep-user")
        # Plain lookalikes are data, never reported sealed.
        self.assertEqual(out["Servers"][0]["PubKey"], "a" * 64)
        self.assertEqual(out["Servers"][0]["Port"], "8080")
        self.assertEqual(stats["locations"], 4)
        self.assertEqual(stats["decoded"], 3)
        self.assertEqual(stats["failed"], 1)
        self.assertEqual(stats["failed_fields"], ["Networks[0].Payload"])
        # Sealed stays encoded, never None, nothing dropped.
        self.assertEqual(out["Networks"][0]["Payload"], sealed)
        self.assertNotIn("decryptionStatus", out)

    def test_decode_catalog_body_and_sealed_status(self):
        sealed = base64.b64encode(bytes(range(48))).decode()
        body = catalog.encrypt_mode0(json.dumps({
            "Version": "41.51", "Servers": [],
            "Networks": [{"Payload": sealed}],
        }).encode())
        out = catalog.decode(body)
        self.assertEqual(out["Version"], "41.51")
        self.assertEqual(out["Networks"][0]["Payload"], sealed)
        self.assertEqual(out["decryptionStatus"]["complete"], False)
        self.assertEqual(out["decryptionStatus"]["unresolvedFields"], 1)
        self.assertEqual(out["decryptionStatus"]["locations"],
                         ["Networks[0].Payload"])

    def test_synthetic_osp_and_text_round_trip(self):
        sample = {"Version": "41.51", "isSetExpiry": False,
                  "Servers": [{"Name": "Test",
                               "ServerIPHost": catalog.encrypt_mode1(
                                   b"dyyl4x18ayspo.cloudfront.net"),
                               "Username": catalog.encrypt_mode2(
                                   b"ksksksk")}],
                  "Networks": [{"Name": "Direct TCP",
                                "SNIHost": "www.google.com"}]}
        osp = files.encode_osp(sample)
        self.assertTrue(osp.startswith("osptunnel://"))
        out = files.decode_text(osp)
        self.assertEqual(out["Servers"][0]["ServerIPHost"],
                         "dyyl4x18ayspo.cloudfront.net")
        self.assertEqual(out["Servers"][0]["Username"], "ksksksk")
        self.assertNotIn("decryptionStatus", out)
        alias = "osp://" + osp[len("osptunnel://"):]
        self.assertEqual(files.decode_text(alias)["Version"], "41.51")
        self.assertEqual(files.decode_text(json.dumps(sample))["Version"],
                         "41.51")

    def test_manifest_and_icon_build_37(self):
        manifest = json.loads((APP / "manifest.json").read_text())
        self.assertEqual(manifest["package"], "xyz.osptunnel.org")
        self.assertEqual(manifest["versionCode"], 37)
        self.assertEqual(manifest["versionName"], "3.7")
        self.assertEqual(manifest["catalog"]["liveVersion"], "41.51")
        self.assertEqual(manifest["catalog"]["liveServers"], 74)
        self.assertEqual(manifest["catalog"]["liveNetworks"], 615)
        self.assertFalse(manifest["files"]["realFileSampleVerified"])
        self.assertFalse(manifest["realSampleVerified"])
        self.assertEqual(manifest["textPrefixes"],
                         ["osptunnel://", "osp://"])
        icon = (APP / "OSP_Tunnel.png").read_bytes()
        self.assertEqual(
            hashlib.sha256(icon).hexdigest(),
            "26404962923b2dfbc4032c2404c65426c5989e67e4535f50d7f4c92a43d32275")

    def test_registry_build_37(self):
        formats_path = ROOT / "cloud/web/content/file-formats.json"
        if not formats_path.exists():
            self.skipTest("registry files not in this tree")
        formats = json.loads(formats_path.read_text())
        suffixes = [f["suffix"] for f in formats["formats"]]
        self.assertEqual(suffixes,
                         sorted(suffixes, key=lambda s: (-len(s), s)))
        osp = [f for f in formats["formats"] if f["suffix"] == "osp"]
        self.assertEqual(len(osp), 1)
        self.assertEqual(osp[0]["name"], "OSP Tunnel 3.7")

        supplied = json.loads(
            (ROOT / "cloud/web/content/supplied-integrations.json")
            .read_text())
        entry = [a for a in supplied["apps"]
                 if a["id"] == "osp-tunnel"][0]
        self.assertEqual(entry["package"], "xyz.osptunnel.org")
        self.assertEqual(entry["versionCode"], 37)
        self.assertEqual(entry["versionName"], "3.7")
        self.assertEqual(entry["catalogState"], "CONNECTED")
        self.assertEqual(entry["extensions"], ["osp"])
        self.assertEqual(entry["textPrefixes"],
                         ["osptunnel://", "osp://"])
        self.assertEqual(entry["requests"][0]["method"], "GET")
        self.assertIn("7net%2BAll_Team.js", entry["requests"][0]["url"])

        text_formats = json.loads(
            (ROOT / "cloud/web/content/text-formats.json").read_text())
        prefixes = {f["prefix"] for f in text_formats["formats"]
                    if f.get("suffix") == "osp"}
        self.assertEqual(prefixes, {"osptunnel://", "osp://"})

        engine = (ROOT / "cloud/workers/python/engine.py").read_text()
        self.assertIn(
            '"osp": ("decoders/Python/apps/OSP_Tunnel/'
            'OSP_Tunnel_archivos.py", "OSP Tunnel 3.7")', engine)
        self.assertIn('"osp-tunnel")', engine)


if __name__ == "__main__":
    unittest.main()
