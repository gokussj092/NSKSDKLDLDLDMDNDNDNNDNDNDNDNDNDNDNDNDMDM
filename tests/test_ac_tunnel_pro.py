"""Ac Tunnel Pro 1.6 (xyz.actunnel.pro): decoder, texto y manifest.

Sin red: vectores reales del seed incluido res/aa/e.js y
round-trips sinteticos. El catalogo vivo 23.85 (18/1241,
6211/6211, 0 sellados) se verifico en el staging 2026-12-18.
"""
import base64
import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / "decoders/Python/apps/Ac_Tunnel_Pro"


def load(name):
    spec = importlib.util.spec_from_file_location(name, APP / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


catalog = load("Ac_Tunnel_Pro")
files = load("Ac_Tunnel_Pro_archivos")


class AcTunnelProTests(unittest.TestCase):
    def test_real_seed_vectors(self):
        self.assertEqual(
            catalog.decrypt_mode0(
                "TeeRxfNsI6o5OljrZ+LN06A0YizD5mMSS+z6g+TmRY4O2Xpz3g2aJjZA7JcXpq6P"),
            b"Please update config first")
        self.assertEqual(
            catalog.decrypt_mode1("+W/8xsYwLW01Mt0Yjwdg5LfoTsgTBGgUr9S2grqjS3E="),
            b"0.0.0.0")
        self.assertEqual(
            catalog.decrypt_mode2("EVkBv4pu7WQbY+EVDDKhc+v9qcoNuLvcs/wucmG7ljKvwofs"),
            b"qwfqeg")

    def test_text_and_js_rj_round_trip(self):
        sample = {"Version": "23.85", "isSetExpiry": False,
                  "Servers": [{"Name": "Test",
                               "ServerIPHost": catalog.encrypt_mode1(b"host.example"),
                               "Username": catalog.encrypt_mode2(b"user1")}],
                  "Networks": [{"Name": "Direct", "Payload": ""}]}
        link = files.encode_actunnelpro(sample)
        self.assertTrue(link.startswith("actunnelpro://"))
        opened = files.decode_text(link)
        self.assertEqual(opened["Servers"][0]["ServerIPHost"], "host.example")
        self.assertEqual(opened["Servers"][0]["Username"], "user1")
        # .js/.rj: mismo sobre sin prefijo, via bytes (supplied_bridge).
        bare = link[len("actunnelpro://"):]
        self.assertEqual(files.decode(bare.encode())["Version"], "23.85")
        self.assertEqual(json.loads(files.run(link.encode()))["Version"], "23.85")

    def test_generic_scan_sealed_reported(self):
        sealed = base64.b64encode(bytes(range(48))).decode("ascii")
        doc = {"Servers": [{"FutureField": catalog.encrypt_mode1(b"future.example"),
                            "Payload": sealed, "PubKey": "a" * 64}]}
        out, stats = catalog.decode_fields(doc)
        self.assertEqual(out["Servers"][0]["FutureField"], "future.example")
        self.assertEqual(out["Servers"][0]["Payload"], sealed)
        self.assertEqual(out["Servers"][0]["PubKey"], "a" * 64)
        self.assertEqual(stats["failed_fields"], ["Servers[0].Payload"])
        result = catalog.decode(catalog.encrypt_mode0(
            json.dumps(doc).encode("utf-8")))
        self.assertFalse(result["decryptionStatus"]["complete"])
        self.assertEqual(result["decryptionStatus"]["unresolvedFields"], 1)

    def test_manifest_and_icon(self):
        manifest = json.loads((APP / "manifest.json").read_text())
        self.assertEqual(manifest["id"], "ac-tunnel-pro")
        self.assertEqual(manifest["package"], "xyz.actunnel.pro")
        self.assertEqual(manifest["versionCode"], 16)
        self.assertEqual(manifest["extensions"], [])
        self.assertEqual(manifest["textPrefixes"], ["actunnelpro://"])
        self.assertEqual(manifest["catalog"]["liveVersion"], "23.85")
        self.assertFalse(manifest["realSampleVerified"])
        icon = (ROOT / "cloud/web/public/server-vpn-icons/ac-tunnel-pro.png").read_bytes()
        self.assertEqual(icon, (APP / "Ac_Tunnel_Pro.png").read_bytes())
        self.assertEqual(icon[:8], b"\x89PNG\r\n\x1a\n")


if __name__ == "__main__":
    unittest.main()
