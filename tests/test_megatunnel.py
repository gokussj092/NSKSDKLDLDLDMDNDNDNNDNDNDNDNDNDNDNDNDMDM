"""MegaTunnel 1.17.1: catalogo generico, .mega y mega-tun://."""
import base64
import json
from pathlib import Path
import subprocess
import sys
import unittest

from decoders.Python.apps.MegaTunnel import MegaTunnel_archivos as archivos
from decoders.Python.apps.MegaTunnel import codec
from decoders.Python.apps.MegaTunnel import server_catalog_decoder as catalog

ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / "decoders/Python/apps/MegaTunnel"


class MegaTunnelCatalog(unittest.TestCase):
    def test_generic_scan_opens_future_field_and_strips_ad_ids(self):
        doc = {"version": "t", "reset": False, "banner_id": "x",
               "app_open_id": "y", "interst_id": "z", "reward_id": "w",
               "Servers": [{"name": "s", "flag": "icon",
                            "server_host": codec.hide_field("h.example"),
                            "future": {"deep": codec.hide_field("future-value")}}],
               "Tweaks": [{"name": "t", "proxy_port": "8080"}]}
        out = catalog.decode(codec.encrypt_catalog(doc, b"\x04" * 12))
        self.assertEqual(out["Servers"][0]["server_host"], "h.example")
        self.assertEqual(out["Servers"][0]["future"]["deep"], "future-value")
        self.assertEqual(out["Servers"][0]["flag"], "icon")
        self.assertEqual(out["Tweaks"][0]["proxy_port"], "8080")
        for key in ("banner_id", "app_open_id", "interst_id", "reward_id"):
            self.assertNotIn(key, out)
        self.assertNotIn("decryptionStatus", out)

    def test_sealed_field_reported_not_dropped(self):
        sealed = base64.b64encode(b"\xff\x00\xfe\x01\x02\x03\x04\x05").decode()
        doc = {"version": "t", "Servers": [{"name": "s", "x": sealed}],
               "Tweaks": []}
        out = catalog.decode(codec.encrypt_catalog(doc, b"\x05" * 12))
        self.assertEqual(out["Servers"][0]["x"], sealed)
        self.assertIs(out["decryptionStatus"]["complete"], False)
        self.assertEqual(out["decryptionStatus"]["unresolvedFields"], 1)

    def test_golden_vector_still_matches(self):
        vectors = json.loads(
            (ROOT / "tests/golden/megatunnel_vectors.json").read_text())
        self.assertEqual(
            json.loads(catalog.run(vectors["catalog"].encode())),
            vectors["expected"])

    def test_tag_and_shape_errors(self):
        doc = {"version": "t", "Servers": [{"name": "s"}], "Tweaks": []}
        blob = bytearray(base64.b64decode(
            codec.encrypt_catalog(doc, b"\x06" * 12)))
        blob[-1] ^= 1
        for data in (b"", b"<html/>", base64.b64encode(bytes(blob))):
            with self.assertRaises(catalog.DecodeError):
                catalog.run(data)
        with self.assertRaises(catalog.DecodeError):
            catalog._NoRedirect().redirect_request(None)


class MegaTunnelProfile(unittest.TestCase):
    PROFILE = {"file.appVersionCode": 17, "isPassLocked": True,
               "configPassword": "x", "TunType": 2,
               "xSavedPayload": codec.double_b64("GET / HTTP/1.1\r\n"),
               "xSavedSNI": codec.double_b64("sni.example"),
               "xSavedProxyPort": "8080"}

    def test_file_and_text_round_trip(self):
        text = codec.encrypt_profile(self.PROFILE, b"\x07" * 12)
        out = archivos.decode_text(text)
        self.assertEqual(out["xSavedPayload"], "GET / HTTP/1.1\r\n")
        self.assertEqual(out["xSavedSNI"], "sni.example")
        self.assertEqual(out["xSavedProxyPort"], "8080")
        self.assertEqual(archivos.decode(text.encode()), out)
        # Base64 pelado tambien abre (tolerante).
        self.assertEqual(
            archivos.decode(text[len("mega-tun://"):].encode()), out)

    def test_cli_self_tests(self):
        for script in ("server_catalog_decoder.py", "MegaTunnel_archivos.py"):
            proc = subprocess.run(
                [sys.executable, str(APP / script), "--self-test"],
                cwd="/tmp", capture_output=True, timeout=30)
            self.assertEqual(proc.returncode, 0, proc.stderr.decode())

    def test_manifest_counts(self):
        manifest = json.loads((APP / "manifest.json").read_text())
        self.assertEqual(manifest["id"], "megatunnel")
        self.assertEqual(manifest["versionCode"], 17)
        self.assertEqual(manifest["catalog"]["remoteServersObserved"], 10)
        self.assertEqual(manifest["catalog"]["remoteTweaksObserved"], 124)
        self.assertEqual(manifest["catalog"]["remoteFieldsSealed"], 0)
        self.assertIs(manifest["files"]["realFileSampleVerified"], False)


if __name__ == "__main__":
    unittest.main()
