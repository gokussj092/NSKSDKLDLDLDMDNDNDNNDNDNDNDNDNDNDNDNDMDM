"""MAYA TUN PRO 43.0 (43) — synthetic fixtures only, standard library.

Revalidation 2026-12-18 (repetition of the integrated 43.0 build):
decoder refreshed to pure standard library (AES-256-XTS/GCM/CBC +
ChaCha20-Poly1305), generic recursive field scan with honest-partial
``decryptionStatus``, result-only stripping of download APIs / ad
IDs, and a stdlib ``.maya`` file adapter (C8 override, frozen C0
route as fallback). Bundled catalog verified complete: Version 1.0,
29 Servers / 337 Tweaks, 2,179/2,179 fields open, 0 sealed. Live
endpoint answers HTTP 302 to YouTube for every User-Agent tried
(2026-12-18), so no live values are stored or asserted here; the
previous live verification was 2026-11-22 (Version 1.3.41,
27/376, 2,449/2,449). No real ``.maya`` export or ``maya://`` link
has been supplied.
"""
import base64
import hashlib
import importlib.util
import json
import pathlib
import subprocess
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
APP = ROOT / "decoders/Python/apps/Maya_Tun_Pro"
sys.path.insert(0, str(APP))


def _load(name):
    spec = importlib.util.spec_from_file_location(name, APP / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


codec = _load("codec")
archivos = _load("Maya_Tun_Pro_archivos")
catalog = _load("server_catalog_decoder")

PROFILE = {"Name": "SYNTHETIC MAYA", "Protocol": 1,
           "ServerIPHost": codec.encrypt_field("example.org", bytes(12))}


def build_catalog():
    encrypted = {
        "Version": "1.3.41-test",
        "DefUpdateURL": "https://jezvpn.xyz/api/app?json=38FD5AC7020E09D8203F",
        "Banner_ID": "ca-app-pub-0000000000000000/0000000000",
        "updater": "https://example.invalid/updater",
        "show_release": True,
        "defTime": 30,
        "Servers": [{
            "Name": codec.encrypt_field("Test Server", bytes(12)),
            "Flag": "xx",
            "Info": codec.encrypt_field("Test info", b"\x01" * 12),
            "ServerIPHost": codec.encrypt_field("test.invalid", b"\x02" * 12),
            "ServerHTTPHost": codec.encrypt_field("test.invalid", b"\x03" * 12),
            "NoobLevel": 0, "Protocol": 1, "OpenVPNUDPPort": "1194",
            "Username": codec.encrypt_field("synthetic-user", b"\x04" * 12),
            "Password": codec.encrypt_field("synthetic-pass", b"\x05" * 12),
            "FutureField": codec.encrypt_field_cbc("future", bytes(16)),
            "HexNonce": "a" * 64,
        }],
        "Tweaks": [{
            "Name": codec.encrypt_field_cbc("Test Tweak", bytes(16)),
            "Flag": "xx", "Mode": 2,
            "Sni": codec.encrypt_field_cbc("[host]", b"\x01" * 16),
            "Payload": codec.encrypt_field_cbc("GET / HTTP/1.1", b"\x02" * 16),
            "CustomProxy": codec.encrypt_field_cbc("test.invalid:8080",
                                                   b"\x03" * 16),
        }],
        "Message": ["line one"],
    }
    expected = {
        "Version": "1.3.41-test",
        "show_release": True,
        "defTime": 30,
        "Servers": [{
            "Name": "Test Server", "Flag": "xx", "Info": "Test info",
            "ServerIPHost": "test.invalid",
            "ServerHTTPHost": "test.invalid",
            "NoobLevel": 0, "Protocol": 1, "OpenVPNUDPPort": "1194",
            "Username": "synthetic-user", "Password": "synthetic-pass",
            "FutureField": "future", "HexNonce": "a" * 64,
        }],
        "Tweaks": [{
            "Name": "Test Tweak", "Flag": "xx", "Mode": 2,
            "Sni": "[host]", "Payload": "GET / HTTP/1.1",
            "CustomProxy": "test.invalid:8080",
        }],
        "Message": ["line one"],
    }
    raw = base64.b64encode(codec.encrypt_outer_blob(encrypted, bytes(16)))
    return raw, expected


RAW, EXPECTED = build_catalog()


class MayaTunProTests(unittest.TestCase):
    def test_synthetic_catalog_codec_and_cli(self):
        doc, stats = codec.decode_catalog_with_stats(RAW)
        self.assertEqual(doc, EXPECTED)
        self.assertEqual(stats["failed"], 0)
        self.assertEqual(stats["decoded"], 11)
        self.assertNotIn("decryptionStatus", doc)
        self.assertEqual(json.loads(catalog.run(RAW)), EXPECTED)
        proc = subprocess.run(
            [sys.executable, str(APP / "server_catalog_decoder.py"),
             "--stdin"], input=RAW, cwd="/tmp",
            capture_output=True, check=True)
        self.assertEqual(json.loads(proc.stdout), EXPECTED)

    def test_golden_vector_opens_through_codec(self):
        golden = json.loads((ROOT / "tests/golden"
                             / "mayatun_catalog_vectors.json").read_text())
        self.assertEqual(json.loads(catalog.run(
            golden["catalog"].encode("ascii"))), golden["expected"])
        # Result-only: the download API in the fixture never leaves.
        self.assertNotIn("DefUpdateURL", golden["expected"])

    def test_sealed_field_kept_and_reported(self):
        sealed = base64.b64encode(bytes(range(48))).decode("ascii")
        doc = {"Version": "1", "Servers": [{"Name": sealed}],
               "Tweaks": [{"Name": codec.encrypt_field_cbc("T", bytes(16))}]}
        raw = base64.b64encode(codec.encrypt_outer_blob(doc, bytes(16)))
        result, stats = codec.decode_catalog_with_stats(raw)
        self.assertEqual(result["Servers"][0]["Name"], sealed)
        self.assertFalse(result["decryptionStatus"]["complete"])
        self.assertEqual(result["decryptionStatus"]["locations"],
                         ["Servers[0].Name"])
        self.assertEqual(stats["failed"], 1)

    def test_maya_file_route_synthetic(self):
        file_bytes = codec.build_maya_file(PROFILE, b"\x01" * 16)
        opened = json.loads(archivos.run(file_bytes))
        self.assertEqual(opened["Name"], "SYNTHETIC MAYA")
        self.assertEqual(opened["ServerIPHost"], "example.org")
        proc = subprocess.run(
            [sys.executable, str(APP / "Maya_Tun_Pro_archivos.py")],
            input=file_bytes, cwd="/tmp", capture_output=True, check=True)
        self.assertEqual(json.loads(proc.stdout)["ServerIPHost"],
                         "example.org")
        with self.assertRaises(codec.DecodeError):
            archivos.run(b"not-base64!!!")

    def test_text_route_maya_link_synthetic_round_trip(self):
        link = codec.build_maya_link(PROFILE, b"\x01" * 16, bytes(12))
        doc = json.loads(codec.decode_text(link))
        self.assertEqual(doc["application"], "Maya Tunnel")
        self.assertEqual(doc["protocol"], "maya://")
        self.assertEqual(doc["config"]["Name"], "SYNTHETIC MAYA")
        self.assertEqual(doc["config"]["ServerIPHost"], "example.org")
        self.assertIsNotNone(codec.decode_text(
            link.replace("maya://", "MAYA://", 1)))
        self.assertIsNone(codec.decode_text("netfluxvpn://AAAA"))
        self.assertIsNone(codec.decode_text("maya://"))
        self.assertIsNone(codec.decode_text(link[:-4] + "AAAA"))
        self.assertIsNone(codec.decode_text("maya://not-base64!!!"))

    def test_corruption_rejects_entire_catalog(self):
        no_servers = {"Version": "x", "Tweaks": [{"Name": "t"}]}
        no_tweaks = {"Version": "x", "Servers": [{"Name": "s"}]}
        wrong_key = base64.b64encode(codec.encrypt_outer_blob(
            {"Version": "x", "Servers": [{"Name": "s"}],
             "Tweaks": [{"Name": "t"}]}, bytes(16),
            xts_key=bytes([bytes.fromhex(codec.XTS_KEY_HEX)[0] ^ 0xFF])
            + bytes.fromhex(codec.XTS_KEY_HEX)[1:]))
        for invalid in (b"", b"<html/>", RAW[:-5],
                        base64.b64encode(codec.encrypt_outer_blob(
                            no_servers, bytes(16))),
                        base64.b64encode(codec.encrypt_outer_blob(
                            no_tweaks, bytes(16))),
                        wrong_key):
            with self.subTest(length=len(invalid)):
                with self.assertRaises(codec.DecodeError):
                    catalog.run(invalid)
        with self.assertRaises(codec.DecodeError):
            catalog._NoRedirect().redirect_request(
                None, None, None, None, None, None)

    def test_manifest_icon_and_registries(self):
        manifest = json.loads((APP / "manifest.json").read_text())
        self.assertEqual(manifest["id"], "maya-tun-pro")
        self.assertEqual(manifest["package"], "maya.tun.udp")
        self.assertEqual(manifest["versionName"], "43.0")
        self.assertEqual(manifest["versionCode"], 43)
        self.assertFalse(manifest["realSampleVerified"])
        icon = (APP / "Maya_Tun_Pro.png").read_bytes()
        self.assertEqual(hashlib.sha256(icon).hexdigest(),
                         manifest["icon"]["sha256"])
        self.assertTrue(icon.startswith(b"\x89PNG"))
        formats_path = ROOT / "cloud/web/content/file-formats.json"
        if formats_path.exists():
            formats = json.loads(formats_path.read_text())["formats"]
            self.assertEqual(len(formats), 334)
            self.assertIn("maya", [f["suffix"] for f in formats])
            text = json.loads((ROOT / "cloud/web/content"
                               / "text-formats.json").read_text())["formats"]
            self.assertEqual(len(text), 124)
            self.assertIn("maya://", [f["prefix"] for f in text])
            supplied = json.loads((ROOT / "cloud/web/content"
                                   / "supplied-integrations.json")
                                  .read_text())["apps"]
            self.assertEqual(len(supplied), 112)


if __name__ == "__main__":
    unittest.main()
