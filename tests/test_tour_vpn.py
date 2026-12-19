"""Tour VPN 1.4 (com.najdev.tourvpn) — synthetic fixtures only.

No real catalog values or credentials: every envelope is sealed with
the app's own method (BAES + XXTEA field scan) at test time. The S1.
RSA signature cannot be forged synthetically, so the catalog test
exercises decode_fields/decode on plain JSON plus BAES round-trips;
live verification (2026-12-18): Version 1.0.167, 8 Servers /
211 Networks / 0 SSLNetworks, 533/533 fields open, 0 sealed, body
422836 B SHA-256 869f3c18...; bundled asset 1.0.72 (2/4) also opens.
"""
import base64
import importlib.util
import json
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
APP = ROOT / "decoders/Python/apps/Tour_VPN"
sys.path.insert(0, str(APP))


def _load(name):
    spec = importlib.util.spec_from_file_location(name, APP / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


codec = _load("Tour_VPN")
archivos = _load("Tour_VPN_archivos")


class TourVpnTest(unittest.TestCase):
    def test_catalog_fields_synthetic_complete(self):
        doc = {"Version": "1.0.167", "_n": "9909f232404ef979",
               "banner_ad": "ca-app-pub-0000000000000000/0000000000",
               "auth_api": "https://example.invalid/auth",
               "Servers": [{"Name": "UDP 1",
                            "ServerIPHost": codec.encrypt_field("host.example"),
                            "Payload": codec.encrypt_field("GET / HTTP/1.1"),
                            "PublicKey": "a" * 64, "UDPPort": "110"}],
               "Networks": [{"ProxySettings": {
                   "Squid": codec.encrypt_field("[Default]"), "Port": "80"}}],
               "SSLNetworks": [],
               "Username": codec.encrypt_field("tour-user"),
               "Password": codec.encrypt_field("tour-pass"),
               "Notes": ""}
        out = codec.decode(json.dumps(doc))
        self.assertEqual(out["Version"], "1.0.167")
        self.assertEqual(out["Servers"][0]["ServerIPHost"], "host.example")
        self.assertEqual(out["Servers"][0]["Payload"], "GET / HTTP/1.1")
        self.assertEqual(out["Servers"][0]["PublicKey"], "a" * 64)
        self.assertEqual(out["Networks"][0]["ProxySettings"]["Squid"],
                         "[Default]")
        self.assertEqual(out["Username"], "tour-user")
        self.assertEqual(out["_n"], "9909f232404ef979")
        self.assertNotIn("banner_ad", out)
        self.assertNotIn("auth_api", out)
        self.assertNotIn("decryptionStatus", out)

    def test_sealed_field_kept_and_reported(self):
        sealed = base64.b64encode(bytes(range(48))).decode()
        doc = {"Version": "1.0.167", "Servers": [],
               "Networks": [{"Payload": sealed}]}
        out = codec.decode(json.dumps(doc))
        self.assertEqual(out["Networks"][0]["Payload"], sealed)
        self.assertFalse(out["decryptionStatus"]["complete"])
        self.assertEqual(out["decryptionStatus"]["locations"],
                         ["Networks[0].Payload"])

    def test_baes_round_trip_and_bad_key(self):
        payload = codec.baes_encrypt(codec.CFG_PASS, b'{"Version":"1"}',
                                     nonce=bytes(12))
        self.assertEqual(codec.baes_decrypt(codec.CFG_PASS, payload),
                         b'{"Version":"1"}')
        with self.assertRaises(codec.DecodeError):
            codec.baes_decrypt("clave-mala", payload)
        with self.assertRaises(codec.DecodeError):
            codec.verify_signed(
                "S1." + base64.b64encode(bytes(256)).decode() + "." + payload)

    def test_file_text_round_trips(self):
        sample = {"fmt": 2, "app": "tourvpn", "minAppVersion": 4,
                  "Networks": [{"Name": "Direct TCP",
                                "Payload": codec.encrypt_field("GET / HTTP/1.1")}]}
        expected = {"fmt": 2, "app": "tourvpn", "minAppVersion": 4,
                    "Networks": [{"Name": "Direct TCP",
                                  "Payload": "GET / HTTP/1.1"}]}
        tour = archivos.encode_tour(sample)
        self.assertTrue(tour.startswith("TOURUX1:"))
        self.assertEqual(archivos.decode(tour), expected)
        locked = archivos.encode_tour(sample, password="secreto")
        self.assertTrue(locked.startswith("TOURUX1P:"))
        with self.assertRaises(codec.DecodeError) as ctx:
            archivos.decode(locked)
        self.assertEqual(ctx.exception.code, "PASSWORD_REQUIRED")
        self.assertEqual(archivos.decode(locked, password="secreto"), expected)
        with self.assertRaises(codec.DecodeError) as ctx:
            archivos.decode(locked, password="mala")
        self.assertEqual(ctx.exception.code, "AUTH_FAILED")
        setup = {"proto": "ssh", "name": "Test", "payload": "GET / HTTP/1.1",
                 "sni": "www.google.com"}
        link = archivos.encode_tourtweak(setup)
        self.assertTrue(link.startswith("tourtweak://"))
        self.assertEqual(archivos.decode_text(link), setup)
        self.assertEqual(archivos.decode(json.dumps(sample)), expected)

    def test_inventory(self):
        supplied = json.loads((ROOT / "cloud/web/content/supplied-integrations.json")
                              .read_text())
        entry = [a for a in supplied["apps"] if a["id"] == "tour-vpn"]
        self.assertEqual(len(entry), 1)
        self.assertEqual(entry[0]["package"], "com.najdev.tourvpn")
        self.assertEqual(entry[0]["catalogState"], "CONNECTED")
        self.assertEqual(entry[0]["extensions"], ["tour"])
        self.assertEqual(entry[0]["textPrefixes"], ["tourtweak://"])
        formats = json.loads((ROOT / "cloud/web/content/file-formats.json")
                             .read_text())["formats"]
        suffixes = [f["suffix"] for f in formats]
        self.assertIn("tour", suffixes)
        lengths = [len(s) for s in suffixes]
        self.assertEqual(lengths, sorted(lengths, reverse=True))
        tour = [f for f in formats if f["suffix"] == "tour"][0]
        self.assertEqual(tour["credentialFields"], ["password"])
        text = json.loads((ROOT / "cloud/web/content/text-formats.json")
                          .read_text())["formats"]
        self.assertIn("tourtweak://", [f["prefix"] for f in text])


if __name__ == "__main__":
    unittest.main()
