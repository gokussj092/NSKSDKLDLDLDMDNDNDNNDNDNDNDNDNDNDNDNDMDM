"""PPH GOOD VPN 1.7.4 (com.skphvpn.mm, versionCode 77): decoder y archivos.

Sin red: vectores sinteticos con las claves de formato 1.7.4 y el
respaldo 1.7.2. El catalogo vivo 7.6 (39 servidores / 18 redes,
262/262 campos cifrados no vacios, 0 sellados) y el incluido 1.0
(3/3, 29/29, 0 sellados) se verificaron en staging el 2026-12-18.
"""
import base64
import importlib.util
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / "decoders/Python/apps/PPH_GOOD_VPN"
sys.path.insert(0, str(APP))


def load(name):
    spec = importlib.util.spec_from_file_location(name, APP / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


catalog = load("PPH_GOOD_VPN")
files = load("PPH_GOOD_VPN_archivos")


def enc_field(text, key=None):
    return base64.b64encode(
        catalog.xxtea_encrypt(text.encode(), key or catalog.FIELD_KEY)
    ).decode()


class PphGoodVpnTests(unittest.TestCase):
    def test_catalog_envelope_and_fields(self):
        synth = {
            "Version": "7.6",
            "config_url": enc_field("https://example.invalid/x.json"),
            "ghUsername": enc_field("u"),
            "BannerId": "ca-app-pub-x",
            "Ovpn_Cert": enc_field("client\nremote 127.0.0.1 1194\n"),
            "Servers": [{"Name": "S1", "serverType": "1",
                         "ServerIP": enc_field("ssh.example.com"),
                         "FutureField": enc_field("future-value")}],
            "HTTPNetworks": [{"Name": "N1",
                              "NetworkPayload": enc_field("GET / HTTP/1.1[crlf]")}],
        }
        env = base64.b64encode(catalog.xxtea_encrypt(
            json.dumps(synth).encode(), catalog.MAIN_KEY))
        plain = catalog.decrypt_envelope(env)
        self.assertIsNotNone(plain)
        dec = catalog.decrypt_catalog_fields(json.loads(plain.decode()))
        self.assertEqual(dec["Servers"][0]["ServerIP"], "ssh.example.com")
        self.assertEqual(dec["Servers"][0]["FutureField"], "future-value")
        self.assertTrue(dec["HTTPNetworks"][0]["NetworkPayload"].startswith("GET "))
        self.assertNotIn("decryptionStatus", dec)
        for key in catalog.DOWNLOAD_API_KEYS + catalog.AD_ID_KEYS:
            self.assertNotIn(key, dec)

    def test_old_key_fallback(self):
        old = {"Version": "6.6",
               "Servers": [{"ServerIP": enc_field("old.example.com",
                                                  catalog.FIELD_KEY_OLD)}],
               "HTTPNetworks": []}
        env = base64.b64encode(catalog.xxtea_encrypt(
            json.dumps(old).encode(), catalog.MAIN_KEY_OLD))
        dec = catalog.decrypt_catalog_fields(
            json.loads(catalog.decrypt_envelope(env).decode()))
        self.assertEqual(dec["Servers"][0]["ServerIP"], "old.example.com")

    def test_sealed_reported_honest(self):
        bad = {"Servers": [{"ServerIP": "AAAAAAAAAAAAAAAAAAAAAA=="}],
               "HTTPNetworks": []}
        dec = catalog.decrypt_catalog_fields(bad)
        self.assertEqual(dec["decryptionStatus"]["unresolvedFields"], 1)
        self.assertEqual(dec["Servers"][0]["ServerIP"],
                         "AAAAAAAAAAAAAAAAAAAAAA==")

    def test_wrong_key_rejected(self):
        env = base64.b64encode(catalog.xxtea_encrypt(b"{}", catalog.MAIN_KEY))
        self.assertIsNone(catalog.xxtea_decrypt(
            base64.b64decode(env), b"clave-falsa-0000"))
        self.assertIsNone(catalog.decrypt_envelope(b"!!!not-base64!!!"))

    def test_parser_routes(self):
        self.assertEqual(
            files.parser_decode(files.parser_encode("https://example.com/x")),
            "https://example.com/x")
        enc = files.parser_parse("hello pph 1.7.4")
        self.assertEqual(enc, "fzKbYM4tQz1j3GGRim1Euw==")
        self.assertEqual(files.parser_parse_to_string(enc), "hello pph 1.7.4")
        with self.assertRaises(ValueError):
            files.parser_parse_to_string(base64.b64encode(bytes(16)).decode())

    def test_supplied_entry(self):
        inv = json.loads((ROOT / "cloud/web/content/"
                          "supplied-integrations.json").read_text())
        entry = [a for a in inv["apps"] if a["id"] == "pph-good-vpn"][0]
        self.assertEqual(entry["versionCode"], 77)
        self.assertEqual(entry["versionName"], "1.7.4")
        self.assertEqual(entry["extensions"], [])
        self.assertEqual(entry["textPrefixes"], [])
        self.assertEqual(entry["catalogState"], "CONNECTED")
        self.assertTrue(entry["requests"][0]["url"].endswith(
            "/freevip2027/refs/heads/main/updatedapi.json"))


if __name__ == "__main__":
    unittest.main()
