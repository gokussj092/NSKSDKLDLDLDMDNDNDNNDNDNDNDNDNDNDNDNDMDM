"""Tests del metodo Edoz Injector v1.71 (build 4).

Vectores SINTETICOS sellados en tiempo de test con las constantes
de formato de la app (contrasena de catalogo OpenSSL y clave XXTEA
`.zoba`); ningun secreto real, ningun servidor real, ningun
credencial real. El catalogo se sella con el inverso propio de la
app (sobre OpenSSL "Salted__", AES-256-CBC, EVP_BytesToKey/MD5); el
`.zoba` con el inverso XXTEA del propio descifrador. Todos los
valores son ficticios (test.invalid).
"""
import base64
import json
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))

from Crypto.Cipher import AES
from Crypto.Util.Padding import pad

import EdozInjector as cat
import EdozInjector_archivos as files

FIXTURES = os.path.join(os.path.dirname(__file__), "fixtures")


def load_fixture(name):
    with open(os.path.join(FIXTURES, name), encoding="utf-8") as fh:
        return json.load(fh)


def seal_catalog(doc):
    """Sobre OpenSSL Salted__ (el contenedor de la app)."""
    text = json.dumps(doc, ensure_ascii=False)
    salt = b"12345678"
    key, iv = cat.evp_bytes_to_key(
        cat.PASSWORD.encode("utf-8"), salt, 32, 16)
    ct = AES.new(key, AES.MODE_CBC, iv).encrypt(
        pad(text.encode("utf-8"), 16))
    return base64.b64encode(b"Salted__" + salt + ct)


class TestCatalog(unittest.TestCase):
    def test_positive_catalog_roundtrip(self):
        doc = load_fixture("synthetic_catalog.json")
        out = cat.decode(seal_catalog(doc))
        self.assertEqual(out["Version"], "1.71")
        self.assertEqual(len(out["Servers"]), 1)
        self.assertEqual(len(out["Tweaks"]), 1)
        self.assertEqual(out["Servers"][0]["Name"], "SG-TEST")
        # Los certificados base64 se decodifican a texto en claro.
        self.assertTrue(out["Servers"][0]["TCPCertificate"]
                        .startswith("-----BEGIN CERTIFICATE-----"))

    def test_positive_trailing_comma_tolerated(self):
        doc = load_fixture("synthetic_catalog.json")
        # Same key order as the staging helper (Version ... Servers,
        # Tweaks last) so the document ends "}]}" like the live file.
        doc = {"Version": doc["Version"], "Message": doc["Message"],
               "WSDomain": doc["WSDomain"], "Servers": doc["Servers"],
               "Tweaks": doc["Tweaks"]}
        text = json.dumps(doc, ensure_ascii=False)
        self.assertTrue(text.endswith("}]}"))
        text = text[:-2] + ",]}"
        salt = b"12345678"
        key, iv = cat.evp_bytes_to_key(
            cat.PASSWORD.encode("utf-8"), salt, 32, 16)
        ct = AES.new(key, AES.MODE_CBC, iv).encrypt(
            pad(text.encode("utf-8"), 16))
        blob = base64.b64encode(b"Salted__" + salt + ct)
        out = cat.decode(blob)
        self.assertEqual(out["Version"], "1.71")
        self.assertEqual(len(out["Tweaks"]), 1)

    def test_positive_run_returns_json_string(self):
        doc = load_fixture("synthetic_catalog.json")
        out = json.loads(cat.run(seal_catalog(doc)))
        self.assertEqual(out["Version"], "1.71")

    def test_negative_tampered_blob_rejected(self):
        blob = bytearray(seal_catalog(load_fixture("synthetic_catalog.json")))
        blob[-2] ^= 0xFF
        with self.assertRaises(ValueError):
            cat.decode(bytes(blob))

    def test_negative_truncated_blob_rejected(self):
        blob = seal_catalog(load_fixture("synthetic_catalog.json"))
        with self.assertRaises(ValueError):
            cat.decode(blob[:100])

    def test_negative_empty_input_rejected(self):
        with self.assertRaises(ValueError):
            cat.decode(b"")

    def test_negative_garbage_rejected(self):
        with self.assertRaises(ValueError):
            cat.decode(b"not a catalog")

    def test_negative_no_servers_rejected(self):
        doc = load_fixture("synthetic_catalog.json")
        doc["Servers"] = []
        with self.assertRaises(ValueError):
            cat.decode(seal_catalog(doc))

    def test_fixture_schema(self):
        doc = load_fixture("synthetic_catalog.json")
        self.assertIn("Version", doc)
        self.assertEqual(doc["Servers"][0]["SSHHost"], "test.invalid")


class TestZoba(unittest.TestCase):
    def test_positive_zoba_roundtrip(self):
        doc = load_fixture("synthetic_zoba.json")
        blob = files.zoba_encrypt_text(
            json.dumps(doc, ensure_ascii=False)).encode("utf-8")
        self.assertEqual(files.decode(blob), doc)

    def test_positive_zoba_raw_bytes_accepted(self):
        doc = load_fixture("synthetic_zoba.json")
        doc = dict(doc, Name="SYNTHETIC-RAW")
        raw = files._xxtea_encrypt(
            json.dumps(doc, ensure_ascii=False).encode("utf-8"),
            files.KEY.encode("utf-8"))
        self.assertEqual(files.decode(raw), doc)

    def test_positive_zoba_run_returns_json_string(self):
        doc = load_fixture("synthetic_zoba.json")
        blob = files.zoba_encrypt_text(
            json.dumps(doc, ensure_ascii=False)).encode("utf-8")
        self.assertEqual(json.loads(files.run(blob)), doc)

    def test_negative_zoba_tampered_rejected(self):
        doc = load_fixture("synthetic_zoba.json")
        blob = bytearray(files.zoba_encrypt_text(
            json.dumps(doc, ensure_ascii=False)).encode("utf-8"))
        blob[-2] ^= 0xFF
        with self.assertRaises(Exception):
            files.decode(bytes(blob))

    def test_negative_zoba_truncated_rejected(self):
        doc = load_fixture("synthetic_zoba.json")
        blob = files.zoba_encrypt_text(
            json.dumps(doc, ensure_ascii=False)).encode("utf-8")
        with self.assertRaises(Exception):
            files.decode(blob[:20])

    def test_negative_zoba_garbage_rejected(self):
        with self.assertRaises(Exception):
            files.decode(b"not a zoba file")

    def test_negative_zoba_non_json_rejected(self):
        blob = files.zoba_encrypt_text("just a string").encode()
        with self.assertRaises(Exception):
            files.decode(blob)

    def test_fixture_schema(self):
        doc = load_fixture("synthetic_zoba.json")
        self.assertEqual(doc["Name"], "SYNTHETIC")
        self.assertEqual(doc["Bug"], "test.invalid")


if __name__ == "__main__":
    unittest.main()
