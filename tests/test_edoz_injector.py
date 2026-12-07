"""Edoz Injector 1.71 live catalog + .zoba files: synthetic fixtures
through the real worker.

Catalog fixtures are built with the app's own inverse (OpenSSL
"Salted__" envelope, AES-256-CBC, EVP_BytesToKey/MD5, password
"securedjson"); .zoba fixtures with the decoder's own XXTEA inverse.
All values are fictitious (test.invalid); no live catalog bytes or
decrypted credentials are stored here.

Live status (2026-12-07): Version 1.71, 15 servers, 30 tweaks,
0 sealed, re-fetch byte-identical counts. The .zoba format is
UNVERIFIED against a real exported file (round-trip only).
"""
import base64
import hashlib
import json
import unittest
from pathlib import Path

from Crypto.Cipher import AES
from Crypto.Util.Padding import pad

from cloud.workers.python import engine
from decoders.Python.apps.Edoz_Injector import EdozInjector_archivos as file_decoder
from decoders.Python.apps.Edoz_Injector import EdozInjector as catalog

ROOT = Path(__file__).resolve().parents[1]


def encrypt_catalog_blob(doc: dict, trailing_comma: bool = False) -> bytes:
    """OpenSSL Salted__ envelope (the app's container)."""
    text = json.dumps(doc, ensure_ascii=False)
    if trailing_comma:
        # org.json tolerates a trailing comma before ] or }; the live
        # file has one after the last Server and the last Tweak.
        # The document ends "...{tweak}]}": drop the array/root close
        # and re-add them after a comma.
        assert text.endswith("}]}")
        text = text[:-2] + ",]}"
    # OpenSSL Salted__ header is 8-byte magic + 8-byte salt.
    salt = b"12345678"
    key, iv = catalog.evp_bytes_to_key(
        catalog.PASSWORD.encode("utf-8"), salt, 32, 16)
    ct = AES.new(key, AES.MODE_CBC, iv).encrypt(
        pad(text.encode("utf-8"), 16))
    return base64.b64encode(b"Salted__" + salt + ct)


def synthetic_catalog() -> dict:
    cert = base64.b64encode(
        b"-----BEGIN CERTIFICATE-----\nSYNTHETIC\n-----END CERTIFICATE-----"
    ).decode()
    return {
        "Version": "1.71",
        "Message": "SYNTHETIC",
        "WSDomain": "test.invalid",
        "Servers": [{
            "Name": "SG-TEST", "Type": 0, "SSHHost": "test.invalid",
            "SSHPort": "22", "Username": "synthetic-user",
            "Password": "synthetic-pass",
            "TCPCertificate": cert, "UDPCertificate": cert,
            "V2Ray": "vmess://dGVzdA==",
        }],
        "Tweaks": [{
            "Name": "SG-TEST-TWEAK", "Country": "tcodes",
            "Payload": "GET / HTTP/1.1[crlf]Host: [ws][crlf][crlf]",
        }],
    }


def synthetic_zoba() -> bytes:
    doc = {"Direct": False, "Websocket": True, "Bug": "test.invalid",
           "Payload": "GET / HTTP/1.1[crlf]Host: [ws][crlf][crlf]",
           "CPort": "80", "Name": "SYNTHETIC", "CustomProxy": False,
           "ProxyHost": "", "ProxyPort": "", "ExpireDate": 0, "HWID": "",
           "MobileData": False, "BlockRoot": False, "Note": "test"}
    return file_decoder.zoba_encrypt_text(
        json.dumps(doc, ensure_ascii=False)).encode("utf-8")


class EdozInjectorCatalogTest(unittest.TestCase):
    def test_live_catalog_shape(self):
        result = engine.decode_provider_catalog(
            "edoz-injector", encrypt_catalog_blob(synthetic_catalog()))
        self.assertEqual(result["status"], "success")
        self.assertEqual(result["providerId"], "edoz-injector")
        self.assertFalse(result["isPartial"])
        structured = result["structuredJson"]
        self.assertEqual(structured["Version"], "1.71")
        self.assertEqual(len(structured["Servers"]), 1)
        self.assertEqual(len(structured["Tweaks"]), 1)
        self.assertEqual(structured["Servers"][0]["Name"], "SG-TEST")
        # Base64 OpenVPN configs are decoded to plaintext in the result.
        self.assertTrue(structured["Servers"][0]["TCPCertificate"]
                        .startswith("-----BEGIN CERTIFICATE-----"))

    def test_trailing_comma_tolerated(self):
        blob = encrypt_catalog_blob(synthetic_catalog(), trailing_comma=True)
        result = engine.decode_provider_catalog("edoz-injector", blob)
        self.assertEqual(result["status"], "success")
        self.assertEqual(result["structuredJson"]["Version"], "1.71")
        self.assertEqual(len(result["structuredJson"]["Tweaks"]), 1)

    def test_tampered_blob_rejected(self):
        blob = bytearray(encrypt_catalog_blob(synthetic_catalog()))
        blob[-2] ^= 0xFF
        with self.assertRaises(engine.DecodeFailure):
            engine.decode_provider_catalog("edoz-injector", bytes(blob))

    def test_truncated_blob_rejected(self):
        blob = encrypt_catalog_blob(synthetic_catalog())
        with self.assertRaises(engine.DecodeFailure):
            engine.decode_provider_catalog("edoz-injector", blob[:100])

    def test_empty_input_rejected(self):
        with self.assertRaises(engine.DecodeFailure):
            engine.decode_provider_catalog("edoz-injector", b"")

    def test_garbage_rejected(self):
        with self.assertRaises(engine.DecodeFailure):
            engine.decode_provider_catalog("edoz-injector", b"not a catalog")

    def test_no_servers_rejected(self):
        doc = synthetic_catalog()
        doc["Servers"] = []
        with self.assertRaises(engine.DecodeFailure):
            engine.decode_provider_catalog(
                "edoz-injector", encrypt_catalog_blob(doc))


class EdozInjectorFileTest(unittest.TestCase):
    def test_zoba_round_trip(self):
        result = engine.decode_file("zoba", synthetic_zoba())
        self.assertEqual(result["status"], "success")
        structured = result["structuredJson"]
        self.assertEqual(structured["Name"], "SYNTHETIC")
        self.assertEqual(structured["Bug"], "test.invalid")

    def test_zoba_raw_bytes_accepted(self):
        # Raw XXTEA bytes (no base64): same fallback as the frozen C0
        # route decoders/Python/zoba.py (verified: it opens a
        # batch32-encoded .zoba). Supplied file routes have no C0
        # fallback retry, so the new decoder must accept both forms.
        doc = {"Direct": False, "Websocket": True, "Bug": "test.invalid",
               "Payload": "GET / HTTP/1.1[crlf]Host: [ws][crlf][crlf]",
               "CPort": "80", "Name": "SYNTHETIC-RAW", "ExpireDate": 0,
               "HWID": "", "MobileData": False, "BlockRoot": False,
               "Note": "raw"}
        raw = file_decoder._xxtea_encrypt(
            json.dumps(doc, ensure_ascii=False).encode("utf-8"),
            file_decoder.KEY.encode("utf-8"))
        result = engine.decode_file("zoba", raw)
        self.assertEqual(result["status"], "success")
        self.assertEqual(result["structuredJson"]["Name"], "SYNTHETIC-RAW")

    def test_zoba_tampered_rejected(self):
        blob = bytearray(synthetic_zoba())
        blob[-2] ^= 0xFF
        with self.assertRaises(engine.DecodeFailure):
            engine.decode_file("zoba", bytes(blob))

    def test_zoba_truncated_rejected(self):
        blob = synthetic_zoba()
        with self.assertRaises(engine.DecodeFailure):
            engine.decode_file("zoba", blob[:20])

    def test_zoba_garbage_rejected(self):
        with self.assertRaises(engine.DecodeFailure):
            engine.decode_file("zoba", b"not a zoba file")

    def test_zoba_non_json_rejected(self):
        blob = file_decoder.zoba_encrypt_text("just a string").encode()
        with self.assertRaises(engine.DecodeFailure):
            engine.decode_file("zoba", blob)


if __name__ == "__main__":
    unittest.main()
