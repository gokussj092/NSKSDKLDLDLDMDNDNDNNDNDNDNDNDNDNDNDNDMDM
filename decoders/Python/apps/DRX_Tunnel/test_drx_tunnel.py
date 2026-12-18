#!/usr/bin/env python3
"""Tests DRX TUNNEL .drx (sinteticos, espejo exacto del APK 1.1).

La muestra real DRX4 de 2026-12-18 (2TRIALDRXSKY) se verifico
completa con la passphrase del exportador (no va en este archivo:
DRX_SAMPLE + DRX_PASSWORD por entorno): sobre DRX4 600000
iteraciones y capa interna hideJson (ServerCloudFront/SquidProxy)
en claro. Sin passphrase se verifica PASSWORD_REQUIRED/AUTH_FAILED,
y el resto con vectores sinteticos espejo de
Option1ProfileTransfer.encrypt y FileUtils.hideJson.
"""
import base64
import gzip
import hashlib
import json
import os
import pathlib
import struct
import unittest

from drx_tunnel import (AuthFailed, PasswordRequired, count_fields,
                        decode_text, decrypt_drx, hide_json, show_json)

PROFILE = {
    "Format": "drx-option1-profile",
    "Version": 1,
    "ProfileName": "Trial",
    "ConfigVersion": "1.0",
    "Mode": 1,
    "Servers": [{"Name": "S1", "ServerIP": "203.0.113.7",
                 "ServerPort": "443", "ServerUser": "u",
                 "ServerPass": "p", "SNI": "example.com"}],
    "Networks": [{"Name": "N1", "Payload": "GET / HTTP/1.1[crlf]"}],
}
PASS = "correct horse battery"


def _encrypt_drx4(profile, password, iterations=600_000):
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    salt, iv = os.urandom(16), os.urandom(12)
    header = struct.pack(">BI", 4, iterations) + salt + iv
    key = hashlib.pbkdf2_hmac("sha256", password.encode(), salt,
                               iterations, 32)
    ct = AESGCM(key).encrypt(
        iv, gzip.compress(json.dumps(profile).encode()), header)
    return "DRX4:" + base64.b64encode(header + ct).decode()


def _encrypt_drx2(profile, password, prefix="DRX2:"):
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    salt, iv = os.urandom(16), os.urandom(12)
    key = hashlib.pbkdf2_hmac("sha1", password.encode(), salt, 200_000, 32)
    ct = AESGCM(key).encrypt(
        iv, gzip.compress(json.dumps(profile).encode()), None)
    return prefix + base64.b64encode(salt + iv + ct).decode()


class DrxTunnelTest(unittest.TestCase):
    def test_drx4_round_trip_complete(self):
        blob = _encrypt_drx4(PROFILE, PASS)
        result = decrypt_drx(blob, PASS)
        self.assertEqual(result, PROFILE)
        self.assertEqual(count_fields(result), count_fields(PROFILE))

    def test_drx2_and_skyvpn1_round_trip(self):
        for prefix in ("DRX2:", "SKYVPN1:"):
            blob = _encrypt_drx2(PROFILE, PASS, prefix)
            self.assertEqual(decrypt_drx(blob, PASS), PROFILE)

    def test_password_required_and_auth_failed(self):
        blob = _encrypt_drx4(PROFILE, PASS, iterations=100_000)
        with self.assertRaises(PasswordRequired):
            decrypt_drx(blob)
        with self.assertRaises(AuthFailed):
            decrypt_drx(blob, "wrong passphrase")

    def test_plain_json_profile(self):
        self.assertEqual(decrypt_drx(json.dumps(PROFILE)), PROFILE)

    def test_drx1_drx3_sealed_honest(self):
        for prefix, status in (("DRX1:", "sealed_app_bound"),
                               ("DRX3:", "sealed_paired_device")):
            blob = prefix + base64.b64encode(b"\x01" + b"\x00" * 60).decode()
            result = decrypt_drx(blob, PASS)
            self.assertTrue(result["sealed"])
            self.assertEqual(result["decryptionStatus"], status)
            self.assertEqual(result["fieldsDecrypted"], 0)

    def test_text_contract(self):
        blob = _encrypt_drx4(PROFILE, PASS, iterations=100_000)
        self.assertEqual(json.loads(decode_text(blob, PASS)), PROFILE)

    def test_hide_show_json_round_trip(self):
        # Espejo FileUtils.hideJson/showJson: +4669 dos veces por
        # unidad UTF-16, XXTEA (DELTA 772515655) clave "4669", Base64.
        for text in ("vless://u@example.com:443?security=tls&type=ws#n",
                     "[Default]", "a", "GET / HTTP/1.1[crlf]",
                     "contrasena-n-\U0001f512", "x" * 500):
            self.assertEqual(show_json(hide_json(text)), text)
        self.assertEqual(hide_json(""), "")
        self.assertEqual(show_json(""), "")
        # Valores ya en claro no son blobs validos: no se tocan.
        for plain in ("203.0.113.7", "example.com", "admin123"):
            self.assertIsNone(show_json(plain))

    def test_inner_hidden_fields_decrypted(self):
        link = ("vless://00000000-0000-0000-0000-000000000000"
                "@example.com:443?encryption=none&security=tls"
                "&type=ws&host=example.com&path=%2Fws#Trial")
        stored = json.loads(json.dumps(PROFILE))
        stored["Servers"] = [{"Name": "S1", "server_protocol": "VLESS",
                              "ServerIP": hide_json("203.0.113.7"),
                              "ServerCloudFront": hide_json(link),
                              "Username": hide_json("user1"),
                              "Password": hide_json("pass1")}]
        stored["Networks"] = [{"Name": "N1", "proto_spin": 8,
                               "SNI": hide_json("example.com"),
                               "SquidProxy": hide_json("[Default]")}]
        result = decrypt_drx(_encrypt_drx4(stored, PASS,
                                           iterations=100_000), PASS)
        self.assertEqual(result["Servers"][0]["ServerCloudFront"], link)
        self.assertEqual(result["Servers"][0]["ServerIP"], "203.0.113.7")
        self.assertEqual(result["Servers"][0]["Username"], "user1")
        self.assertEqual(result["Servers"][0]["Password"], "pass1")
        self.assertEqual(result["Networks"][0]["SNI"], "example.com")
        self.assertEqual(result["Networks"][0]["SquidProxy"], "[Default]")
        # JSON plano con blobs hideJson tambien se abre completo.
        plain = decrypt_drx(json.dumps(stored))
        self.assertEqual(plain["Servers"][0]["ServerCloudFront"], link)

    def test_real_sample_envelope(self):
        # Muestra real 2026-12-18: sobre DRX4 valido, passphrase ausente.
        sample = os.environ.get("DRX_SAMPLE")
        if not sample or not os.path.isfile(sample):
            self.skipTest("sin muestra real (DRX_SAMPLE)")
        text = pathlib.Path(sample).read_text(encoding="utf-8").strip()
        self.assertTrue(text.startswith("DRX4:"))
        raw = base64.b64decode(text[5:])
        self.assertEqual(raw[0], 4)
        self.assertEqual(struct.unpack(">I", raw[1:5])[0], 600_000)
        with self.assertRaises(PasswordRequired):
            decrypt_drx(text)
        password = os.environ.get("DRX_PASSWORD")
        if password:
            result = decrypt_drx(text, password)
            self.assertEqual(len(result["Servers"]), 2)
            for server in result["Servers"]:
                self.assertTrue(
                    server["ServerCloudFront"].startswith("vless://"))
            self.assertEqual(result["Networks"][0]["SquidProxy"],
                             "[Default]")


if __name__ == "__main__":
    unittest.main()
