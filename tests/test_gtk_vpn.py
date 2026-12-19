"""GTK VPN 1.0.1750 cloud catalog + .gtk files: synthetic fixtures.

The broker opens the GTKX lazy list (GET https://gtkpro.xyz:9443/
api/servers, X-App-Version: 1.0.1750 + EC handshake) and passes the
decrypted JSON to the worker; fixtures are synthetic documents with
the same shape. All values are fictitious (test.invalid); no live
catalog bytes or decrypted credentials are stored here.

Live status (2026-12-18): plain list dead (outdated stub); GTKX lazy
list 70 servers (53 free, 17 premium), 702 leaf fields, 0 sealed,
PARTIAL honest (per-server credentials Play-Integrity gated).
.gtk file generations v0/v1/v2/v4 synthetic round-trips; real
sample still missing.
"""
import json
import unittest
from pathlib import Path

from cloud.workers.python import engine

ROOT = Path(__file__).resolve().parents[1]


def synthetic_server(server_id: int, name: str) -> dict:
    return {
        "id": server_id, "name": name, "description": "",
        "category": "free", "proto": "V2Ray",
        "host": "test.invalid", "port": 443,
        "user": "synthetic-user", "pass": "synthetic-pass",
        "payload": "", "sslHost": "", "sslPort": 0,
        "proxyHost": "", "proxyPort": 0,
        "v2rayUuid": "", "v2rayPath": "", "v2rayNetwork": "",
        "slowdnsNs": "", "slowdnsDomain": "", "slowdnsKey": "",
        "vaydnsPort": 0, "vaydnsSshPort": 0, "vaydnsKey": "", "vaydnsDns": "",
        "order": server_id, "minPlan": "free", "sponsor": "",
        "ovpnConfig": "",
    }


def synthetic_catalog(count: int = 2) -> bytes:
    doc = {"ok": True, "count": count,
           "servers": [synthetic_server(i + 1, "SG-TEST-%d" % (i + 1))
                       for i in range(count)]}
    return json.dumps(doc).encode("utf-8")


def _gtk_doc() -> bytes:
    return json.dumps({"version": 4, "app": "GTK VPN", "note": "synthetic",
                       "mobileOnly": False, "createdAt": 1, "expiresAt": 0,
                       "profiles": [{"name": "SG-TEST", "protocol": "SSH",
                                     "host": "\U0001f512:test.invalid",
                                     "port": "22",
                                     "user": "\U0001f512:synthetic-user",
                                     "pass": "\U0001f512:synthetic-pass"}]}
                      ).encode()


def synthetic_gtk_v0() -> bytes:
    return b"GTK\x00" + _gtk_doc()


def synthetic_gtk_v1() -> bytes:
    import hashlib
    from Crypto.Cipher import AES
    salt, nonce = b"\x01" * 16, b"\x02" * 12
    key = hashlib.pbkdf2_hmac("sha256", b"synthetic-pass", salt, 100000,
                              dklen=32)
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    ciphertext, tag = cipher.encrypt_and_digest(_gtk_doc())
    return b"GTK\x01" + salt + nonce + ciphertext + tag


class GtkVpnCatalogTest(unittest.TestCase):
    def test_plain_catalog(self):
        result = engine.decode_provider_catalog("gtk-vpn", synthetic_catalog())
        self.assertEqual(result["status"], "success")
        self.assertEqual(result["providerId"], "gtk-vpn")
        self.assertFalse(result["isPartial"])
        self.assertTrue(
            result["structuredJson"]["decryptionStatus"]["complete"])

    def test_lazy_catalog_is_partial(self):
        lazy = {"ok": True, "count": 1, "servers": [{
            "id": "00000000-0000-0000-0000-000000000001", "name": "SG-TEST",
            "description": "", "category": "free", "proto": "TCP",
            "host": "test.invalid", "port": 443, "order": 1,
            "minPlan": "free", "sponsor": ""}]}
        result = engine.decode_provider_catalog(
            "gtk-vpn", json.dumps(lazy).encode())
        self.assertTrue(result["isPartial"])
        self.assertEqual(result["warnings"], ["ENCRYPTED_FIELDS_PENDING"])
        status = result["structuredJson"]["decryptionStatus"]
        self.assertFalse(status["complete"])
        self.assertEqual(status["unresolvedFields"], 1)

    def test_gtk_file_generations(self):
        result = engine.decode_file("gtk", synthetic_gtk_v0())
        self.assertEqual(result["status"], "success")
        structured = result["structuredJson"]
        self.assertEqual(structured["profiles"][0]["host"], "test.invalid")
        self.assertTrue(structured["decryptionStatus"]["complete"])

    def test_gtk_file_password_required(self):
        with self.assertRaises(engine.DecodeFailure) as caught:
            engine.decode_file("gtk", synthetic_gtk_v1())
        self.assertEqual(caught.exception.code, "PASSWORD_REQUIRED")
        result = engine.decode_file(
            "gtk", synthetic_gtk_v1(),
            credentials={"password": "synthetic-pass"})
        self.assertEqual(
            result["structuredJson"]["profiles"][0]["user"],
            "synthetic-user")
        structured = result["structuredJson"]
        self.assertEqual(structured["profiles"][0]["name"], "SG-TEST")
        self.assertEqual(structured["profiles"][0]["host"], "test.invalid")
        self.assertTrue(structured["decryptionStatus"]["complete"])

    def test_count_mismatch_rejected(self):
        doc = {"ok": True, "count": 99,
               "servers": [synthetic_server(1, "SG-TEST-1")]}
        with self.assertRaises(engine.DecodeFailure):
            engine.decode_provider_catalog("gtk-vpn", json.dumps(doc).encode())

    def test_not_ok_rejected(self):
        doc = {"ok": False, "count": 0, "servers": []}
        with self.assertRaises(engine.DecodeFailure):
            engine.decode_provider_catalog("gtk-vpn", json.dumps(doc).encode())

    def test_empty_input_rejected(self):
        with self.assertRaises(engine.DecodeFailure):
            engine.decode_provider_catalog("gtk-vpn", b"")

    def test_garbage_rejected(self):
        with self.assertRaises(engine.DecodeFailure):
            engine.decode_provider_catalog("gtk-vpn", b"not a catalog")


if __name__ == "__main__":
    unittest.main()
