"""GTK VPN 1.0.1708 cloud catalog: synthetic fixtures through the real worker.

The feed is plain JSON (GET https://gtkpro.xyz/api/servers, header
X-App-Version: 1.0.1708), so the fixture is a synthetic document with
the same shape. All values are fictitious (test.invalid); no live
catalog bytes or decrypted credentials are stored here.

Live status (2026-12-03): 80 servers (50 free, 30 premium), two
separate fetches byte-identical. All fields plaintext.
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


class GtkVpnCatalogTest(unittest.TestCase):
    def test_plain_catalog(self):
        result = engine.decode_provider_catalog("gtk-vpn", synthetic_catalog())
        self.assertEqual(result["status"], "success")
        self.assertEqual(result["providerId"], "gtk-vpn")
        self.assertFalse(result["isPartial"])
        structured = result["structuredJson"]
        self.assertTrue(structured["ok"])
        self.assertEqual(structured["count"], 2)
        self.assertEqual(len(structured["servers"]), 2)
        self.assertEqual(structured["servers"][0]["name"], "SG-TEST-1")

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
