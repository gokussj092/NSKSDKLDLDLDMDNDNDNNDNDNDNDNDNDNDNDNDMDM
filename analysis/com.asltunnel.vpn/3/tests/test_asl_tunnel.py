#!/usr/bin/env python3
"""Expediente tests for ASL TUNNEL VPN 3.0 (com.asltunnel.vpn, code 3).

Synthetic fixtures only, sealed with the real method and the
hex-decoded native key (fixed 2026-12-18). Run from repo root:
python3 -m pytest analysis/com.asltunnel.vpn/3/tests/test_asl_tunnel.py -v
"""
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[4]
APP = ROOT / "decoders/Python/apps/ASL_Tunnel"
FIXTURES = Path(__file__).parent / "fixtures"
sys.path.insert(0, str(APP))

import asltunnel as asl  # noqa: E402


class AslExpedienteTest(unittest.TestCase):
    def test_plain_fixture_decodes(self):
        doc = asl.decode_file((FIXTURES / "test_plain.asl").read_bytes())
        self.assertEqual(doc["Payload"], "GET / HTTP/1.1")
        self.assertEqual(doc["SNIHost"], "example.invalid")
        self.assertEqual(json.loads(doc["Server"])["Name"], "Synthetic")
        self.assertNotIn("decryptionStatus", doc)

    def test_server_fixture_decodes(self):
        doc = asl.decode_file((FIXTURES / "test_server.asl").read_bytes())
        self.assertEqual(doc["Name"], "My Custom Server")
        self.assertEqual(doc["ServerIPHost"], "example.invalid")
        self.assertNotIn("decryptionStatus", doc)

    def test_invalid_fixture_rejected(self):
        with self.assertRaises(asl.DecodeError):
            asl.decode_file((FIXTURES / "invalid.asl").read_bytes())

    def test_seed_catalog_complete(self):
        doc = asl.decode((APP / "noobdev.js").read_bytes())
        self.assertEqual(doc["Version"], "1.0.1")
        self.assertEqual(len(doc["Servers"]), 1)
        self.assertEqual(len(doc["Tweaks"]), 1)
        self.assertNotIn("decryptionStatus", doc)


if __name__ == "__main__":
    unittest.main()
