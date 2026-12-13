#!/usr/bin/env python3
"""Tests Looktow VPN 1.0.9 (synthetic; no network).

The live catalog was verified 2026-12-13 (see README.md); here only
the known-answer vector, wrapper contract and output rules.
"""
import json
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import looktow


class TestLooktow(unittest.TestCase):
    def test_self_test(self):
        self.assertEqual(looktow._self_test(), 0)

    def test_check_sign(self):
        sign = looktow.check_sign()
        self.assertEqual(sign.replace(":", ""), looktow.CERT_SHA1)
        self.assertEqual(sign.count(":"), 19)

    def test_wrapper_rejected(self):
        for raw in (b"{}", b'{"config": 1}', b"not json", b'{"config": "AAAA"}'):
            with self.assertRaises(Exception):
                looktow.decode_catalog(raw)

    def test_catalog_output_drops_update_link(self):
        doc = {"App": {"link": "https://example.invalid/x", "VersionCode": "1"},
               "DefUpdateURL": "y", "Servers": [], "Networks": []}
        self.assertEqual(looktow.catalog_output(doc),
                         {"App": {"VersionCode": "1"},
                          "Servers": [], "Networks": []})

    def test_audit_flags_sealed(self):
        import base64
        sealed = base64.b64encode(bytes(range(60))).decode()
        self.assertFalse(looktow.audit_catalog({"Servers": [{"X": sealed}]})["ok"])
        self.assertTrue(looktow.audit_catalog(
            {"Servers": [{"Payload": "GET / HTTP/1.1"}]})["ok"])


if __name__ == "__main__":
    unittest.main()
