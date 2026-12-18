#!/usr/bin/env python3
"""Synthetic tests for BC Net Lite (JetRoi) v1.11.27.1 build 15 decoder."""
import importlib.util
import json
import os
import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent


def load(name, filename):
    spec = importlib.util.spec_from_file_location(name, HERE / filename)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


jetroi = load("jetroi_catalog", "JetRoi.py")
archivos = load("jetroi_archivos", "JetRoi_archivos.py")
FAST = jetroi._FAST_CRYPTO


def catalog_doc():
    return {"Version": "9.99", "Servers": [{"Name": "S"}], "Networks": [{"Name": "N"}]}


class EnvelopeTests(unittest.TestCase):
    def seal(self, module, doc, password, memory, marker=False):
        blob = module._encrypt_blob(json.dumps(doc).encode(), password,
                                    os.urandom(16), os.urandom(12), memory)
        return blob[:3] + "Q" + blob[3:] if marker else blob

    def test_rotated_live_marker(self):
        blob = self.seal(jetroi, catalog_doc(), jetroi.KEY_LIVE_NEW,
                         jetroi.ARGON_MEMORY_KIB_NEW, marker=True)
        doc, key = jetroi.decode_with_key(blob)
        self.assertEqual((doc["Version"], key), ("9.99", "K1N"))

    def test_pre_rotation_fallback(self):
        blob = self.seal(jetroi, catalog_doc(), jetroi.KEY_LIVE,
                         jetroi.ARGON_MEMORY_KIB, marker=True)
        doc, key = jetroi.decode_with_key(blob)
        self.assertEqual((doc["Version"], key), ("9.99", "K1"))

    def test_archivos_bcnet_rotated_and_bccnet_old(self):
        profile = {"Name": "T", "TunnelType": "SSH", "SNI": "example.com"}
        blob = self.seal(archivos, profile, archivos.KEY_FIELD_NEW,
                         archivos.ARGON_MEMORY_KIB_NEW, marker=True)
        doc, key = archivos.decode_with_key(blob)
        self.assertEqual((doc, key), (profile, "K2N"))
        blob = self.seal(archivos, profile, archivos.KEY_LIVE_NEW,
                         archivos.ARGON_MEMORY_KIB_NEW, marker=True)
        doc, key = archivos.decode_with_key(blob)
        self.assertEqual((doc, key), (profile, "K1N"))
        blob = self.seal(archivos, profile, archivos.KEY_FILE,
                         archivos.ARGON_MEMORY_KIB)
        doc, key = archivos.decode_with_key(blob)
        self.assertEqual((doc, key), (profile, "K2"))

    def test_plain_json_profile(self):
        doc, key = archivos.decode_with_key('{"Name":"T"}')
        self.assertEqual((doc, key), ({"Name": "T"}, "plain"))


@unittest.skipUnless(FAST, "argon2-cffi + PyCryptodome required")
class FieldTests(unittest.TestCase):
    def field(self, plaintext, password=None, memory=None):
        return jetroi._encrypt_blob(plaintext.encode(),
                                    password or jetroi.KEY_FIELD_NEW,
                                    os.urandom(16), os.urandom(12),
                                    memory or jetroi.ARGON_MEMORY_KIB_NEW)

    def test_generic_scan_preserves_unknown_keys(self):
        doc = {"Version": "1",
               "Servers": [{"Name": "S", "BrandNewField": self.field("v1")}],
               "Networks": [{"Name": "N", "Payload": self.field("v2"),
                             "SlowDNSKey": "a" * 64}],
               "Extra": {"Nested": [self.field("v3")]}}
        out, stats = jetroi.decode_fields(doc, workers=1, strict=True)
        self.assertEqual(out["Servers"][0]["BrandNewField"], "v1")
        self.assertEqual(out["Networks"][0]["Payload"], "v2")
        self.assertEqual(out["Networks"][0]["SlowDNSKey"], "a" * 64)
        self.assertEqual(out["Extra"]["Nested"][0], "v3")
        self.assertEqual(stats["failed"], 0)
        self.assertEqual(stats["locations"], 3)

    def test_sealed_counted_not_dropped(self):
        sealed = self.field("x", password=b"not-the-key-0123456789abcdef0123")
        doc = {"Version": "1", "Servers": [], "Networks": [{"Payload": sealed}]}
        out, stats = jetroi.decode_fields(doc, workers=1, strict=False)
        self.assertEqual(out["Networks"][0]["Payload"], sealed)
        self.assertEqual(stats["failed"], 1)
        self.assertEqual(stats["failed_fields"], ["Networks[0].Payload"])


if __name__ == "__main__":
    unittest.main()
