#!/usr/bin/env python3
"""Synthetic tests for Fat Tunnel Lite (vpn.jx.strongudp, Fat V1.12).

No real catalog values, credentials or .fat samples are used. Envelope
round-trips at the real Argon2id m=8192 parameters need the fast path
(argon2-cffi); pure-Python primitive vectors always run.
"""
import importlib.util
import json
import os
import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))


def load(name, filename):
    spec = importlib.util.spec_from_file_location(name, HERE / filename)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


fat = load("fat_tunnel_lite_catalog", "Fat_Tunnel_Lite.py")
# archivos imports its sibling by the real module name:
sys.modules.setdefault("Fat_Tunnel_Lite", fat)
archivos = load("fat_tunnel_lite_archivos", "Fat_Tunnel_Lite_archivos.py")
FAST = fat._FAST_ARGON2


def catalog_doc():
    return {"Version": "9.99", "Servers": [{"Name": "S", "BrandNewField": "v"}],
            "Networks": [{"Name": "N", "Payload": "p"}]}


class PrimitiveTests(unittest.TestCase):
    def test_aes256_fips197(self):
        key = bytes(range(32))
        block = bytes.fromhex("00112233445566778899aabbccddeeff")
        self.assertEqual(fat._aes256_encrypt_block(key, block).hex(),
                         "8ea2b7ca516745bfeafc49904b496089")

    def test_aes_gcm_pure_vector(self):
        old = fat._FAST_AES
        fat._FAST_AES = False
        try:
            ciphertext, tag = fat._aes_gcm(bytes(32), bytes(12), b"",
                                           bytes(16), decrypt=False)
        finally:
            fat._FAST_AES = old
        self.assertEqual(ciphertext.hex(), "cea7403d4d606b6e074ec5d3baf39d18")
        self.assertEqual(tag.hex(), "d0d1c8a799996bf0265b98b5d48ab919")

    def test_argon2id_pure_matches_reference(self):
        # Cross-checked against argon2-cffi hash_secret_raw (t=3, m=64 KiB).
        self.assertEqual(
            fat._argon2id(b"password", b"somesaltsomesalt", 3, 64, 1, 32).hex(),
            "6164c739a04e17de34a80bee65c6a58f4b8a240cbf5652f4a79e35ae02b7c616")

    def test_count_fields_and_candidate_shape(self):
        self.assertEqual(fat.count_fields(catalog_doc()), 7)
        self.assertTrue(fat._is_field_candidate("A" * 60))
        self.assertFalse(fat._is_field_candidate("short"))
        self.assertFalse(fat._is_field_candidate("A" * 59 + "-"))


@unittest.skipUnless(FAST, "argon2-cffi required for m=8192 round-trips")
class EnvelopeTests(unittest.TestCase):
    def seal(self, doc, password):
        return fat._encrypt_blob(json.dumps(doc).encode(), password,
                                 os.urandom(16), os.urandom(12))

    def test_catalog_current_password(self):
        doc, stats = fat.decode_with_stats(
            self.seal(catalog_doc(), fat.CATALOG_PASSWORD))
        self.assertEqual(doc, catalog_doc())
        self.assertEqual(stats["field_sealed"], 0)

    def test_catalog_legacy_password(self):
        doc = fat.decode(self.seal(catalog_doc(), fat.BUNDLED_PASSWORD),
                         passwords=(fat.BUNDLED_PASSWORD, fat.CATALOG_PASSWORD))
        self.assertEqual(doc["Version"], "9.99")

    def test_field_envelopes_open_and_unknown_keys_kept(self):
        doc = catalog_doc()
        doc["Servers"][0]["ServerIPHost"] = fat._encrypt_blob(
            b"host.example", fat.BUNDLED_PASSWORD, os.urandom(16), os.urandom(12))
        doc["Networks"][0]["Payload"] = fat._encrypt_blob(
            b"", fat.BUNDLED_PASSWORD, os.urandom(16), os.urandom(12))
        out, stats = fat.decode_with_stats(
            self.seal(doc, fat.CATALOG_PASSWORD))
        self.assertEqual(out["Servers"][0]["ServerIPHost"], "host.example")
        self.assertEqual(out["Servers"][0]["BrandNewField"], "v")
        self.assertEqual(out["Networks"][0]["Payload"], "")
        self.assertEqual((stats["field_candidates"], stats["field_opened"],
                          stats["field_sealed"]), (2, 2, 0))

    def test_archivos_current_and_legacy_and_plain(self):
        profile = {"Name": "T", "TunnelType": "SSH", "SNI": "example.com"}
        for password in (archivos.CATALOG_PASSWORD, archivos.BUNDLED_PASSWORD):
            blob = fat._encrypt_blob(json.dumps(profile).encode(), password,
                                     os.urandom(16), os.urandom(12))
            self.assertEqual(archivos.decode(blob), profile)
        self.assertEqual(archivos.decode(json.dumps(profile)), profile)

    def test_run_contract_and_rejects_garbage(self):
        self.assertIsNone(fat.run("not a catalog"))
        self.assertIsNone(archivos.run("not a profile"))
        blob = self.seal(catalog_doc(), fat.CATALOG_PASSWORD)
        self.assertEqual(json.loads(fat.run(blob))["Version"], "9.99")


if __name__ == "__main__":
    unittest.main()
