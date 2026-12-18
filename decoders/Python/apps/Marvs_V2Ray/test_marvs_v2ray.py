#!/usr/bin/env python3
"""RH Tunnel Secure (Marvs V2Ray) RHV1: generic field scan regression tests.

Synthetic envelopes sealed with the real field method (Argon2id +
AES-256-GCM, KEY_BUNDLED/KEY_ALT). No network, no real credentials.
Run with the fast crypto path (argon2-cffi + PyCryptodome); the
decode_fields tests skip without it.
"""
from __future__ import annotations

import json
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import Marvs_V2Ray as catalog  # noqa: E402
import Marvs_V2Ray_archivos as files  # noqa: E402


def seal(text: str, password: bytes | None = None) -> str:
    """Seal with the real EO method; fast path when available (the pure
    stdlib Argon2id takes ~15-20 s per envelope)."""
    password = catalog.KEY_BUNDLED if password is None else password
    salt, nonce = os.urandom(16), os.urandom(12)
    if catalog._FAST_CRYPTO:
        import base64

        from argon2.low_level import Type, hash_secret_raw
        from Crypto.Cipher import AES

        key = hash_secret_raw(password, salt, time_cost=catalog.ARGON_TIME,
                              memory_cost=catalog.ARGON_MEMORY_KIB,
                              parallelism=catalog.ARGON_THREADS,
                              hash_len=catalog.ARGON_KEY_LEN,
                              type=Type.ID, version=19)
        cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
        cipher.update(salt)
        ct, tag = cipher.encrypt_and_digest(text.encode("utf-8"))
        return base64.b64encode(salt + nonce + ct + tag).decode("ascii")
    return catalog._encrypt_blob(text.encode("utf-8"), password, salt, nonce)


class PredicateTest(unittest.TestCase):
    def test_plain_lookalikes_are_not_envelopes(self):
        self.assertFalse(catalog._is_field_envelope("a" * 64, "SlowDNSKey"))
        # V2rayUUID holds short real envelopes in this app: no exclusion.
        self.assertTrue(catalog._is_field_envelope(seal("u"), "V2rayUUID"))
        self.assertFalse(catalog._is_field_envelope("short"))
        self.assertFalse(catalog._is_field_envelope("A" * 61))  # not %4
        self.assertFalse(files._is_field_envelope("b" * 64, "SlowDNSKey"))

    def test_sealed_value_is_envelope(self):
        self.assertTrue(catalog._is_field_envelope(seal("hola"), "Payload"))


@unittest.skipUnless(catalog._FAST_CRYPTO, "fast crypto required")
class GenericScanTest(unittest.TestCase):
    def test_unknown_and_nested_fields_open_nothing_dropped(self):
        doc = {
            "Version": "9.99",
            "DefaultOVPNCert": seal("cert"),
            "Servers": [{"Name": "S1", "ServerIPHost": seal("203.0.113.7"),
                         "FutureField": seal("nuevo"),
                         "SlowDNSKey": "c" * 64}],
            "Networks": [{"Name": "N1", "Payload": seal("GET / HTTP/1.1"),
                          "Nested": {"Deep": [seal("profundo")]}}],
        }
        out, stats = catalog.decode_fields(doc, workers=1, strict=False)
        self.assertEqual(stats["unique"], 5)
        self.assertEqual(stats["decoded"], 5)
        self.assertEqual(stats["failed"], 0)
        self.assertEqual(stats["locations"], 5)
        self.assertEqual(out["Servers"][0]["FutureField"], "nuevo")
        self.assertEqual(out["Servers"][0]["SlowDNSKey"], "c" * 64)
        self.assertEqual(out["Networks"][0]["Nested"]["Deep"][0], "profundo")
        self.assertEqual(out["Version"], "9.99")

    def test_sealed_field_reported_not_hidden(self):
        bad = seal("x")[:-8] + "AAAAAAAA"
        doc = {"Version": "9.99", "Servers": [{"FutureField": bad}],
               "Networks": []}
        out, stats = catalog.decode_fields(doc, workers=1, strict=False)
        self.assertEqual(stats["failed"], 1)
        self.assertEqual(stats["failed_fields"], ["Servers[0].FutureField"])
        self.assertEqual(out["Servers"][0]["FutureField"], bad)


@unittest.skipUnless(catalog._FAST_CRYPTO, "fast crypto required")
class FileProfileTest(unittest.TestCase):
    def test_nested_profile_fields_open(self):
        profile = {"Name": "P1", "Payload": seal("payload"),
                   "Extra": {"List": [seal("uno"), "plano"]},
                   "SlowDNSKey": "d" * 64}
        blob = seal(json.dumps(profile), files.KEY_FILE)
        # Export inserts one marker letter at Base64 index 3.
        exported = blob[:3] + "Q" + blob[3:]
        out = files.decode(exported)
        self.assertEqual(out["Payload"], "payload")
        self.assertEqual(out["Extra"]["List"], ["uno", "plano"])
        self.assertEqual(out["SlowDNSKey"], "d" * 64)


if __name__ == "__main__":
    unittest.main()
