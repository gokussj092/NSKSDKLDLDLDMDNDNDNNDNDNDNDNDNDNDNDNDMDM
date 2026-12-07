"""Tests del formato CST1 de Custom 1.4 (build 475).

Vectores SINTETICOS sellados en tiempo de test con la derivacion
CST1 (cert release del formato, no credenciales); ningun secreto
real, ningun servidor real. El sobre se sella con el inverso
propio del decoder (`encrypt_envelope`) y el enlace con
`encode_link`. Todos los valores son ficticios (test.invalid).
"""
import base64
import json
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))

import cst1_decoder as cst

FIXTURES = os.path.join(os.path.dirname(__file__), "fixtures")


def load_fixture(name):
    with open(os.path.join(FIXTURES, name), encoding="utf-8") as fh:
        return json.load(fh)


class TestCst1(unittest.TestCase):
    def test_positive_envelope_roundtrip(self):
        doc = load_fixture("synthetic_profile.json")
        text = json.dumps(doc, ensure_ascii=False)
        blob = cst.encrypt_envelope(text)
        self.assertEqual(cst.decrypt_cst_bytes(blob), text)

    def test_positive_link_roundtrip(self):
        doc = load_fixture("synthetic_profile.json")
        link = cst.encode_link(doc)
        self.assertTrue(link.startswith("arjienx://C1"))
        self.assertEqual(cst.decode_link(link), doc)

    def test_positive_cst_is_link_envelope(self):
        # A .cst file holds one envelope whose text is a C1 link.
        doc = load_fixture("synthetic_profile.json")
        link = cst.encode_link(doc)
        blob = cst.encrypt_envelope(link)
        self.assertEqual(cst.decrypt_text(cst.decrypt_cst_bytes(blob)), doc)

    def test_negative_tampered_tag_rejected(self):
        doc = load_fixture("synthetic_profile.json")
        blob = bytearray(cst.encrypt_envelope(json.dumps(doc)))
        blob[-1] ^= 0xFF
        with self.assertRaises(ValueError):
            cst.decrypt_cst_bytes(bytes(blob))

    def test_negative_tampered_ciphertext_rejected(self):
        doc = load_fixture("synthetic_profile.json")
        blob = bytearray(cst.encrypt_envelope(json.dumps(doc)))
        blob[50] ^= 0xFF
        with self.assertRaises(ValueError):
            cst.decrypt_cst_bytes(bytes(blob))

    def test_negative_wrong_magic_rejected(self):
        doc = load_fixture("synthetic_profile.json")
        blob = bytearray(cst.encrypt_envelope(json.dumps(doc)))
        blob[0:4] = b"XXXX"
        with self.assertRaises(ValueError):
            cst.decrypt_cst_bytes(bytes(blob))

    def test_negative_truncated_rejected(self):
        doc = load_fixture("synthetic_profile.json")
        blob = cst.encrypt_envelope(json.dumps(doc))
        with self.assertRaises(ValueError):
            cst.decrypt_cst_bytes(blob[:40])

    def test_negative_wrong_cert_rejected(self):
        doc = load_fixture("synthetic_profile.json")
        blob = cst.encrypt_envelope(json.dumps(doc))
        with self.assertRaises(ValueError):
            cst.decrypt_cst_bytes(
                blob, cert="00" * 32)

    def test_negative_old_format_magic_rejected(self):
        # The old CC 5A E1 07 envelope is not a CST1 envelope.
        blob = bytes.fromhex("cc5ae107") + b"\x01" + b"\x00" * 64
        with self.assertRaises(ValueError):
            cst.decrypt_cst_bytes(blob)

    def test_negative_bad_link_rejected(self):
        with self.assertRaises(ValueError):
            cst.decode_link("arjienx://z1AAAA")
        with self.assertRaises(ValueError):
            cst.decode_link("arjienx://C1!!!not-base64!!!")

    def test_fixture_schema(self):
        doc = load_fixture("synthetic_profile.json")
        self.assertEqual(doc["version"], 5)
        self.assertEqual(doc["remarks"], "SYNTHETIC")


if __name__ == "__main__":
    unittest.main()
