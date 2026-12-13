#!/usr/bin/env python3
"""Tests HANA PRO VPN 5.0 (sinteticos; sin red ni muestras reales).

La muestra real .hana y el catalogo vivo se verificaron en el lote
(ver README.md); aqui solo round-trips y vectores conocidos.
"""
import base64
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import hana_pro as h


class TestHanaPro(unittest.TestCase):
    def test_self_test(self):
        self.assertEqual(h._self_test(), 0)

    def test_hana_round_trip(self):
        profile = {"Payload": "GET / HTTP/1.1", "SNIHost": "example.com",
                   "NoobDev": 5, "RootBlock": True}
        self.assertEqual(h.decode_hana(h.encode_hana(profile)), profile)

    def test_hana_inner_mode0_field(self):
        sealed = base64.b64encode(
            h.mode_encrypt(0, b"GET / HTTP/1.1[crlf]Host: [host][crlf][crlf]")
        ).decode("ascii")
        opened = h.decode_hana(h.encode_hana({"Payload": sealed}))
        self.assertEqual(opened["Payload"],
                         "GET / HTTP/1.1[crlf]Host: [host][crlf][crlf]")

    def test_hana_wrong_prefix_rejected(self):
        blob = base64.b64encode(
            h.mode_encrypt(1, b"OTRA APP{\"a\":1}")).decode("ascii")
        with self.assertRaises(h.DecodeError):
            h.decode_hana(blob)

    def test_hana_not_base64_rejected(self):
        with self.assertRaises(h.DecodeError):
            h.decode_hana("!!! no es base64 !!!")

    def test_catalog_output_drops_download_apis(self):
        doc = {"Servers": [], "DefUpdateURL": "x", "updater": "y",
               "cardLink": "z", "Banner_ID": "b", "Version": "7.6.3"}
        out = h.catalog_output(doc)
        self.assertEqual(out, {"Servers": [], "Version": "7.6.3"})

    def test_modes_round_trip(self):
        sample = b'{"Name":"TEST","Flag":"ma"}'
        for mode in (0, 1, 3, 4, 5):
            self.assertEqual(h.mode_decrypt(mode, h.mode_encrypt(mode, sample)),
                             sample)


if __name__ == "__main__":
    unittest.main()
