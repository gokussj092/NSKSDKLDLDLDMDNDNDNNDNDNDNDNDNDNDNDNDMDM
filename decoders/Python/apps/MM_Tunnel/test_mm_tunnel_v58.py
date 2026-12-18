"""MM Tunnel v1.12.14.1 (code 58) rotation: synthetic round-trips.

Rotated core: live/export FILE_SECRET at Argon2id m=1024, asset/field
FIELD_SECRET_NEW at m=1024; pre-rotation combos (m=16384) must still
open. No real catalog/profile values are used here.
"""
import json
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import Marvs_UDP as catalog
import Marvs_UDP_archivos as archivos
import codec

PROFILE = {"Name": "Synthetic", "TunnelType": "SSH",
           "Payload": "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n",
           "SNI": "example.com", "SlowDNSKey": "ab" * 32,
           "UnknownKey": {"keep": [1, True, None]}}
CATALOG = {"Version": "9.99", "Servers": [{"Name": "S", "SlowDNSKey": "cd" * 32}],
           "Networks": [{"Name": "N", "Payload": "plain"}]}


def exported(doc, password, memory):
    blob = catalog._encrypt_blob(json.dumps(doc).encode(), password,
                                 os.urandom(16), os.urandom(12), memory)
    return blob[:3] + "Q" + blob[3:]


class RotationTests(unittest.TestCase):
    def test_rotated_export_opens_file_route(self):
        wire = exported(PROFILE, catalog.FILE_SECRET, catalog.ARGON_MEMORY_KIB_NEW)
        self.assertEqual(codec.decode_file(wire.encode()), PROFILE)
        doc, key = archivos.decode_with_key(wire)
        self.assertEqual((doc, key), (PROFILE, "FILE"))

    def test_pre_rotation_export_still_opens(self):
        wire = exported(PROFILE, catalog.FILE_SECRET, catalog.ARGON_MEMORY_KIB)
        self.assertEqual(codec.decode_file(wire.encode()), PROFILE)

    def test_rotated_asset_and_old_asset_open(self):
        for password, memory in ((catalog.FIELD_SECRET_NEW, catalog.ARGON_MEMORY_KIB_NEW),
                                 (catalog.FIELD_SECRET, catalog.ARGON_MEMORY_KIB)):
            blob = catalog._encrypt_blob(json.dumps(CATALOG).encode(), password,
                                         os.urandom(16), os.urandom(12), memory)
            doc, key = catalog.decode_with_key(blob)[:2]
            self.assertEqual((doc, key), (CATALOG, "FIELD"))

    def test_rotated_field_envelope_and_hex64_plaintext(self):
        field = catalog._encrypt_blob(b"secret-value", catalog.FIELD_SECRET_NEW,
                                      os.urandom(16), os.urandom(12),
                                      catalog.ARGON_MEMORY_KIB_NEW)
        doc = {"Version": "9.99", "Servers": [],
               "Networks": [{"Payload": field, "SlowDNSKey": "ef" * 32,
                             "Odd": {"Nested": field}}]}
        out, stats = catalog.decode_fields(doc, workers=1, strict=True)
        self.assertEqual(stats, {"unique": 1, "decoded": 1, "failed": 0,
                                 "failed_fields": []})
        self.assertEqual(out["Networks"][0]["Payload"], "secret-value")
        self.assertEqual(out["Networks"][0]["Odd"]["Nested"], "secret-value")
        self.assertEqual(out["Networks"][0]["SlowDNSKey"], "ef" * 32)

    def test_sealed_field_counted_not_dropped(self):
        doc = {"Version": "9.99", "Servers": [],
               "Networks": [{"Payload": "A" * 80}]}
        out, stats = catalog.decode_fields(doc, workers=1, strict=False)
        self.assertEqual(stats["failed"], 1)
        self.assertEqual(out["Networks"][0]["Payload"], "A" * 80)

    def test_plain_json_profile_preserved(self):
        self.assertEqual(codec.decode_file(json.dumps(PROFILE).encode()), PROFILE)


if __name__ == "__main__":
    unittest.main()
