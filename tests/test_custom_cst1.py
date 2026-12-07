"""Custom 1.4 build 475 (CST1) alongside the old .cst format.

Synthetic vectors sealed in-test with the CST1 inverse
(`encrypt_envelope` / `encode_link`) and the release cert of the
format; no real secret, no real server, no real credential. The old
format is covered by the app's own fixtures (synthetic.cst,
synthetic_links.txt, synthetic_catalog.txt) and by codec.encode_link.
All values are fictitious (test.invalid).

Live status (2026-12-07): the feed migrated to arjienx://C1 links;
batch-31 verification 12 lines, 11 decode, line 8 sealed (HMAC tag
mismatch with every known cert, excluded, never investigated);
re-checked ~02:20, 13 lines, 0 open with the release cert (the feed
rotates). The decoder therefore SKIPS sealed lines instead of
failing the catalog (decode_catalog_bytes counts them in
"unresolved"). Real .cst files still decode (batch 31, 2/2).
Adapted from the dossier tests
(analysis/xyz.arjienx.custom/455/tests/test_cst1.py, 11/11) plus
integration coverage through codec / file_decoder / text_decoder /
server_catalog_decoder / engine.
"""
import json
import unittest
from pathlib import Path

from cloud.workers.python import engine
from cloud.workers.python.engine import DecodeFailure
from decoders.Python.apps.Custom import codec
from decoders.Python.apps.Custom import cst1_decoder as cst
from decoders.Python.apps.Custom import file_decoder
from decoders.Python.apps.Custom import server_catalog_decoder
from decoders.Python.apps.Custom import text_decoder

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "decoders/Python/apps/Custom/tests/fixtures"


def synthetic_profile() -> dict:
    return {
        "version": 5,
        "remarks": "SYNTHETIC",
        "binaryName": "synthetic",
        "locked": False,
        "tunnel": {"enabled": True, "type": "XRAY", "useBackend": False},
    }


def load_fixture(name):
    with open(FIXTURES / name, encoding="utf-8") as fh:
        return json.load(fh)


class Cst1Tests(unittest.TestCase):
    def test_positive_envelope_roundtrip(self):
        doc = synthetic_profile()
        text = json.dumps(doc, ensure_ascii=False)
        blob = cst.encrypt_envelope(text)
        self.assertEqual(cst.decrypt_cst_bytes(blob), text)

    def test_positive_link_roundtrip(self):
        doc = synthetic_profile()
        link = cst.encode_link(doc)
        self.assertTrue(link.startswith("arjienx://C1"))
        self.assertEqual(cst.decode_link(link), doc)

    def test_positive_cst_is_link_envelope(self):
        # A .cst file holds one envelope whose text is a C1 link.
        doc = synthetic_profile()
        link = cst.encode_link(doc)
        blob = cst.encrypt_envelope(link)
        self.assertEqual(cst.decrypt_text(cst.decrypt_cst_bytes(blob)), doc)

    def test_negative_tampered_tag_rejected(self):
        doc = synthetic_profile()
        blob = bytearray(cst.encrypt_envelope(json.dumps(doc)))
        blob[-1] ^= 0xFF
        with self.assertRaises(ValueError):
            cst.decrypt_cst_bytes(bytes(blob))

    def test_negative_tampered_ciphertext_rejected(self):
        doc = synthetic_profile()
        blob = bytearray(cst.encrypt_envelope(json.dumps(doc)))
        blob[50] ^= 0xFF
        with self.assertRaises(ValueError):
            cst.decrypt_cst_bytes(bytes(blob))

    def test_negative_wrong_magic_rejected(self):
        doc = synthetic_profile()
        blob = bytearray(cst.encrypt_envelope(json.dumps(doc)))
        blob[0:4] = b"XXXX"
        with self.assertRaises(ValueError):
            cst.decrypt_cst_bytes(bytes(blob))

    def test_negative_truncated_rejected(self):
        doc = synthetic_profile()
        blob = cst.encrypt_envelope(json.dumps(doc))
        with self.assertRaises(ValueError):
            cst.decrypt_cst_bytes(blob[:40])

    def test_negative_wrong_cert_rejected(self):
        # Sealed under another cert: the release cert cannot open it.
        doc = synthetic_profile()
        blob = cst.encrypt_envelope(json.dumps(doc))
        with self.assertRaises(ValueError):
            cst.decrypt_cst_bytes(blob, cert="00" * 32)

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


class CodecIntegrationTests(unittest.TestCase):
    def test_positive_codec_dispatches_cst1_file(self):
        doc = synthetic_profile()
        link = cst.encode_link(doc)
        blob = cst.encrypt_envelope(link)
        self.assertEqual(codec.decrypt_cst_bytes(blob), link)

    def test_positive_codec_dispatches_c1_link(self):
        doc = synthetic_profile()
        self.assertEqual(codec.decode_link(cst.encode_link(doc)), doc)

    def test_positive_codec_still_decodes_old_links(self):
        doc = synthetic_profile()
        old = codec.encode_link(doc, scheme="arjienx", level=1)
        self.assertTrue(old.startswith("arjienx://z1"))
        self.assertEqual(codec.decode_link(old), doc)

    def test_positive_catalog_skips_sealed_line(self):
        # 2 good C1 links + 1 sealed (wrong cert) + 1 old z-link:
        # 3 profiles, 1 unresolved, no abort.
        good = cst.encode_link(synthetic_profile())
        sealed = cst.encode_link(synthetic_profile(), cert="00" * 32)
        old = codec.encode_link(synthetic_profile(), scheme="dnstt", level=2)
        feed = "\n".join([good, sealed, old]) + "\n"
        cat = codec.decode_catalog_bytes(feed.encode("utf-8"))
        self.assertEqual(len(cat["links"]), 3)
        self.assertEqual(len(cat["profiles"]), 2)
        self.assertEqual(cat["unresolved"], 1)

    def test_negative_catalog_all_sealed_raises_in_server_decoder(self):
        sealed = cst.encode_link(synthetic_profile(), cert="00" * 32)
        with self.assertRaises(ValueError):
            server_catalog_decoder.run((sealed + "\n").encode("utf-8"))

    def test_positive_server_decoder_mixed_feed(self):
        good = cst.encode_link(synthetic_profile())
        sealed = cst.encode_link(synthetic_profile(), cert="00" * 32)
        old = codec.encode_link(synthetic_profile(), scheme="arjienx", level=1)
        feed = "\n".join([good, sealed, old]) + "\n"
        out = json.loads(server_catalog_decoder.run(feed.encode("utf-8")))
        self.assertEqual(len(out["profiles"]), 2)

    def test_positive_old_cst_fixture_still_opens(self):
        data = (FIXTURES / "synthetic.cst").read_bytes()
        doc = file_decoder.decode_file_bytes(data)
        self.assertIsNotNone(doc)
        self.assertIn("profiles", doc)

    def test_positive_cst1_via_file_decoder(self):
        doc = synthetic_profile()
        blob = cst.encrypt_envelope(cst.encode_link(doc))
        out = file_decoder.decode_file_bytes(blob)
        self.assertIsNotNone(out)
        self.assertEqual(len(out["profiles"]), 1)
        self.assertEqual(out["profiles"][0]["remarks"], "SYNTHETIC")

    def test_negative_tampered_cst1_via_file_decoder(self):
        doc = synthetic_profile()
        blob = bytearray(cst.encrypt_envelope(cst.encode_link(doc)))
        blob[-1] ^= 0xFF
        self.assertIsNone(file_decoder.decode_file_bytes(bytes(blob)))

    def test_positive_c1_via_text_decoder(self):
        doc = synthetic_profile()
        out = text_decoder.decode_text(cst.encode_link(doc))
        self.assertIsNotNone(out)
        parsed = json.loads(out)
        self.assertEqual(len(parsed["profiles"]), 1)
        self.assertEqual(parsed["profiles"][0]["remarks"], "SYNTHETIC")

    def test_engine_cst_file_route(self):
        doc = synthetic_profile()
        blob = cst.encrypt_envelope(cst.encode_link(doc))
        result = engine.decode_file("cst", blob)
        self.assertEqual(len(result["structuredJson"]["profiles"]), 1)

    def test_engine_old_cst_fixture_still_opens(self):
        data = (FIXTURES / "synthetic.cst").read_bytes()
        result = engine.decode_file("cst", data)
        self.assertIn("profiles", result["structuredJson"])


if __name__ == "__main__":
    unittest.main()
