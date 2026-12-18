"""Tests for Custom v1.4 (xyz.arjienx.custom, versionCode 525).

Vectors SYNTHETIC only: TEST-NET hosts (192.0.2.x), test users and
test passwords, no real servers, no real credentials, no network.
The .cst fixtures were built with codec.encrypt_cst() from synthetic
links (the .cst master key is static, so the fixture uses the real
derivation with synthetic content only -- same approach as the
Surya synthetic .st fixture, which uses its TEST-ONLY label).
"""
import json
import os
import subprocess
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import codec
import cst1_decoder
import file_decoder
import server_catalog_decoder
import text_decoder

FIXTURES = os.path.join(os.path.dirname(__file__), "fixtures")
VENV_PYTHON = os.path.expanduser("~/workspace/http-custom-update/venv/bin/python")


def load_fixture(name, binary=False):
    mode = "rb" if binary else "r"
    with open(os.path.join(FIXTURES, name), mode,
              encoding=None if binary else "utf-8") as fh:
        return fh.read()


def load_profile():
    return json.loads(load_fixture("synthetic_profile.json"))


class TestProprietaryLinks(unittest.TestCase):
    def test_positive_link_roundtrip_all_levels(self):
        profile = load_profile()
        for level in (1, 2, 3, 4, 5, 6):
            link = codec.encode_link(profile, "arjienx", level)
            self.assertEqual(codec.decode_link(link), profile)

    def test_positive_link_all_three_forms(self):
        profile = load_profile()
        zform = codec.encode_link(profile, "custom", 1)
        self.assertEqual(codec.decode_link(zform), profile)
        # Digit-only form: Base64url + XOR, no inflate.
        import base64
        raw = json.dumps(profile, separators=(",", ":"),
                         ensure_ascii=False).encode("utf-8")
        digit = "dnstt://" + "3" + base64.urlsafe_b64encode(
            bytes(b ^ 3 for b in raw)).decode().rstrip("=")
        self.assertEqual(codec.decode_link(digit), profile)
        # Bare Base64 form: no prefix at all.
        bare = "slipstream://" + base64.urlsafe_b64encode(raw).decode().rstrip("=")
        self.assertEqual(codec.decode_link(bare), profile)

    def test_positive_link_all_four_schemes(self):
        profile = load_profile()
        for scheme in ("arjienx", "custom", "dnstt", "slipstream"):
            link = codec.encode_link(profile, scheme, 1)
            self.assertEqual(codec.decode_link(link), profile)
            self.assertEqual(codec.classify_link(link), "proprietary")

    def test_positive_xray_identified_only(self):
        token = "vless://00000000-0000-4000-8000-000000000000@192.0.2.40:443"
        self.assertEqual(codec.classify_link(token), "xray")
        with self.assertRaises(ValueError):
            codec.decode_link(token)

    def test_negative_garbage_link(self):
        with self.assertRaises(ValueError):
            codec.decode_link("arjienx://not-base64!!!")
        with self.assertRaises(ValueError):
            codec.decode_link("https://example.com/not-a-link")


class TestCstFile(unittest.TestCase):
    def test_positive_fixture_decrypts(self):
        blob = load_fixture("synthetic.cst", binary=True)
        self.assertTrue(blob.startswith(codec.CST_MAGIC + b"\x01"))
        text = codec.decrypt_cst_bytes(blob)
        profile = codec.decode_link(text.strip())
        self.assertEqual(profile["r"], "synthetic test - gtm")
        self.assertEqual(profile["s"]["h"], "192.0.2.10")

    def test_positive_cst_roundtrip(self):
        profile = load_profile()
        link = codec.encode_link(profile, "arjienx", 2)
        blob = codec.encrypt_cst(link)
        self.assertEqual(codec.decrypt_cst_bytes(blob), link)

    def test_positive_file_decoder_fixture(self):
        blob = load_fixture("synthetic.cst", binary=True)
        doc = file_decoder.decode_file_bytes(blob)
        self.assertIsNotNone(doc)
        self.assertEqual(doc["app"], "Custom")
        self.assertEqual(doc["package"], "xyz.arjienx.custom")
        self.assertEqual(doc["versionCode"], 525)
        self.assertEqual(len(doc["profiles"]), 1)
        self.assertEqual(doc["profiles"][0]["s"]["h"], "192.0.2.10")
        self.assertEqual(doc["errors"], [])

    def test_positive_file_decoder_multi_link(self):
        # "ONE .CST FILE" shape (unconfirmed in the app): several links,
        # one per line, in a single .cst.
        blob = load_fixture("synthetic_multi.cst", binary=True)
        doc = file_decoder.decode_file_bytes(blob)
        self.assertIsNotNone(doc)
        self.assertEqual(len(doc["profiles"]), 2)
        self.assertEqual([p["r"] for p in doc["profiles"]],
                         ["synthetic test - gtm", "synthetic test - dnstt"])

    def test_positive_file_decoder_plain_text(self):
        # The app falls back to plain text on import (o/wb.java f()).
        data = load_fixture("synthetic_links.txt", binary=True)
        doc = file_decoder.decode_file_bytes(data)
        self.assertIsNotNone(doc)
        # Two proprietary links decode; the vless:// line is skipped
        # (SP-DECODE generics cover Xray links).
        self.assertEqual(len(doc["profiles"]), 2)

    def test_negative_truncated_cst(self):
        self.assertIsNone(
            file_decoder.decode_file_bytes(load_fixture("truncated.cst", binary=True)))

    def test_negative_garbage_bytes(self):
        self.assertIsNone(file_decoder.decode_file_bytes(b"\x00" * 64))
        self.assertIsNone(file_decoder.decode_file_bytes(b""))
        self.assertIsNone(file_decoder.decode_file_bytes(b"not a link at all"))

    def test_negative_wrong_version(self):
        blob = bytearray(load_fixture("synthetic.cst", binary=True))
        blob[4] = 0x02
        self.assertIsNone(file_decoder.decode_file_bytes(bytes(blob)))

    def test_positive_file_decoder_cli(self):
        path = os.path.join(FIXTURES, "synthetic.cst")
        proc = subprocess.run(
            [sys.executable,
             os.path.join(os.path.dirname(__file__), "..", "file_decoder.py"),
             path], capture_output=True, text=True, timeout=60)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        doc = json.loads(proc.stdout)
        self.assertEqual(doc["profiles"][0]["r"], "synthetic test - gtm")


class TestTextDecoder(unittest.TestCase):
    def test_positive_all_schemes(self):
        profile = load_profile()
        for scheme in ("arjienx", "custom", "dnstt", "slipstream"):
            link = codec.encode_link(profile, scheme, 1)
            self.assertEqual(text_decoder.identify(link), scheme + "://")
            out = text_decoder.decode_text(link)
            self.assertIsNotNone(out)
            doc = json.loads(out)
            self.assertEqual(doc["profiles"][0], profile)
            self.assertEqual(doc["versionCode"], 525)

    def test_positive_file_decoder_decode_text_shares_impl(self):
        profile = load_profile()
        link = codec.encode_link(profile, "arjienx", 1)
        self.assertEqual(file_decoder.decode_text(link),
                         text_decoder.decode_text(link))

    def test_negative_unknown_scheme_returns_none(self):
        self.assertIsNone(text_decoder.decode_text("vless://example"))
        self.assertIsNone(text_decoder.decode_text("hello world"))
        self.assertIsNone(file_decoder.decode_text("vless://example"))

    def test_negative_malformed_proprietary_link(self):
        with self.assertRaises(text_decoder.DecodeError):
            text_decoder.decode_text("arjienx://not-base64!!!")


class TestCatalogDecoder(unittest.TestCase):
    def test_positive_synthetic_catalog(self):
        data = load_fixture("synthetic_catalog.txt", binary=True)
        out = server_catalog_decoder.run(data)
        doc = json.loads(out)
        self.assertEqual(set(doc), {"app", "package", "versionName",
                                    "versionCode", "profiles"})
        self.assertEqual(len(doc["profiles"]), 3)
        self.assertEqual([p["r"] for p in doc["profiles"]],
                         ["synthetic test - gtm", "synthetic test - dnstt",
                          "synthetic test - slipstream"])
        # No download APIs, no diagnostics, no raw text in the result.
        self.assertNotIn("url", json.dumps(doc).lower())
        self.assertNotIn("raw_text", out)

    def test_negative_empty_and_linkless(self):
        with self.assertRaises(ValueError):
            server_catalog_decoder.run(b"")
        with self.assertRaises(ValueError):
            server_catalog_decoder.run(b"no links here\n")


class TestFixturesSanitized(unittest.TestCase):
    def test_positive_no_real_hosts_in_fixtures(self):
        for name in os.listdir(FIXTURES):
            with open(os.path.join(FIXTURES, name), "rb") as fh:
                raw = fh.read()
            text = raw.decode("utf-8", "replace")
            self.assertNotIn("surf2sawa", text)
            self.assertNotIn("mypocketdoctor", text)
            self.assertNotIn("xkyun", text)


class TestCst1Build525(unittest.TestCase):
    """Build 525: flags byte, rotated second table, dot metadata."""

    def test_positive_525_envelope_roundtrip(self):
        blob = cst1_decoder.encrypt_envelope("arjienx://C1synthetic", flags=3)
        self.assertEqual(blob[4], 3)
        self.assertEqual(cst1_decoder.decrypt_cst_bytes(blob),
                         "arjienx://C1synthetic")

    def test_positive_525_link_with_metadata_roundtrip(self):
        obj = {"version": 6, "remarks": "synthetic", "locked": True,
               "tunnel": {"enabled": True, "type": "XRAY"},
               "linkMetadata": {"remarks": "synthetic", "binaryName": "",
                                "tunnel": {"enabled": True, "type": "XRAY",
                                           "username": "", "password": ""}}}
        link = cst1_decoder.encode_link(obj)
        self.assertIn(".", link)
        self.assertEqual(cst1_decoder.decode_link(link), obj)
        self.assertEqual(codec.decode_link(link), obj)

    def test_positive_475_envelope_still_opens(self):
        # Seal with the 475 layout/table, open with the 525 decoder.
        import os as _os
        salt, iv = _os.urandom(16), _os.urandom(16)
        k1, k2 = cst1_decoder.derive_keys(
            cst1_decoder.CERT_SHA256_HEX, cst1_decoder.PACKAGE, salt,
            cst1_decoder._TABLE_B_475)
        ct = cst1_decoder._aes_ctr(k1, iv, b"legacy-475")
        blob = b"CST1" + salt + iv + ct
        blob += cst1_decoder._hmac(k2, blob)
        self.assertEqual(cst1_decoder.decrypt_envelope(blob), b"legacy-475")


if __name__ == "__main__":
    unittest.main()
