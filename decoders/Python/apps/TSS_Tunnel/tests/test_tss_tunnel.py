"""Tests for TSS Tunnel TS 1.2090 (com.tss.tunnel, versionCode 18).

Fixtures SYNTHETIC only: TEST-NET hosts (192.0.2.x), fake users and
fake passwords, no real servers, no real credentials, no live blob,
no network. The synthetic catalog blob was built with
tss_tunnel.py's own encrypt path (encrypt_blob + the same credential
encoding the app uses) from synthetic content only -- same approach
as the Custom synthetic .cst fixture, which uses the real static
derivation with synthetic content.
"""
import copy
import json
import os
import re
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import server_catalog_decoder
import tss_tunnel

FIXTURES = os.path.join(os.path.dirname(__file__), "fixtures")


def load_fixture(name, binary=False):
    mode = "rb" if binary else "r"
    with open(os.path.join(FIXTURES, name), mode,
              encoding=None if binary else "utf-8") as fh:
        return fh.read()


def load_synthetic_catalog():
    return json.loads(load_fixture("synthetic_catalog.json"))


class TestSyntheticCatalogBlob(unittest.TestCase):
    def test_positive_fixture_roundtrip(self):
        data = load_fixture("synthetic_catalog.blob", binary=True)
        out = server_catalog_decoder.run(data)
        doc = json.loads(out)
        self.assertEqual(doc["Version"], "99.999-test")
        self.assertEqual(len(doc["Free_servers"]), 2)
        self.assertEqual(len(doc["Premium_servers"]), 1)
        self.assertEqual(len(doc["Payloads"]), 2)
        # Top-level credentials decrypt to the fake shared ones.
        self.assertEqual(doc["Username"], "synthetic-user")
        self.assertEqual(doc["Password"], "synthetic-pass")

    def test_positive_autofill_fills_empty(self):
        data = load_fixture("synthetic_catalog.blob", binary=True)
        doc = json.loads(server_catalog_decoder.run(data))
        # Free server 1 had empty credentials: filled from top-level.
        srv = doc["Free_servers"][0]
        self.assertEqual(srv["username"], "synthetic-user")
        self.assertEqual(srv["password"], "synthetic-pass")
        # Premium server had an empty username but a preset password:
        # username filled, password preserved.
        prem = doc["Premium_servers"][0]
        self.assertEqual(prem["username"], "synthetic-user")
        self.assertEqual(prem["password"], "preset-only-pass")

    def test_positive_autofill_preserves_preset(self):
        data = load_fixture("synthetic_catalog.blob", binary=True)
        doc = json.loads(server_catalog_decoder.run(data))
        # Free server 2 had preset credentials: never overwritten.
        srv = doc["Free_servers"][1]
        self.assertEqual(srv["username"], "preset-user")
        self.assertEqual(srv["password"], "preset-pass")

    def test_positive_autofill_missing_keys(self):
        # Server entries without username/password keys at all are
        # filled too; top-level credentials stay untouched.
        catalog = load_synthetic_catalog()
        catalog["Username"] = "synthetic-user"
        catalog["Password"] = "synthetic-pass"
        for srv in catalog["Free_servers"]:
            srv.pop("username", None)
            srv.pop("password", None)
        out = server_catalog_decoder.autofill_server_credentials(catalog)
        for srv in out["Free_servers"]:
            self.assertEqual(srv["username"], "synthetic-user")
            self.assertEqual(srv["password"], "synthetic-pass")
        self.assertEqual(out["Username"], "synthetic-user")
        self.assertEqual(out["Password"], "synthetic-pass")

    def test_positive_autofill_no_top_level(self):
        # Without top-level credentials there is nothing to fill from
        # and nothing changes (no crash, no invented values).
        catalog = load_synthetic_catalog()
        catalog.pop("Username", None)
        catalog.pop("Password", None)
        before = copy.deepcopy(catalog)
        out = server_catalog_decoder.autofill_server_credentials(catalog)
        self.assertEqual(out, before)

    def test_positive_encrypt_roundtrip(self):
        catalog = load_synthetic_catalog()
        raw = json.dumps(catalog, ensure_ascii=False).encode("utf-8")
        blob = tss_tunnel.encrypt_blob(raw)
        decoded = tss_tunnel.decode_catalog_blob(blob)
        self.assertEqual(decoded["Version"], "99.999-test")
        self.assertEqual(decoded["Username"], "synthetic-user")
        self.assertEqual(decoded["Password"], "synthetic-pass")
        # Round-trip re-encrypt is byte-identical.
        self.assertEqual(tss_tunnel.encrypt_blob(
            tss_tunnel.decrypt_blob_text(blob)), blob)

    def test_positive_ovpn_build_and_parse(self):
        catalog = load_synthetic_catalog()
        server = catalog["Free_servers"][0]
        payload = catalog["Payloads"][0]
        text = tss_tunnel.build_ovpn(server, payload)
        parsed = tss_tunnel.parse_ovpn(text)
        self.assertIn("192.0.2.10 443", parsed["remotes"])
        self.assertIn("192.0.2.11 443", parsed["remotes"])
        self.assertIn("ca", parsed["inline_blocks"])

    def test_negative_empty_input(self):
        with self.assertRaises(ValueError):
            server_catalog_decoder.run(b"")
        with self.assertRaises(ValueError):
            server_catalog_decoder.run(b"   \n")
        with self.assertRaises(ValueError):
            server_catalog_decoder.run(None)

    def test_negative_garbage_blob(self):
        with self.assertRaises(ValueError):
            server_catalog_decoder.run(b"not a base64 xxtea blob!!!")
        with self.assertRaises(ValueError):
            server_catalog_decoder.run(b"AAAAAAAAAAAAAAAAAAAAAAAA")


class TestFixturesSanitized(unittest.TestCase):
    def test_positive_no_real_hosts_or_credentials_in_fixtures(self):
        # No live endpoint host, and no IPv4 literal outside the
        # TEST-NET 192.0.2.0/24 range used by the synthetic catalog.
        ip_re = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b")
        for name in os.listdir(FIXTURES):
            with open(os.path.join(FIXTURES, name), "rb") as fh:
                raw = fh.read()
            text = raw.decode("utf-8", "replace")
            self.assertNotIn("habibipro", text)
            for ip in ip_re.findall(text):
                self.assertTrue(ip.startswith("192.0.2."),
                                "non-TEST-NET IP in fixture %s: %s"
                                % (name, ip))


if __name__ == "__main__":
    unittest.main()
