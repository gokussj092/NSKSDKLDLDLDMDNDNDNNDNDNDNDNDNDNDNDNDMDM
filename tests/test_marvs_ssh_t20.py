"""Marvs SSH / T20-VPN: index-3 marker letter + EO field envelopes.

Synthetic documents plus the saved 2026-11-14 live body
(catalog_sample.b64). No network, no credential values asserted: the
sample test checks only key name, Version and record counts.
"""
import base64
import json
import os
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from cloud.workers.python.supplied_bridge import BY_ID, catalog, load

MODULE = load(BY_ID["marvs-ssh"])
FILE_MODULE = load(BY_ID["marvs-ssh"], "fileModule")
APP_DIR = ROOT / "decoders/Python/apps/Marvs_SSH"


def seal_field(plaintext: str) -> str:
    """EO field envelope under K2, exactly as the catalog carries them."""
    from argon2.low_level import Type, hash_secret_raw
    from Crypto.Cipher import AES
    salt, nonce = os.urandom(16), os.urandom(12)
    key = hash_secret_raw(MODULE.KEY_BUNDLED, salt, 3, 8192, 1, 32, Type.ID, 19)
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    cipher.update(salt)
    ciphertext, tag = cipher.encrypt_and_digest(plaintext.encode("utf-8"))
    return base64.b64encode(salt + nonce + ciphertext + tag).decode("ascii")


def seal_catalog(doc: dict, marker: bool = True) -> str:
    plain = json.dumps(doc, ensure_ascii=False).encode("utf-8")
    blob = MODULE._encrypt_blob(plain, MODULE.KEY_LIVE, os.urandom(16), os.urandom(12))
    if marker:
        blob = blob[:3] + "Q" + blob[3:]
    return blob


def synthetic_doc() -> dict:
    return {
        "Version": "9.99",
        "DefaultOVPNCert": "-----BEGIN CERTIFICATE-----\nsynthetic\n-----END CERTIFICATE-----\n",
        "Servers": [{
            "Name": "Synthetic Server",
            "ServerIPHost": seal_field("server.example.invalid"),
            "OVPNUser": seal_field("synthetic-user"),
            "TrojanPass": "",
        }],
        "Networks": [
            {"Name": "Sealed Net",
             "Payload": seal_field("GET / HTTP/1.1\r\nHost: example.invalid\r\n\r\n"),
             "SNI": seal_field("sni.example.invalid")},
            {"Name": "Plain Net",
             "Payload": "GET / HTTP/1.1\r\nHost: plain.example.invalid\r\n\r\n",
             "V2rayConfig": "{\"synthetic\": true}"},
        ],
    }


@unittest.skipUnless(MODULE._FAST_CRYPTO, "argon2-cffi/PyCryptodome required")
class MarvsSshT20Tests(unittest.TestCase):
    def test_saved_live_sample_opens_with_marker_removed(self):
        raw = (APP_DIR / "catalog_sample.b64").read_bytes()
        doc, key = MODULE.decode_with_key(raw)
        self.assertEqual(key, "K1")
        self.assertEqual(doc["Version"], "4.87")
        self.assertEqual(len(doc["Servers"]), 25)
        self.assertEqual(len(doc["Networks"]), 248)

    def test_marker_candidate_is_tried_first(self):
        marked = seal_catalog(synthetic_doc())
        self.assertEqual(len(marked) % 4, 1)
        candidates = MODULE._base64_candidates(marked)
        plain, key = MODULE.decrypt_envelope(candidates[0])
        self.assertEqual(key, "K1")
        self.assertEqual(json.loads(plain)["Version"], "9.99")

    def test_unmarked_envelope_still_opens(self):
        doc, key = MODULE.decode_with_key(seal_catalog(synthetic_doc(), marker=False))
        self.assertEqual((key, doc["Version"]), ("K1", "9.99"))

    def test_decode_fields_opens_sealed_and_preserves_plain(self):
        decoded, stats = MODULE.decode_fields(synthetic_doc(), workers=1, strict=True)
        self.assertEqual(stats, {"unique": 4, "decoded": 4, "failed": 0,
                                 "failed_unique": 0, "locations": 4,
                                 "failed_fields": []})
        self.assertEqual(decoded["Servers"][0]["ServerIPHost"], "server.example.invalid")
        self.assertEqual(decoded["Servers"][0]["OVPNUser"], "synthetic-user")
        self.assertIn("example.invalid", decoded["Networks"][0]["Payload"])
        self.assertEqual(decoded["Networks"][0]["SNI"], "sni.example.invalid")
        # Plain network and plain certificate stay byte-identical.
        self.assertIn("plain.example.invalid", decoded["Networks"][1]["Payload"])
        self.assertEqual(decoded["Networks"][1]["V2rayConfig"], "{\"synthetic\": true}")
        self.assertTrue(decoded["DefaultOVPNCert"].startswith("-----BEGIN"))

    def test_decode_fields_strict_fails_closed_without_values(self):
        doc = synthetic_doc()
        sealed = doc["Servers"][0]["ServerIPHost"]
        doc["Servers"][0]["ServerIPHost"] = sealed[:40] + ("A" if sealed[40] != "A" else "B") + sealed[41:]
        with self.assertRaises(MODULE.DecodeError) as ctx:
            MODULE.decode_fields(doc, workers=1, strict=True)
        self.assertNotIn(sealed[:24], str(ctx.exception))
        decoded, stats = MODULE.decode_fields(doc, workers=1, strict=False)
        self.assertEqual(stats["failed"], 1)
        self.assertEqual(stats["failed_fields"], ["Servers[0].ServerIPHost"])
        self.assertEqual(decoded["Servers"][0]["OVPNUser"], "synthetic-user")

    def test_bridge_catalog_decodes_marker_and_fields(self):
        result = catalog("marvs-ssh", seal_catalog(synthetic_doc()).encode("ascii"))
        self.assertNotIn("decryptionStatus", result)
        self.assertEqual(result["Servers"][0]["ServerIPHost"], "server.example.invalid")
        self.assertEqual(result["Networks"][0]["SNI"], "sni.example.invalid")
        self.assertIn("plain.example.invalid", result["Networks"][1]["Payload"])

    def test_t20_file_marker_round_trip(self):
        profile = {"Name": "Synthetic", "TunnelType": "SSH",
                   "Payload": "GET / HTTP/1.1\r\nHost: example.invalid\r\n\r\n"}
        plain = json.dumps(profile).encode("utf-8")
        blob = FILE_MODULE._encrypt_blob(plain, FILE_MODULE.KEY_FILE,
                                         os.urandom(16), os.urandom(12))
        for candidate in (blob, blob[:3] + "Z" + blob[3:]):
            doc, key = FILE_MODULE.decode_with_key(candidate)
            self.assertEqual((key, doc), ("K1", profile))

    def test_generic_scan_opens_non_whitelisted_and_empty_fields(self):
        # 2026-12-18 repeat revalidation: decode_fields scans every
        # string recursively, so a renamed/new field and a 60-char
        # empty-plaintext V2rayUUID envelope both open; a plain
        # 64-hex SlowDNSKey lookalike is preserved, not sealed.
        doc = synthetic_doc()
        doc["Servers"][0]["RenamedFutureField"] = seal_field("future.example.invalid")
        doc["Servers"][0]["V2rayUUID"] = seal_field("")
        doc["Servers"][0]["SlowDNSKey"] = "a" * 64
        decoded, stats = MODULE.decode_fields(doc, workers=1, strict=True)
        self.assertEqual(stats["failed"], 0)
        self.assertEqual(decoded["Servers"][0]["RenamedFutureField"],
                         "future.example.invalid")
        self.assertEqual(decoded["Servers"][0]["V2rayUUID"], "")
        self.assertEqual(decoded["Servers"][0]["SlowDNSKey"], "a" * 64)

    def test_t20_file_inner_fields_open(self):
        profile = {"Name": "Synthetic", "TunnelType": "SSH",
                   "Payload": seal_field("GET / HTTP/1.1\r\nHost: inner.example.invalid\r\n\r\n"),
                   "SNI": "plain.example.invalid"}
        plain = json.dumps(profile).encode("utf-8")
        blob = FILE_MODULE._encrypt_blob(plain, FILE_MODULE.KEY_FILE,
                                         os.urandom(16), os.urandom(12))
        doc, key = FILE_MODULE.decode_with_key(blob)
        self.assertEqual(key, "K1")
        self.assertIn("inner.example.invalid", doc["Payload"])
        self.assertEqual(doc["SNI"], "plain.example.invalid")
        self.assertNotIn("decryptionStatus", doc)

    def test_catalog_no_longer_pending_by_default(self):
        policy = (ROOT / "cloud/web/lib/catalog-provider-policy.mjs").read_text()
        self.assertNotIn('"marvs-ssh"', policy)


if __name__ == "__main__":
    unittest.main()
