"""REG Tunnel VPN + JetRoi (BC Net Lite): marker letter, new keys, fields.

Synthetic documents plus the saved 2026-11-14 live bodies
(catalog_sample.b64, old endpoint/key). No network, no credential
values asserted: sample tests check only key name, Version and
record counts. The 2026-12-17 new-endpoint bodies are not in the
repo; their evidence (hashes, counts, field totals) lives in the
analysis RESULTS.md files.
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

PROVIDERS = {
    "reg-tunnel": {"app": "REG_Tunnel_VPN", "sample_version": "1.41",
                   "sample_servers": 21, "sample_networks": 542},
    "jetroi": {"app": "JetRoi", "sample_version": "1.88",
               "sample_servers": 13, "sample_networks": 493},
}
MODULES = {pid: load(BY_ID[pid]) for pid in PROVIDERS}
FILE_MODULES = {pid: load(BY_ID[pid], "fileModule") for pid in PROVIDERS}


def seal_field(module, plaintext: str) -> str:
    """EO field envelope under the new field key (memory=1024 KiB)."""
    from argon2.low_level import Type, hash_secret_raw
    from Crypto.Cipher import AES
    salt, nonce = os.urandom(16), os.urandom(12)
    key = hash_secret_raw(module.KEY_FIELD_NEW, salt, 3,
                          module.ARGON_MEMORY_KIB_NEW, 1, 32, Type.ID, 19)
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    cipher.update(salt)
    ciphertext, tag = cipher.encrypt_and_digest(plaintext.encode("utf-8"))
    return base64.b64encode(salt + nonce + ciphertext + tag).decode("ascii")


def seal_catalog(module, doc: dict, marker: bool = True) -> str:
    plain = json.dumps(doc, ensure_ascii=False).encode("utf-8")
    blob = module._encrypt_blob(plain, module.KEY_LIVE_NEW, os.urandom(16),
                                os.urandom(12),
                                memory_kib=module.ARGON_MEMORY_KIB_NEW)
    if marker:
        blob = blob[:3] + "Q" + blob[3:]
    return blob


def synthetic_doc(module) -> dict:
    return {
        "Version": "9.99",
        "DefaultOVPNCert": "-----BEGIN CERTIFICATE-----\nsynthetic\n"
                           "-----END CERTIFICATE-----\n",
        "Servers": [{
            "Name": "Synthetic Server",
            "ServerIPHost": seal_field(module, "server.example.invalid"),
            "OVPNUser": seal_field(module, "synthetic-user"),
            # Plain lookalikes verified in the live catalogs: a plain
            # SlowDNSKey is 64 hex chars and the dynamic/GCP
            # V2rayUUID token is 76 chars; neither is an envelope.
            "SlowDNSKey": "0123456789abcdef" * 4,
            "V2rayUUID": "a" * 76,
            "TrojanPass": "",
        }],
        "Networks": [
            {"Name": "Sealed Net",
             "Payload": seal_field(module, "GET / HTTP/1.1\r\n"
                                          "Host: example.invalid\r\n\r\n"),
             "SNI": seal_field(module, "sni.example.invalid")},
            {"Name": "Plain Net",
             "Payload": "GET / HTTP/1.1\r\nHost: plain.example.invalid\r\n\r\n",
             "V2rayConfig": "{\"synthetic\": true}"},
        ],
    }


@unittest.skipUnless(all(m._FAST_CRYPTO for m in MODULES.values()),
                     "argon2-cffi/PyCryptodome required")
class RegJetRoiTests(unittest.TestCase):
    def test_saved_live_samples_open_with_marker_removed(self):
        for pid, cfg in PROVIDERS.items():
            with self.subTest(provider=pid):
                raw = (ROOT / "decoders/Python/apps" / cfg["app"]
                       / "catalog_sample.b64").read_bytes()
                doc, key = MODULES[pid].decode_with_key(raw)
                self.assertEqual(key, "K1")
                self.assertEqual(doc["Version"], cfg["sample_version"])
                self.assertEqual(len(doc["Servers"]), cfg["sample_servers"])
                self.assertEqual(len(doc["Networks"]), cfg["sample_networks"])

    def test_new_key_catalog_with_marker_and_fields(self):
        for pid, module in MODULES.items():
            with self.subTest(provider=pid):
                marked = seal_catalog(module, synthetic_doc(module))
                self.assertEqual(len(marked) % 4, 1)
                doc, key = module.decode_with_key(marked)
                self.assertEqual(key, "K1N")
                decoded, stats = module.decode_fields(doc, strict=True)
                self.assertEqual(stats["failed"], 0)
                self.assertEqual(decoded["Servers"][0]["ServerIPHost"],
                                 "server.example.invalid")
                self.assertEqual(decoded["Servers"][0]["SlowDNSKey"],
                                 "0123456789abcdef" * 4)
                self.assertEqual(decoded["Servers"][0]["V2rayUUID"], "a" * 76)
                self.assertEqual(decoded["Networks"][0]["SNI"],
                                 "sni.example.invalid")
                self.assertIn("plain.example.invalid",
                              decoded["Networks"][1]["Payload"])

    def test_broker_decodes_fields_and_reports_unresolved(self):
        for pid, module in MODULES.items():
            with self.subTest(provider=pid):
                result = catalog(pid, seal_catalog(
                    module, synthetic_doc(module)).encode("utf-8"))
                self.assertNotIn("decryptionStatus", result)
                self.assertEqual(result["Servers"][0]["OVPNUser"],
                                 "synthetic-user")
                doc = synthetic_doc(module)
                # A standard-Base64 field that verifies under no key
                # (REG Networks[0] pattern) must surface, not vanish.
                doc["Networks"][0]["Payload"] = base64.b64encode(
                    os.urandom(44)).decode("ascii")
                result = catalog(pid, seal_catalog(module, doc).encode("utf-8"))
                self.assertEqual(result["decryptionStatus"]["complete"], False)
                self.assertEqual(
                    result["decryptionStatus"]["locations"],
                    ["Networks[0].Payload"])

    def test_file_modules_open_new_field_key_envelope(self):
        for pid, module in FILE_MODULES.items():
            with self.subTest(provider=pid):
                doc = {"Version": "9.99", "Servers": [], "Networks": []}
                plain = json.dumps(doc).encode("utf-8")
                blob = module._encrypt_blob(
                    plain, module.KEY_FIELD_NEW, os.urandom(16),
                    os.urandom(12), memory_kib=module.ARGON_MEMORY_KIB_NEW) \
                    if hasattr(module, "_encrypt_blob") else None
                if blob is None:
                    self.skipTest("file module has no _encrypt_blob")
                marked = blob[:3] + "Q" + blob[3:]
                decoded, key = module.decode_with_key(marked)
                self.assertEqual(key, "K2N")
                self.assertEqual(decoded["Version"], "9.99")


if __name__ == "__main__":
    unittest.main()
