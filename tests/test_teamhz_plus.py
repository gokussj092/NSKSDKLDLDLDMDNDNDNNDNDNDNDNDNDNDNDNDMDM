"""TeamHz Plus 16.1 cloud catalog + hexsecure://: synthetic fixtures through the real worker.

Fixtures are built with the app's own inverse (custom 16-char hex
alphabet -> Base64 -> AES-256-CBC, key SHA-256 of the UPPERCASE hex of
"#HzPRO@WWMTP+apps!!", IV 16 zero bytes). All values are fictitious
(test.invalid); no live catalog bytes or decrypted credentials are
stored here.

Live status (2026-12-03): servers Version 393 (42 servers) + users
Version 406 (1 user), re-fetch byte-identical. The per-server field
layer is NOT solved: 98 sealed AEAD values in the live catalog, so
the worker marks the result partial (ENCRYPTED_FIELDS_PENDING).
"""
import base64
import json
import unittest
from pathlib import Path

from Crypto.Cipher import AES
from Crypto.Util.Padding import pad

from cloud.workers.python import engine
from cloud.workers.python.text_bridge import dispatch as text_dispatch
from decoders.Python.apps.TeamHz_Plus.TeamHz_Plus import (
    ALPHABET, CATALOG_KEY, CATALOG_IV, hexsecure_encode)

ROOT = Path(__file__).resolve().parents[1]


def encrypt_catalog(doc: dict) -> str:
    """AES-256-CBC + Base64 + custom-hex (the app's container)."""
    plain = json.dumps(doc, ensure_ascii=False).encode("utf-8")
    ct = AES.new(CATALOG_KEY, AES.MODE_CBC, CATALOG_IV).encrypt(
        pad(plain, 16))
    b64 = base64.b64encode(ct)
    return "".join(ALPHABET[(b >> 4) & 0xF] + ALPHABET[b & 0xF] for b in b64)


def synthetic_servers(sealed: bool = True) -> dict:
    server = {
        "Name": "SG-TEST", "serverType": "OpenVPN",
        # Realistic sealed blobs: 36 Base64url chars ending in "-J"
        # (the live shape: min 32 chars, Base64 alphabet).
        "ServerIP": "A" * 34 + "-J" if sealed else "test.invalid",
        "ServerPort": 443,
        "SNI": "B" * 34 + "-J" if sealed else "",
        "Payload": "", "ServerUser": "", "ServerPass": "",
        "ProxyIP": "", "Nameserver": "", "Slowchave": "", "Slowdns": "",
        "udpserver": "", "udpbuffer": "", "v2rayJson": "",
    }
    return {"Version": "393", "ReleaseNotes": "synthetic fixture",
            "Servers": [server]}


def synthetic_users(sealed: bool = True) -> dict:
    user = {"Name": "miami",
            "Username": "C" * 34 + "-J" if sealed else "synthetic-user",
            "Password": "", "Obfs": "", "Auth": "", "ID": "", "Path": ""}
    return {"Version": "406", "Usuarios": [user]}


def paired_bundle(servers: dict, users: dict) -> bytes:
    bundle = {
        "kind": "spdecode-teamhz-plus-catalogs-v1",
        "catalogs": {
            "servers": base64.b64encode(
                encrypt_catalog(servers).encode()).decode(),
            "users": base64.b64encode(
                encrypt_catalog(users).encode()).decode(),
        },
    }
    return json.dumps(bundle).encode("utf-8")


class TeamHzPlusCatalogTest(unittest.TestCase):
    def test_paired_bundle_partial(self):
        result = engine.decode_provider_catalog(
            "teamhz-plus",
            paired_bundle(synthetic_servers(), synthetic_users()))
        self.assertEqual(result["status"], "success")
        self.assertEqual(result["providerId"], "teamhz-plus")
        structured = result["structuredJson"]
        self.assertEqual(structured["provider"], "teamhz-plus")
        self.assertTrue(structured["complete"])
        self.assertEqual(structured["catalogs"]["servers"]["Version"], "393")
        self.assertEqual(len(structured["catalogs"]["servers"]["Servers"]), 1)
        self.assertEqual(structured["catalogs"]["users"]["Version"], "406")
        # The field layer stays sealed: partial with a count, like Katiba.
        self.assertTrue(result["isPartial"])
        self.assertEqual(result["warnings"], ["ENCRYPTED_FIELDS_PENDING"])
        status = structured["decryptionStatus"]
        self.assertFalse(status["complete"])
        self.assertEqual(status["unresolvedFields"], 3)
        self.assertIn("servers[0].ServerIP", status["locations"])
        self.assertIn("users[0].Username", status["locations"])

    def test_paired_bundle_unsealed_is_complete(self):
        result = engine.decode_provider_catalog(
            "teamhz-plus",
            paired_bundle(synthetic_servers(sealed=False),
                          synthetic_users(sealed=False)))
        self.assertEqual(result["status"], "success")
        self.assertFalse(result["isPartial"])
        self.assertEqual(result["warnings"], [])
        self.assertNotIn("decryptionStatus", result["structuredJson"])

    def test_single_servers_blob(self):
        result = engine.decode_provider_catalog(
            "teamhz-plus",
            encrypt_catalog(synthetic_servers()).encode("utf-8"))
        self.assertEqual(result["status"], "success")
        self.assertEqual(
            result["structuredJson"]["catalogs"]["servers"]["Version"], "393")
        self.assertEqual(result["structuredJson"]["catalogs"]["users"], {})

    def test_empty_input_rejected(self):
        with self.assertRaises(engine.DecodeFailure):
            engine.decode_provider_catalog("teamhz-plus", b"")

    def test_garbage_rejected(self):
        with self.assertRaises(engine.DecodeFailure):
            engine.decode_provider_catalog("teamhz-plus", b"not a catalog")


class TeamHzPlusTextTest(unittest.TestCase):
    def test_hexsecure_round_trip(self):
        link = "hexsecure://" + hexsecure_encode(b"HexTunnelDevz")
        result = text_dispatch(link)
        self.assertIsNotNone(result)
        payload = json.loads(result)
        self.assertEqual(payload["plaintext"], "HexTunnelDevz")

    def test_hexsecure_tampered_rejected(self):
        link = "hexsecure://" + hexsecure_encode(b"HexTunnelDevz")
        tampered = link[:-2] + ("AA" if link[-2:] != "AA" else "BB")
        self.assertIsNone(text_dispatch(tampered))

    def test_hexsecure_wrong_scheme_ignored(self):
        self.assertIsNone(text_dispatch("https://test.invalid/x"))


if __name__ == "__main__":
    unittest.main()
