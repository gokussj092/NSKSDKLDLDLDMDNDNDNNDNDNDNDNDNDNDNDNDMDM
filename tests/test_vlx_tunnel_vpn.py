"""VLX Tunnel VPN (ClickConnect) 1.11.24.2 live catalog + .vlx files:
synthetic fixtures through the real worker.

Catalog/.vlx fixtures are built with the app's own inverses
(DO/EO + transport + SHA schemes, Argon2id t=3 m=1024 KiB via
argon2-cffi, AES-256-GCM via PyCryptodome). All values are
fictitious (test.invalid, 00000000-... UUID); no live catalog bytes
or decrypted credentials are stored here.

Live status (revalidated 2026-12-18, APKS base/arm64 byte-identical
to batch 32): POST https://strongteam.co/api/vlxnew/ (body
hash=xsandokUpdatex), Version 1.68, 30 servers, 736 networks, 1,488
field-envelope occurrences (all unique, scanned over every string,
no field-name whitelist), 0 sealed. Bundled v1.01: 16/731, 15/15
envelopes open (the 64-char hex SlowDNSKey is plaintext, not sealed).
Previously 2026-12-07: Version 1.54, 31/715, 1,315 fields, 0 sealed. The .vlx format is UNVERIFIED against a real
v1.11.24.2 export (round-trip only). Superseded 2026-12-07: GET
https://strongteam.co/api/vlx/v1/ (Version 23.794, 16 servers,
731 networks, keys II/FIELD at m=8192 KiB) -- the decoder still
tries the legacy keys so old blobs open.

The v2rayng:// text links need no test here: text_bridge.py already
routes them to Tx Tunnel's parse_v2rayng_link, verified 2026-12-07
with a synthetic VLX-style install-config link.
"""
import base64
import json
import os
import unittest
from pathlib import Path

from argon2.low_level import Type, hash_secret_raw
from Crypto.Cipher import AES

from cloud.workers.python import engine
from decoders.Python.apps.VLX_Tunnel_VPN import VLX_Tunnel_VPN as vlx
from decoders.Python.apps.VLX_Tunnel_VPN import VLX_Tunnel_VPN_archivos as vlx_files

ROOT = Path(__file__).resolve().parents[1]

FAKE_UUID = "00000000-0000-4000-8000-000000000000"


def do_envelope(plaintext: bytes, password: bytes, memory_kib: int = 1024) -> str:
    """Scheme-1 envelope (DO): base64(salt+nonce+ct+tag), AAD=salt."""
    salt, nonce = os.urandom(16), os.urandom(12)
    key = hash_secret_raw(password, salt, 3, memory_kib, 1, 32, Type.ID)
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    cipher.update(salt)
    blob, tag = cipher.encrypt_and_digest(plaintext)
    return base64.b64encode(salt + nonce + blob + tag).decode()


def sha_envelope(plaintext: bytes) -> str:
    """Scheme-2 field envelope: base64(nonce+ct+tag), no AAD."""
    nonce = os.urandom(12)
    cipher = AES.new(vlx.SHA_KEY, AES.MODE_GCM, nonce=nonce)
    blob, tag = cipher.encrypt_and_digest(plaintext)
    return base64.b64encode(nonce + blob + tag).decode()


def transport_body(doc: dict) -> bytes:
    """Scheme-3 live body: base64 with one letter at index 3."""
    raw = json.dumps(doc, ensure_ascii=False).encode("utf-8")
    inner = do_envelope(raw, vlx.KEY_TRANSPORT)
    return (inner[:3] + "Q" + inner[3:]).encode("ascii")


def transport_file(profile: dict) -> bytes:
    """Form A .vlx file: outer base64 of the transport string."""
    raw = json.dumps(profile, ensure_ascii=False).encode("utf-8")
    inner = do_envelope(raw, vlx.KEY_TRANSPORT)
    wire = inner[:3] + "Q" + inner[3:]
    return base64.b64encode(wire.encode("ascii"))


def synthetic_catalog() -> dict:
    return {
        "Version": "9.99",
        "ReleaseNotes": "synthetic fixture",
        "Servers": [{
            "Name": "SG-TEST",
            "ServerIPHost": sha_envelope(b"test.invalid"),
            "V2rayUUID": sha_envelope(FAKE_UUID.encode()),
            "V2raySNI": sha_envelope(b"test.invalid"),
            "V2rayAddress": sha_envelope(b"test.invalid"),
            "OVPNUser": do_envelope(b"synthetic-user", vlx.KEY_DO),
            "OVPNPass": do_envelope(b"synthetic-pass", vlx.KEY_DO),
            "Payload": do_envelope(
                b"GET / HTTP/1.1[crlf]Host: [host][crlf][crlf]", vlx.KEY_DO),
            "SNI": do_envelope(b"test.invalid", vlx.KEY_DO),
            # Plaintext values pass through untouched.
            "Host": "test.invalid",
            "Default_cert": "-----BEGIN CERTIFICATE-----\nSYNTHETIC\n-----END CERTIFICATE-----",
        }],
        "Networks": [{
            "Name": "SG-TEST-NET",
            "TunnelType": "SSL Direct",
            "Payload": do_envelope(
                b"GET / HTTP/1.1[crlf]Host: [host][crlf][crlf]", vlx.KEY_DO),
            "SNI": do_envelope(b"test.invalid", vlx.KEY_DO),
        }],
    }


def synthetic_profile() -> dict:
    return {"Name": "SYNTHETIC", "TunnelType": "SSL Direct",
            "Payload": "GET / HTTP/1.1[crlf]Host: [host][crlf][crlf]",
            "SNI": "test.invalid", "V2rayAddress": "test.invalid"}


class VlxTunnelVpnCatalogTest(unittest.TestCase):
    def test_live_catalog_shape(self):
        result = engine.decode_provider_catalog(
            "vlx-tunnel-vpn", transport_body(synthetic_catalog()))
        self.assertEqual(result["status"], "success")
        self.assertEqual(result["providerId"], "vlx-tunnel-vpn")
        structured = result["structuredJson"]
        self.assertEqual(structured["Version"], "9.99")
        self.assertEqual(len(structured["Servers"]), 1)
        self.assertEqual(len(structured["Networks"]), 1)
        server = structured["Servers"][0]
        self.assertEqual(server["ServerIPHost"], "test.invalid")
        self.assertEqual(server["V2rayUUID"], FAKE_UUID)
        self.assertEqual(server["OVPNUser"], "synthetic-user")
        self.assertEqual(server["OVPNPass"], "synthetic-pass")
        self.assertEqual(server["Host"], "test.invalid")
        self.assertTrue(server["Default_cert"].startswith(
            "-----BEGIN CERTIFICATE-----"))
        self.assertEqual(
            structured["Networks"][0]["TunnelType"], "SSL Direct")

    def test_bundled_blob_accepted(self):
        raw = json.dumps(synthetic_catalog(), ensure_ascii=False).encode()
        blob = do_envelope(raw, vlx.KEY_DO).encode("ascii")
        result = engine.decode_provider_catalog("vlx-tunnel-vpn", blob)
        self.assertEqual(result["status"], "success")
        self.assertEqual(result["structuredJson"]["Version"], "9.99")

    def test_legacy_ii_envelope_still_opens(self):
        raw = json.dumps(synthetic_catalog(), ensure_ascii=False).encode()
        blob = do_envelope(raw, vlx.KEY_LIVE,
                           memory_kib=vlx.LEGACY_ARGON_MEMORY_KIB)
        result = engine.decode_provider_catalog(
            "vlx-tunnel-vpn", blob.encode("ascii"))
        self.assertEqual(result["status"], "success")
        self.assertEqual(result["structuredJson"]["Version"], "9.99")

    def test_sealed_field_reported_not_invented(self):
        doc = synthetic_catalog()
        # Envelope-shaped random bytes: opens under neither DO nor SHA.
        doc["Servers"][0]["OVPNUser"] = base64.b64encode(
            os.urandom(60)).decode()
        result = engine.decode_provider_catalog(
            "vlx-tunnel-vpn", transport_body(doc))
        self.assertEqual(result["status"], "success")
        status = result["structuredJson"]["decryptionStatus"]
        self.assertFalse(status["complete"])
        self.assertEqual(status["unresolvedFields"], 1)
        self.assertIn("Servers[0].OVPNUser", status["locations"])
        # The other fields still decrypt.
        self.assertEqual(
            result["structuredJson"]["Servers"][0]["OVPNPass"],
            "synthetic-pass")

    def test_new_field_name_envelope_decoded_and_hex_key_not_sealed(self):
        # 2026-12-18: decode_fields scans every string, so an envelope
        # under a field name the whitelist never knew still opens; a
        # plaintext 64-char hex key is not misreported as sealed.
        doc = synthetic_catalog()
        doc["Servers"][0]["BrandNewField"] = do_envelope(
            b"synthetic-new", vlx.KEY_DO)
        doc["Servers"][0]["SlowDNSKey"] = "ab" * 32
        doc["Networks"][0]["Nested"] = {
            "Deep": sha_envelope(b"test.invalid")}
        result = engine.decode_provider_catalog(
            "vlx-tunnel-vpn", transport_body(doc))
        self.assertEqual(result["status"], "success")
        out = result["structuredJson"]
        self.assertNotIn("decryptionStatus", out)
        self.assertEqual(out["Servers"][0]["BrandNewField"], "synthetic-new")
        self.assertEqual(out["Servers"][0]["SlowDNSKey"], "ab" * 32)
        self.assertEqual(out["Networks"][0]["Nested"]["Deep"], "test.invalid")

    def test_sealed_new_field_name_reported(self):
        doc = synthetic_catalog()
        doc["Networks"][0]["BrandNewField"] = base64.b64encode(
            os.urandom(60)).decode()
        result = engine.decode_provider_catalog(
            "vlx-tunnel-vpn", transport_body(doc))
        status = result["structuredJson"]["decryptionStatus"]
        self.assertFalse(status["complete"])
        self.assertEqual(status["unresolvedFields"], 1)
        self.assertIn("Networks[0].BrandNewField", status["locations"])

    def test_tampered_body_rejected(self):
        body = bytearray(transport_body(synthetic_catalog()))
        body[-2] ^= 0xFF
        with self.assertRaises(engine.DecodeFailure):
            engine.decode_provider_catalog("vlx-tunnel-vpn", bytes(body))

    def test_truncated_body_rejected(self):
        body = transport_body(synthetic_catalog())
        with self.assertRaises(engine.DecodeFailure):
            engine.decode_provider_catalog("vlx-tunnel-vpn", body[:100])

    def test_empty_input_rejected(self):
        with self.assertRaises(engine.DecodeFailure):
            engine.decode_provider_catalog("vlx-tunnel-vpn", b"")

    def test_garbage_rejected(self):
        with self.assertRaises(engine.DecodeFailure):
            engine.decode_provider_catalog("vlx-tunnel-vpn", b"not a catalog")

    def test_empty_catalog_rejected(self):
        doc = synthetic_catalog()
        doc["Servers"] = []
        doc["Networks"] = []
        with self.assertRaises(engine.DecodeFailure):
            engine.decode_provider_catalog(
                "vlx-tunnel-vpn", transport_body(doc))


class VlxTunnelVpnFileTest(unittest.TestCase):
    def test_vlx_form_a_round_trip(self):
        result = engine.decode_file("vlx", transport_file(synthetic_profile()))
        self.assertEqual(result["status"], "success")
        self.assertEqual(result["structuredJson"]["Name"], "SYNTHETIC")
        self.assertEqual(result["structuredJson"]["TunnelType"], "SSL Direct")

    def test_vlx_form_b_round_trip(self):
        raw = json.dumps(synthetic_profile(), ensure_ascii=False).encode()
        content = do_envelope(raw, vlx.KEY_DO).encode("ascii")
        result = engine.decode_file("vlx", content)
        self.assertEqual(result["status"], "success")
        self.assertEqual(result["structuredJson"]["Name"], "SYNTHETIC")

    def test_vlx_plain_json_accepted(self):
        raw = json.dumps(synthetic_profile(), ensure_ascii=False).encode()
        result = engine.decode_file("vlx", raw)
        self.assertEqual(result["status"], "success")
        self.assertEqual(result["structuredJson"]["Name"], "SYNTHETIC")

    def test_vlx_legacy_ii_still_opens(self):
        raw = json.dumps(synthetic_profile(), ensure_ascii=False).encode()
        content = do_envelope(raw, vlx.KEY_LIVE,
                              memory_kib=vlx.LEGACY_ARGON_MEMORY_KIB)
        result = engine.decode_file("vlx", content.encode("ascii"))
        self.assertEqual(result["status"], "success")
        self.assertEqual(result["structuredJson"]["Name"], "SYNTHETIC")

    def test_vlx_encrypted_profile_field_decoded(self):
        profile = synthetic_profile()
        profile["Payload"] = do_envelope(
            b"GET / HTTP/1.1[crlf]Host: [host][crlf][crlf]", vlx.KEY_DO)
        result = engine.decode_file("vlx", transport_file(profile))
        self.assertEqual(result["status"], "success")
        self.assertEqual(
            result["structuredJson"]["Payload"],
            "GET / HTTP/1.1[crlf]Host: [host][crlf][crlf]")

    def test_vlx_nested_and_catalog_shaped_fields_decoded(self):
        # Recursive field scan: nested profile objects and a
        # catalog-shaped .vlx (Servers/Networks) no longer come back
        # with their field envelopes still encrypted.
        profile = synthetic_profile()
        profile["Nested"] = {"Payload": do_envelope(
            b"GET / HTTP/1.1[crlf]Host: [host][crlf][crlf]", vlx.KEY_DO)}
        result = engine.decode_file("vlx", transport_file(profile))
        self.assertEqual(
            result["structuredJson"]["Nested"]["Payload"],
            "GET / HTTP/1.1[crlf]Host: [host][crlf][crlf]")
        catalog = synthetic_catalog()
        result = engine.decode_file("vlx", transport_file(catalog))
        self.assertEqual(result["status"], "success")
        self.assertEqual(
            result["structuredJson"]["Servers"][0]["OVPNUser"],
            "synthetic-user")
        self.assertEqual(
            result["structuredJson"]["Networks"][0]["SNI"], "test.invalid")

    def test_vlx_tampered_rejected(self):
        content = bytearray(transport_file(synthetic_profile()))
        content[-2] ^= 0xFF
        with self.assertRaises(engine.DecodeFailure):
            engine.decode_file("vlx", bytes(content))

    def test_vlx_truncated_rejected(self):
        content = transport_file(synthetic_profile())
        with self.assertRaises(engine.DecodeFailure):
            engine.decode_file("vlx", content[:20])

    def test_vlx_garbage_rejected(self):
        with self.assertRaises(engine.DecodeFailure):
            engine.decode_file("vlx", b"not a vlx file")


class VlxTunnelVpnModuleTest(unittest.TestCase):
    def test_decode_with_key_reports_transport(self):
        doc, key = vlx.decode_with_key(transport_body(synthetic_catalog()))
        self.assertEqual(key, "TRANSPORT")
        self.assertEqual(doc["Version"], "9.99")

    def test_decode_with_key_reports_do(self):
        raw = json.dumps(synthetic_catalog(), ensure_ascii=False).encode()
        doc, key = vlx.decode_with_key(do_envelope(raw, vlx.KEY_DO))
        self.assertEqual(key, "DO")
        self.assertEqual(doc["Version"], "9.99")


if __name__ == "__main__":
    unittest.main()
