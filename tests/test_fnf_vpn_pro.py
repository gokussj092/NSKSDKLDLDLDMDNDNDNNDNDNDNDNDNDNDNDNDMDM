"""FNF VPN Pro 2.0 live catalog + .fnf files: synthetic fixtures
through the real worker.

Catalog fixtures are sealed with the app's own inverses (NoobCrypt
mode 0 AES-256-GCM / mode 1 AES-256-CBC field envelopes, mode 5
AES-256-XTS whole-blob envelope implemented here from the decryptor's
tweak schedule; the test pads the JSON to a multiple of 16 with
spaces, json.loads tolerates trailing whitespace). .fnf fixtures use
the decoder's own mode-1 inverse. All values are fictitious
(test.invalid); no live catalog bytes or decrypted credentials are
stored here. Adapted from the dossier tests
(analysis/noob.fnfvpn.pro/2/tests/test_fnfvpnpro.py, 20/20).

Live status (2026-12-07): Version 1.1.57, 23 servers, 118 tweaks,
0 sealed, live re-fetch deep-equal to the batch-33 reference. The
.fnf format is UNVERIFIED against a real exported file (round-trip
only). The .fnf suffix collides with the frozen C0 xor_family route
(synthetic); the supplied FILE_ROUTE takes priority and engine.py
_C8_GENERIC_FALLBACK keeps the C0 route as a retry for non-FNF .fnf
files (covered below).
"""
import base64
import json
import os
import unittest
from pathlib import Path

from Crypto.Cipher import AES
from Crypto.Util.Padding import pad

from cloud.workers.python import engine
from cloud.workers.python.engine import DecodeFailure
from decoders.Python.apps.FNF_VPN_Pro import FNFVPNPro as cat
from decoders.Python.apps.FNF_VPN_Pro import FNFVPNPro_archivos as files
from decoders.Python.apps.FNF_VPN_Pro import FNFVPNPro_texto as text

ROOT = Path(__file__).resolve().parents[1]


def synthetic_catalog() -> dict:
    return {
        "Version": "1.1.57",
        "unlimited": True,
        "showAds": True,
        "defTime": 30,
        "DefUpdateURL": "synthetic",
        "updater": "https://example.invalid/synthetic",
        "Servers": [{
            "Name": "SYNTHETIC SERVER (TEST-01)",
            "ServerIPHost": "test.invalid",
            "Username": "synthetic-user",
            "Password": "synthetic-pass",
            "TCPPort": "1194",
            "Protocol": 4,
            "AutoLogin": True,
            "isKeyAuth": False,
        }],
        "Tweaks": [{
            "Name": "SYNTHETIC TWEAK",
            "TweakId": "0123456789abcdef0123456789abcdef",
            "Flag": "NOOB_DEV",
            "Sni": "test.invalid",
            "Payload": "GET / HTTP/1.1[crlf]Host: test.invalid[crlf][crlf]",
        }],
    }


def synthetic_fnf() -> dict:
    return {
        "Name": "SYNTHETIC SERVER (TEST-01)",
        "ServerIPHost": "test.invalid",
        "Username": "synthetic-user",
        "Password": "synthetic-pass",
        "TCPPort": "1194",
        "Note": "synthetic round-trip test",
    }


def seal_mode0(plaintext: str) -> str:
    iv = os.urandom(12)
    c = AES.new(cat.KEY_01, AES.MODE_GCM, nonce=iv)
    ct, tag = c.encrypt_and_digest(plaintext.encode("utf-8"))
    return base64.b64encode(iv + ct + tag).decode()


def seal_mode1(plaintext: str) -> str:
    iv = os.urandom(16)
    c = AES.new(cat.KEY_01, AES.MODE_CBC, iv=iv)
    return base64.b64encode(iv + c.encrypt(pad(plaintext.encode("utf-8"), 16))).decode()


def xts_encrypt(k1, k2, tweak, pt) -> bytes:
    """AES-256-XTS encrypt, full blocks only (no CTS). Mirrors the
    decryptor's tweak schedule."""
    assert len(pt) % 16 == 0
    e1 = AES.new(k1, AES.MODE_ECB)
    e2 = AES.new(k2, AES.MODE_ECB)
    out = bytearray()
    t = e2.encrypt(tweak)
    for i in range(0, len(pt), 16):
        blk = pt[i:i + 16]
        x = bytes(a ^ b for a, b in zip(blk, t))
        y = e1.encrypt(x)
        out += bytes(a ^ b for a, b in zip(y, t))
        t = cat._xts_mul(t)
    return bytes(out)


def seal_catalog(doc: dict) -> bytes:
    """Seal individual fields (modes 0/1) then the whole blob
    (mode 5 XTS) exactly as the app serves it."""
    doc = json.loads(json.dumps(doc))
    srv = doc["Servers"][0]
    srv["ServerIPHost"] = seal_mode0(srv["ServerIPHost"])
    srv["Username"] = seal_mode0(srv["Username"])
    srv["Password"] = seal_mode1(srv["Password"])
    twk = doc["Tweaks"][0]
    twk["Name"] = seal_mode1(twk["Name"])
    twk["Payload"] = seal_mode1(twk["Payload"])
    raw = json.dumps(doc, ensure_ascii=False).encode("utf-8")
    raw += b" " * (-len(raw) % 16)
    tweak = os.urandom(16)
    ct = xts_encrypt(cat.KEY_5[:32], cat.KEY_5[32:], tweak, raw)
    return base64.b64encode(tweak + ct)


class CatalogTests(unittest.TestCase):
    def test_positive_catalog_roundtrip(self):
        doc = synthetic_catalog()
        out = cat.parse_catalog_blob(seal_catalog(doc).decode())
        self.assertEqual(out, doc)
        self.assertEqual(out["Version"], "1.1.57")
        self.assertEqual(len(out["Servers"]), 1)
        self.assertEqual(len(out["Tweaks"]), 1)

    def test_positive_plaintext_by_design_kept(self):
        out = cat.parse_catalog_blob(seal_catalog(synthetic_catalog()).decode())
        self.assertEqual(out["Tweaks"][0]["TweakId"],
                         "0123456789abcdef0123456789abcdef")
        self.assertEqual(out["Tweaks"][0]["Flag"], "NOOB_DEV")

    def test_decode_adapter_strips_download_apis(self):
        out = cat.decode(seal_catalog(synthetic_catalog()))
        self.assertNotIn("DefUpdateURL", out)
        self.assertNotIn("updater", out)
        self.assertEqual(len(out["Servers"]), 1)

    def test_decode_adapter_rejects_empty_and_garbage(self):
        with self.assertRaises(ValueError):
            cat.decode(b"")
        with self.assertRaises(ValueError):
            cat.decode("not a catalog")

    def test_negative_tampered_blob_rejected(self):
        raw = bytearray(base64.b64decode(seal_catalog(synthetic_catalog())))
        raw[len(raw) // 2] ^= 0xFF
        with self.assertRaises(cat.FNFError):
            cat.parse_catalog_blob(base64.b64encode(bytes(raw)).decode())

    def test_negative_truncated_blob_rejected(self):
        blob = seal_catalog(synthetic_catalog())
        with self.assertRaises(cat.FNFError):
            cat.parse_catalog_blob(blob[:100].decode())

    def test_engine_catalog_route(self):
        result = engine.decode_provider_catalog(
            "fnf-vpn-pro", seal_catalog(synthetic_catalog()))
        doc = result["structuredJson"]
        self.assertEqual(doc["Version"], "1.1.57")
        self.assertEqual(len(doc["Servers"]), 1)
        self.assertEqual(len(doc["Tweaks"]), 1)
        self.assertNotIn("DefUpdateURL", doc)
        self.assertNotIn("updater", doc)

    def test_engine_catalog_rejects_garbage(self):
        with self.assertRaises(DecodeFailure):
            engine.decode_provider_catalog("fnf-vpn-pro", b"invalid")


class FnfFileTests(unittest.TestCase):
    def test_positive_fnf_roundtrip(self):
        doc = synthetic_fnf()
        self.assertEqual(files.decode_fnf(files.encode_fnf(doc)), doc)

    def test_positive_fnf_mode0_inner_value(self):
        doc = synthetic_fnf()
        doc2 = dict(doc)
        doc2["Password"] = files.noob_encrypt(b"synthetic-pass", 0)
        self.assertEqual(files.decode_fnf(files.encode_fnf(doc2)), doc)

    def test_decode_adapter_accepts_bytes_and_str(self):
        doc = synthetic_fnf()
        blob = files.encode_fnf(doc)
        self.assertEqual(files.decode(blob.encode("utf-8")), doc)
        self.assertEqual(files.decode(blob), doc)

    def test_negative_fnf_tampered_rejected(self):
        raw = bytearray(base64.b64decode(files.encode_fnf(synthetic_fnf())))
        raw[len(raw) // 2] ^= 0xFF
        with self.assertRaises(files.FNFError):
            files.decode_fnf(base64.b64encode(bytes(raw)).decode())

    def test_negative_fnf_wrong_prefix_rejected(self):
        blob = files.noob_encrypt(b"OTHER APP{}", 1)
        with self.assertRaises(files.FNFError):
            files.decode_fnf(blob)

    def test_engine_file_route(self):
        doc = synthetic_fnf()
        result = engine.decode_file("fnf", files.encode_fnf(doc).encode("utf-8"))
        self.assertEqual(result["structuredJson"], doc)

    def test_engine_file_rejects_garbage(self):
        with self.assertRaises(DecodeFailure):
            engine.decode_file("fnf", b"not an fnf file")

    def test_engine_xor_family_fnf_falls_back_to_c0(self):
        # A frozen-C0 xor_family .fnf (hex of XORed JSON) still opens:
        # the supplied FNF decoder fails it plainly, then engine.py
        # _C8_GENERIC_FALLBACK retries with the C0 route.
        from decoders.Python.xor_family import XORDecoder
        doc = {"Name": "SYNTHETIC", "host": "test.invalid"}
        raw = json.dumps(doc).encode("utf-8")
        key = XORDecoder.XOR_KEY
        blob = bytes(b ^ key[i % len(key)] for i, b in enumerate(raw)).hex()
        result = engine.decode_file("fnf", blob.encode("utf-8"))
        self.assertEqual(result["structuredJson"], doc)


class TextTests(unittest.TestCase):
    def test_positive_vless_parse(self):
        d = text.parse_link(
            "vless://11111111-2222-3333-4444-555555555555"
            "@test.invalid:443?security=tls#SYNTHETIC")
        self.assertEqual(d["scheme"], "vless")
        self.assertEqual(d["uuid"], "11111111-2222-3333-4444-555555555555")
        self.assertEqual(d["host"], "test.invalid")
        self.assertEqual(d["port"], 443)

    def test_positive_ss_parse(self):
        d = text.parse_link(
            "ss://YWVzLTI1Ni1nY206c3ludGhldGljLXBhc3M@test.invalid:8388#SYNTHETIC")
        self.assertEqual(d["scheme"], "ss")
        self.assertEqual(d["method"], "aes-256-gcm")
        self.assertEqual(d["password"], "synthetic-pass")

    def test_positive_vmess_parse(self):
        payload = base64.urlsafe_b64encode(json.dumps({
            "v": "2", "ps": "SYNTHETIC", "add": "test.invalid",
            "port": "443", "id": "11111111-2222-3333-4444-555555555555",
            "aid": "0", "net": "tcp", "type": "none",
            "host": "", "path": "", "tls": "tls"}).encode()).decode().rstrip("=")
        d = text.parse_link("vmess://" + payload)
        self.assertEqual(d["scheme"], "vmess")
        self.assertEqual(d["add"], "test.invalid")

    def test_negative_unsupported_scheme(self):
        with self.assertRaises(text.LinkError):
            text.parse_link("hysteria2://user@test.invalid:443#X")


if __name__ == "__main__":
    unittest.main()
