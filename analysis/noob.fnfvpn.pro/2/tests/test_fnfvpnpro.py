"""Tests del metodo FNF VPN Pro v2.0 (build 2).

Vectores SINTETICOS sellados en tiempo de test con las constantes
de formato de la app (claves NoobCrypt); ningun secreto real, ningun
servidor real, ninguna credencial real. El catalogo se sella campo
por campo (modos 0/1) y el blob completo con modo 5 (AES-256-XTS)
con el inverso implementado aqui (bloques completos; el JSON se
rellena con espacios a multiplo de 16). El `.fnf` se sella con el
inverso propio del descifrador. Todos los valores son ficticios
(test.invalid).
"""
import base64
import json
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))

from Crypto.Cipher import AES
from Crypto.Util.Padding import pad

import FNFVPNPro as cat
import FNFVPNPro_archivos as files
import FNFVPNPro_texto as text

FIXTURES = os.path.join(os.path.dirname(__file__), "fixtures")


def load_fixture(name):
    with open(os.path.join(FIXTURES, name), encoding="utf-8") as fh:
        return json.load(fh)


def seal_mode0(plaintext):
    """NoobCrypt mode 0: AES-256-GCM, IV 12 B + ct + tag 16 B."""
    iv = os.urandom(12)
    c = AES.new(cat.KEY_01, AES.MODE_GCM, nonce=iv)
    ct, tag = c.encrypt_and_digest(plaintext.encode("utf-8"))
    return base64.b64encode(iv + ct + tag).decode()


def seal_mode1(plaintext):
    """NoobCrypt mode 1: AES-256-CBC/PKCS7, IV 16 B + ct."""
    iv = os.urandom(16)
    c = AES.new(cat.KEY_01, AES.MODE_CBC, iv=iv)
    return base64.b64encode(iv + c.encrypt(pad(plaintext.encode("utf-8"), 16))).decode()


def xts_encrypt(k1, k2, tweak, pt):
    """AES-256-XTS encrypt, full blocks only (no CTS). Mirrors the
    decryptor's tweak schedule; the test pads the JSON to a multiple
    of 16 with spaces (json.loads tolerates trailing whitespace)."""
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


def seal_catalog(doc):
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
    return base64.b64encode(tweak + ct).decode()


class TestCatalog(unittest.TestCase):
    def test_positive_catalog_roundtrip(self):
        doc = load_fixture("synthetic_catalog.json")
        out = cat.parse_catalog_blob(seal_catalog(doc))
        self.assertEqual(out, doc)
        self.assertEqual(out["Version"], "1.1.57")
        self.assertEqual(len(out["Servers"]), 1)
        self.assertEqual(len(out["Tweaks"]), 1)

    def test_positive_field_modes(self):
        doc = {"a": seal_mode0("hello-gcm"), "b": seal_mode1("hello-cbc"),
               "c": "plain"}
        out = cat.decrypt_catalog_fields(doc)
        self.assertEqual(out, {"a": "hello-gcm", "b": "hello-cbc",
                               "c": "plain"})

    def test_positive_plaintext_by_design_kept(self):
        doc = load_fixture("synthetic_catalog.json")
        out = cat.parse_catalog_blob(seal_catalog(doc))
        self.assertEqual(out["Tweaks"][0]["TweakId"],
                         "0123456789abcdef0123456789abcdef")
        self.assertEqual(out["Tweaks"][0]["Flag"], "NOOB_DEV")

    def test_negative_tampered_blob_rejected(self):
        raw = bytearray(base64.b64decode(seal_catalog(
            load_fixture("synthetic_catalog.json"))))
        raw[len(raw) // 2] ^= 0xFF
        blob = base64.b64encode(bytes(raw)).decode()
        with self.assertRaises(cat.FNFError):
            cat.parse_catalog_blob(blob)

    def test_negative_truncated_blob_rejected(self):
        blob = seal_catalog(load_fixture("synthetic_catalog.json"))
        with self.assertRaises(cat.FNFError):
            cat.parse_catalog_blob(blob[:100])

    def test_negative_empty_input_rejected(self):
        with self.assertRaises(cat.FNFError):
            cat.parse_catalog_blob("")

    def test_negative_garbage_rejected(self):
        with self.assertRaises(cat.FNFError):
            cat.parse_catalog_blob("not a catalog")

    def test_fixture_schema(self):
        doc = load_fixture("synthetic_catalog.json")
        self.assertEqual(doc["Version"], "1.1.57")
        self.assertEqual(doc["Servers"][0]["ServerIPHost"], "test.invalid")


class TestFnf(unittest.TestCase):
    def test_positive_fnf_roundtrip(self):
        doc = load_fixture("synthetic_fnf.json")
        blob = files.encode_fnf(doc)
        self.assertEqual(files.decode_fnf(blob), doc)

    def test_positive_fnf_mode0_inner_value(self):
        doc = load_fixture("synthetic_fnf.json")
        doc2 = dict(doc)
        doc2["Password"] = files.noob_encrypt(b"synthetic-pass", 0)
        blob = files.encode_fnf(doc2)
        self.assertEqual(files.decode_fnf(blob), doc)

    def test_negative_fnf_tampered_rejected(self):
        doc = load_fixture("synthetic_fnf.json")
        raw = bytearray(base64.b64decode(files.encode_fnf(doc)))
        raw[len(raw) // 2] ^= 0xFF
        blob = base64.b64encode(bytes(raw)).decode()
        with self.assertRaises(files.FNFError):
            files.decode_fnf(blob)

    def test_negative_fnf_truncated_rejected(self):
        doc = load_fixture("synthetic_fnf.json")
        blob = files.encode_fnf(doc)
        with self.assertRaises(files.FNFError):
            files.decode_fnf(blob[:20])

    def test_negative_fnf_garbage_rejected(self):
        with self.assertRaises(files.FNFError):
            files.decode_fnf("not an fnf file")

    def test_negative_fnf_wrong_prefix_rejected(self):
        blob = files.noob_encrypt(b"OTHER APP{}", 1)
        with self.assertRaises(files.FNFError):
            files.decode_fnf(blob)

    def test_fixture_schema(self):
        doc = load_fixture("synthetic_fnf.json")
        self.assertEqual(doc["ServerIPHost"], "test.invalid")
        self.assertEqual(doc["Username"], "synthetic-user")


class TestText(unittest.TestCase):
    def test_positive_vless_parse(self):
        d = text.parse_link(
            "vless://11111111-2222-3333-4444-555555555555"
            "@test.invalid:443?security=tls#SYNTHETIC")
        self.assertEqual(d["scheme"], "vless")
        self.assertEqual(d["uuid"], "11111111-2222-3333-4444-555555555555")
        self.assertEqual(d["host"], "test.invalid")
        self.assertEqual(d["port"], 443)
        self.assertEqual(d["name"], "SYNTHETIC")

    def test_positive_ss_parse(self):
        d = text.parse_link("ss://YWVzLTI1Ni1nY206c3ludGhldGljLXBhc3M@test.invalid:8388#SYNTHETIC")
        self.assertEqual(d["scheme"], "ss")
        self.assertEqual(d["method"], "aes-256-gcm")
        self.assertEqual(d["password"], "synthetic-pass")
        self.assertEqual(d["host"], "test.invalid")

    def test_positive_trojan_parse(self):
        d = text.parse_link("trojan://synthetic-pass@test.invalid:443#SYNTHETIC")
        self.assertEqual(d["scheme"], "trojan")
        self.assertEqual(d["password"], "synthetic-pass")

    def test_positive_vmess_parse(self):
        import base64 as _b64
        payload = _b64.urlsafe_b64encode(json.dumps({
            "v": "2", "ps": "SYNTHETIC", "add": "test.invalid",
            "port": "443", "id": "11111111-2222-3333-4444-555555555555",
            "aid": "0", "net": "tcp", "type": "none",
            "host": "", "path": "", "tls": "tls"}).encode()).decode().rstrip("=")
        d = text.parse_link("vmess://" + payload)
        self.assertEqual(d["scheme"], "vmess")
        self.assertEqual(d["add"], "test.invalid")
        self.assertEqual(d["ps"], "SYNTHETIC")

    def test_negative_unsupported_scheme(self):
        with self.assertRaises(text.LinkError):
            text.parse_link("hysteria2://user@test.invalid:443#X")


if __name__ == "__main__":
    unittest.main()
