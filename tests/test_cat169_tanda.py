"""CAT 169 tanda: FastCrypt/Singapore Plus/VPN static/Bolt/TAMJ/
Nitro/VPN - 2027 new; Litron/Shield LTZ3 + Xtra repeats.

Live verified fresh 2026-12-24 (see analysis/*/ANALYSIS.md); here
offline/synthetic only, no network, no secrets.
"""
import base64
import importlib.util
import json
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
APPS = ROOT / "decoders/Python/apps"


def load(name, rel):
    spec = importlib.util.spec_from_file_location(name, APPS / rel)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class Cat169Tanda(unittest.TestCase):
    def test_tamj_plain_and_locked_complete(self):
        tamj = load("tamj", "TAMJ_Connect/tamj_connect.py")
        profile = {"id": "x", "host": "example.com", "port": 443,
                   "username": "u", "password": "p"}
        blob = base64.urlsafe_b64encode(
            json.dumps(profile).encode()).decode().rstrip("=")
        for prefix in ("tamjconnect://server/", "opencfg://server/"):
            doc, stats = tamj.decode_text(prefix + blob)
            self.assertEqual(doc, profile)
            self.assertTrue(stats["complete"])
        doc, stats = tamj.decode_file(json.dumps(profile))
        self.assertTrue(stats["complete"])
        # Locked v4/v3 complete: synthetic containers encrypted with
        # the recovered KEK derivation (decoder primitives), every
        # field back, 0 sealed. Legacy v2 stays honest partial.
        import os
        def enc(key, nonce, plain, aad):
            h = tamj._aes256_block(key, bytes(16))
            j0 = nonce + b"\0\0\0\x01"
            out = bytearray(); counter = int.from_bytes(j0, "big")
            for i in range(0, len(plain), 16):
                counter = (counter & ~0xffffffff) | ((counter+1) & 0xffffffff)
                ks = tamj._aes256_block(key, counter.to_bytes(16, "big"))
                out += bytes(a ^ b for a, b in zip(plain[i:i+16], ks))
            tag = bytes(a ^ b for a, b in zip(
                tamj._ghash(h, aad, bytes(out)),
                tamj._aes256_block(key, j0)))
            return bytes(out) + tag
        plain = json.dumps(profile).encode()
        id16, salt, nw, nd, dek = (os.urandom(n)
                                   for n in (16, 32, 12, 12, 32))
        header = b"OCFG" + bytes([4, 1]) + id16 + salt + nw + nd
        header46 = b"OCFG" + bytes([4, 1]) + id16 + nw + nd
        wrapped = enc(tamj._kek4(salt, header46), nw, dek, header)
        blob4 = header + wrapped + enc(dek, nd, plain, header + wrapped)
        locked = "OCFGLOCK4." + base64.urlsafe_b64encode(
            blob4).decode().rstrip("=")
        doc, stats = tamj.decode_text(locked)
        self.assertEqual(doc, profile)
        self.assertTrue(stats["complete"])
        self.assertEqual(stats["sealed"], 0)
        salt3, nonce3 = os.urandom(16), os.urandom(12)
        blob3 = (b"OCFG" + bytes([3]) + salt3 + nonce3 +
                 enc(tamj._key3(salt3), nonce3, plain, tamj._AAD3))
        doc, stats = tamj.decode_text(
            "OCFGLOCK3." + base64.urlsafe_b64encode(
                blob3).decode().rstrip("="))
        self.assertEqual(doc, profile)
        self.assertTrue(stats["complete"])
        doc, stats = tamj.decode_text("OCFGLOCK2." + blob)
        self.assertFalse(stats["complete"])
        self.assertFalse(doc["decryptionStatus"]["complete"])

    def test_singapore_bundle_partial(self):
        sg = load("sg", "Singapore_Plus_VPN/Singapore_Plus_VPN.py")
        bundle = json.dumps({
            "kind": "spdecode-singapore-plus-v1",
            "servers": [{"id": 1, "Vconfig": "vless://x"},
                        {"id": 2, "Vconfig": ""}],
            "summary": None, "opened": 1, "sealedIds": [2]})
        doc, stats = sg.decode_catalog(bundle)
        self.assertEqual(stats, {"servers": 2, "opened": 1,
                                 "sealed": 1, "complete": False})
        self.assertFalse(doc["decryptionStatus"]["complete"])
        with self.assertRaises(Exception):
            sg.decode_catalog('{"kind":"other","servers":[]}')

    def test_vpn_static_complete(self):
        vs = load("vs", "VPN_Unlimited_Proxy_Hotspot_Fast/"
                        "VPN_Unlimited_Proxy_Hotspot_Fast.py")
        doc = vs.decode_catalog()
        self.assertEqual(len(doc["servers"]), 1)
        self.assertTrue(doc["servers"][0]["link"].startswith("ss://"))
        self.assertNotIn("_sealed", doc)

    def test_ltz3_assets_complete(self):
        litron = load("litron", "Litron_VPN/server_catalog_decoder.py")
        doc = litron.decode((APPS / "Litron_VPN/config.json").read_bytes())
        self.assertEqual(str(doc["Version"]), "317")
        self.assertEqual(len(doc["Servers"]), 8)
        shield = load("shield", "Shield_VPN/Shield_VPN.py")
        # Bundled asset stays the old Version 1 seed (5 servers);
        # live shield21 is Version 32.5 with 8 (verified fresh).
        doc = shield.decode((APPS / "Shield_VPN/config.json").read_bytes())
        self.assertEqual(len(doc["Servers"]), 5)
        # Cross-app LTZ3 must fail honestly, never partial.
        with self.assertRaises(Exception):
            shield.decode((APPS / "Litron_VPN/config.json").read_bytes())

    def test_xtra_asset(self):
        xtra = load("xtra", "XtraVPN/XtraVPN.py")
        doc = xtra.decode((APPS / "XtraVPN/config.json").read_bytes())
        self.assertIsInstance(doc, dict)
        self.assertTrue(doc)


if __name__ == "__main__":
    unittest.main()
