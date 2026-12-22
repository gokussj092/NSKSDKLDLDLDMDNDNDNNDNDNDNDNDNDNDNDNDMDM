#!/usr/bin/env python3
"""CAT 167 Good Tunnel VPN 1.0/1: catalog seed + synthetic file."""
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / "decoders/Python/apps/Good_Tunnel_VPN"


def load(name):
    spec = importlib.util.spec_from_file_location(name, APP / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class GoodTunnelTest(unittest.TestCase):
    def test_counts_and_entry(self):
        supplied = json.loads(
            (ROOT / "cloud/web/content/supplied-integrations.json").read_text())
        self.assertEqual(len(supplied["apps"]), 149)
        item = [a for a in supplied["apps"] if a["id"] == "good-tunnel-vpn"][0]
        self.assertEqual(item["package"], "com.good.tunnel")
        self.assertEqual(item["extensions"], ["arewrssdfsd", "opdr"])
        self.assertEqual(item["textPrefixes"], [])
        self.assertEqual(item["catalogState"], "CONNECTED")
        formats = json.loads(
            (ROOT / "cloud/web/content/file-formats.json").read_text())["formats"]
        self.assertEqual(len(formats), 355)
        self.assertEqual(formats, sorted(
            formats, key=lambda x: (-len(x["suffix"]), x["suffix"])))
        text = json.loads(
            (ROOT / "cloud/web/content/text-formats.json").read_text())["formats"]
        self.assertEqual(len(text), 155)

    def test_seed_catalog_complete_and_stripped(self):
        catalog = load("Good_Tunnel_VPN")
        doc = catalog.decode((APP / "noobdev.js").read_bytes())
        self.assertEqual(doc["Version"], "1.0.1")
        self.assertEqual(len(doc["Servers"]), 1)
        self.assertEqual(len(doc["Tweaks"]), 1)
        self.assertNotIn("decryptionStatus", doc)
        for key in ("DefUpdateURL", "updater", "cardLink", "Banner_ID",
                    "AppOpenAd", "Interstitial_ID", "RewardAd_ID",
                    "RewardInter_ID"):
            self.assertNotIn(key, doc)

    def test_synthetic_file_and_password_gate(self):
        files = load("Good_Tunnel_VPN_archivos")
        doc = files.decode(files._synthetic())
        self.assertEqual(doc["Payload"], "GET / HTTP/1.1")
        self.assertEqual(doc["SNIHost"], "example.invalid")
        self.assertEqual(json.loads(doc["Server"])["Name"], "Synthetic")
        self.assertNotIn("decryptionStatus", doc)
        # Password gate: isPassON/MyPass travel inside the JSON.
        import base64
        profile = {"TunnelType": 0, "isPassON": True, "MyPass": "s3cret",
                   "NoobDev": 1, "Server": ""}
        plain = files._PREFIX.encode() + json.dumps(profile).encode()
        nonce = bytes(12)
        sealed = base64.b64encode(
            nonce + files._aes_gcm_encrypt(files._GCM_KEY, nonce, plain)).decode()
        with self.assertRaises(files.DecodeError) as ctx:
            files.decode(sealed)
        self.assertEqual(ctx.exception.code, "PASSWORD_REQUIRED")
        with self.assertRaises(files.DecodeError) as ctx:
            files.decode(sealed, password="wrong")
        self.assertEqual(ctx.exception.code, "AUTH_FAILED")
        self.assertEqual(files.decode(sealed, password="s3cret")["MyPass"], "s3cret")
        with self.assertRaises(files.DecodeError):
            files.decode("not-base64!!!")


if __name__ == "__main__":
    unittest.main()
