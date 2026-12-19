import importlib.util
import json
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
APP = ROOT / "decoders/Python/apps/IP_Tunnel"


def load(name):
    spec = importlib.util.spec_from_file_location(name, APP / (name + ".py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class IpTunnel55Test(unittest.TestCase):
    def test_bundled_clean(self):
        ip = load("IP_Tunnel")
        cat = ip.decode_blob((APP / "bundled_config.b64").read_text())
        self.assertEqual(cat["Version"], "1.00")
        self.assertEqual(len(cat["Servers"]), 1)
        self.assertEqual(len(cat["Tweaks"]), 1)
        self.assertNotIn("AdsSettings", cat)
        self.assertNotIn("decryptionStatus", cat)
        self.assertEqual(ip.APP_VERSION, "55")

    def test_old_live_sample_clean(self):
        ip = load("IP_Tunnel")
        cat = ip.decode_blob((APP / "catalog_sample.b64").read_text())
        self.assertEqual(cat["Version"], "1.91")
        self.assertEqual(len(cat["Servers"]), 3)
        self.assertEqual(len(cat["Tweaks"]), 366)
        self.assertNotIn("AdsSettings", cat)

    def test_device_envelope_sealed_honest(self):
        ip = load("IP_Tunnel")
        payload = json.dumps({"envelope": {"wrappedKey": "x", "ciphertext": "y"}})
        out = ip.decode_blob_text(json.dumps(
            {"version": 2, "kid": "k1", "payload": payload, "signature": "z"}))
        self.assertFalse(out["decryptionStatus"]["complete"])
        self.assertEqual(out["decryptionStatus"]["unresolvedFields"], 1)

    def test_supplied_state(self):
        doc = json.loads((ROOT / "cloud/web/content/supplied-integrations.json").read_text())
        item = next(a for a in doc["apps"] if a["id"] == "ip-tunnel")
        self.assertEqual(item["versionCode"], 55)
        self.assertEqual(item["catalogState"], "PLAY_INTEGRITY_REQUIRED")
        self.assertEqual(item["requests"], [])


if __name__ == "__main__":
    unittest.main()
