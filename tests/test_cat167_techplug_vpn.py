import importlib.util
import json
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
DECODER = ROOT / "decoders/Python/apps/TechPlug_VPN/techplug_vpn.py"


def load_decoder():
    spec = importlib.util.spec_from_file_location("techplug_vpn", DECODER)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class TechPlugCat167Test(unittest.TestCase):
    def test_counts_and_registration(self):
        supplied = json.loads(
            (ROOT / "cloud/web/content/supplied-integrations.json").read_text())
        self.assertEqual(len(supplied["apps"]), 149)
        entry = [x for x in supplied["apps"] if x["id"] == "techplug-vpn"]
        self.assertEqual(len(entry), 1)
        self.assertEqual(entry[0]["package"], "za.co.techplug.vpn")
        self.assertEqual(entry[0]["extensions"], ["tpp"])
        self.assertEqual(entry[0]["textPrefixes"], ["techplug://"])
        formats = json.loads(
            (ROOT / "cloud/web/content/file-formats.json").read_text())
        self.assertEqual(len(formats["formats"]), 355)
        texts = json.loads(
            (ROOT / "cloud/web/content/text-formats.json").read_text())
        self.assertEqual(len(texts["formats"]), 155)

    def test_bundle_decode_complete(self):
        module = load_decoder()
        bundle = {
            "kind": "spdecode-techplug-v1",
            "account": {"status": "active", "carrier": "Cell C"},
            "profiles": [{"id": "p1", "name": "P", "carrier": "Cell C"}],
            "connects": [{
                "profile": {"id": "p1", "name": "P"},
                "config": {"outbounds": [{
                    "tag": "trojan", "protocol": "vless",
                    "settings": {"vnext": [{
                        "address": "example.invalid", "port": 443,
                        "users": [{"id": "00000000-0000-0000-0000-000000000000"}],
                    }]},
                }]},
            }],
        }
        doc, stats = module.decode_bundle(json.dumps(bundle).encode())
        self.assertEqual(stats["sealed"], 0)
        self.assertEqual(doc["profiles"][0]["name"], "P")
        self.assertEqual(
            doc["connects"][0]["config"]["outbounds"][0]["protocol"], "vless")

    def test_bundle_rejects_wrong_kind(self):
        module = load_decoder()
        with self.assertRaises(Exception):
            module.decode_bundle(b'{"kind":"other"}')


if __name__ == "__main__":
    unittest.main()
