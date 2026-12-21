"""CAT 164 Zam VIP NET 42.0/code 42 revalidation: synthetic routes,
exact sealed stats, inventory unchanged (repeat, not a new app)."""
import importlib.util
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / "decoders/Python/apps/Zam_VIP_NET"
sys.path.insert(0, str(APP))


def load(name):
    spec = importlib.util.spec_from_file_location(name, APP / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


zam = load("Zam_VIP_NET")
archivos = load("Zam_VIP_NET_archivos")

PROFILE = {"Version": "3.81", "isSetExpiry": False,
           "Servers": [{"Name": "Test", "ServerIPHost": "example.invalid"}],
           "Networks": [{"Name": "Net", "Payload": "GET / HTTP/1.1"}]}


class ZamCat164Tests(unittest.TestCase):
    def test_file_and_text_synthetic_complete(self):
        zvn = archivos.encode_zvn(PROFILE)
        doc, stats = archivos.decode_text_with_stats(zvn)
        self.assertEqual(doc, PROFILE)
        self.assertEqual(stats["sealed"], 0)
        raw = zam.encrypt_mode0(json.dumps(PROFILE).encode())
        self.assertEqual(archivos.decode_text(raw), PROFILE)
        self.assertEqual(archivos.decode_text(json.dumps(PROFILE)), PROFILE)

    def test_sealed_candidate_is_exact_partial(self):
        sealed = zam.encrypt_mode1(b"secret-host.invalid")
        doc, stats = zam.decode_document(
            {"Name": "x", "ServerIPHost": sealed,
             "Broken": "AAAAAAAAAAAAAAAAAAAAAA=="})
        self.assertEqual(doc["ServerIPHost"], "secret-host.invalid")
        self.assertIsNone(doc["Broken"])
        self.assertEqual(stats["candidates"], 2)
        self.assertEqual(stats["opened"], 1)
        self.assertEqual(stats["sealed"], 1)
        self.assertEqual(stats["sealedLocations"], ["/Broken"])

    def test_catalog_synthetic_stats(self):
        body = zam.encrypt_mode0(json.dumps(PROFILE).encode())
        doc, stats = zam.decode_catalog(body)
        self.assertEqual(doc, PROFILE)
        self.assertEqual(stats["sealed"], 0)
        self.assertGreater(stats["leaves"], 0)

    def test_inventory_unchanged_repeat(self):
        doc = json.loads((ROOT / "cloud/web/content/supplied-integrations.json").read_text())
        self.assertEqual(len(doc["apps"]), 138)
        item = next(a for a in doc["apps"] if a["id"] == "zam-vip-net")
        self.assertEqual(item["catalogState"], "CONNECTED")
        self.assertEqual(item["versionCode"], 42)
        self.assertEqual(item["extensions"], ["zvn", "js", "rj"])
        self.assertEqual(item["textPrefixes"], ["zamvipnet://"])
        formats = json.loads((ROOT / "cloud/web/content/file-formats.json").read_text())
        self.assertEqual(len(formats["formats"]), 348)
        text = json.loads((ROOT / "cloud/web/content/text-formats.json").read_text())
        self.assertEqual(len(text["formats"]), 151)


if __name__ == "__main__":
    unittest.main()
