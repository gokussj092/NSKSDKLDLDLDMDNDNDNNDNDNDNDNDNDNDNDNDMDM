"""Taj Tunnel Pro TAJ-Build36/code 36: catalog shape, .taj round-trip, manifest."""
import importlib.util, json, sys, unittest
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / "decoders/Python/apps/Taj_Tunnel_Pro"
def load(name, filename):
    spec = importlib.util.spec_from_file_location(name, APP / filename)
    module = importlib.util.module_from_spec(spec); sys.modules[name] = module
    spec.loader.exec_module(module); return module
catalog = load("taj_catalog_test", "Taj_Tunnel_Pro.py")
files = load("taj_files_test", "Taj_Tunnel_Pro_archivos.py")
class TajTunnelProTest(unittest.TestCase):
    def test_taj_synthetic_round_trip(self):
        profile = {"friendly_name": "perfil", "payload": "GET / HTTP/1.1", "Extra": {"keep": [1, "\u00f1"]}}
        blob = files.encrypt_profile_text(json.dumps(profile, ensure_ascii=False))
        self.assertEqual(files.decode(blob), profile)
    def test_catalog_rejects_garbage(self):
        self.assertIsNone(catalog.run(b"not base64!!"))
    def test_manifest_and_live_counts(self):
        m = json.loads((APP / "manifest.json").read_text())
        self.assertEqual(m["package"], "com.tajtunnel.pro")
        self.assertEqual(m["versionCode"], 36)
        self.assertEqual(m["catalog"]["liveVersion"], "571")
        self.assertEqual(m["catalog"]["liveServers"], 41)
        self.assertEqual(m["catalog"]["liveFieldsOpen"], 16356)
        self.assertEqual(m["catalog"]["liveFieldsSealed"], 0)
        self.assertFalse(m["files"]["realFileSampleVerified"])
if __name__ == "__main__":
    unittest.main()
