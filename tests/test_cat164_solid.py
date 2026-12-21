"""CAT 164 Solid Tunnel VPN v1.0.8.8/code 9 (same tanda, not deployed)."""
import importlib.util, json, unittest
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location(
    "solid_tunnel_vpn", ROOT / "decoders/Python/apps/Solid_Tunnel_VPN/solid_tunnel_vpn.py")
mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod)

class SolidTunnelTests(unittest.TestCase):
    def test_catalog_synthetic_complete(self):
        inner = mod.encode_synthetic("plain-payload-value")
        doc = {"Version": "9.9", "Servers": [{"Name": "s", "ServerIPHost": inner}],
               "Networks": [{"Name": "n", "Payload": inner, "extra": {"kept": True}}]}
        out, stats = mod.decode_catalog(mod.encode_synthetic(doc), workers=1)
        self.assertEqual(out["Servers"][0]["ServerIPHost"], "plain-payload-value")
        self.assertEqual(out["Networks"][0]["Payload"], "plain-payload-value")
        self.assertTrue(out["Networks"][0]["extra"]["kept"])
        self.assertEqual(stats["sealed"], 0)
    def test_file_synthetic_and_wrong_document(self):
        profile = {"Name": "p", "TunnelType": "V2RAY", "Payload": mod.encode_synthetic("x-payload")}
        out, stats = mod.decode_file(mod.encode_synthetic(profile), workers=1)
        self.assertEqual(out["Payload"], "x-payload"); self.assertEqual(stats["sealed"], 0)
        with self.assertRaises(mod.DecodeError):
            mod.decode_file(mod.encode_synthetic({"Version": "1", "Servers": [], "Networks": []}), workers=1)
    def test_inventory_counts(self):
        apps = json.loads((ROOT / "cloud/web/content/supplied-integrations.json").read_text())["apps"]
        self.assertEqual(len(apps), 138)
        item = [a for a in apps if a["id"] == "solid-tunnel-vpn"][0]
        self.assertEqual(item["catalogState"], "CONNECTED")
        self.assertEqual(item["extensions"], ["solid"])
        formats = json.loads((ROOT / "cloud/web/content/file-formats.json").read_text())["formats"]
        self.assertEqual(len(formats), 348)
        self.assertIn("Solid Tunnel", [f for f in formats if f["suffix"] == "solid"][0]["name"])
if __name__ == "__main__":
    unittest.main()
