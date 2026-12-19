"""UT Loop Lite VPN 25.12.26 (loop.uchetechs.vpn): decoder y manifest.

Sin red y sin la API key: vectores del self-test (AES-256 FIPS-197,
GCM OTA round-trip/tamper, RSA) y limpieza del resultado. El vivo
77.5 (4/1.031, 0 sellados) se verifico en staging e integracion
2026-12-18 con la clave del ZIP privado.
"""
import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / "decoders/Python/apps/UT_Loop_Lite_VPN"


def load():
    spec = importlib.util.spec_from_file_location(
        "UT_Loop_Lite_VPN", APP / "UT_Loop_Lite_VPN.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


catalog = load()


class UtLoopLiteVpnTests(unittest.TestCase):
    def test_self_test(self):
        self.assertTrue(catalog.self_test()["ok"])

    def test_clean_drops_promo_and_update(self):
        doc = {"Version": "77.5", "MinVersion": "61", "Servers": [],
               "Tweaks": [], "Message": "promo", "Message_ar": "x",
               "UpdateUrl": "https://example.invalid/dl",
               "UpdateMessage": "x", "PremiumRev": "x", "Time": "1"}
        self.assertEqual(set(catalog.clean_catalog(doc)),
                         {"Version", "MinVersion", "Servers", "Tweaks"})

    def test_manifest_icon_and_supplied_env(self):
        manifest = json.loads((APP / "manifest.json").read_text())
        self.assertEqual(manifest["id"], "ut-loop-lite-vpn")
        self.assertEqual(manifest["package"], "loop.uchetechs.vpn")
        self.assertEqual(manifest["versionCode"], 61)
        self.assertEqual(manifest["extensions"], [])
        self.assertEqual(manifest["textPrefixes"], [])
        self.assertEqual(manifest["catalog"]["liveVersion"], "77.5")
        icon = (ROOT / "cloud/web/public/server-vpn-icons/ut-loop-lite-vpn.png").read_bytes()
        self.assertEqual(icon, (APP / "UT_Loop_Lite_VPN.png").read_bytes())
        supplied = json.loads(
            (ROOT / "cloud/web/content/supplied-integrations.json").read_text())
        item = next(a for a in supplied["apps"] if a["id"] == "ut-loop-lite-vpn")
        self.assertEqual(item["requests"][0]["secretHeader"],
                         {"header": "X-Api-Key",
                          "env": "SPDECODE_UTLOOPLITE_API_KEY", "prefix": ""})
        self.assertNotIn("SPDECODE_UTLOOPLITE_API_KEY=",
                         json.dumps(item))


if __name__ == "__main__":
    unittest.main()
