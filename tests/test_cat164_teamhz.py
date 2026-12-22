"""CAT 164 TeamHz Plus 16.2/code 162: update labels, routes, counts."""
import hashlib
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / "decoders/Python/apps/TeamHz_Plus"


class TeamHzCat164Tests(unittest.TestCase):
    def test_manifest_is_16_2_partial_live_396(self):
        m = json.loads((APP / "manifest.json").read_text())
        self.assertEqual((m["versionName"], m["versionCode"]), ("16.2", 162))
        self.assertEqual(m["catalog"]["liveVersion"], "396")
        self.assertEqual(m["catalog"]["liveUsersVersion"], "406")
        self.assertEqual(m["catalog"]["status"], "live_verified_partial_fields")
        self.assertEqual(m["textPrefixes"], ["hexsecure://"])
        self.assertEqual(m["files"]["extensions"], [])
        icon = ROOT / "cloud/web/public/server-vpn-icons/teamhz-plus.png"
        self.assertEqual(hashlib.sha256(icon.read_bytes()).hexdigest(),
                         m["icon"]["sha256"])

    def test_counts_unchanged_and_partial_card(self):
        supplied = json.loads((ROOT / "cloud/web/content/supplied-integrations.json").read_text())
        formats = json.loads((ROOT / "cloud/web/content/file-formats.json").read_text())
        texts = json.loads((ROOT / "cloud/web/content/text-formats.json").read_text())
        self.assertEqual((len(supplied["apps"]), len(formats["formats"]),
                          len(texts["formats"])), (150, 355, 157))  # CAT 165
        catalog = (ROOT / "cloud/web/lib/server-vpn-catalog.mjs").read_text()
        self.assertIn("CATALOG_VERSION = 167", catalog)
        self.assertIn('"teamhz-plus"', catalog)
        self.assertIn("16.2/code 162", catalog)


if __name__ == "__main__":
    unittest.main()
