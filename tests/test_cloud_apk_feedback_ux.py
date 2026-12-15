"""Owner-approved APK/Credits and feedback AMOLED UX; no payments or local decoders."""
from __future__ import annotations

import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
JAVA = ROOT / "android/app/src/main/java/com/ghostdeveloper/spdecode"
RES = ROOT / "android/app/src/main/res"
LOCALES = (
    "values", "values-es", "values-ar", "values-de", "values-fa", "values-fr",
    "values-hi", "values-in", "values-it", "values-ja", "values-pt-rBR",
    "values-ru", "values-tr", "values-vi",
)
REQUIRED = {
    "apk_import_button", "apk_future_message", "apk_credits_title",
    "apk_credits_intro", "apk_credits_notice", "apk_credits_buy_title",
    "apk_credits_one", "apk_credits_buy_one", "apk_credits_packages",
    "apk_credits_buy_package", "apk_credits_prices_title",
    "apk_credits_subscriptions", "apk_credits_button", "apk_credits_back",
}


class AndroidUxApprovedPreviewTests(unittest.TestCase):
    def test_all_fourteen_locales_have_complete_new_copy(self):
        self.assertEqual(len(LOCALES), 14)
        for folder in LOCALES:
            with self.subTest(locale=folder):
                path = RES / folder / "ux_preview_strings.xml"
                self.assertTrue(path.is_file(), str(path))
                found = {}
                for string in ET.parse(path).getroot().findall("string"):
                    name = string.attrib["name"]
                    self.assertNotIn(name, found)
                    found[name] = string.text or ""
                self.assertEqual(set(found), REQUIRED)
                self.assertTrue(all(value.strip() for value in found.values()))

    def test_feedback_screen_was_removed(self):
        # The in-app feedback flow no longer ships: no screen, no strings.
        self.assertFalse((JAVA / "FeedbackScreen.kt").exists())
        for folder in LOCALES:
            strings = (RES / folder / "ux_preview_strings.xml").read_text(
                encoding="utf-8")
            self.assertNotIn("feedback_", strings)

    def test_apk_has_one_disabled_button_and_no_old_screen_sections(self):
        source = (JAVA / "ApkAnalysisComingSoonScreen.kt").read_text(encoding="utf-8")
        self.assertIn('testTag("apk_analysis_placeholder")', source)
        self.assertIn('testTag("apk_analysis_import_disabled")', source)
        self.assertIn('testTag("apk_credits_screen")', source)
        self.assertIn('testTag("apk_buy_one_disabled")', source)
        self.assertIn('testTag("apk_buy_bundle_disabled")', source)
        self.assertIn('enabled=false', source)
        self.assertNotIn('R.string.apk_analysis_intro_title', source)
        self.assertNotIn('R.string.apk_analysis_steps_title', source)
        self.assertNotIn('R.string.apk_analysis_credit_cost', source)
        self.assertNotIn('R.string.apk_analysis_credit_price', source)

    def test_credits_preview_screen_is_not_wired_into_tabs(self):
        # The credits preview screen remains as dead preview code; the
        # live tab bar no longer routes to it.
        source = (JAVA / "SpDecodeApp.kt").read_text(encoding="utf-8")
        self.assertNotIn("ApkCreditsComingSoonScreen()", source)
        preview = (JAVA / "ApkAnalysisComingSoonScreen.kt").read_text(
            encoding="utf-8")
        self.assertIn('testTag("apk_credits_screen")', preview)


if __name__ == "__main__":
    unittest.main()
