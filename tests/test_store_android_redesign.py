"""Store/ads redesign contract (1.1.50): server-owned visibility and prices,
white/grey Storefront Buy button, dark-red Block ADS symbol, AMOLED palette
without soft green, and store labels in every shipped locale."""
import re
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
KT = ROOT / "android/app/src/main/java/com/ghostdeveloper/spdecode"
RES = ROOT / "android/app/src/main/res"


def read(name):
    return (KT / name).read_text(encoding="utf-8")


class StoreAndroidRedesignTest(unittest.TestCase):
    def test_version_bump(self):
        gradle = (ROOT / "android/app/build.gradle.kts").read_text(encoding="utf-8")
        self.assertIn("versionCode = 67", gradle)
        self.assertIn('versionName = "1.1.52"', gradle)

    def test_buy_button_storefront_white_enabled_grey_disabled(self):
        purchase = read("CommerceAdFreePurchase.kt")
        self.assertIn("Icons.Outlined.Storefront", purchase)
        self.assertIn("R.string.store_buy", purchase)
        self.assertIn("containerColor=silver", purchase)
        self.assertIn("disabledContainerColor=raisedGrey", purchase)
        self.assertIn("disabledContentColor=pale", purchase)
        screens = read("NativeCommerceScreens.kt")
        self.assertIn("showBuy=creditPacks.isNotEmpty()", screens)
        self.assertIn("showBuy=apiOffers.isNotEmpty()", screens)
        self.assertIn("showBuy=adFreeOffer!=null", screens)

    def test_visibility_and_enablement_are_server_owned(self):
        catalog = read("NativeStoreCatalog.kt")
        self.assertIn("val serverSalesOpen", catalog)
        self.assertIn("live&&authEnabled&&!BuildConfig.SPDECODE_PLAY_UPDATES", catalog)
        self.assertIn("fun saleEnabled(", catalog)
        # Priced plans are not filtered out by availability/providers at parse.
        self.assertNotIn('optBoolean("available",false)&&methods.isNotEmpty()', catalog)
        self.assertNotIn("enabled&&providers(product).isNotEmpty()", catalog)
        screens = read("NativeCommerceScreens.kt")
        self.assertIn("val creditPacks=catalog?.creditPacks.orEmpty()", screens)
        self.assertIn("val apiOffers=catalog?.apiPlans.orEmpty()", screens)
        self.assertIn("val adFreeOffer=catalog?.adFree", screens)

    def test_no_hardcoded_prices_in_store_ui(self):
        for name in ("NativeCommerceScreens.kt", "CommerceAdFreePurchase.kt",
                     "NativeStoreCatalog.kt"):
            text = read(name)
            for token in ("3.99", "17.95", "32.90", '"$1', "$1.00", "399", "1795"):
                self.assertNotIn(token, text, f"{token} in {name}")

    def test_ad_free_symbol_dark_red_block_white_ads_centred(self):
        symbol = read("AdFreeSymbol.kt")
        self.assertIn("Icons.Outlined.Block", symbol)
        self.assertIn("0xFFB71C1C", symbol)
        self.assertIn('Text("ADS"', symbol)
        self.assertIn("0xFFFFFFFF", symbol)
        self.assertIn("Alignment.Center", symbol)

    def test_no_soft_green_or_emoji_in_store_section(self):
        for name in ("NativeCommerceScreens.kt", "CommerceAdFreePurchase.kt",
                     "CommerceAccountPages.kt", "AdFreeSymbol.kt"):
            text = read(name)
            for green in ("0xFFB8DCC0", "0xFFB7DBBE", "0xFFB6D9C0", "0xFF303D34"):
                self.assertNotIn(green, text, f"{green} in {name}")
        for name in ("NativeCommerceScreens.kt", "CommerceAdFreePurchase.kt"):
            text = read(name)
            self.assertIsNone(re.search(r"[\U0001F300-\U0001FAFF☀-➿]", text), name)

    def test_store_labels_in_all_36_locales(self):
        folders = sorted(p for p in RES.iterdir()
                         if p.is_dir() and p.name.startswith("values"))
        self.assertEqual(36, len(folders))
        keys = {"store_buy", "store_temporarily_disabled", "store_active",
                "store_no_subscription", "store_remove_ads",
                "store_analysis_credits", "store_credits",
                "store_credit_balance", "store_choose_pack",
                "store_renew_access"}
        for folder in folders:
            root = ET.parse(folder / "commerce.xml").getroot()
            found = {item.get("name"): (item.text or "").strip()
                     for item in root.findall("string")}
            for key in keys:
                self.assertTrue(found.get(key), f"{key} missing in {folder.name}")
            self.assertIn("%1$d", found["store_credit_balance"])

    def test_credits_packs_and_balance_from_server(self):
        screens = read("NativeCommerceScreens.kt")
        self.assertIn("R.string.store_credit_balance", screens)
        self.assertIn('optJSONObject("credits")', screens)
        self.assertIn("creditOffer=selectedPack", screens)
        purchase = read("CommerceAdFreePurchase.kt")
        self.assertIn('"analysis-credits"', purchase)


if __name__ == "__main__":
    unittest.main()
