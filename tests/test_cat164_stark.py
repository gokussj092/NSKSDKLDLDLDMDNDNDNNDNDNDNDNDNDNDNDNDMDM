"""CAT 164 Stark VPN Reloaded 8.4-rc: synthetic .stk, inventory, routes."""
import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    "stark_vpn_reloaded",
    ROOT / "decoders/Python/apps/Stark_VPN_Reloaded/stark_vpn_reloaded.py")
stark = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(stark)

PROFILE = {
    "connection_mode": "SSL", "server_port": 443, "use_proxy": True,
    "use_v2ray_mod": True, "proxy_host": "example.invalid",
    "proxy_port": 8080,
    "custom_payload": "GET / HTTP/1.1[crlf]Host: example.invalid[crlf][crlf]",
    "custom_host": "example.invalid", "custom_sni": "example.invalid",
    "custom_resolver": "8.8.8.8", "expiry": "2030-01-01",
    "lock_hwid": False, "mobile_data": False, "block_root": False,
    "creator_note": "synthetic",
}


class StarkCat164Tests(unittest.TestCase):
    def test_synthetic_stk_complete_15_leaf_0_sealed(self):
        document = stark.decode(stark.encode_stk(PROFILE).encode())
        self.assertEqual(document, PROFILE)
        self.assertEqual(stark.leaf_stats(document), (15, 0))

    def test_unknown_fields_kept_and_invalid_rejected(self):
        profile = dict(PROFILE, future_field={"nested": [1, True]})
        self.assertEqual(stark.decode(stark.encode_stk(profile)), profile)
        with self.assertRaises(Exception):
            stark.decode(b"not-a-stk-file")

    def test_supplied_static_card_routes(self):
        doc = json.loads((ROOT / "cloud/web/content/supplied-integrations.json").read_text())
        self.assertEqual(len(doc["apps"]), 148)  # CAT 165 +arthur-vpn/+jeph-bf-vpn; CAT 164 same tanda +creeb-vpn/+ayaz-private-vpn
        item = next(a for a in doc["apps"] if a["id"] == "stark-vpn-reloaded")
        self.assertEqual(item["catalogState"], "SUPPLIED_STATIC")
        self.assertIs(item["staticCatalog"], True)
        self.assertEqual(item["requests"], [])
        self.assertEqual(item["extensions"], ["stk"])
        self.assertEqual(item["textPrefixes"], [])
        formats = json.loads((ROOT / "cloud/web/content/file-formats.json").read_text())
        self.assertEqual(len(formats["formats"]), 355)  # CAT 165 +jpt; CAT 164 same tanda +ayaz/+bagrani
        self.assertTrue(any(f["suffix"] == "stk" for f in formats["formats"]))

    def test_static_catalog_is_extracted_copy_partial_honest(self):
        document = stark.decode_catalog()
        extracted = json.loads(
            (ROOT / "decoders/Python/apps/Stark_VPN_Reloaded"
             / "stark-vpn-reloaded-catalog.json").read_text())
        status = document.pop("decryptionStatus")
        self.assertEqual(document, extracted)  # exact copy, nothing added
        self.assertIs(status["complete"], False)
        self.assertEqual(status["unresolvedFields"], 0)
        self.assertIn("no es descarga en vivo", status["reason"])
        self.assertEqual(document["catalog_version"], "25.0")
        self.assertEqual(document["entries_total"], 210)
        self.assertEqual(document["entries_with_config"], 207)
        leaves = sum(stark.leaf_stats(e["config"])[0]
                     for e in document["entries"] if "config" in e)
        self.assertEqual(leaves, 1980)


if __name__ == "__main__":
    unittest.main()
