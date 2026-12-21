"""CAT 164 NUR TUNNEL VPN v1.0.8.8/code 138 revalidation.

Live Version 5.54 (40 servers / 900 networks, 4,862/4,862 fields,
0 sealed) and bundled Version 3.95 (56/859, 4,513/4,513, 0 sealed)
were verified against the real catalogs; these tests pin the
parallel decode_fields contract, the honest-partial reporting for a
future sealed field, and the unchanged inventory (214/348/138/151).
"""
import base64
import json
import unittest
from pathlib import Path

from cloud.workers.python.catalog_bridge import decode_catalog
from decoders.Python.nur_tunnel_solid import DecodeError, decode_fields
CATALOG = (
    "PD0+P0BBQkNERUZHSElKS1pbXF1eX2BhYmNkZbX6IiFFwyTKt3JkL1Yy+sIySAM7keBNoQUiSMYl3/nb3SSHsSvZIM3PH+3UoXmKmQiINr5BWPDVBpjaotnMCoE8DVkNRta0wPNwROwzaRUC4DLEu+EMAXDptd/ERkf0r328JWpQIKI6A8j5uGyhchYlJPXPAdHb9z36ZeqY7VYiX3GQQ90J8+hYFTKRf6sSHZGKIHyzqCrrpro0U+cOI+lcqnnLqWwRQQoHzu/nHhYHbDZy+q6Zi6Iz6+U5swNEA/DHGiv6se2KKkmQGT/B/IRUgGGTi7cY8TkMhB8zfPJi8WxqRLVz1IA="
)

ROOT = Path(__file__).resolve().parents[1]
# Well-formed candidate envelope (60+ Base64 chars) that does not
# authenticate: a sealed field, with no real credential inside.
SEALED = base64.b64encode(bytes(range(64))).decode()


class NurCat164Tests(unittest.TestCase):
    def test_catalog_vector_complete_no_partial_status(self):
        doc = decode_catalog(CATALOG.encode("ascii"))
        self.assertIsInstance(doc["Version"], str)
        self.assertNotIn("decryptionStatus", doc)

    def test_sealed_field_reported_not_fatal(self):
        document = {"Version": "0", "Servers": [{"Name": "s", "SlowDNSKey": SEALED}],
                    "Networks": [{"Name": "n", "Payload": "plain"}]}
        result, stats = decode_fields(document, workers=1, strict=False)
        self.assertEqual(stats["failed"], 1)
        self.assertEqual(stats["failed_fields"], ["Servers[0].SlowDNSKey"])
        self.assertEqual(result["Servers"][0]["SlowDNSKey"], SEALED)
        self.assertEqual(result["Networks"][0]["Payload"], "plain")

    def test_strict_still_fails_closed(self):
        document = {"Servers": [{"SlowDNSKey": SEALED}], "Networks": []}
        with self.assertRaises(DecodeError):
            decode_fields(document, workers=1, strict=True)

    def test_inventory_and_card_unchanged_not_partial(self):
        supplied = json.loads(
            (ROOT / "cloud/web/content/supplied-integrations.json").read_text())
        self.assertEqual(len(supplied["apps"]), 138)
        self.assertNotIn("nur-tunnel", {a["id"] for a in supplied["apps"]})
        formats = json.loads(
            (ROOT / "cloud/web/content/file-formats.json").read_text())
        self.assertEqual(len(formats["formats"]), 348)
        suffixes = [f["suffix"] for f in formats["formats"]]
        for suffix in ("nur", "nurtunnel", "solid"):
            self.assertEqual(suffixes.count(suffix), 1)
        text = json.loads(
            (ROOT / "cloud/web/content/text-formats.json").read_text())
        self.assertEqual(len(text["formats"]), 151)
        catalog = (ROOT / "cloud/web/lib/server-vpn-catalog.mjs").read_text()
        self.assertIn('id:"nur-tunnel"', catalog)
        partial_block = catalog.split("PARTIAL_CATALOG_IDS")[1].split("]")[0]
        self.assertNotIn("nur-tunnel", partial_block)


if __name__ == "__main__":
    unittest.main()
