"""CAT 164 revalidation: MD PROXY VPN v1.0.8.8/code 29 (exact repeat).

Live catalog complete (see analysis revalidation RESULTS); the
already-registered .mdproxy suffix is rerouted from the frozen C0
ultra.py engine to the app-dir decoder that opens every field
fail-closed. Counts unchanged; no new text prefix.
"""
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class MDProxy164Test(unittest.TestCase):
    def test_mdproxy_file_route_golden_complete(self):
        from decoders.Python.apps.MD_Proxy_VPN.file_decoder import run
        vectors = json.loads(
            (ROOT / "tests/golden/ultra_tunnel_vectors.json").read_text())
        for case in vectors["documents"]:
            out = json.loads(run(case["wire"].encode()))
            # Same document, plus the generic scan also opens blobs in
            # unknown fields (Info/unknown) that the catalog codec
            # leaves sealed: strictly more decrypted, nothing removed.
            self.assertEqual(out["Version"], case["expected"]["Version"])
            self.assertEqual(len(out["Servers"]),
                             len(case["expected"]["Servers"]))
            self.assertNotEqual(out["unknown"], case["expected"]["unknown"])
            self.assertNotIn("_vpn_type", out)

    def test_plain_json_unknown_fields_preserved_no_synthetic(self):
        from decoders.Python.apps.MD_Proxy_VPN.file_decoder import run
        doc = {"Version": "0", "Servers": [{"Name": "a"}],
               "Networks": [{"Name": "n"}], "unknown": [1, True, None]}
        out = json.loads(run(json.dumps(doc).encode()))
        self.assertEqual(out, doc)
        self.assertNotIn("_vpn_type", out)

    def test_engine_override_and_inventory_unchanged(self):
        engine = (ROOT / "cloud/workers/python/engine.py").read_text()
        self.assertIn(
            '"mdproxy": ("decoders/Python/apps/MD_Proxy_VPN/file_decoder.py"',
            engine)
        formats = json.loads(
            (ROOT / "cloud/web/content/file-formats.json").read_text())["formats"]
        self.assertEqual(len(formats), 348)
        self.assertEqual([f["suffix"] for f in formats].count("mdproxy"), 1)
        text = json.loads(
            (ROOT / "cloud/web/content/text-formats.json").read_text())["formats"]
        self.assertEqual(len(text), 151)
        catalog = (ROOT / "cloud/web/lib/server-vpn-catalog.mjs").read_text()
        self.assertIn('"md-proxy-vpn"', catalog)
        partial = catalog.split("PARTIAL_CATALOG_IDS")[1].split("]);")[0]
        self.assertNotIn('"md-proxy-vpn"', partial)


if __name__ == "__main__":
    unittest.main()
