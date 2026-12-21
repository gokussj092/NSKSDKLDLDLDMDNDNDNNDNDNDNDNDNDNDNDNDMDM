import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "decoders/Python/apps/BOOST"))
from boost import decode_catalog, stats  # noqa: E402
from server_catalog_decoder import run  # noqa: E402

SYNTHETIC = {
    "main": {"auto": 4, "trojan_default_user": "synthetic", "trojan_port": 443,
             "countrys": [{"country_code": "UK", "nodes": [
                 {"app_node_id": 1, "host": "192.0.2.1", "node_name": "UK-1"}]}]},
    "game": {"game_list": [{"game_name": "PUBG", "nodes": [
        {"app_node_id": 2, "host": "192.0.2.2"}]}]},
    "stream": {"trojan_default_user": "synthetic", "trojan_port": 443,
               "stream_list": [{"app_name": "Youtube", "nodes": [
                   {"app_node_id": 3, "host": "192.0.2.3"}]}]},
}


class BoostCatalogTest(unittest.TestCase):
    def test_synthetic_bundle_round_trip(self):
        payload = json.dumps(SYNTHETIC).encode()
        self.assertEqual(decode_catalog(payload), SYNTHETIC)
        self.assertEqual(json.loads(run(payload)), SYNTHETIC)
        result = stats(SYNTHETIC)
        self.assertEqual(result["main_nodes"], 1)
        self.assertEqual(result["sealed"], 0)

    def test_sealed_field_rejected(self):
        bad = json.loads(json.dumps(SYNTHETIC))
        bad["main"]["countrys"][0]["nodes"][0]["host"] = "A" * 64
        with self.assertRaises(ValueError):
            decode_catalog(json.dumps(bad).encode())

    def test_empty_source_rejected(self):
        bad = json.loads(json.dumps(SYNTHETIC))
        bad["game"]["game_list"] = []
        with self.assertRaises(ValueError):
            decode_catalog(json.dumps(bad).encode())


if __name__ == "__main__":
    unittest.main()
