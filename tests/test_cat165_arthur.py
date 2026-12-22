"""CAT 165 ARTHUR VPN synthetic decoder tests; no vendor network."""
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from decoders.Python.apps.ARTHUR_VPN.arthur_vpn import decode_catalog
from decoders.Python.apps.ARTHUR_VPN.server_catalog_decoder import run

BUNDLE = {"items": [{"id": 11, "label": "MTN synthetic", "tunnel": {
    "host": "192.0.2.1", "port": "8181", "user": "synthetic-user",
    "password": "synthetic-pass", "host_key": "",
    "payload": "CONNECT synthetic", "sni": "", "proxy_host": "",
    "proxy_port": "0", "max_devices": "0"}}]}


class ArthurVpnTests(unittest.TestCase):
    def test_complete_free_bundle(self):
        result = decode_catalog(json.dumps(BUNDLE).encode())
        self.assertEqual(len(result["servers"]), 1)
        tunnel = result["servers"][0]["tunnel"]
        self.assertEqual(len(tunnel), 10)
        self.assertEqual(tunnel["host"], "192.0.2.1")
        self.assertEqual(json.loads(run(json.dumps(BUNDLE).encode())), result)

    def test_fail_closed(self):
        for bad in (b"{}", b'{"items":[]}',
                    b'{"items":[{"id":1,"label":"x"}]}',
                    b'{"items":[{"id":1,"label":"x","tunnel":{"host":"h"}}]}'):
            with self.assertRaises(Exception):
                decode_catalog(bad)


if __name__ == "__main__":
    unittest.main()
