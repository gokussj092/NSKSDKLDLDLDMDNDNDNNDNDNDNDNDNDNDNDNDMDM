"""MSY VPN LITE 11.4.6 (com.msyvpn.lite, build 156) — revalidation.

Same app/card as the previous com.stunnel.dev 11.4.1/build 151
integration; method, endpoint and key unrotated. Live catalog v97
(2026-12-18) targets app 157 and carries transport `udpx`, newer
than this APK: unknown transports/keys must be preserved verbatim,
never dropped. Synthetic fixtures only; no live body is stored.
"""
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from decoders.Python.apps.MSY_VPN import msyvpn  # noqa: E402
from decoders.Python.apps.MSY_VPN import server_catalog_decoder as adapter  # noqa: E402


def _doc():
    return {
        "v_k7": 97, "a_v3": 157, "a_vn": "11.4.7",
        "a_ur": "https://example.invalid/", "a_mg": "synthetic",
        "s_nd": [{"x_i": "srv-1", "x_n": "Synthetic-1",
                  "x_h": "example.org", "x_a": "10.0.0.1",
                  "x_tp": [80, 443], "x_up": [443]}],
        "c_mx": [
            {"z_i": "cfg-1", "z_t": "ssl_ws", "z_p": 443,
             "z_r": "10.0.0.1:443", "z_w": "example.org"},
            {"z_i": "cfg-x", "z_t": "udpx", "z_p": 443,
             "z_fi": True, "z_rr": 25,
             "z_dn": {"d_dm": "example.org", "d_it": 7}},
        ],
    }


class MsyVpnLite(unittest.TestCase):
    def test_catalog_roundtrip_via_adapter(self):
        body = msyvpn.encrypt_blob(json.dumps(_doc()), nonce=b"\x00" * 12)
        out = json.loads(adapter.run(body))
        self.assertEqual(out["catalog_version"], 97)
        self.assertEqual(len(out["servers"]), 1)
        self.assertEqual(out["servers"][0]["host"], "example.org")
        self.assertEqual(len(out["configs"]), 2)

    def test_unknown_transport_and_keys_preserved(self):
        cat = msyvpn.parse_catalog(_doc())
        cfg = cat["configs"][1]
        self.assertEqual(cfg["transport"], "udpx")
        self.assertIs(cfg["fdns_fi"], False)  # z_fi is fdns-only
        self.assertEqual(cfg["fdns_rr"], 0)
        self.assertEqual(cfg["dns"]["domain"], "example.org")

    def test_nothing_dropped_at_any_level(self):
        doc = _doc()
        doc["clave_nueva"] = "verbatim"
        doc["s_nd"][0]["x_nuevo"] = 1
        cat = msyvpn.parse_catalog(doc)
        self.assertEqual(cat["clave_nueva"], "verbatim")
        self.assertEqual(cat["servers"][0]["x_nuevo"], 1)

    def test_result_has_no_download_api(self):
        body = msyvpn.encrypt_blob(json.dumps(_doc()), nonce=b"\x01" * 12)
        self.assertNotIn("servers.jk5.fun/servers.json", adapter.run(body))

    def test_bad_blob_fails_closed(self):
        with self.assertRaises(ValueError):
            adapter.decode_catalog(b"demasiado corto")
        body = bytearray(msyvpn.encrypt_blob("{}", nonce=b"\x02" * 12))
        body[-1] ^= 1
        with self.assertRaises(Exception):
            adapter.decode_catalog(bytes(body))

    def test_clipboard_import_export_roundtrip(self):
        cat = msyvpn.parse_catalog(_doc())
        cfg = cat["configs"][0]
        again = msyvpn.parse_import(
            json.dumps({"configs": [msyvpn.export_config(cfg)]}))
        self.assertEqual(again[0], cfg)

    def test_manifest_identity(self):
        manifest = json.loads(
            (ROOT / "decoders/Python/apps/MSY_VPN/manifest.json")
            .read_text(encoding="utf-8"))
        # CAT 146 coordinated: same msy-vpn card, decoder/manifest from
        # MSY VPN TUNNEL 11.4.7/157 (Lite 11.4.6/156 expediente kept).
        self.assertEqual(manifest["package"], "com.stunnel.dev")
        self.assertEqual(manifest["versionName"], "11.4.7")
        self.assertEqual(manifest["versionCode"], 157)
        self.assertEqual(manifest["extensions"], [])


if __name__ == "__main__":
    unittest.main()
