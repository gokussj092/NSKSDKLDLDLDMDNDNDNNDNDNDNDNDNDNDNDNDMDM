import base64
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "decoders/Python/apps/MSY_VPN"))
sys.path.insert(0, str(ROOT / "decoders/Python/apps/S_Tunnel"))
import msyvpn  # noqa: E402
import S_Tunnel  # noqa: E402


def synthetic_catalog():
    return {
        "v_k7": 97, "a_v3": 157, "a_vn": "11.4.7",
        "future_top": {"x": 1},
        "s_nd": [{"x_i": "fr1", "x_n": "France 1", "x_c": "FR",
                  "x_h": "fr1.example", "x_a": "203.0.113.1",
                  "x_tp": [80, 443], "x_up": [443],
                  "x_dn": "n.example", "x_cd": "cdn.example",
                  "future_server_key": "kept"}],
        "c_mx": [
            {"z_i": "u1", "z_n": "UDPX", "z_t": "udpx", "z_p": 443,
             "u_sp": True, "u_pr": "1000-2000"},
            {"z_i": "f1", "z_n": "FDNS", "z_t": "fdns", "z_fi": True,
             "z_rr": 60},
            {"z_i": "x1", "z_n": "Future", "z_t": "future_transport",
             "z_p": 1},
        ],
    }


class MsyVpnTunnelTest(unittest.TestCase):
    def test_udpx_and_fdns_fields_not_dropped(self):
        cat = msyvpn.parse_catalog(synthetic_catalog())
        self.assertEqual(cat["catalog_version"], 97)
        self.assertEqual(len(cat["servers"]), 1)
        self.assertEqual(len(cat["configs"]), 3)
        self.assertEqual(cat["configs"][0]["transport"], "udpx")
        self.assertTrue(cat["configs"][0]["udpc"]["sequential"])
        self.assertEqual(cat["configs"][0]["udpc"]["range"], "1000-2000")
        self.assertTrue(cat["configs"][1]["fdns_fi"])
        self.assertEqual(cat["configs"][1]["fdns_rr"], 60)
        # Future transport entry preserved verbatim, unknown keys kept.
        self.assertEqual(cat["configs"][2]["z_t"], "future_transport")
        self.assertEqual(cat["future_top"], {"x": 1})
        self.assertEqual(cat["servers"][0]["future_server_key"], "kept")
        self.assertTrue(cat["decryptionStatus"]["complete"])

    def test_generic_scan_opens_nested_and_reports_sealed(self):
        nested = base64.b64encode(msyvpn.encrypt_blob(
            json.dumps({"inner": 1}), nonce=b"\x03" * 12)).decode()
        sealed = base64.b64encode(b"\x04" * 64).decode()
        doc = synthetic_catalog()
        doc["c_mx"][0]["future_key"] = nested
        doc["c_mx"][1]["blob"] = sealed
        cat = msyvpn.parse_catalog(doc)
        self.assertEqual(cat["configs"][0]["future_key"], {"inner": 1})
        self.assertFalse(cat["decryptionStatus"]["complete"])
        self.assertEqual(cat["decryptionStatus"]["decoded"], 1)
        self.assertEqual(cat["decryptionStatus"]["failed"], 1)

    def test_blob_roundtrip_and_s_tunnel_raw(self):
        body = msyvpn.encrypt_blob(
            json.dumps(synthetic_catalog()), nonce=b"\x05" * 12)
        cat = msyvpn.parse_catalog(
            json.loads(msyvpn.decrypt_raw_data(body)))
        self.assertEqual(len(cat["configs"]), 3)
        raw = S_Tunnel.decode(body)
        self.assertEqual(raw["v_k7"], 97)
        self.assertEqual(len(raw["c_mx"]), 3)
        self.assertTrue(raw["decryptionStatus"]["complete"])

    def test_export_import_roundtrip_fdns_udpx(self):
        cat = msyvpn.parse_catalog(synthetic_catalog())
        for cfg in cat["configs"][:2]:
            again = msyvpn.parse_import(
                json.dumps({"configs": [msyvpn.export_config(cfg)]}))[0]
            self.assertEqual(again, cfg)

    def test_manifests_and_registry_counts(self):
        for rel, version in (
                ("decoders/Python/apps/MSY_VPN/manifest.json", "11.4.7"),
                ("decoders/Python/apps/S_Tunnel/manifest.json", "11.4.7")):
            man = json.loads((ROOT / rel).read_text(encoding="utf-8"))
            self.assertEqual(man["versionName"], version)
            self.assertEqual(man["versionCode"], 157)
            self.assertEqual(man["package"], "com.stunnel.dev")
        supplied = json.loads((ROOT / "cloud/web/content/"
                               "supplied-integrations.json")
                              .read_text(encoding="utf-8"))["apps"]
        self.assertEqual(len(supplied), 110) # CAT 146: +safe-tunnel-vpn/cloud-custom
        entry = [a for a in supplied if a["id"] == "s-tunnel"][0]
        self.assertEqual(entry["versionCode"], 157)
        formats = json.loads((ROOT / "cloud/web/content/file-formats.json")
                             .read_text(encoding="utf-8"))["formats"]
        self.assertEqual(len(formats), 332) # CAT 146: +cld/rlb/mhr


if __name__ == "__main__":
    unittest.main()
