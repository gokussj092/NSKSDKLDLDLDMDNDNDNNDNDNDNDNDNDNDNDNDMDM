"""MSY VPN CUSTOM 11.4.6 (com.msyvpn.custom/156) — tarjeta msy-vpn.

Sintetico + registros CAT 145; el vivo v97 se verifico en el staging
(2 servidores / 19 configs / 191 campos / 0 sellados), no en CI.
"""
import importlib.util
import json
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
APP = ROOT / "decoders/Python/apps/MSY_VPN"


def _load(name):
    spec = importlib.util.spec_from_file_location(name, APP / (name + ".py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class MsyVpnCustomTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.m = _load("msyvpn")

    def test_self_test(self):
        self.assertEqual(self.m.self_test(), 0)

    def test_catalog_complete_unknown_preserved(self):
        cat = self.m.parse_catalog({
            "v_k7": 97, "a_v3": 157, "a_vn": "11.4.7", "futuro": 1,
            "s_nd": [{"x_i": "a", "x_h": "a.example", "x_nuevo": "si"}],
            "c_mx": [{"z_i": "u", "z_t": "udpx", "z_p": 443},
                     {"z_i": "f", "z_t": "fdns", "z_fi": True,
                      "z_rr": 40, "z_futuro": [1]}]})
        self.assertEqual(len(cat["configs"]), 2)
        self.assertEqual(cat["configs"][0]["transport"], "udpx")
        self.assertTrue(cat["configs"][1]["fdns_fi"])
        self.assertEqual(cat["configs"][1]["fdns_rr"], 40)
        self.assertEqual(cat["configs"][1]["z_futuro"], [1])
        self.assertEqual(cat["servers"][0]["x_nuevo"], "si")
        self.assertEqual(cat["futuro"], 1)
        self.assertTrue(cat["decryptionStatus"]["complete"])  # Tunnel 157 always reports status
        # resultado solo-datos: sin API de descarga
        self.assertNotIn("servers.jk5.fun", json.dumps(cat))

    def test_sealed_blob_reported(self):
        cat = self.m.parse_catalog(
            {"v_k7": 1, "s_nd": [], "c_mx": [], "blob": "A" * 60})
        self.assertFalse(cat["decryptionStatus"]["complete"])
        self.assertEqual(cat["decryptionStatus"]["failed_fields"], ["blob"])
        self.assertEqual(cat["decryptionStatus"]["locations"], 1)

    def test_clipboard_roundtrip(self):
        cfg = self.m.parse_tunnel_config(
            {"z_i": "f", "z_t": "fdns", "z_fi": True, "z_rr": 40})
        back = self.m.parse_import(json.dumps(
            {"configs": [self.m.export_config(cfg)]}))[0]
        self.assertTrue(back["fdns_fi"])
        self.assertEqual(back["fdns_rr"], 40)

    def test_manifest_and_counts(self):
        man = json.loads((APP / "manifest.json").read_text())
        self.assertEqual(man["id"], "msy-vpn")
        # CAT 146 coordinated: same msy-vpn card, decoder/manifest from
        # MSY VPN TUNNEL 11.4.7/157 (Custom 11.4.6/156 expediente kept).
        self.assertEqual(man["package"], "com.stunnel.dev")
        self.assertEqual(man["versionCode"], 157)
        self.assertEqual(man["catalog"]["liveVersion"], "97")
        self.assertEqual(man["catalog"]["liveConfigs"], 19)
        formats = json.loads(
            (ROOT / "cloud/web/content/file-formats.json").read_text())
        supplied = json.loads(
            (ROOT / "cloud/web/content/supplied-integrations.json")
            .read_text())
        self.assertEqual(len(formats["formats"]), 332)
        self.assertEqual(len(supplied["apps"]), 110)


if __name__ == "__main__":
    unittest.main()
