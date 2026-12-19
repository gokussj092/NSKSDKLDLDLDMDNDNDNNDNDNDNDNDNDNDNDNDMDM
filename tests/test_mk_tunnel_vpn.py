"""MK Tunnel VPN 1.0.25 (com.mktunnel.vpn) — synthetic fixtures only.

No real catalog values or credentials. Live verification
(2026-12-18): GET /api/v1/config/sync config_version 1.2.93,
servers all 1/v2ray 1, preset_configs [] (presets locales del
snapshot Dart no incluidos, parcial honesto) + GET
/api/v1/networks/local?country=BD total 2; 75/75 campos hoja
abiertos tras retirar admob/update_url, 0 sellados. XTUN:: es
sellado honesto sin red (clave solo en el servidor).
"""
import importlib.util
import json
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
APP = ROOT / "decoders/Python/apps/MK_Tunnel_VPN"
sys.path.insert(0, str(APP))


def _load(name):
    spec = importlib.util.spec_from_file_location(name, APP / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


codec = _load("MK_Tunnel_VPN")
archivos = _load("MK_Tunnel_VPN_archivos")


class MkTunnelVpnTest(unittest.TestCase):
    def test_catalog_sync_synthetic(self):
        doc = {"success": True, "config_version": "1.2.93",
               "update_url": "https://example.invalid/download",
               "servers": {"all": [{"id": "1", "host": "host.example"}],
                           "v2ray": [{"id": "1",
                                      "ovpn_config_encrypted": None}]},
               "preset_configs": [], "dns_modes": [],
               "admob": {"banner_id": "ca-app-pub-0000000000000000/0000"},
               "telegram": {"channel": "https://t.me/example"}}
        out = codec.decode(json.dumps(doc))
        self.assertEqual(out["config_version"], "1.2.93")
        self.assertEqual(out["servers"]["all"][0]["host"], "host.example")
        self.assertNotIn("admob", out)
        self.assertNotIn("update_url", out)
        # Parcial honesto solo por presets locales, 0 sellados.
        self.assertFalse(out["decryptionStatus"]["complete"])
        self.assertEqual(out["decryptionStatus"]["unresolvedFields"], 0)

    def test_catalog_networks_complete_and_sealed_field(self):
        nets = {"success": True, "country_code": "BD", "total": 1,
                "networks": [{"id": "dyn_BD_x", "protocol": "OPEN"}]}
        out = codec.decode(json.dumps(nets))
        self.assertNotIn("decryptionStatus", out)
        sealed = {"servers": {"v2ray": [{"payload_encrypted": "blob"}]},
                  "preset_configs": [{"id": "x"}]}
        out2 = codec.decode(json.dumps(sealed))
        self.assertEqual(
            out2["servers"]["v2ray"][0]["payload_encrypted"], "blob")
        self.assertEqual(out2["decryptionStatus"]["unresolvedFields"], 1)
        self.assertEqual(out2["decryptionStatus"]["locations"],
                         ["servers.v2ray[0].payload_encrypted"])

    def test_file_text_round_trips(self):
        sample = {"protocol": "ssh_ws", "name": "Synthetic",
                  "server": "host.example", "port": 443,
                  "username": "user1", "password": "pass1",
                  "payload": "GET / HTTP/1.1[crlf][crlf]",
                  "sni_host": "sni.example"}
        link = archivos.encode_mkconfig(sample)
        self.assertTrue(link.startswith("MKCONFIG::"))
        self.assertEqual(archivos.decode(link), sample)
        self.assertEqual(archivos.decode_text(link), sample)
        self.assertEqual(archivos.decode(json.dumps(sample)), sample)
        xtun = archivos.encode_xtun_synthetic()
        out = archivos.decode(xtun)
        self.assertEqual(out["magic"], "XTUN2026")
        self.assertEqual(out["encrypted_string"], xtun)
        self.assertFalse(out["decryptionStatus"]["complete"])
        with self.assertRaises(codec.DecodeError):
            archivos.decode("hola")
        with self.assertRaises(codec.DecodeError):
            archivos.decode("XTUN::AAAA")

    def test_inventory(self):
        supplied = json.loads(
            (ROOT / "cloud/web/content/supplied-integrations.json")
            .read_text())
        entry = [a for a in supplied["apps"] if a["id"] == "mk-tunnel-vpn"]
        self.assertEqual(len(entry), 1)
        self.assertEqual(entry[0]["package"], "com.mktunnel.vpn")
        self.assertEqual(entry[0]["catalogState"], "CONNECTED")
        self.assertEqual(entry[0]["extensions"], ["xtun"])
        self.assertEqual(entry[0]["textPrefixes"],
                         ["MKCONFIG::", "XTUN::"])
        self.assertEqual(len(entry[0]["requests"]), 2)
        formats = json.loads(
            (ROOT / "cloud/web/content/file-formats.json")
            .read_text())["formats"]
        suffixes = [f["suffix"] for f in formats]
        self.assertIn("xtun", suffixes)
        lengths = [len(s) for s in suffixes]
        self.assertEqual(lengths, sorted(lengths, reverse=True))
        xtun = [f for f in formats if f["suffix"] == "xtun"][0]
        self.assertEqual(xtun["credentialFields"], [])
        text = json.loads(
            (ROOT / "cloud/web/content/text-formats.json")
            .read_text())["formats"]
        prefixes = [f["prefix"] for f in text]
        self.assertIn("MKCONFIG::", prefixes)
        self.assertIn("XTUN::", prefixes)


if __name__ == "__main__":
    unittest.main()
