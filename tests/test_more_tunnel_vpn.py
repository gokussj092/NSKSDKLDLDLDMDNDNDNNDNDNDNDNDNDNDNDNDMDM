"""MORE TUNNEL VPN 2.1 (com.more.tunnel.vpn): decoder, texto y manifest.

Sin red: vectores reales del seed incluido res/ae/e.js y
round-trips sinteticos. El catalogo vivo 16.70 (6/88, 464/464,
0 sellados) se verifico en el staging 2026-12-18.
"""
import base64
import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / "decoders/Python/apps/More_Tunnel_VPN"


def load(name):
    spec = importlib.util.spec_from_file_location(name, APP / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


catalog = load("More_Tunnel_VPN")
files = load("More_Tunnel_VPN_archivos")


class MoreTunnelVpnTests(unittest.TestCase):
    def test_real_seed_vectors(self):
        self.assertEqual(
            catalog.decrypt_mode0(
                "TX5ugy+CV16UJ6VhI3LTXtYasABHHhxph8m7CBf7/RiTGoTbOPVbFbLJvGA7nuWg"),
            b"Please update config first")
        self.assertEqual(
            catalog.decrypt_mode1("Iq2Y7MmFDmjD9tGN84Tm1o2Te7dgR9Oe1r3zyS1N1fs="),
            b"0.0.0.0")

    def test_text_and_js_rj_round_trip(self):
        sample = {"Version": "16.70", "isSetExpiry": False,
                  "Servers": [{"Name": "Test",
                               "ServerIPHost": catalog.encrypt_mode1(b"host.example"),
                               "Username": catalog.encrypt_mode2(b"user1")}],
                  "Networks": [{"Name": "Direct", "Payload": ""}]}
        link = files.encode_moretunnelvpn(sample)
        self.assertTrue(link.startswith("moretunnelvpn://"))
        opened = files.decode_text(link)
        self.assertEqual(opened["Servers"][0]["ServerIPHost"], "host.example")
        self.assertEqual(opened["Servers"][0]["Username"], "user1")
        bare = link[len("moretunnelvpn://"):]
        self.assertEqual(files.decode(bare.encode())["Version"], "16.70")
        self.assertEqual(json.loads(files.run(link.encode()))["Version"], "16.70")

    def test_generic_scan_sealed_reported(self):
        sealed = base64.b64encode(bytes(range(48))).decode("ascii")
        doc = {"Servers": [{"FutureField": catalog.encrypt_mode1(b"future.example"),
                            "Payload": sealed, "PubKey": "a" * 64}]}
        out, stats = catalog.decode_fields(doc)
        self.assertEqual(out["Servers"][0]["FutureField"], "future.example")
        self.assertEqual(out["Servers"][0]["Payload"], sealed)
        self.assertEqual(stats["failed_fields"], ["Servers[0].Payload"])

    def test_manifest_and_icon(self):
        manifest = json.loads((APP / "manifest.json").read_text())
        self.assertEqual(manifest["id"], "more-tunnel-vpn")
        self.assertEqual(manifest["package"], "com.more.tunnel.vpn")
        self.assertEqual(manifest["versionCode"], 21)
        self.assertEqual(manifest["extensions"], [])
        self.assertEqual(manifest["textPrefixes"], ["moretunnelvpn://"])
        self.assertEqual(manifest["catalog"]["liveVersion"], "16.70")
        self.assertFalse(manifest["realSampleVerified"])
        icon = (ROOT / "cloud/web/public/server-vpn-icons/more-tunnel-vpn.png").read_bytes()
        self.assertEqual(icon, (APP / "More_Tunnel_VPN.png").read_bytes())


if __name__ == "__main__":
    unittest.main()
