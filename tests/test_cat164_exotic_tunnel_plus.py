"""Exotic Tunnel Plus 1.8 CAT 164: synthetic catalog/file/text, sealed partial."""
import base64, json, sys, unittest
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "decoders/Python/apps/Exotic_Tunnel_Plus"))
import Exotic_Tunnel_Plus as etp
import Exotic_Tunnel_Plus_archivos as archivos
from cloud.workers.python.engine import decode_file, decode_text, decode_provider_catalog

class ExoticTunnelPlusTests(unittest.TestCase):
    def catalog_doc(self):
        return {"Version": "17.7", "Username": "", "Password": "",
                "EnableAutoUpdate": True, "Notes": "",
                "Servers": [{"Name": etp.encrypt_mode0("VIP".encode()),
                             "ServerIPHost": etp.encrypt_mode1(b"host.example"),
                             "V2Ray": {"V2RayConfig": etp.encrypt_mode1(b"vless://synthetic")},
                             "Future": etp.encrypt_mode0(b"future.example")}],
                "Networks": [{"Name": etp.encrypt_mode0(b"Direct"),
                              "Payload": "GET / HTTP/1.1"}]}
    def test_catalog_synthetic_complete(self):
        body = etp.encrypt_mode0(json.dumps(self.catalog_doc()).encode())
        out = decode_provider_catalog("exotic-tunnel-plus", body.encode())["structuredJson"]
        self.assertEqual(out["Servers"][0]["ServerIPHost"], "host.example")
        self.assertEqual(out["Servers"][0]["Future"], "future.example")
        self.assertNotIn("decryptionStatus", out)
    def test_sealed_is_honest_partial(self):
        doc = self.catalog_doc()
        doc["Networks"][0]["Payload"] = base64.b64encode(bytes(range(48))).decode()
        out = etp.decode(etp.encrypt_mode0(json.dumps(doc).encode()))
        self.assertEqual(out["decryptionStatus"]["unresolvedFields"], 1)
        self.assertEqual(out["decryptionStatus"]["locations"], ["Networks[0].Payload"])
    def test_text_and_carrier_and_rj_fallback(self):
        sample = {"Name": "Direct", "SNIHost": "www.google.com", "isSetExpiry": False}
        link = archivos.encode_exotictunnelplus(sample)
        self.assertEqual(decode_text(link)["structuredJson"], sample)
        raw = etp.encrypt_mode0(json.dumps(sample).encode()).encode()
        self.assertEqual(decode_file("exotictunnelplus", raw)["structuredJson"], sample)
        # .rj shared with ExoticFast: plain failure there retries Exotic.
        self.assertEqual(decode_file("rj", raw)["structuredJson"], sample)
    def test_catalog_host_is_real_not_decoy(self):
        # 2026-12-21: tigervipfastvpn.xyz literal is a dead decoy; the
        # real obfuscated download URL is exoticfastvip.xyz/api/app.
        self.assertEqual(etp.CATALOG_BASE_URL,
                         "https://exoticfastvip.xyz/api/app")
    def test_self_tests(self):
        self.assertTrue(etp.self_test())
        self.assertTrue(archivos.self_test())

if __name__ == "__main__":
    unittest.main()
