"""Safe Tunnel Vpn 1.5 (com.safetunnelvpn.app) — synthetic fixtures only.

No real catalog values or credentials: every envelope is sealed with
the app's own method (mode 0/1/2 + invisible carrier) at test time.
Live verification (2026-12-18): Version 1.3.54, 40 Servers /
377 Networks, 2326/2326 fields open, 0 sealed, via the historical
complete token; the app 1.5 token returns a truncated 20000-char body.
"""
import importlib.util
import json
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
APP = ROOT / "decoders/Python/apps/Safe_Tunnel_VPN"
sys.path.insert(0, str(APP))


def _load(name):
    spec = importlib.util.spec_from_file_location(name, APP / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


codec = _load("Safe_Tunnel_VPN")
archivos = _load("Safe_Tunnel_VPN_archivos")


class SafeTunnelVpnTest(unittest.TestCase):
    def test_catalog_synthetic_complete(self):
        doc = {"Version": "1.3.54",
               "Servers": [{"Name": codec.encrypt_mode0(b"VIP 01"),
                            "ServerIPHost": codec.encrypt_mode1(b"host.example"),
                            "Username": codec.encrypt_carrier(b"carrier-user"),
                            "Password": codec.encrypt_mode2(b"mode2-pass"),
                            "FutureField": codec.encrypt_mode1(b"future.example"),
                            "PubKey": "a" * 64, "Port": "8080"}],
               "Networks": [{"Payload": codec.encrypt_mode1(b"GET / HTTP/1.1")}],
               "Username": codec.encrypt_carrier(b"top-user"),
               "Password": codec.encrypt_carrier(b"top-pass"),
               "Notes": ""}
        body = codec.encrypt_mode0(json.dumps(doc).encode())
        out = codec.decode(body)
        self.assertEqual(out["Version"], "1.3.54")
        self.assertEqual(out["Servers"][0]["Name"], "VIP 01")
        self.assertEqual(out["Servers"][0]["ServerIPHost"], "host.example")
        self.assertEqual(out["Servers"][0]["Username"], "carrier-user")
        self.assertEqual(out["Servers"][0]["Password"], "mode2-pass")
        self.assertEqual(out["Servers"][0]["FutureField"], "future.example")
        self.assertEqual(out["Servers"][0]["PubKey"], "a" * 64)
        self.assertEqual(out["Username"], "top-user")
        self.assertNotIn("decryptionStatus", out)

    def test_sealed_field_kept_and_reported(self):
        import base64
        sealed = base64.b64encode(bytes(range(48))).decode()
        doc = {"Version": "1.3.54", "Servers": [],
               "Networks": [{"Payload": sealed}]}
        out = codec.decode(codec.encrypt_mode0(json.dumps(doc).encode()))
        self.assertEqual(out["Networks"][0]["Payload"], sealed)
        self.assertFalse(out["decryptionStatus"]["complete"])
        self.assertEqual(out["decryptionStatus"]["locations"],
                         ["Networks[0].Payload"])

    def test_file_text_round_trips(self):
        sample = {"Version": "1.3.54",
                  "Servers": [{"Name": codec.encrypt_mode0(b"VIP 01"),
                               "Username": codec.encrypt_carrier(b"carrier-user")}],
                  "Networks": []}
        expected = {"Version": "1.3.54",
                    "Servers": [{"Name": "VIP 01", "Username": "carrier-user"}],
                    "Networks": []}
        link = archivos.encode_safetunnel(sample)
        self.assertTrue(link.startswith("safetunnelvpn://"))
        self.assertEqual(archivos.decode_text(link), expected)
        self.assertEqual(
            archivos.decode_text("safetunnel://" + link.split("://", 1)[1]),
            expected)
        self.assertEqual(
            archivos.decode_text("rlb://" + link.split("://", 1)[1]),
            expected)
        self.assertEqual(archivos.decode_text(link.split("://", 1)[1]), expected)
        self.assertEqual(archivos.decode_text(json.dumps(sample)), expected)

    def test_inventory(self):
        supplied = json.loads((ROOT / "cloud/web/content/supplied-integrations.json")
                              .read_text())
        entry = [a for a in supplied["apps"] if a["id"] == "safe-tunnel-vpn"]
        self.assertEqual(len(entry), 1)
        self.assertEqual(entry[0]["package"], "com.safetunnelvpn.app")
        self.assertEqual(entry[0]["catalogState"], "CONNECTED")
        self.assertEqual(entry[0]["extensions"], ["safetunnel", "rlb", "mhr"])
        formats = json.loads((ROOT / "cloud/web/content/file-formats.json")
                             .read_text())["formats"]
        suffixes = [f["suffix"] for f in formats]
        for suffix in ("safetunnel", "rlb", "mhr"):
            self.assertIn(suffix, suffixes)
        # longest-suffix order: length groups non-increasing, alpha inside
        lengths = [len(s) for s in suffixes]
        self.assertEqual(lengths, sorted(lengths, reverse=True))
        text = json.loads((ROOT / "cloud/web/content/text-formats.json")
                          .read_text())["formats"]
        self.assertIn("safetunnelvpn://", [f["prefix"] for f in text])


if __name__ == "__main__":
    unittest.main()
