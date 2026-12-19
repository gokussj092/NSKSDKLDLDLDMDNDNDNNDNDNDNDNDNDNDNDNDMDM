"""NOYPI VPN 1.8 (org.noypivpn.xyz) — synthetic fixtures only.

No real catalog values or credentials: every envelope is sealed with
the app's own method (mode 0/1/2 + invisible carrier) at test time.
Live verification (2026-12-18): Version is the operator email string,
1 Server / 1 Network, 18/18 fields open, 0 sealed, via the app's
embedded GitHub token (operator env SPDECODE_NOYPI_GITHUB_TOKEN at
deploy; anonymous raw returns 404).
"""
import importlib.util
import json
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
APP = ROOT / "decoders/Python/apps/NOYPI_VPN"
sys.path.insert(0, str(APP))


def _load(name):
    spec = importlib.util.spec_from_file_location(name, APP / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


codec = _load("NOYPI_VPN")
archivos = _load("NOYPI_VPN_archivos")


class NoypiVpnTest(unittest.TestCase):
    def test_catalog_synthetic_complete(self):
        doc = {"Version": "operador@example.com",
               "Servers": [{"Name": codec.encrypt_mode0(b"VIP 01"),
                            "ServerIPHost": codec.encrypt_mode1(b"host.example"),
                            "Username": codec.encrypt_mode2(b"mode2-user"),
                            "Password": codec.encrypt_carrier(b"carrier-pass"),
                            "FutureField": codec.encrypt_mode1(b"future.example"),
                            "PubKey": "a" * 64, "Port": "8080"}],
               "Networks": [{"Payload": codec.encrypt_mode1(b"GET / HTTP/1.1")}],
               "Username": codec.encrypt_mode2(b"top-user"),
               "Password": codec.encrypt_mode2(b"top-pass"),
               "Notes": ""}
        body = codec.encrypt_mode0(json.dumps(doc).encode())
        out = codec.decode(body)
        self.assertEqual(out["Version"], "operador@example.com")
        self.assertEqual(out["Servers"][0]["Name"], "VIP 01")
        self.assertEqual(out["Servers"][0]["ServerIPHost"], "host.example")
        self.assertEqual(out["Servers"][0]["Username"], "mode2-user")
        self.assertEqual(out["Servers"][0]["Password"], "carrier-pass")
        self.assertEqual(out["Servers"][0]["FutureField"], "future.example")
        self.assertEqual(out["Servers"][0]["PubKey"], "a" * 64)
        self.assertEqual(out["Username"], "top-user")
        self.assertNotIn("decryptionStatus", out)

    def test_sealed_field_kept_and_reported(self):
        import base64
        sealed = base64.b64encode(bytes(range(48))).decode()
        doc = {"Version": "operador@example.com", "Servers": [],
               "Networks": [{"Payload": sealed}]}
        out = codec.decode(codec.encrypt_mode0(json.dumps(doc).encode()))
        self.assertEqual(out["Networks"][0]["Payload"], sealed)
        self.assertFalse(out["decryptionStatus"]["complete"])
        self.assertEqual(out["decryptionStatus"]["locations"],
                         ["Networks[0].Payload"])

    def test_file_text_round_trips(self):
        sample = {"Version": "operador@example.com",
                  "Servers": [{"Name": codec.encrypt_mode0(b"VIP 01"),
                               "Username": codec.encrypt_mode2(b"mode2-user")}],
                  "Networks": []}
        expected = {"Version": "operador@example.com",
                    "Servers": [{"Name": "VIP 01", "Username": "mode2-user"}],
                    "Networks": []}
        link = archivos.encode_noypivpn(sample)
        self.assertTrue(link.startswith("noypivpn://"))
        self.assertEqual(archivos.decode_text(link), expected)
        self.assertEqual(archivos.decode_text(link.split("://", 1)[1]), expected)
        self.assertEqual(archivos.decode_text(json.dumps(sample)), expected)

    def test_inventory(self):
        supplied = json.loads((ROOT / "cloud/web/content/supplied-integrations.json")
                              .read_text())
        entry = [a for a in supplied["apps"] if a["id"] == "noypi-vpn"]
        self.assertEqual(len(entry), 1)
        self.assertEqual(entry[0]["package"], "org.noypivpn.xyz")
        self.assertEqual(entry[0]["catalogState"], "CONNECTED")
        self.assertEqual(entry[0]["extensions"], ["js", "rj"])
        self.assertEqual(entry[0]["requests"][0]["secretHeader"]["env"],
                         "SPDECODE_NOYPI_GITHUB_TOKEN")
        formats = json.loads((ROOT / "cloud/web/content/file-formats.json")
                             .read_text())["formats"]
        suffixes = [f["suffix"] for f in formats]
        self.assertIn("noypivpn", suffixes)
        lengths = [len(s) for s in suffixes]
        self.assertEqual(lengths, sorted(lengths, reverse=True))
        text = json.loads((ROOT / "cloud/web/content/text-formats.json")
                          .read_text())["formats"]
        self.assertIn("noypivpn://", [f["prefix"] for f in text])


if __name__ == "__main__":
    unittest.main()
