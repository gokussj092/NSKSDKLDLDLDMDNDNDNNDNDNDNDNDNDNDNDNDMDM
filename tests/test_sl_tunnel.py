"""SL Tunnel 10.0.0 (online.zarray.sltunnel) — synthetic fixtures only.

No real catalog values or credentials: every envelope is sealed with
the app's own method (signed v3 envelope AES-256-GCM + SLOV profile)
at test time. Live verification (2026-12-18): 8/8 types HTTP 200,
version 5.7, 130 entries / 357 nested servers, 4382/4382 leaf
fields open, 0 sealed; bundled client.ovpn.enc SLOV asset opens
complete (8339 B).
"""
import base64
import importlib.util
import json
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
APP = ROOT / "decoders/Python/apps/SL_Tunnel"
sys.path.insert(0, str(APP))


def _load(name):
    spec = importlib.util.spec_from_file_location(name, APP / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


codec = _load("SL_Tunnel")
archivos = _load("SL_Tunnel_archivos")


class SlTunnelTest(unittest.TestCase):
    def test_catalog_envelope_synthetic_complete(self):
        doc = {"ssh_test_01": {
            "country": "Testland", "id": "ssh_test_01", "name": "Test",
            "operator": "TEST", "payload": "GET / HTTP/1.1[crlf]",
            "proxy": {"host": "proxy.example", "port": 8880},
            "servers": [{"id": "s1", "name": "S1", "host": "h.example",
                         "port": 22, "username": "u", "password": "p"}],
            "compression": "False"}}
        out = codec.decode(codec.encrypt_envelope(doc, iv=bytes(12)))
        self.assertEqual(out, doc)
        self.assertNotIn("decryptionStatus", out)

    def test_ovpn_template_injected_and_sealed_reported(self):
        doc = {"ovpn_test_01": {"id": "ovpn_test_01",
                                "ovpnConfig": "client.ovpn",
                                "servers": []}}
        out = codec.decode(codec.encrypt_envelope(doc, iv=bytes(12)))
        self.assertTrue(out["ovpnProfileTemplate"].startswith("client\n"))
        sealed = {"x": {"data": base64.b64encode(bytes(48)).decode(),
                        "iv": base64.b64encode(bytes(12)).decode(),
                        "v": 1}}
        out = codec.decode(codec.encrypt_envelope(sealed, iv=bytes(12)))
        self.assertFalse(out["decryptionStatus"]["complete"])
        self.assertEqual(out["decryptionStatus"]["locations"], ["x"])

    def test_signed_headers_shape(self):
        headers = codec.signed_headers(timestamp=1700000000,
                                       nonce="test-nonce")
        self.assertEqual(headers["X-Timestamp"], "1700000000")
        self.assertEqual(headers["X-Nonce"], "test-nonce")
        self.assertEqual(len(headers["X-Api-Key"]), 64)
        self.assertEqual(len(headers["X-Signature"]), 64)
        self.assertEqual(headers["User-Agent"], "SentinelTunnel/1.0")
        self.assertNotIn("X-Firebase-AppCheck", headers)

    def test_file_text_round_trips(self):
        profile = "client\ndev tun\nremote host.example 443\n"
        blob = archivos.encode_slov(profile, iv=bytes(12))
        self.assertTrue(blob.startswith(b"SLOV\x01"))
        self.assertEqual(archivos.decode(blob), {"ovpnProfile": profile})
        with self.assertRaises(codec.DecodeError):
            archivos.decode_slov(blob[:-1] + bytes([blob[-1] ^ 1]))
        doc = {"name": "custom", "host": "host.example"}
        self.assertEqual(archivos.decode(json.dumps(doc)), doc)
        vless = archivos.decode_text(
            "vless://11111111-2222-3333-4444-555555555555@host.example:443"
            "?security=tls#Test")
        self.assertEqual(vless["host"], "host.example")
        self.assertEqual(vless["port"], 443)
        vmess_doc = {"v": "2", "add": "host.example", "port": "443"}
        vmess = archivos.decode_text(
            "vmess://" + base64.b64encode(
                json.dumps(vmess_doc).encode()).decode())
        self.assertEqual(vmess["config"], vmess_doc)

    def test_inventory(self):
        supplied = json.loads(
            (ROOT / "cloud/web/content/supplied-integrations.json")
            .read_text())
        entry = [a for a in supplied["apps"] if a["id"] == "sl-tunnel"]
        self.assertEqual(len(entry), 1)
        self.assertEqual(entry[0]["package"], "online.zarray.sltunnel")
        self.assertEqual(entry[0]["catalogState"], "CONNECTED")
        self.assertEqual(entry[0]["extensions"], [])
        self.assertEqual(entry[0]["textPrefixes"], [])
        self.assertEqual([r["name"] for r in entry[0]["requests"]],
                         list(codec.TYPES))
        self.assertTrue(all(r["zarraySignedHeaders"]
                            for r in entry[0]["requests"]))
        formats = json.loads(
            (ROOT / "cloud/web/content/file-formats.json")
            .read_text())["formats"]
        self.assertNotIn("sl", [f["suffix"] for f in formats])
        text = json.loads(
            (ROOT / "cloud/web/content/text-formats.json")
            .read_text())["formats"]
        self.assertNotIn("sltunnel://", [f["prefix"] for f in text])


if __name__ == "__main__":
    unittest.main()
