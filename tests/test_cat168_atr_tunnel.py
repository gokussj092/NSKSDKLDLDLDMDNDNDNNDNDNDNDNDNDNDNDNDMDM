"""CAT 168 same tanda: ATR TUNNEL 1.3 RENZ modo 0/1/2.

Live verified 2026-12-22 (Version 2.1.79, 31/1035, 6343 fields,
0 sealed); here synthetic round-trips only, no network, no token.
zam:// cloud is not connected (embedded GitHub token not used).
"""
import json
import unittest

from decoders.Python.apps.ATR_TUNNEL import ATR_TUNNEL, ATR_TUNNEL_archivos


class Cat168AtrTunnel(unittest.TestCase):
    def test_mode_roundtrips(self):
        self.assertEqual(
            ATR_TUNNEL.decrypt_mode0(ATR_TUNNEL.encrypt_mode0(b'{"a":1}')),
            b'{"a":1}')
        self.assertEqual(
            ATR_TUNNEL.decrypt_mode1(ATR_TUNNEL.encrypt_mode1(b"host.example")),
            b"host.example")
        self.assertEqual(
            ATR_TUNNEL.decrypt_mode1(ATR_TUNNEL.encrypt_mode1(b"A" * 100)),
            b"A" * 100)
        self.assertEqual(
            ATR_TUNNEL.decrypt_mode2(ATR_TUNNEL.encrypt_mode2(b"user-pass")),
            b"user-pass")

    def test_text_and_file_synthetic(self):
        doc = {
            "Name": ATR_TUNNEL.encrypt_mode0("VIP 01".encode()),
            "ServerIPHost": ATR_TUNNEL.encrypt_mode1(b"atr.example.me"),
            "SNIHost": ATR_TUNNEL.encrypt_mode1(b"www.google.com"),
            "Payload": ATR_TUNNEL.encrypt_mode1(
                b"GET wss://[rlb] HTTP/1.1[crlf]Host: [rlb][crlf]"),
            "Username": ATR_TUNNEL.encrypt_mode2(b"user1"),
            "Password": ATR_TUNNEL.encrypt_mode2(b"pass1"),
            "isSetExpiry": False, "isPinEnabled": False, "Lock": False,
        }
        link = ATR_TUNNEL_archivos.encode_atrtunnel(doc)
        self.assertTrue(link.startswith("atrtunnel://"))
        out = ATR_TUNNEL_archivos.decode_text(link)
        self.assertEqual(out["Name"], "VIP 01")
        self.assertEqual(out["ServerIPHost"], "atr.example.me")
        self.assertEqual(out["SNIHost"], "www.google.com")
        self.assertIn("GET wss://", out["Payload"])
        self.assertEqual(out["Username"], "user1")
        self.assertEqual(out["Password"], "pass1")
        self.assertNotIn("decryptionStatus", out)
        # .js/.rj update file content = same modo 0 envelope.
        raw = ATR_TUNNEL.encrypt_mode0(json.dumps(doc).encode()).encode()
        self.assertEqual(ATR_TUNNEL_archivos.decode(raw), out)

    def test_catalog_envelope_synthetic(self):
        doc = {"Version": "2.1.79",
               "Servers": [{"Name": ATR_TUNNEL.encrypt_mode0(b"SERVER VIP 03"),
                            "ServerIPHost": ATR_TUNNEL.encrypt_mode1(b"h.example"),
                            "Username": ATR_TUNNEL.encrypt_mode2(b"u")}],
               "Networks": [{"Name": ATR_TUNNEL.encrypt_mode0(b"YouTube")}]}
        body = ATR_TUNNEL.encrypt_mode0(json.dumps(doc).encode())
        out = ATR_TUNNEL.decode(body)
        self.assertEqual(out["Servers"][0]["Name"], "SERVER VIP 03")
        self.assertEqual(out["Servers"][0]["ServerIPHost"], "h.example")
        self.assertEqual(out["Servers"][0]["Username"], "u")
        self.assertEqual(out["Networks"][0]["Name"], "YouTube")
        self.assertNotIn("decryptionStatus", out)

    def test_sealed_field_reported(self):
        import base64
        sealed = base64.b64encode(bytes(range(48))).decode()
        out = ATR_TUNNEL_archivos.decode_text(
            ATR_TUNNEL_archivos.encode_atrtunnel({"Payload": sealed}))
        self.assertEqual(out["Payload"], sealed)
        self.assertFalse(out["decryptionStatus"]["complete"])


if __name__ == "__main__":
    unittest.main()
