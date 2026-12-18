"""IRFAN VPN V3 (com.jxgtm.stronghold, code 7) revalidation 2026-12-18.

Synthetic fixtures only (fictitious values); no live catalog bytes or
decrypted credentials are stored here.

Live status (revalidated 2026-12-18 from IRFAN_VPN_Irfan_V3_15_e6gk.apks,
manifest still versionCode 7 / "Irfan V3", same as CAT 100):
GET https://strongteam.co/api/irfan/irfan1.txt (User-Agent: IRFAN VPN),
Version 2.8, 3 servers, 63 networks, 348/348 field envelopes decrypted,
0 sealed (1,140 strings: 348 decrypted + 650 literal + 142 empty;
323 non-string leaves). Bundled assets/configfile.json: Version 1.01,
1 server, 66 networks, 22/22 field envelopes, 0 sealed.

File .irfan: outer envelope (password II) + inner fields (password I).
The previous decoder only opened the outer envelope; these tests pin
the recursive inner-field decryption. Still VERIFIED_SYNTHETIC: no
real exported .irfan sample yet.

Text: no irfan:// scheme; stock v2rayNG vmess/vless/trojan/ss/socks/
wireguard/hysteria2 import, already generic in SP-DECODE.
"""
import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]
                       / "decoders" / "Python" / "apps" / "IrfanVPN"))

import irfanvpn  # noqa: E402
import server_catalog_decoder  # noqa: E402


def field(plaintext):
    return irfanvpn.encrypt_blob(plaintext.encode(), irfanvpn.PASSWORD_I)


def synthetic_catalog():
    return {
        "Version": "9.99",
        "ReleaseNotes": "synthetic fixture",
        "Servers": [{
            "Name": "Synthetic Server",
            "ServerIPHost": field("server.test.invalid"),
            "OVPNUser": field("fake-user"),
            "SlowDNSKey": field("A" * 64),
            "SSH_Port": "22",
        }],
        "Networks": [{
            "Name": "Synthetic Network",
            "Payload": field("GET http://example.invalid/ HTTP/1.1[crlf]"),
            "SNI": field("sni.test.invalid"),
            "V2rayAddress": "[host]",
            "ProxyPort": "",
            "Insecure": False,
        }],
    }


class IrfanCatalogTest(unittest.TestCase):
    def test_catalog_roundtrip_all_fields(self):
        doc = synthetic_catalog()
        body = irfanvpn.encrypt_blob(
            json.dumps(doc).encode(), irfanvpn.PASSWORD_II)
        out = json.loads(server_catalog_decoder.run(body.encode()))
        self.assertEqual(out["Servers"][0]["ServerIPHost"],
                         "server.test.invalid")
        self.assertEqual(out["Servers"][0]["OVPNUser"], "fake-user")
        self.assertEqual(out["Servers"][0]["SlowDNSKey"], "A" * 64)
        self.assertEqual(out["Servers"][0]["SSH_Port"], "22")
        self.assertEqual(out["Networks"][0]["SNI"], "sni.test.invalid")
        self.assertEqual(out["Networks"][0]["V2rayAddress"], "[host]")
        counts = irfanvpn.count_fields(doc, out)
        self.assertEqual(counts["envelope_strings"], 5)
        self.assertEqual(counts["decrypted"], 5)
        self.assertEqual(counts["sealed"], 0)

    def test_catalog_rejects_garbage(self):
        with self.assertRaises(server_catalog_decoder.DecodeError):
            server_catalog_decoder.run(b"not-a-catalog")


class IrfanFileTest(unittest.TestCase):
    def test_file_decrypts_inner_fields(self):
        network = {
            "Name": "Synthetic Network",
            "TunnelType": "SSL Direct",
            "Payload": field("GET http://example.invalid/ HTTP/1.1[crlf]"),
            "SNI": field("sni.test.invalid"),
            "V2rayAddress": "[host]",
            "V2rayPort": "443",
        }
        content = irfanvpn.encrypt_irfan(network)
        out = irfanvpn.decode_irfan_content(content)
        self.assertEqual(out["Payload"],
                         "GET http://example.invalid/ HTTP/1.1[crlf]")
        self.assertEqual(out["SNI"], "sni.test.invalid")
        self.assertEqual(out["V2rayAddress"], "[host]")
        self.assertEqual(out["V2rayPort"], "443")
        # bytes input (engine/text paste path) behaves the same
        self.assertEqual(irfanvpn.decode_irfan_content(content.encode()), out)

    def test_file_wrong_envelope_rejected(self):
        content = irfanvpn.encrypt_blob(b"{}", irfanvpn.PASSWORD_I)
        with self.assertRaises(ValueError):
            irfanvpn.decode_irfan_content(content)


if __name__ == "__main__":
    unittest.main()
