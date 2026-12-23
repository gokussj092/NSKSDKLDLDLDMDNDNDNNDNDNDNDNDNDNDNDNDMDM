"""CAT 168 CrissenHz Servers 8.8/code 88: GenCompat field layer open.

Synthetic sealed vectors are produced with the decoder's own inverse
(_seal_field); the live paired catalog (servers v396 / users v406)
was verified 2026-12-22 with 98/98 fields open and 0 sealed. Counts
stay 227 apps / 356 formats / 152 supplied / 158 text; the card
leaves PARTIAL_CATALOG_IDS. Not deployed.
"""
import json
import unittest
from pathlib import Path

from decoders.Python.apps.CrissenHz_Servers import server_catalog_decoder as crissen

ROOT = Path(__file__).resolve().parents[1]


def _fake_bundle_result(servers, users):
    return {
        "provider": "teamhz-plus",
        "complete": True,
        "catalogs": {"servers": servers, "users": users},
        "decryptionStatus": {"complete": False, "unresolvedFields": 98,
                             "locations": []},
    }


class Cat168CrissenHz(unittest.TestCase):
    def test_field_roundtrips_server_and_user_keys(self):
        cases = [
            ("203.0.113.7", crissen._GEN_SERVER_KEY),
            ("sni.example.com", crissen._GEN_SERVER_KEY),
            ("GET http://x/ HTTP/1.1[crlf]Host: [host][crlf][crlf]",
             crissen._GEN_SERVER_KEY),
            ('{"add":"203.0.113.9","port":"443"}', crissen._GEN_SERVER_KEY),
            ("user-name_1", crissen._GEN_USER_KEY),
            ("", crissen._GEN_USER_KEY),
        ]
        for value, key in cases:
            sealed = crissen._seal_field(value, key)
            self.assertEqual(crissen._open_field(sealed, key), value)

    def test_bundle_opens_all_fields_complete(self):
        seal_s = lambda v: crissen._seal_field(v, crissen._GEN_SERVER_KEY)
        seal_u = lambda v: crissen._seal_field(v, crissen._GEN_USER_KEY)
        servers = {"Version": "396", "Servers": [{
            "Name": "S1",
            "ServerIP": seal_s("203.0.113.7"),
            "SNI": seal_s("sni.example.com"),
            "Payload": seal_s("GET http://x/ HTTP/1.1[crlf]"),
            "ServerPass": seal_s(""),
            "Slowchave": seal_s("a" * 64),
        }]}
        users = {"Version": "406", "Usuarios": [{
            "Name": "u1",
            "Username": seal_u("user-name_1"),
            "Password": seal_u("pass-123"),
            "ID": seal_u(""),
        }]}
        original = crissen._teamhz_decode_catalog
        crissen._teamhz_decode_catalog = lambda data: json.loads(
            json.dumps(_fake_bundle_result(servers, users)))
        try:
            out = json.loads(crissen.run(b"synthetic-bundle"))
        finally:
            crissen._teamhz_decode_catalog = original
        self.assertEqual(out["provider"], "crissenhz-servers")
        self.assertNotIn("decryptionStatus", out)
        server = out["catalogs"]["servers"]["Servers"][0]
        self.assertEqual(server["ServerIP"], "203.0.113.7")
        self.assertEqual(server["SNI"], "sni.example.com")
        self.assertEqual(server["ServerPass"], "")
        self.assertEqual(server["Slowchave"], "a" * 64)
        user = out["catalogs"]["users"]["Usuarios"][0]
        self.assertEqual(user["Username"], "user-name_1")
        self.assertEqual(user["Password"], "pass-123")
        self.assertEqual(user["ID"], "")

    def test_unopenable_known_field_stays_honest_partial(self):
        servers = {"Version": "396", "Servers": [{
            "Name": "S1",
            "ServerIP": "A" * 32,
            "SNI": crissen._seal_field("sni.example.com",
                                       crissen._GEN_SERVER_KEY),
        }]}
        users = {"Version": "406", "Usuarios": []}
        original = crissen._teamhz_decode_catalog
        crissen._teamhz_decode_catalog = lambda data: json.loads(
            json.dumps(_fake_bundle_result(servers, users)))
        try:
            out = crissen.decode_catalog(b"synthetic-bundle")
        finally:
            crissen._teamhz_decode_catalog = original
        self.assertEqual(out["decryptionStatus"]["complete"], False)
        self.assertEqual(out["decryptionStatus"]["unresolvedFields"], 1)
        self.assertEqual(
            out["catalogs"]["servers"]["Servers"][0]["ServerIP"], "A" * 32)
        self.assertEqual(
            out["catalogs"]["servers"]["Servers"][0]["SNI"],
            "sni.example.com")

    def test_manifest_and_catalog_pins(self):
        manifest = json.loads(
            (ROOT / "decoders/Python/apps/CrissenHz_Servers/manifest.json")
            .read_text())
        self.assertEqual((manifest["versionName"], manifest["versionCode"]),
                         ("8.8", 88))
        self.assertEqual(manifest["catalog"]["status"], "live_verified")
        self.assertEqual(manifest["catalog"]["liveVersion"], "396")
        self.assertEqual(manifest["catalog"]["liveUsersVersion"], "406")
        catalog = (ROOT / "cloud/web/lib/server-vpn-catalog.mjs").read_text()
        self.assertIn("CATALOG_VERSION = 168", catalog)
        partial_block = catalog.split("PARTIAL_CATALOG_IDS", 1)[1].split("]);", 1)[0]
        self.assertNotIn('"crissenhz-servers"', partial_block)
        self.assertIn('"teamhz-plus"', partial_block)
        supplied = json.loads(
            (ROOT / "cloud/web/content/supplied-integrations.json").read_text())
        formats = json.loads(
            (ROOT / "cloud/web/content/file-formats.json").read_text())
        texts = json.loads(
            (ROOT / "cloud/web/content/text-formats.json").read_text())
        self.assertEqual((len(supplied["apps"]), len(formats["formats"]),
                          len(texts["formats"])), (152, 356, 158))


if __name__ == "__main__":
    unittest.main()
