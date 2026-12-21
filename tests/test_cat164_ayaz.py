"""CAT 164 Ayaz Private VPN 1.0.1026/1026: synthetic .ayaz, inventory, routes."""
import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    "ayaz_private_vpn",
    ROOT / "decoders/Python/apps/Ayaz_Private_VPN/ayaz_private_vpn.py")
ayaz = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(ayaz)

PROFILE = {
    "id": "00000000-0000-0000-0000-000000000001", "name": "synthetic",
    "operatorTag": "ALL", "protocol": "TROJAN_TCP_TLS",
    "serverHost": "example.invalid", "serverPort": 443,
    "uuidOrPassword": "synthetic-secret", "sni": "example.invalid",
    "tlsCertName": "", "wsPath": "/", "wsHost": "",
    "realityPublicKey": "", "realityShortId": "",
    "realityFingerprint": "chrome", "realitySpiderX": "/",
    "vlessFlow": "xtls-rprx-vision", "cipherMethod": "aes-256-gcm",
    "alpn": "", "grpcServiceName": "", "grpcMultiMode": False,
    "httpUpgradeTls": True, "allowInsecureTls": True,
    "sshUsername": "root", "proxyEnabled": True,
    "proxyHost": "proxy.example.invalid", "proxyPort": 8080,
    "proxyUsername": "", "proxyPassword": "",
    "payloadTemplate": "CONNECT [host_port] [protocol][crlf][crlf]",
    "dnsServersCsv": "1.1.1.1,8.8.8.8", "isLocked": True,
    "lockedDeviceId": "AYAZ-0000-0000-0000",
    "expiresAtEpochMs": 1893456000000, "creatorNote": "synthetic",
    "createdAtEpochMs": 1767225600000,
}


class AyazCat164Tests(unittest.TestCase):
    def test_synthetic_locked_device_expiry_complete_35_leaf_0_sealed(self):
        # Locked + device-locked + expiring still opens: export derives
        # with empty deviceId, locks are client checks only.
        blob = ayaz.encode_container(
            PROFILE, salt=bytes(range(16)), iv=bytes(range(12)))
        flags, expiry, _h, header, _iv, _ct = ayaz.parse_container(blob)
        self.assertEqual((flags, expiry), (7, PROFILE["expiresAtEpochMs"]))
        self.assertTrue(header["hasDeviceLock"])
        document = ayaz.decode(blob)
        self.assertEqual(document, PROFILE)
        self.assertEqual(ayaz.leaf_stats(document), (35, 0))

    def test_unknown_fields_kept_and_invalid_rejected(self):
        profile = dict(PROFILE, futureField={"nested": [1, True]})
        self.assertEqual(ayaz.decode(ayaz.encode_container(profile)), profile)
        blob = bytearray(ayaz.encode_container(PROFILE))
        with self.assertRaises(Exception):
            ayaz.decode(b"not-an-ayaz-file")
        bad_magic = bytes(blob); bad_magic = b"X" + bad_magic[1:]
        with self.assertRaises(Exception):
            ayaz.decode(bad_magic)
        bad_version = bytearray(blob); bad_version[12] = 2
        with self.assertRaises(Exception):
            ayaz.decode(bytes(bad_version))
        with self.assertRaises(Exception):
            ayaz.decode(bytes(blob[:-8]))  # truncated tag
        tampered = bytearray(blob); tampered[40] ^= 1  # header = AAD
        with self.assertRaises(Exception):
            ayaz.decode(bytes(tampered))

    def test_supplied_file_only_no_card_routes(self):
        doc = json.loads(
            (ROOT / "cloud/web/content/supplied-integrations.json").read_text())
        item = next(a for a in doc["apps"] if a["id"] == "ayaz-private-vpn")
        self.assertEqual(item["catalogState"], "FILE_ONLY")
        self.assertEqual(item["requests"], [])
        self.assertEqual(item["extensions"], ["ayaz", "bagrani"])
        self.assertEqual(item["textPrefixes"], [])
        self.assertEqual(item["package"], "com.aistudio.ayazvpn.k7m2xp")
        formats = json.loads(
            (ROOT / "cloud/web/content/file-formats.json").read_text())
        suffixes = [f["suffix"] for f in formats["formats"]]
        for suffix in ("ayaz", "bagrani"):
            self.assertIn(suffix, suffixes)
        self.assertNotIn("vpn", suffixes)
        lengths = [len(s) for s in suffixes]
        self.assertEqual(lengths, sorted(lengths, reverse=True))


if __name__ == "__main__":
    unittest.main()
