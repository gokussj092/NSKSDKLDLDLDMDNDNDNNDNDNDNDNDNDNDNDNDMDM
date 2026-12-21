"""CAT 164 revalidation: 24clan VPN Lite 7.5/71 (exact repeat).

Live updater still empty (HTTP 200, 2 bytes) -> partial-honest card;
embedded defconf v1.2 complete; .green profile route wired through
supplied without duplicating the already-registered green suffix.
"""
import base64
import importlib.util
import json
import struct
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / "decoders/Python/apps/24clan_VPN_Lite/24clan_VPN_Lite.py"


def load():
    spec = importlib.util.spec_from_file_location("lite164", APP)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def encrypt_profile(doc):
    """Inverse of decode_profile for a synthetic .green round-trip."""
    raw = json.dumps(doc, ensure_ascii=False).encode()
    words = list(struct.unpack("<" + "I" * ((len(raw) + 3) // 4),
                               raw.ljust((len(raw) + 3) // 4 * 4, b"\0")))
    words.append(len(raw))
    key = struct.unpack("<4I", b"technore_008515".ljust(16, b"\0"))
    mask, delta = 0xFFFFFFFF, (-1704280) & 0xFFFFFFFF
    count = len(words)
    total, rounds = 0, 6 + 52 // count
    for _ in range(rounds):
        total = (total + delta) & mask
        e = (total >> 2) & 3
        for pos in range(count):
            y = words[(pos + 1) % count]
            z = words[pos - 1]
            mx = (((total ^ y) + (key[(pos & 3) ^ e] ^ z))
                  ^ (((z >> 5) ^ (y << 2)) + ((y >> 3) ^ (z << 4)))) & mask
            words[pos] = (words[pos] + mx) & mask
    return base64.b64encode(struct.pack("<" + "I" * count, *words))


class Clan24Lite164Test(unittest.TestCase):
    def test_green_profile_roundtrip(self):
        module = load()
        doc = {"Name": "synthetic", "Servers": [{"SSHHost": "example.invalid"}],
               "HWID": "", "ExpireDate": "2099-01-01", "unknown_field": [1, True, None]}
        self.assertEqual(module.decode_profile(encrypt_profile(doc)), doc)

    def test_catalog_and_empty_live_rejected(self):
        module = load()
        doc = {"Version": "1.2", "Servers": [{"Name": "a"}], "Tweaks": []}
        self.assertEqual(module.decode(json.dumps(doc)), doc)
        self.assertEqual(module.scan_stats(doc), {"leaves": 2, "sealed": 0})
        with self.assertRaises(module.DecodeError):
            module.decode(b"AA")  # live body today: emptied file

    def test_inventory_counts_unchanged(self):
        supplied = json.loads((ROOT / "cloud/web/content/supplied-integrations.json").read_text())["apps"]
        self.assertEqual(len(supplied), 138)
        lite = next(a for a in supplied if a["id"] == "24clan-vpn-lite")
        self.assertEqual(lite["extensions"], ["green"])
        self.assertEqual(lite["fileModule"], "24clan_VPN_Lite.py")
        formats = json.loads((ROOT / "cloud/web/content/file-formats.json").read_text())["formats"]
        self.assertEqual(len(formats), 348)
        self.assertEqual([f["suffix"] for f in formats].count("green"), 1)
        catalog = (ROOT / "cloud/web/lib/server-vpn-catalog.mjs").read_text()
        self.assertIn('"24clan-vpn-lite"', catalog.split("PARTIAL_CATALOG_IDS")[1].split("]);")[0])


if __name__ == "__main__":
    unittest.main()
