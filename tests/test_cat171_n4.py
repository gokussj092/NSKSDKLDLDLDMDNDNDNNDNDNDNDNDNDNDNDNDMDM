import base64, hashlib, importlib.util, json, os, pathlib, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
P = ROOT / "decoders/Python/apps/N4_VPN/n4_vpn.py"
spec = importlib.util.spec_from_file_location("n4_vpn", P)
m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)

PROFILE = {"name": "Test", "sshHost": "example.com", "sshPort": 443,
           "username": "u", "password": "p", "sniHost": "example.com",
           "payloadTemplate": "GET / HTTP/1.1[crlf]", "protocol": "ssh",
           "locked": True}
EXPIRY, HWID = 4102444800000, "N4-AAAA-BBBB-CCCC"
EXPECT = dict(PROFILE, expiry=EXPIRY, hwid=HWID)

def link(container):
    return "n4://" + base64.urlsafe_b64encode(
        json.dumps(container).encode()).decode().rstrip("=")

class N4Tests(unittest.TestCase):
    def test_none_file_and_text(self):
        c = {"v": 1, "alg": "none", "p": json.dumps(PROFILE),
             "expiry": EXPIRY, "hwid": HWID, "locked": True}
        self.assertEqual(m.decode(json.dumps(c)), EXPECT)
        self.assertEqual(m.decode(link(c)), EXPECT)
        doc, stats = m.decode_file(json.dumps(c).encode())
        self.assertEqual((doc, stats["sealed"], stats["complete"]),
                         (EXPECT, 0, True))

    def test_gcm_password_required_and_complete(self):
        # Node-independent vector shape: encrypt with the module AES
        # (selftest) is covered there; here the honest gates.
        salt, iv = os.urandom(16), os.urandom(12)
        inner = {"p": json.dumps(PROFILE), "expiry": EXPIRY,
                 "hwid": HWID, "locked": True}
        key = hashlib.pbkdf2_hmac("sha256", b"secret", salt, 120000, 32)
        h = m._aes256_block(key, bytes(16)); j0 = iv + b"\0\0\0\x01"
        data = json.dumps(inner).encode(); out = bytearray()
        counter = int.from_bytes(j0, "big")
        for i in range(0, len(data), 16):
            counter = (counter & ~0xffffffff) | ((counter + 1) & 0xffffffff)
            ks = m._aes256_block(key, counter.to_bytes(16, "big"))
            out += bytes(a ^ b for a, b in zip(data[i:i+16], ks))
        tag = bytes(a ^ b for a, b in zip(
            m._ghash(h, b"", bytes(out)), m._aes256_block(key, j0)))
        c = {"v": 1, "alg": "AES-256-GCM",
             "salt": base64.b64encode(salt).decode(),
             "iv": base64.b64encode(iv).decode(),
             "ct": base64.b64encode(bytes(out) + tag).decode(),
             "expiry": EXPIRY, "hwid": HWID, "locked": True}
        self.assertEqual(m.decode(json.dumps(c), password="secret"), EXPECT)
        self.assertEqual(m.decode(link(c), password="secret"), EXPECT)
        for raw, pw, code in [(json.dumps(c), None, "PASSWORD_REQUIRED"),
                              (link(c), None, "PASSWORD_REQUIRED"),
                              (json.dumps(c), "wrong", "AUTH_FAILED")]:
            with self.assertRaises(m.DecodeError) as ctx:
                m.decode(raw, password=pw)
            self.assertEqual(ctx.exception.code, code)

    def test_counts_and_registration(self):
        supplied = json.loads((ROOT / "cloud/web/content/"
                               "supplied-integrations.json").read_text())
        self.assertEqual(len(supplied["apps"]), 161)
        entry = next(a for a in supplied["apps"] if a["id"] == "n4-vpn")
        self.assertEqual((entry["versionName"], entry["versionCode"],
                          entry["catalogState"], entry["extensions"],
                          entry["textPrefixes"], entry["requests"]),
                         ("1.0.11", 13, "FILE_ONLY", ["n4"], ["n4://"], []))
        formats = json.loads((ROOT / "cloud/web/content/"
                              "file-formats.json").read_text())["formats"]
        self.assertEqual(len(formats), 360)
        n4 = [f for f in formats if f["suffix"] == "n4"]
        self.assertEqual(len(n4), 1)
        self.assertEqual(n4[0]["credentialFields"], ["password"])
        texts = json.loads((ROOT / "cloud/web/content/"
                            "text-formats.json").read_text())["formats"]
        self.assertEqual(len(texts), 164)
        self.assertEqual([t["prefix"] for t in texts].count("n4://"), 1)
        catalog = (ROOT / "cloud/web/lib/server-vpn-catalog.mjs").read_text()
        self.assertIn("CATALOG_VERSION = 172", catalog)

if __name__ == "__main__":
    unittest.main()
