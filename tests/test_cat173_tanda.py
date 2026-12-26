import base64, hashlib, importlib.util, json, os, pathlib, struct, unittest, uuid
ROOT = pathlib.Path(__file__).resolve().parents[1]

def load(name, rel):
    spec = importlib.util.spec_from_file_location(name, ROOT / rel)
    m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
    return m

ns = load("netspark", "decoders/Python/apps/NetSpark/netspark.py")
fc = load("falcondns", "decoders/Python/apps/FalconDNS/falcondns.py")
mr = load("mr_vpn_tunnel", "decoders/Python/apps/MR_VPN_Tunnel/mr_vpn_tunnel.py")

class NetSparkTests(unittest.TestCase):
    def link(self, env):
        return "muslimtunnel://" + base64.urlsafe_b64encode(
            json.dumps(env).encode()).decode()
    def test_unlocked_complete(self):
        env = {"type": "SSH", "name": "synthetic",
               "sshTunnelConfig": {"sshConfig": {"host": "example.invalid",
                                                 "port": 22}},
               "encryptedLockedConfig": ""}
        res = ns.decode(self.link(env).encode())
        self.assertEqual(res["status"], "open")
        self.assertEqual(res["envelope"]["sshTunnelConfig"]
                         ["sshConfig"]["host"], "example.invalid")
    def test_locked_complete_native_constants(self):
        def mp_str(x):
            b = x.encode(); return bytes([0xA0 | len(b)]) + b
        def mp_bin(b):
            return b"\xc4" + bytes([len(b)]) + b
        enc_host = ns.aes_cfb_encrypt(b'"example.invalid"',
                                      ns._KEY_INNER, ns._IV)
        inner = (b"\x82" + mp_str("InjectConfig") + b"\x81"
                 + mp_str("EncryptedHost") + mp_bin(enc_host)
                 + mp_str("SshConfig") + b"\x82"
                 + mp_str("Host") + mp_str("example.invalid")
                 + mp_str("Password") + mp_str("synthetic-pass"))
        inner_enc = ns.aes_cfb_encrypt(inner, ns._KEY_INNER, ns._IV)
        outer_mp = (b"\x82" + mp_str("LockedAppConfig") + b"\x81"
                    + mp_str("VersionCode") + bytes([34])
                    + mp_str("EncryptedLockedConfig") + mp_bin(inner_enc))
        blob = ns.aes_cfb_encrypt(outer_mp, ns._KEY_OUTER, ns._IV)
        env = {"type": "SSH", "name": "synthetic",
               "sshTunnelConfig": {"injectConfig": {"enabled": True}},
               "encryptedLockedConfig":
                   base64.urlsafe_b64encode(blob).decode()}
        res = ns.decode(self.link(env))
        self.assertEqual(res["status"], "open")
        self.assertEqual(res["unresolvedFields"], [])
        self.assertEqual(res["decryptionStatus"],
                         {"complete": True, "unresolvedFields": 0,
                          "locations": []})
        self.assertEqual(res["inner"]["InjectConfig"]["EncryptedHost"],
                         "example.invalid")
        self.assertEqual(res["inner"]["SshConfig"]["Password"],
                         "synthetic-pass")
    def test_rejects_other_schemes(self):
        with self.assertRaises(ValueError):
            ns.decode("darktunnel://AAAA")

class FalconDNSTests(unittest.TestCase):
    def test_complete(self):
        obj = {"d": "example.invalid", "i": "192.0.2.1",
               "s": str(uuid.UUID(int=1)), "k": "ab" * 32}
        code = "falcon://" + base64.b64encode(json.dumps(obj).encode()).decode()
        res = fc.decode(code.encode())
        self.assertEqual((res["server_domain"], res["server_ip"],
                          res["subscription_id"], res["user_key"]),
                         (obj["d"], obj["i"], obj["s"], obj["k"]))
        self.assertNotIn("warnings", res)
    def test_rejects_falcontunnel_and_muslim(self):
        for bad in ("falcontunnel://import/AAAA", "muslimtunnel://AAAA"):
            with self.assertRaises(ValueError):
                fc.decode(bad)

def gcm_encrypt(key, nonce, plain, aad):
    h = mr._aes_encrypt_block(key, bytes(16)); j0 = nonce + b"\0\0\0\x01"
    out = bytearray()
    for i in range(0, len(plain), 16):
        ks = mr._aes_encrypt_block(key, nonce + struct.pack(">I", 2 + i // 16))
        out += bytes(a ^ b for a, b in zip(plain[i:i+16], ks))
    tag = bytes(a ^ b for a, b in zip(mr._ghash(h, aad, bytes(out)),
                                      mr._aes_encrypt_block(key, j0)))
    return bytes(out) + tag

def make_ml(password=None, expiry=4102444800000):
    inner = {"name": "synthetic", "msg": "",
             "fields": {"host": "example.invalid", "port": 443}}
    wrapper = {"data": json.dumps(inner), "ownerId": "synthetic"}
    plain = json.dumps(wrapper).encode()
    header = b"MVCP" + bytes([3, 1 if password else 0, 1]) + \
        struct.pack(">Q", expiry)
    nonce = bytes(range(12))
    if password:
        salt = bytes(range(16))
        key = hashlib.pbkdf2_hmac("sha256", password.encode(), salt,
                                  600000, 32)
        return header + salt + nonce + gcm_encrypt(key, nonce, plain, header)
    return header + nonce + gcm_encrypt(mr.ML_FIXED_KEY, nonce, plain, header)

B62 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
def b62encode(data):
    zeros = len(data) - len(data.lstrip(b"\0"))
    n = int.from_bytes(data, "big"); s = ""
    while n:
        n, r = divmod(n, 62); s = B62[r] + s
    return "0" * zeros + s

class MRTests(unittest.TestCase):
    def test_ml_no_password_complete(self):
        res = mr.decode(make_ml())
        self.assertFalse(res["password_protected"])
        self.assertTrue(res["rooted_block"])
        self.assertEqual(res["config"]["fields"]["host"], "example.invalid")
    def test_ml_password_gate(self):
        data = make_ml("correct-password")
        with self.assertRaises(mr.DecodeError) as ctx:
            mr.decode(data)
        self.assertEqual(ctx.exception.code, "PASSWORD_REQUIRED")
        with self.assertRaises(mr.DecodeError) as ctx:
            mr.decode(data, password="wrong-password")
        self.assertEqual(ctx.exception.code, "AUTH_FAILED")
        res = mr.decode(data, password="correct-password")
        self.assertEqual(res["pbkdf2_iterations"], 600000)
        self.assertEqual(res["config"]["name"], "synthetic")
    def test_text_v2_complete_synthetic(self):
        salt, nonce = bytes(range(16)), bytes(range(12))
        plain = json.dumps({"host": "example.invalid"}).encode()
        header = bytes([2, 0]) + salt + nonce + struct.pack(">H", len(plain) + 16)
        key = mr.v2_key(salt)
        poly_key = mr._chacha_block(key, 0, nonce)[:32]
        ct = mr._chacha_xor(key, nonce, 1, plain)
        mac_data = header + b"\0" * ((-len(header)) % 16) + ct + \
            b"\0" * ((-len(ct)) % 16) + struct.pack("<QQ", len(header), len(ct))
        blob = header + ct + mr._poly1305(mac_data, poly_key) + \
            struct.pack(">H", 8) + b"\x30\x06\x02\x01\x01\x02\x01\x01"
        res = mr.decode("MRVPN://V2." + b62encode(blob))
        self.assertEqual(res["format"], "text-v2")
        self.assertEqual(res["config"]["host"], "example.invalid")
        self.assertFalse(res["signature_valid"])  # dummy signature
    def test_text_v1_honest_partial(self):
        blob = bytes([1]) + struct.pack(">H", 16) + bytes(12) + bytes(16) + \
            struct.pack(">H", 8) + b"\x30\x06\x02\x01\x01\x02\x01\x01"
        res = mr.decode("MRVPN://" + b62encode(blob))
        self.assertEqual(res["status"], "partial")
        self.assertEqual(res["decryptionStatus"]["unresolvedFields"], 1)

class RegistrationTests(unittest.TestCase):
    def test_counts_and_registration(self):
        supplied = json.loads((ROOT / "cloud/web/content/"
                               "supplied-integrations.json").read_text())
        self.assertEqual(len(supplied["apps"]), 168)
        by_id = {a["id"]: a for a in supplied["apps"]}
        for app_id, exts, prefs in [
                ("net-spark", ["smok"], ["muslimtunnel://"]),
                ("falcondns", [], ["falcon://"]),
                ("mr-vpn-tunnel", ["ml"], ["MRVPN://"])]:
            e = by_id[app_id]
            self.assertEqual((e["catalogState"], e["extensions"],
                              e["textPrefixes"], e["requests"]),
                             ("FILE_ONLY", exts, prefs, []))
        formats = json.loads((ROOT / "cloud/web/content/"
                              "file-formats.json").read_text())["formats"]
        self.assertEqual(len(formats), 364)
        suffixes = [f["suffix"] for f in formats]
        self.assertEqual(suffixes,
                         sorted(suffixes, key=lambda s: (-len(s), s)))
        self.assertEqual([f for f in formats if f["suffix"] == "ml"][0]
                         ["credentialFields"], ["password"])
        self.assertEqual([f for f in formats if f["suffix"] == "smok"][0]
                         ["credentialFields"], [])
        texts = json.loads((ROOT / "cloud/web/content/"
                            "text-formats.json").read_text())["formats"]
        self.assertEqual(len(texts), 167)
        prefs = [t["prefix"] for t in texts]
        for pref in ("muslimtunnel://", "falcon://", "MRVPN://",
                     "falcontunnel://import/"):
            self.assertEqual(prefs.count(pref), 1, pref)
        catalog = (ROOT / "cloud/web/lib/server-vpn-catalog.mjs").read_text()
        self.assertIn("CATALOG_VERSION = 176", catalog)
        self.assertIn("apps/cards 236->237", catalog)
        engine = (ROOT / "cloud/workers/python/engine.py").read_text()
        self.assertIn('"smok": ("decoders/Python/apps/NetSpark/netspark.py"',
                      engine)
        self.assertIn('"ml": ("decoders/Python/apps/MR_VPN_Tunnel/'
                      'mr_vpn_tunnel.py"', engine)

if __name__ == "__main__":
    unittest.main()
