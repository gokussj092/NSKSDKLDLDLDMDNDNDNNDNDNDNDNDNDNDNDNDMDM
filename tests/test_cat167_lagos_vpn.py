import base64, json, os, struct, sys, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "decoders", "Python", "apps", "Lagos_VPN"))
import lagos_vpn as lv

ROOT = os.path.join(os.path.dirname(__file__), "..")

def _xxtea_encrypt(plain, key):
    n = (len(plain) + 7) // 4
    v = list(struct.unpack("<%di" % n, plain + b"\0" * (n * 4 - 4 - len(plain)) + struct.pack("<i", len(plain))))
    k = list(struct.unpack("<4i", (key[:16] + b"\0" * 16)[:16]))
    rounds = 6 + 52 // n
    delta = -1703701580
    sum_ = 0
    z = v[-1]
    for _ in range(rounds):
        sum_ = lv._s32(sum_ + delta)
        e = ((sum_ & 0xffffffff) >> 2) & 3
        for p in range(n - 1):
            y = v[p + 1]
            z = lv._s32(v[p] + lv._mx(sum_, y, z, p, e, k)); v[p] = z
        y = v[0]
        z = lv._s32(v[n - 1] + lv._mx(sum_, y, z, n - 1, e, k)); v[n - 1] = z
    return struct.pack("<%di" % n, *v)

def _enc_m(s):
    data = s.encode(); out = bytearray(); prev = lv.IV_M
    for i in range(0, len(data), 16):
        chunk = data[i:i + 16]
        ks = lv.aes_encrypt_block(lv.K_M, prev)
        ct = bytes(a ^ b for a, b in zip(chunk, ks))
        out += ct
        if len(chunk) == 16: prev = ct
    return base64.b64encode(bytes(out)).decode()

def _enc_n(s):
    data = s.encode(); pad = 16 - len(data) % 16
    data += bytes([pad]) * pad
    out = bytearray(); prev = lv.IV_N
    # CBC encrypt needs AES encrypt block only.
    for i in range(0, len(data), 16):
        block = bytes(a ^ b for a, b in zip(data[i:i + 16], prev))
        prev = lv.aes_encrypt_block(lv.K_N, block); out += prev
    return base64.b64encode(bytes(out)).decode()

class T(unittest.TestCase):
    def test_counts(self):
        supplied = json.load(open(os.path.join(ROOT, "cloud/web/content/supplied-integrations.json")))
        self.assertEqual(len(supplied["apps"]), 150)
        item = [a for a in supplied["apps"] if a["id"] == "lagos-vpn"]
        self.assertEqual(len(item), 1); item = item[0]
        self.assertEqual(item["catalogState"], "CONNECTED")
        self.assertEqual(item["package"], "com.logos.vpn")
        self.assertEqual((item["versionCode"], item["versionName"]), (4, "4.0"))
        self.assertEqual(item["extensions"], ["sup"])
        self.assertEqual(item["textPrefixes"], [])
        click = [a for a in supplied["apps"] if a["id"] == "click-tunnel"]
        self.assertEqual(len(click), 1)  # already counted, not duplicated
        formats = json.load(open(os.path.join(ROOT, "cloud/web/content/file-formats.json")))["formats"]
        self.assertEqual(len(formats), 355)
        self.assertEqual(formats, sorted(formats, key=lambda f: (-len(f["suffix"]), f["suffix"])))
        sup = [f for f in formats if f["suffix"] == "sup"]
        self.assertEqual(len(sup), 1)
        self.assertEqual(sup[0]["name"], "LAGOS VPN / Click Tunnel")
        texts = json.load(open(os.path.join(ROOT, "cloud/web/content/text-formats.json")))["formats"]
        self.assertEqual(len(texts), 157)
        self.assertIn({"prefix": "sup://", "name": "LAGOS VPN Cloud", "suffix": "sup", "kind": "cloud"}, texts)
        self.assertIn({"prefix": "xfsd://", "name": "Click Tunnel Cloud", "suffix": "wsuiou", "kind": "cloud"}, texts)

    def test_catalog_complete_and_stripped(self):
        doc = {"Version": _enc_m("9.9"), "DefUpdateURL": _enc_m("https://example.invalid/cat"),
               "updater": _enc_m("https://example.invalid/upd"), "Banner_ID": _enc_m("ca-app-pub-0"),
               "cardLink": _enc_m("https://example.invalid/card"),
               "Servers": [{"Name": _enc_m("Srv"), "ServerIPHost": _enc_m("host.example.invalid"),
                            "Username": _enc_m("user1"), "Password": _enc_m("pass1"),
                            "PrivateKey": "", "Protocol": 0}],
               "Tweaks": [{"Name": _enc_n("Tw"), "Flag": "NOOB_DEV",
                           "Payload": _enc_n("GET / HTTP/1.1[crlf][crlf]"), "Mode": 6}]}
        blob = base64.b64encode(_xxtea_encrypt(json.dumps(doc).encode(), ("\u3164" * 33).encode()))
        out, stats = lv.decode_catalog(blob)
        self.assertEqual(stats["sealed"], 0)
        self.assertEqual(out["Version"], "9.9")
        self.assertEqual(out["Servers"][0]["Password"], "pass1")
        self.assertEqual(out["Tweaks"][0]["Flag"], "NOOB_DEV")
        clean = lv.catalog_output(out)
        for dropped in ("DefUpdateURL", "updater", "Banner_ID", "cardLink"):
            self.assertNotIn(dropped, clean)

    def test_sup_roundtrip_and_rejects(self):
        profile = {"PSInstall": False, "DeviceID": "", "ExpireDate": 0, "isPassON": True,
                   "MyPass": "clave1", "TunnelType": 0, "Payload": "GET / HTTP/1.1",
                   "SNIHost": "sni.example.invalid", "Server": "", "NoobDev": 4}
        opened = lv.decode_file(lv.encode_sup_synthetic(profile))
        self.assertEqual(opened, profile)
        raw = bytearray(base64.b64decode(lv.encode_sup_synthetic(profile)))
        raw[-1] ^= 1
        with self.assertRaises(Exception):
            lv.decode_file(base64.b64encode(bytes(raw)))
        with self.assertRaises(Exception):
            lv.decode_file(b"not-base64!!")
        self.assertEqual(lv.classify_text("sup://" + "a" * 20)["storage_object"],
                         "sup://" + "a" * 20 + ".asrewfsf")

if __name__ == "__main__":
    unittest.main()
