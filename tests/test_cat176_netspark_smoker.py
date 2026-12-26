import base64, json, os, sys, unittest
ROOT = os.path.join(os.path.dirname(__file__), "..")
sys.path.insert(0, os.path.join(ROOT, "decoders/Python/apps/NetSpark_Smoker"))
import netspark_smoker as ns

class Cat176NetSparkSmoker(unittest.TestCase):
    def test_counts(self):
        s = json.load(open(os.path.join(
            ROOT, "cloud/web/content/supplied-integrations.json")))
        self.assertEqual(len(s["apps"]), 168)
        entry = [x for x in s["apps"] if x["id"] == "net-spark-smoker"][0]
        self.assertEqual(entry["catalogState"], "CONNECTED")
        self.assertEqual(entry["package"], "com.newtoolsworks.sockstunnel")
        self.assertEqual(entry["extensions"], ["spark", "sip"])
        self.assertEqual(entry["textPrefixes"], [])
        self.assertEqual(entry["requests"][0]["url"],
            "https://servers.newtoolsworks.com/ref8.php")
        # Distinct from CAT 173 Net Spark, which stays untouched.
        old = [x for x in s["apps"] if x["id"] == "net-spark"][0]
        self.assertEqual(old["package"], "com.muslimtunnel.app")
        f = json.load(open(os.path.join(
            ROOT, "cloud/web/content/file-formats.json")))
        self.assertEqual(len(f["formats"]), 364)
        suffixes = [x["suffix"] for x in f["formats"]]
        self.assertEqual(suffixes, sorted(suffixes,
                         key=lambda x: (-len(x), x)))
        self.assertIn("spark", suffixes)
        sip = [x for x in f["formats"] if x["suffix"] == "sip"][0]
        self.assertIn("SocksIP Tunnel", sip["name"])
        self.assertIn("Net Spark", sip["name"])
        t = json.load(open(os.path.join(
            ROOT, "cloud/web/content/text-formats.json")))
        self.assertEqual(len(t["formats"]), 168)  # +sshtunnel-cloud:// same tanda
        cat = open(os.path.join(
            ROOT, "cloud/web/lib/server-vpn-catalog.mjs")).read()
        self.assertIn("CATALOG_VERSION = 176", cat)
        self.assertIn("apps/cards 236->237", cat)
    def test_selftest(self):
        self.assertTrue(ns.selftest())
    def test_synthetic_file_and_ver7(self):
        # Reuse the selftest serialized shape through the file contract
        # by encoding a minimal SerSocksIP stream built the same way.
        import struct
        serialized = (b"\xac\xed\x00\x05" + bytes([0x73, 0x72])
                      + struct.pack(">H", 42)
                      + b"newtoolsworks.com.socksip.utils.SerSocksIP"
                      + struct.pack(">q", 1) + bytes([0x02])
                      + struct.pack(">H", 1)
                      + b"L" + struct.pack(">H", 7) + b"Fserver"
                      + bytes([0x74]) + struct.pack(">H", 18)
                      + b"Ljava/lang/String;"
                      + bytes([0x78, 0x70])
                      + bytes([0x74]) + struct.pack(">H", 4) + b"host")
        text = base64.b64encode(
            ns.encode_spark(serialized, bytes(range(12)))).decode()
        doc = ns.decode(text)
        self.assertEqual(doc, {"Fserver": "host"})
        ver7 = base64.b64encode(ns.aes_ecb_encrypt(
            ns.ECB_KEY, b"VER7" + b"\x00" * 28)).decode()
        with self.assertRaises(ns.DecodeError) as ctx:
            ns.decode(ver7)
        self.assertEqual(ctx.exception.code, "UNSUPPORTED_VERSION")
        with self.assertRaises(ns.DecodeError):
            ns.decode('{"d":"historical-socksip","v":1}')
    def test_catalog_bundle_sealed_explicit(self):
        row = ["Location:Test", "x" * 128, "Port 443", "y" * 128,
               "https://servers.newtoolsworks.com/imgs/usa1.jpg",
               ns.aes256_encrypt("cdn.example"), "ab" * 32,
               "TCP,WS,DNS,UDP R", "dns.example"]
        bundle = json.dumps({"kind": "spdecode-netspark-smoker-v1",
                             "rows": [row], "expirations": [None],
                             "rec4": [None]})
        doc, stats = ns.decode_catalog(bundle.encode())
        self.assertEqual(stats, {"servers": 1, "sealed": 2})
        self.assertNotIn("Fpassword", doc["servers"][0])
        self.assertNotIn("catalog_url", json.dumps(doc))
if __name__ == "__main__":
    unittest.main()
