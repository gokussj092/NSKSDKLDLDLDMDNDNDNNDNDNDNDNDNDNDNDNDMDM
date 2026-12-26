import json, os, sys, unittest
ROOT = os.path.join(os.path.dirname(__file__), "..")
sys.path.insert(0, os.path.join(ROOT, "decoders/Python/apps/Chido_Tunnel"))
import chido_tunnel

class Cat175Chido(unittest.TestCase):
    def test_counts(self):
        s = json.load(open(os.path.join(
            ROOT, "cloud/web/content/supplied-integrations.json")))
        self.assertEqual(len(s["apps"]), 168)
        ids = [x["id"] for x in s["apps"]]
        self.assertIn("chido-tunnel", ids)
        entry = [x for x in s["apps"] if x["id"] == "chido-tunnel"][0]
        self.assertEqual(entry["catalogState"], "CONNECTED")
        self.assertEqual(entry["extensions"], [])
        self.assertEqual(entry["textPrefixes"], [])
        self.assertEqual(entry["requests"][0]["url"],
            "http://chidito1-gc.com:81/chidotunel/api.php?hwid=spdecode")
        f = json.load(open(os.path.join(
            ROOT, "cloud/web/content/file-formats.json")))
        self.assertEqual(len(f["formats"]), 364)
        t = json.load(open(os.path.join(
            ROOT, "cloud/web/content/text-formats.json")))
        self.assertEqual(len(t["formats"]), 168)  # +sshtunnel-cloud:// CAT 176 tanda
        cat = open(os.path.join(
            ROOT, "cloud/web/lib/server-vpn-catalog.mjs")).read()
        self.assertIn("CATALOG_VERSION = 176", cat)
        self.assertIn("apps/cards 236->237", cat)
    def test_selftest(self):
        chido_tunnel.selftest()
    def test_synthetic_catalog(self):
        plain = ("a.example.com@GET wss://a.example.com/ HTTP/1.1"
                 "[crlf]Host: a.example.com[crlf][crlf]")
        raw = json.dumps({"saldo_seg": 5, "servidores": [
            {"nombre": "S", "tipo": "normal",
             "payload_encriptado": chido_tunnel.encode_payload(plain),
             "puerto_defecto": 443},
            {"nombre": "G",
             "payload_encriptado": chido_tunnel.encode_payload(
                 b"b.example.com@GET / HTTP/1.1[crlf] \xff\xfe[crlf]"),
             "puerto_defecto": 80}]}).encode()
        doc, stats = chido_tunnel.decode_catalog(raw)
        self.assertEqual(stats, {"servers": 2, "payloads_clean": 1,
                                 "payloads_garbled_upstream": 1,
                                 "sealed": 0})
        self.assertEqual(doc["saldo_seg"], 5)
        self.assertEqual(doc["servidores"][0]["sni"], "a.example.com")
        self.assertTrue(doc["servidores"][1]["payload_garbled_upstream"])
        self.assertFalse(doc["vip"])
        self.assertNotIn("catalog_url", doc)
        for srv in doc["servidores"]:
            self.assertNotIn("payload_encriptado", srv)
    def test_vip_catalog(self):
        plain = ("a.example.com@GET wss://a.example.com/ HTTP/1.1"
                 "[crlf]Host: a.example.com[crlf][crlf]")
        raw = json.dumps({"usuario": "demo", "vence": "2027-01-01",
            "saldo_seg": 10, "servidores": [
            {"nombre": "S", "tipo": "normal",
             "payload_encriptado": chido_tunnel.encode_payload(plain),
             "ss_cf": chido_tunnel.encode_payload("123"),
             "puerto_defecto": 443}]}).encode()
        doc, stats = chido_tunnel.decode_catalog(raw)
        self.assertEqual(doc["servidores"][0]["ss_cf"], "123")
        self.assertTrue(doc["vip"])
        self.assertEqual(doc["vence"], "2027-01-01")
        self.assertEqual(stats["sealed"], 0)
if __name__ == "__main__":
    unittest.main()
