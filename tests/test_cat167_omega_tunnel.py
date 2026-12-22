import base64,json,os,sys,unittest
sys.path.insert(0,os.path.join(os.path.dirname(__file__),".."))
sys.path.insert(0,os.path.join(os.path.dirname(__file__),"..","decoders","Python","apps","Omega_Tunnel"))
import omega_tunnel as om

ROOT=os.path.join(os.path.dirname(__file__),"..")
class T(unittest.TestCase):
    def test_counts(self):
        supplied=json.load(open(os.path.join(ROOT,"cloud/web/content/supplied-integrations.json")))
        self.assertEqual(len(supplied["apps"]),149)
        item=[a for a in supplied["apps"] if a["id"]=="omega-tunnel"]
        self.assertEqual(len(item),1);item=item[0]
        self.assertEqual(item["catalogState"],"CONNECTED")
        self.assertEqual(item["package"],"com.omega.tunnel")
        self.assertEqual(item["versionCode"],1)
        self.assertEqual(item["extensions"],["opdr","arewrssdfsd"])
        self.assertEqual(item["textPrefixes"],[])
        self.assertEqual(item["requests"][0]["url"],om.CATALOG_URL)
        formats=json.load(open(os.path.join(ROOT,"cloud/web/content/file-formats.json")))["formats"]
        self.assertEqual(len(formats),355)
        self.assertEqual(formats,sorted(formats,key=lambda f:(-len(f["suffix"]),f["suffix"])))
        for suffix in ("opdr","arewrssdfsd"):
            entry=[f for f in formats if f["suffix"]==suffix]
            self.assertEqual(len(entry),1)
            self.assertEqual(entry[0]["credentialFields"],["password"])  # shared with Good gate
        texts=json.load(open(os.path.join(ROOT,"cloud/web/content/text-formats.json")))["formats"]
        self.assertEqual(len(texts),155)
        self.assertIn({"prefix":"seres://","name":"Omega Tunnel / Good Tunnel VPN Cloud","suffix":"opdr","kind":"cloud"},texts)
    def catalog_body(self):
        doc={"Version":om.encrypt_field_f("2.1.1"),"Message":om.encrypt_field_f("hola"),
             "DefUpdateURL":om.encrypt_field_f("https://example.invalid/cat"),
             "updater":om.encrypt_field_f("https://example.invalid/upd"),
             "Banner_ID":om.encrypt_field_f("ca-app-pub-000"),
             "cardLink":om.encrypt_field_f("https://example.invalid/card"),
             "Servers":[{"Name":om.encrypt_field_f("Srv"),"Flag":om.encrypt_field_f("mx"),
                         "ServerIPHost":om.encrypt_field_f("host.example.invalid"),
                         "Username":om.encrypt_field_f("user1"),
                         "Password":om.encrypt_field_f("pass1"),
                         "PrivateKey":"","CloudFrontDNS":False,"Protocol":0}],
             "Tweaks":[{"Name":om.encrypt_field_g("Tw"),"Flag":"NOOB_DEV",
                        "Payload":om.encrypt_field_g("GET / HTTP/1.1[crlf][crlf]"),
                        "Sni":om.encrypt_field_g(""),"Mode":6}]}
        return om._xxtea_encrypt_body(json.dumps(doc).encode())
    def test_catalog_complete(self):
        doc,stats=om.decode_catalog(self.catalog_body())
        self.assertEqual(stats["sealed"],0)
        self.assertEqual((stats["servers"],stats["tweaks"]),(1,1))
        self.assertEqual(doc["Servers"][0]["Password"],"pass1")
        self.assertEqual(doc["Tweaks"][0]["Flag"],"NOOB_DEV")
        self.assertEqual(doc["Tweaks"][0]["Sni"],"")
        out=om.catalog_output(doc)
        for dropped in ("DefUpdateURL","updater","Banner_ID","cardLink"):
            self.assertNotIn(dropped,out)
    def test_catalog_sealed_field_counted(self):
        doc=json.loads(om._xxtea_crypt(base64.b64decode(self.catalog_body()),
                                        om.XXTEA_KEY,encrypt=False))
        doc["Servers"][0]["Name"]=base64.b64encode(b"\x01"*24).decode()
        body=om._xxtea_encrypt_body(json.dumps(doc).encode())
        _out,stats=om.decode_catalog(body)
        self.assertGreaterEqual(stats["sealed"],1)
    def profile(self):
        return {"PSInstall":False,"DeviceID":"","RootBlock":False,"MobileData":False,
                "ExpireDate":0,"isMsg":True,"CFGMessage":"mensaje","isPassON":True,
                "MyPass":"clave1","TunnelType":1,
                "Payload":om._gcm_seal(b"GET / HTTP/1.1[crlf]Host: x[crlf][crlf]"),
                "SNIHost":om._gcm_seal(b"sni.example.invalid"),
                "ProxyHost":om._gcm_seal(b"proxy.example.invalid"),
                "ProxyPort":om._gcm_seal(b"8080"),"useCloudFront":False,
                "DNSHost":"","v2rayConfig":"","v2raySni":"","isUri":False,
                "PreserveSNI":False,"TLS":False,"WireGuardConfig":"",
                "Server":"srv.example.invalid","NoobDev":1}
    def test_file_complete(self):
        opened=om.decode_omega(om.encode_omega(self.profile()))
        self.assertTrue(opened["Payload"].startswith("GET /"))
        self.assertEqual(opened["SNIHost"],"sni.example.invalid")
        self.assertEqual(opened["ProxyPort"],"8080")
        self.assertEqual(opened["MyPass"],"clave1")
        self.assertEqual(opened["Server"],"srv.example.invalid")
    def test_file_tamper_and_wrong_app_rejected(self):
        raw=bytearray(base64.b64decode(om.encode_omega(self.profile())))
        raw[-1]^=1
        with self.assertRaises(om.DecodeError):
            om.decode_omega(base64.b64encode(bytes(raw)).decode())
        other=om._gcm_seal(b"Other App"+json.dumps(self.profile()).encode())
        with self.assertRaises(om.DecodeError):
            om.decode_omega(other)
if __name__=="__main__":unittest.main()
