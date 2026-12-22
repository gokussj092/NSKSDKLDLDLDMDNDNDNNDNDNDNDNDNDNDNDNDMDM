import base64,hashlib,json,os,struct,sys,unittest
sys.path.insert(0,os.path.join(os.path.dirname(__file__),".."))
sys.path.insert(0,os.path.join(os.path.dirname(__file__),"..","decoders","Python","apps","Free_Acess"))
import free_acess as fa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

def srv3(plain,str1,str2,salt=b"0123456789abcdef",nonce=b"fedcba9876543210"):
    m=fa._material(salt,str1,str2)
    ek=fa._hmac(m,m+b"|ENC|"+nonce);mk=fa._hmac(m,m+b"|MAC|"+salt)
    stream=b"";c=1
    while len(stream)<len(plain):stream+=fa._hmac(ek,nonce+struct.pack(">I",c));c+=1
    ct=bytes(a^b for a,b in zip(plain,stream))
    head=b"SRV3"+bytes([1])+salt+nonce+struct.pack(">I",len(plain))+ct
    return head+fa._hmac(mk,head)

def generic(xml):
    salt,nonce=b"salt1234",b"nonce1234567"
    key=hashlib.pbkdf2_hmac("sha256",fa._GENERIC_PASSWORDS[0],salt,1000,16)
    sealed=AESGCM(key).encrypt(nonce,xml.encode(),None)
    return ".".join(base64.b64encode(x).decode() for x in (salt,nonce,sealed))

XML="<map><entry key=\"host\">example.invalid</entry><entry key=\"port\">443</entry></map>"
class T(unittest.TestCase):
    def test_counts(self):
        root=os.path.join(os.path.dirname(__file__),"..")
        supplied=json.load(open(os.path.join(root,"cloud/web/content/supplied-integrations.json")))
        self.assertEqual(len(supplied["apps"]),149)  # CAT 167 +omega-tunnel
        self.assertTrue(any(a["id"]=="free-acess" and a["catalogState"]=="CONNECTED" and a["requests"][0].get("freeAcessSecureMain") for a in supplied["apps"]))
    def test_srv3_candidate_complete(self):
        doc=fa.decode(srv3(generic(XML).encode(),fa._PACKAGE,fa._CERT_SHA256))
        self.assertTrue(doc["decryptionStatus"]["complete"]);self.assertEqual(doc["decryptionStatus"]["sealedFields"],0)
        self.assertIn("example.invalid",json.dumps(doc))
    def test_srv3_unknown_pair_partial(self):
        doc=fa.decode(srv3(b"secret","unknown","pair"))
        self.assertFalse(doc["decryptionStatus"]["complete"]);self.assertEqual(doc["decryptionStatus"]["sealedFields"],1)
    def test_srv3_tamper_partial(self):
        raw=bytearray(srv3(b"secret",fa._PACKAGE,fa._CERT_SHA256));raw[45]^=1
        self.assertFalse(fa.decode(bytes(raw))["decryptionStatus"]["complete"])
    def test_legacy_generic_complete(self):
        doc=fa.decode(generic(XML).encode())
        self.assertTrue(doc["decryptionStatus"]["complete"]);self.assertIn("example.invalid",json.dumps(doc))
    def secure_main(self,plain):
        key=hashlib.sha256(("VOIDPRO_REMOTE_MAIN_JSON_AES_V2|"+fa.device_key()).encode()).digest()
        iv=b"0123456789ab"
        sealed=AESGCM(key).encrypt(iv,json.dumps(plain).encode(),None)
        return json.dumps({"ok":True,"v":2,"alg":"AES-256-GCM",
            "iv":base64.b64encode(iv).decode(),
            "data":base64.b64encode(sealed[:-16]).decode(),
            "tag":base64.b64encode(sealed[-16:]).decode()}).encode()
    def test_live_catalog_complete(self):
        plain={"ok":True,"secureVersion":2,"title":"synthetic",
            "globalCustomLayoutHtml":"<html>layout</html>","appLogoUrl":"https://example.invalid/logo.png",
            "groups":[{"id":"g1","name":"G","color":"#fff","profiles":[
                {"id":"p1","name":"P","mode":"ssh","customLayoutHtml":"<b>x</b>",
                 "cachedSettingsJson":json.dumps({"serverHost":"example.invalid","serverPort":443,"username":"u","password":"","useDefaultPayload":False}),
                 "cachedConfigBase64":""}]}]}
        doc,stats=fa.decode_catalog(self.secure_main(plain))
        self.assertEqual(stats,{"servers":1,"groups":1,"leaves":5,"nonempty":3,"sealed":0})
        self.assertTrue(doc["decryptionStatus"]["complete"])
        self.assertEqual(doc["groups"][0]["profiles"][0]["settings"]["serverHost"],"example.invalid")
        self.assertNotIn("globalCustomLayoutHtml",json.dumps(doc))
        self.assertNotIn("customLayoutHtml",json.dumps(doc))
        self.assertNotIn("appLogoUrl",json.dumps(doc))
    def test_live_catalog_sealed_blob_partial(self):
        plain={"groups":[{"id":"g","profiles":[{"id":"p",
            "cachedSettingsJson":json.dumps({"serverHost":"example.invalid"}),
            "cachedConfigBase64":"U0VBTUVE"}]}]}
        doc,stats=fa.decode_catalog(self.secure_main(plain))
        self.assertEqual(stats["sealed"],1)
        self.assertFalse(doc["decryptionStatus"]["complete"])
        self.assertEqual(doc["decryptionStatus"]["sealedFields"],1)
    def test_live_catalog_invalid_key_and_tamper_rejected(self):
        with self.assertRaises(fa.FreeAcessDecodeError):
            fa.decode_catalog(b'{"ok":false,"message":"invalid"}')
        env=json.loads(self.secure_main({"groups":[]}))
        raw=bytearray(base64.b64decode(env["data"]));raw[0]^=1
        env["data"]=base64.b64encode(bytes(raw)).decode()
        with self.assertRaises(fa.FreeAcessDecodeError):
            fa.decode_catalog(json.dumps(env).encode())
if __name__=="__main__":unittest.main()
