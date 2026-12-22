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
        self.assertEqual(len(supplied["apps"]),144)
        self.assertTrue(any(a["id"]=="free-acess" and a["catalogState"]=="FILE_ONLY" for a in supplied["apps"]))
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
if __name__=="__main__":unittest.main()
