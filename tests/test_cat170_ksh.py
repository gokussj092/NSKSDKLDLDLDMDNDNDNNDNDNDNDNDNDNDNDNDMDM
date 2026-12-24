import importlib.util,json,pathlib,unittest
P=pathlib.Path(__file__).resolve().parents[1]/"decoders/Python/apps/KSH_VPN/ksh_vpn.py"
spec=importlib.util.spec_from_file_location("ksh",P);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
class T(unittest.TestCase):
 def test_plain_partial(self):
  d=m.decode(json.dumps({"ok":True,"version":104,"servers":[{"id":"1","accessUrl":"ss://x","locked":False},{"id":"2","accessUrl":"","locked":True,"isPremium":True}]}))
  self.assertEqual(len(d["servers"]),2);self.assertFalse(d["decryptionStatus"]["complete"]);self.assertEqual(d["decryptionStatus"]["sealedFields"],1)
 def test_plain_complete(self):
  d=m.decode(json.dumps({"servers":[{"id":"1","accessUrl":"ss://x"}]}));self.assertNotIn("decryptionStatus",d)
if __name__=="__main__":unittest.main()
