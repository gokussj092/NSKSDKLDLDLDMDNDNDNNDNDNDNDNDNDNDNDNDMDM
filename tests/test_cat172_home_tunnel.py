import json,os,sys,unittest
ROOT=os.path.join(os.path.dirname(__file__),"..")
sys.path.insert(0,os.path.join(ROOT,"decoders/Python/apps/Home_Tunnel_VPN"))
import home_tunnel_vpn as ht
class T(unittest.TestCase):
 def test_counts(self):
  s=json.load(open(os.path.join(ROOT,"cloud/web/content/supplied-integrations.json")))
  self.assertEqual(len(s["apps"]),161)
  e=[x for x in s["apps"] if x["id"]=="home-tunnel-vpn"][0]
  self.assertEqual(e["catalogState"],"CONNECTED")
  t=json.load(open(os.path.join(ROOT,"cloud/web/content/text-formats.json")))
  self.assertEqual(len(t["formats"]),164)
  self.assertIn("hometunnel://",[x["prefix"] for x in t["formats"]])
 def test_reject(self):
  with self.assertRaises(ht.DecodeError):ht.decode("hometunnel://AAAA")
if __name__=="__main__":unittest.main()
