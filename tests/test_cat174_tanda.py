import json, os, sys, unittest
ROOT = os.path.join(os.path.dirname(__file__), "..")
sys.path.insert(0, os.path.join(ROOT, "decoders/Python/apps/VENOM_VPN"))
sys.path.insert(0, os.path.join(ROOT, "decoders/Python/apps/VMX_VPN_PLUS"))
import venom_vpn, vmx_vpn_plus

class Cat174(unittest.TestCase):
    def test_counts(self):
        s = json.load(open(os.path.join(
            ROOT, "cloud/web/content/supplied-integrations.json")))
        self.assertEqual(len(s["apps"]), 166)
        ids = [x["id"] for x in s["apps"]]
        self.assertIn("venom-vpn", ids); self.assertIn("vmx-vpn-plus", ids)
        f = json.load(open(os.path.join(
            ROOT, "cloud/web/content/file-formats.json")))
        self.assertEqual(len(f["formats"]), 363)
        self.assertIn("h4x", [x["suffix"] for x in f["formats"]])
        cat = open(os.path.join(
            ROOT, "cloud/web/lib/server-vpn-catalog.mjs")).read()
        self.assertIn("CATALOG_VERSION = 174", cat)
    def test_selftests(self):
        venom_vpn.selftest(); vmx_vpn_plus.selftest()
    def test_v2_partial(self):
        import struct
        blob = bytes([2]) + struct.pack(">I", 20261225) + bytes(48)
        for mod in (venom_vpn, vmx_vpn_plus):
            doc = mod.decode(blob)
            self.assertEqual(doc["status"], "partial")
            self.assertEqual(doc["unresolvedFields"], ["config"])
if __name__ == "__main__":
    unittest.main()
