import base64
import gzip
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "decoders/Python/apps/Cloud_Custom"))
import Cloud_Custom as cc  # noqa: E402


class CloudCustomTest(unittest.TestCase):
    def test_synthetic_plain(self):
        doc = cc.decode(cc._synthetic())
        self.assertEqual(doc["Server"], "example.invalid")
        self.assertNotIn("decryptionStatus", doc)

    def test_password_gate(self):
        with self.assertRaises(cc.DecodeError) as ctx:
            cc.decode(cc._synthetic("secret"))
        self.assertEqual(ctx.exception.code, "PASSWORD_REQUIRED")
        doc = cc.decode(cc._synthetic("secret"), password="secret")
        self.assertTrue(doc["Payload"].startswith("GET /"))
        self.assertNotIn("sealed", doc)
        with self.assertRaises(cc.DecodeError) as ctx:
            cc.decode(cc._synthetic("secret"), password="wrong")
        self.assertEqual(ctx.exception.code, "AUTH_FAILED")

    def test_cld_text_code(self):
        envelope = {"app": "cld-cloud", "v": 1, "data": cc._synthetic()}
        code = "cld." + base64.urlsafe_b64encode(
            gzip.compress(json.dumps(envelope).encode())).decode().rstrip("=")
        self.assertEqual(cc.decode_text(code)["config"]["SNI"],
                         "example.invalid")
        self.assertEqual(cc.decode(code)["config"]["SNI"], "example.invalid")

    def test_catalog_bundle(self):
        bundle = {
            "public": [{"name": "XX_test.json", "content": json.dumps(
                {"app": "cld-public", "name": "t", "type": "file",
                 "data": cc._synthetic()})}],
            "servers": [{"name": "s.json", "content": json.dumps(
                {"name": "S", "host": "example.invalid", "ports": [443]})}],
        }
        out = cc.decode_catalog_bundle(bundle)
        self.assertEqual(out["counts"]["entries"], 2)
        self.assertEqual(out["counts"]["sealedFields"], 0)
        self.assertEqual(out["public"][0]["data"]["Server"],
                         "example.invalid")
        self.assertNotIn("download_url", json.dumps(out))

    def test_sealed_catalog_field_reported(self):
        bundle = {"public": [{"name": "x.json", "content": json.dumps(
            {"app": "cld-public", "name": "t",
             "data": cc._synthetic("secret")})}], "servers": []}
        out = cc.decode_catalog_bundle(bundle)
        self.assertFalse(out["decryptionStatus"]["complete"])

    def test_registry_counts(self):
        supplied = json.loads((ROOT / "cloud/web/content"
                               / "supplied-integrations.json").read_text())
        self.assertEqual(len(supplied["apps"]), 110) # CAT 146 coordinated (+safe-tunnel-vpn)
        item = [a for a in supplied["apps"] if a["id"] == "cloud-custom"]
        self.assertEqual(len(item), 1)
        self.assertEqual(item[0]["extensions"], ["cld"])
        formats = json.loads((ROOT / "cloud/web/content"
                              / "file-formats.json").read_text())["formats"]
        self.assertEqual(len(formats), 332) # CAT 146 coordinated (+rlb/mhr)
        suffixes = [f["suffix"] for f in formats]
        canonical = sorted(suffixes, key=lambda s: (-len(s), s))
        self.assertEqual(suffixes, canonical)
        texts = json.loads((ROOT / "cloud/web/content"
                            / "text-formats.json").read_text())["formats"]
        self.assertEqual(len(texts), 122) # CAT 146 coordinated (+safetunnelvpn://)
        self.assertIn("cld.", [t["prefix"] for t in texts])


if __name__ == "__main__":
    unittest.main()
