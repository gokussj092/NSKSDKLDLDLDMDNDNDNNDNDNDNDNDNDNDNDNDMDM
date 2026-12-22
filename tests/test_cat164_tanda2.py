"""CAT 164 same tanda: CREEB synthetic, LinkLayer PROTECTED, counts."""
import base64
import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def load(name, relative):
    spec = importlib.util.spec_from_file_location(name, ROOT / relative)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


creeb = load("creeb_vpn", "decoders/Python/apps/CREEB_VPN/creeb_vpn.py")
link = load("linklayer_archivos",
            "decoders/Python/apps/LinkLayer/LinkLayer_archivos.py")


class CreebTests(unittest.TestCase):
    def test_synthetic_crev_complete(self):
        inner = base64.b64encode(
            creeb.xxtea_encrypt(b"synthetic-server.example", creeb.KEY_INNER)
        ).decode()
        doc = {"Version": "3.6",
               "Servers": [{"Name": "S1", "ServerIP": inner}],
               "Tweaks": [{"Name": "T1"}]}
        blob = base64.b64encode(creeb.xxtea_encrypt(
            json.dumps(doc).encode(), creeb.KEY_OUTER)).decode()
        out = creeb.decode(blob.encode())
        self.assertEqual(out["Servers"][0]["ServerIP"],
                         "synthetic-server.example")
        self.assertNotIn("decryptionStatus", out)

    def test_direct_json_fallback(self):
        out = creeb.decode(b'{"Servers":[{"Name":"S1"}],"Tweaks":[]}')
        self.assertEqual(out["Servers"][0]["Name"], "S1")


class LinkLayerTests(unittest.TestCase):
    def test_ver6_and_protected_password(self):
        from Crypto.Cipher import AES
        import hashlib
        gob = link._gob(link._zero(link.SCHEMA) |
                        {"Username": "u-test", "MessageConfig": "hola"})
        ver6 = link._export(gob, flag=0)
        self.assertEqual(link.decode(ver6)["Username"], "u-test")
        password = "clave-sintetica-123"
        key = hashlib.sha256(password.encode()).digest()
        wrapped = b"PROTECTED" + AES.new(
            key, AES.MODE_CFB, iv=link.IV, segment_size=128).encrypt(ver6)
        self.assertEqual(
            link.decode(wrapped, password=password)["MessageConfig"], "hola")
        for bad in (None, "", "wrong"):
            with self.assertRaises(link.PasswordRequiredError):
                link.decode(wrapped, password=bad)

    def test_real_3123_schema_root_type_id_64(self):
        # Real 3.12.3 exports: NativeConfig is gob type id 64 (first
        # user id), 26 root fields including V2rayXray, 61 leaves.
        schema = dict(link.SCHEMA)
        schema["V2rayXray"] = 6
        value = link._zero(schema) | {
            "BlockSniffer": True, "OnlyCarrier": "carrier-test",
            "DeviceHWID": "hwid-sintetico", "Username": "u-test"}
        out = link.decode(link._export(link._gob(value, schema), flag=0))
        self.assertEqual(out, value)
        self.assertEqual(len(out), 26)


class CountsTests(unittest.TestCase):
    def test_counts_and_routes(self):
        supplied = json.loads((ROOT / "cloud/web/content/"
                               "supplied-integrations.json").read_text())
        self.assertEqual(len(supplied["apps"]), 150)  # CAT 165 +arthur-vpn/+jeph-bf-vpn
        by_id = {a["id"]: a for a in supplied["apps"]}
        self.assertEqual(by_id["creeb-vpn"]["versionCode"], 56)
        self.assertEqual(by_id["ayaz-private-vpn"]["catalogState"], "FILE_ONLY")
        self.assertEqual(by_id["linklayer"]["versionCode"], 96)
        formats = json.loads((ROOT / "cloud/web/content/"
                              "file-formats.json").read_text())["formats"]
        self.assertEqual(len(formats), 355)  # CAT 165 +jpt
        by_suffix = {f["suffix"]: f for f in formats}
        self.assertEqual(by_suffix["lnk"]["credentialFields"], ["password"])
        self.assertIn("ayaz", by_suffix)
        self.assertIn("bagrani", by_suffix)
        self.assertEqual(by_suffix["crev"]["name"], "CREEB VPN 50.6")


if __name__ == "__main__":
    unittest.main()
