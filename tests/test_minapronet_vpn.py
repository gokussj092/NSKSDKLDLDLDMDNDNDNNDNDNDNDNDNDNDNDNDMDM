"""MinaProNet 88.0.0 (vpn.minapronet.com.eg) — synthetic fixtures only.

Live verification (2026-12-18): public-servers catalog 374 entries /
374 online / 39 countries (348 ss, 14 vmess, 8 vless, 4 trojan),
7106 leaf fields clear, 0 sealed, body 249939 B SHA-256 dec03897...;
MinaConfig updater/minapronet.json HTTP 404, site update_required.
No real catalog values or credentials in these tests.
"""
import importlib.util
import json
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
APP = ROOT / "decoders/Python/apps/MinaProNet"
sys.path.insert(0, str(APP))


def _load(name):
    spec = importlib.util.spec_from_file_location(name, APP / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


codec = _load("MinaProNet")
archivos = _load("MinaProNet_archivos")


class MinaProNetTest(unittest.TestCase):
    def test_public_servers_synthetic_data_only(self):
        arr = [{"status": "online", "country": "US", "protocol": "ss",
                "host": "192.0.2.2", "port": 8388,
                "banner_ad": "ca-app-pub-0000000000000000/0000000000",
                "update_api": "https://example.invalid/upd"}]
        out = codec.decode_public_servers(json.dumps(arr))
        self.assertEqual(out["entries"], 1)
        self.assertEqual(out["online"], 1)
        self.assertNotIn("banner_ad", out["servers"][0])
        self.assertNotIn("update_api", out["servers"][0])
        self.assertNotIn("decryptionStatus", out)

    def test_public_servers_sealed_reported(self):
        sealed = archivos.k_encrypt(json.dumps({"secret": 1}),
                                     "unknown-password-test")
        arr = [{"status": "online", "country": "US", "protocol": "ss",
                "extra": sealed}]
        out = codec.decode_public_servers(json.dumps(arr))
        self.assertEqual(out["servers"][0]["extra"], sealed)
        self.assertFalse(out["decryptionStatus"]["complete"])
        self.assertEqual(out["decryptionStatus"]["unresolvedFields"], 1)

    def test_mina_roundtrip_nested_and_data_only(self):
        inner = archivos.seal_mina({"host": "192.0.2.1", "user": "u"})
        cfg = {"message": "t", "t": "0", "nested": inner,
               "banner_ad": "x", "pw": "", "hwid": ""}
        out = archivos.decode(archivos.seal_mina(cfg))
        self.assertEqual(out["status"], "OK")
        self.assertEqual(out["config"]["nested"],
                         {"host": "192.0.2.1", "user": "u"})
        self.assertNotIn("banner_ad", out["config"])
        self.assertNotIn("decryptionStatus", out)

    def test_mina_sealed_field_honest_partial(self):
        sealed = archivos.k_encrypt(json.dumps({"secret": 1}),
                                     "unknown-password-test")
        out = archivos.decode(archivos.seal_mina(
            {"message": "t", "t": "0", "sealed": sealed}))
        self.assertEqual(out["config"]["sealed"], sealed)
        self.assertFalse(out["decryptionStatus"]["complete"])
        self.assertEqual(out["decryptionStatus"]["locations"],
                         ["$.config.sealed"])

    def test_cloud_key_and_manifest(self):
        key = "Ab3xY9kQ2mN7pR4sT6vW8zA1bC3"
        self.assertEqual(codec.parse_cloud_key("Config Key :  " + key), key)
        self.assertEqual(codec.format_cloud_key(key),
                         "Config Key :  " + key)
        manifest = json.loads((APP / "manifest.json").read_text())
        self.assertEqual(manifest["package"], "vpn.minapronet.com.eg")
        self.assertEqual(manifest["versionCode"], 88)
        self.assertFalse(manifest["realSampleVerified"])
        self.assertTrue((APP / "MinaProNet.png").is_file())
        supplied = json.loads(
            (ROOT / "cloud/web/content/supplied-integrations.json")
            .read_text())["apps"]
        item = [a for a in supplied if a["id"] == "minapronet-vpn"][0]
        self.assertEqual(item["extensions"], ["mina"])
        self.assertEqual(item["catalogState"], "CONNECTED")


if __name__ == "__main__":
    unittest.main()
