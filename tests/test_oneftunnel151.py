"""1FTunnel 0.7.25/151: compact link, QR texts and sealed credentials.

Standalone by design: it exercises the stdlib decoder, the worker codec
(when pycryptodome is present) and the catalog JSON registrations without
requiring the full worker matrix. Fixtures are synthetic and live in the
151 dossier.
"""
import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = (ROOT / "analysis/com.oneftunnel.app/151/tests/fixtures")
EXPECTED = json.loads((FIXTURES / "expected.json").read_text())


def load(name, relative):
    spec = importlib.util.spec_from_file_location(name, ROOT / relative)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


decoder = load("oneftunnel_decoder_151_repo",
               "decoders/Python/apps/OneFTunnel/1FTunnel.py")
try:
    codec = load("oneftunnel_codec_151_repo",
                 "decoders/Python/apps/OneFTunnel/codec.py")
except Exception:
    codec = None


class OneFTunnel151Tests(unittest.TestCase):
    def fixture(self, name, form):
        return (FIXTURES / f"{name}_{form}.txt").read_text().strip()

    def test_compact_and_qr_forms_decode_complete(self):
        for form, transport in (("compact", "compact"),
                                ("qr_compact", "qr-compact"),
                                ("qr_full", "qr-full")):
            with self.subTest(form=form):
                result = decoder.decode(self.fixture("plain", form))
                self.assertEqual(result["metadata"]["transport"], transport)
                self.assertEqual(result["metadata"]["minimumAppBuild"], 151)
                self.assertEqual(result["config"]["payloadVersion"], 8)
                self.assertEqual(result["config"]["ssh"]["username"],
                                 "usuario151")
                self.assertFalse(result["isPartial"])

    def test_sealed_credentials_are_partial_honest(self):
        for form in ("file", "compact", "qr_compact", "qr_full"):
            with self.subTest(form=form):
                result = decoder.decode(self.fixture("sealed", form))
                self.assertTrue(result["isPartial"])
                self.assertEqual(result["serverSecurity"]["field"],
                                 "ssh.password")
                self.assertEqual(result["serverSecurity"]["unlock"],
                                 "server+device")
                self.assertEqual(result["decryptionStatus"],
                                 {"complete": False, "sealedFields": 1})
                self.assertEqual(result["warnings"],
                                 ["SERVER_SECURITY_SEALED_CREDENTIALS"])

    def test_locked_compact_requires_password(self):
        text = self.fixture("locked", "compact")
        with self.assertRaises(decoder.DecodeError) as caught:
            decoder.decode(text)
        self.assertEqual(caught.exception.code, "PASSWORD_REQUIRED")
        result = decoder.decode(text, password="Ghost151")
        self.assertEqual(result["config"]["ssh"]["password"],
                         "clave-sintetica")
        self.assertFalse(result["isPartial"])

    @unittest.skipIf(codec is None, "pycryptodome unavailable")
    def test_worker_codec_accepts_new_forms(self):
        for name in ("plain", "sealed", "locked", "v6"):
            password = "Ghost151" if name == "locked" else None
            for form in ("compact", "qr_compact", "qr_full"):
                with self.subTest(name=name, form=form):
                    result = codec.decode(
                        self.fixture(name, form).encode(), password=password)
                    self.assertEqual(result["config"]["payloadVersion"],
                                     EXPECTED[name]["payloadVersion"])
                    self.assertEqual(result["isPartial"],
                                     EXPECTED[name]["isPartial"])

    def test_catalog_registrations_and_counts(self):
        supplied = json.loads(
            (ROOT / "cloud/web/content/supplied-integrations.json")
            .read_text())
        entry = next(item for item in supplied["apps"]
                     if item["id"] == "oneftunnel")
        self.assertEqual(entry["versionCode"], 152)
        self.assertEqual(entry["versionName"], "0.7.26")
        self.assertEqual(entry["catalogState"], "USER_PROFILES_ONLY")
        self.assertEqual(entry["requests"], [])
        for prefix in ("1ftunnel://c/", "1FTC:", "1FTNL:"):
            self.assertIn(prefix, entry["textPrefixes"])

        text_formats = json.loads(
            (ROOT / "cloud/web/content/text-formats.json").read_text())
        self.assertEqual(len(text_formats["formats"]), 161)
        registered = {item["prefix"] for item in text_formats["formats"]
                      if item["suffix"] == "1ftnl"}
        self.assertTrue({"1ftunnel://c/", "1FTC:", "1FTNL:"} <= registered)

        file_formats = json.loads(
            (ROOT / "cloud/web/content/file-formats.json").read_text())
        self.assertEqual(len(file_formats["formats"]), 358)
        manifest = json.loads(
            (ROOT / "decoders/Python/apps/OneFTunnel/manifest.json")
            .read_text())
        self.assertEqual(manifest["versionCode"], 152)
        self.assertEqual(manifest["payloadVersions"],
                         [1, 2, 3, 4, 5, 6, 7, 8])


if __name__ == "__main__":
    unittest.main()
