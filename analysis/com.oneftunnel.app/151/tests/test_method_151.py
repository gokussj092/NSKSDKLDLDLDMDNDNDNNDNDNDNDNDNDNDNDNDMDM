"""Method tests for 1FTunnel 0.7.25/151 synthetic fixtures."""
import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[4]
FIXTURES = Path(__file__).resolve().parent / "fixtures"
EXPECTED = json.loads((FIXTURES / "expected.json").read_text())


def load(name, relative):
    spec = importlib.util.spec_from_file_location(name, ROOT / relative)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


decoder = load("oneftunnel_decoder_151",
               "decoders/Python/apps/OneFTunnel/1FTunnel.py")
try:
    codec = load("oneftunnel_codec_151",
                 "decoders/Python/apps/OneFTunnel/codec.py")
except Exception:  # pycryptodome is a worker dependency, not stdlib
    codec = None


class OneFTunnel151MethodTests(unittest.TestCase):
    def fixture(self, name, form):
        return (FIXTURES / f"{name}_{form}.txt").read_text().strip()

    def check_result(self, name, result):
        expected = EXPECTED[name]
        self.assertEqual(result["config"]["payloadVersion"],
                         expected["payloadVersion"])
        self.assertEqual(result["isPartial"], expected["isPartial"])
        if "minimumAppBuild" in expected:
            self.assertEqual(result["metadata"]["minimumAppBuild"],
                             expected["minimumAppBuild"])
        if "username" in expected:
            self.assertEqual(result["config"]["ssh"]["username"],
                             expected["username"])
        if name == "sealed":
            self.assertEqual(result["serverSecurity"]["field"],
                             expected["sealedField"])
            self.assertEqual(result["decryptionStatus"],
                             {"complete": False, "sealedFields": 1})
            self.assertNotIn("iv", result["serverSecurity"])
            self.assertNotIn("ct", result["serverSecurity"])

    def test_all_synthetic_forms_stdlib_decoder(self):
        for name in ("plain", "sealed", "v6"):
            for form in ("file", "compact", "qr_compact", "qr_full"):
                with self.subTest(name=name, form=form):
                    self.check_result(
                        name, decoder.decode(self.fixture(name, form)))

    def test_locked_compact_and_qr_password_gate(self):
        for form in ("file", "compact", "qr_compact", "qr_full"):
            text = self.fixture("locked", form)
            with self.subTest(form=form):
                with self.assertRaises(decoder.DecodeError) as caught:
                    decoder.decode(text)
                self.assertEqual(caught.exception.code, "PASSWORD_REQUIRED")
                with self.assertRaises(decoder.DecodeError) as caught:
                    decoder.decode(text, password="incorrecta")
                self.assertEqual(caught.exception.code, "AUTH_FAILED")
                self.check_result(
                    "locked", decoder.decode(text, password="Ghost151"))

    def test_tampered_compact_and_qr_fail_closed(self):
        compact = self.fixture("plain", "compact")
        bad_compact = compact[:-1] + ("0" if compact[-1] != "0" else "1")
        with self.assertRaises(decoder.DecodeError):
            decoder.decode(bad_compact)
        qr = self.fixture("plain", "qr_compact")
        # Change a payload character while keeping the base45 alphabet.
        index = len(qr) // 2
        replacement = "0" if qr[index] != "0" else "1"
        with self.assertRaises(decoder.DecodeError):
            decoder.decode(qr[:index] + replacement + qr[index + 1:])

    def test_fullwidth_compact_link_is_normalized(self):
        compact = self.fixture("plain", "compact")
        fullwidth = "".join(
            chr(ord(char) + 0xFEE0) if "!" <= char <= "~" else char
            for char in compact)
        result = decoder.decode("texto previo " + fullwidth)
        self.assertEqual(result["metadata"]["transport"], "compact")
        self.check_result("plain", result)

    @unittest.skipIf(codec is None, "pycryptodome unavailable")
    def test_all_synthetic_forms_worker_codec(self):
        for name in ("plain", "sealed", "v6", "locked"):
            password = "Ghost151" if name == "locked" else None
            for form in ("file", "compact", "qr_compact", "qr_full"):
                with self.subTest(name=name, form=form):
                    result = codec.decode(
                        self.fixture(name, form).encode(), password=password)
                    self.check_result(name, result)


if __name__ == "__main__":
    unittest.main()
