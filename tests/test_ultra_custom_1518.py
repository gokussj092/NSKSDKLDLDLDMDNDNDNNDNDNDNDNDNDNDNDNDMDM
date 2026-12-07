"""Ultra Custom 15.18 (UAF3 + UAX1) with UAF2/XML backward compat.

Synthetic vectors sealed in-test with the format keys of the
decoder (UAF3/UAF2); no real sample, no real server, no real
credential. The UAX1 container is built here (magic + version 1 +
count 1 + int32-length key/value pairs) and sealed with
`uaf3_encode`. All values are fictitious (test.invalid).

Live status (2026-12-07): the real 15.18 .ua sample opens fully
(VERIFIED_REAL, 86 properties, UAF3 + UAX1); the real 15.7 .ua
sample still opens (UAF2 + XML). The live catalog entry is NOT
changed by this update (still v38 / "Ultra Custom 15.7"); only the
file decoder in decoders/Python/apps/Ultra_Custom/ultra_custom.py
changes. Adapted from the dossier tests
(analysis/hz.custom.vpn/157/tests/test_ultra_custom_1518.py, 10/10)
plus engine coverage through decode_file("ua", ...).
"""
import base64
import json
import unittest
from pathlib import Path

from cloud.workers.python import engine
from cloud.workers.python.engine import DecodeFailure
from decoders.Python.apps.Ultra_Custom import ultra_custom as uc

ROOT = Path(__file__).resolve().parents[1]


def synthetic_uax1_profile() -> dict:
    return {
        "configlineinput": "test.invalid:443@synthetic-user:synthetic-pass",
        "dnsForward": "1",
        "file.appVersionCode": "168",
        "file.profileFormat": "2",
        "file.profileName": "SYNTHETIC TEST",
        "file.proteger": "1",
        "protegerPayload": "1",
        "protegerServer": "1",
        "sshServer": "test.invalid",
        "tlsAllowInsecure": "1",
        "tunnelType": "4",
    }


def build_uax1(props):
    """UAX1 v1 container: magic + version byte + count + per profile:
    int32 property count + (int32 length + UTF-8 key + int32 length
    + UTF-8 value)*. Mirrors the decoder's _uax1_parse layout."""
    out = bytearray()
    out += (1430345777).to_bytes(4, "big")  # "UAX1"
    out.append(1)
    out += (1).to_bytes(4, "big")
    out += len(props).to_bytes(4, "big")
    for key in sorted(props):
        kb, vb = key.encode("utf-8"), props[key].encode("utf-8")
        out += len(kb).to_bytes(4, "big") + kb
        out += len(vb).to_bytes(4, "big") + vb
    return bytes(out)


def tamper_uaf3(text):
    """Flip one byte of the UAF3 body (nonce + ct + tag)."""
    prefix = uc.UAF3_PREFIX
    assert text.startswith(prefix)
    body = base64.urlsafe_b64decode(
        text[len(prefix):] + "=" * (-len(text[len(prefix):]) % 4))
    raw = bytearray(body)
    raw[-1] ^= 0xFF
    return prefix + base64.urlsafe_b64encode(bytes(raw)).decode().rstrip("=")


def sample_xml():
    return ('<?xml version="1.0" encoding="UTF-8"?>\n<properties>\n'
            '<entry key="file.profileName">Test</entry>\n'
            '<entry key="sshServer">test.invalid</entry>\n</properties>\n').encode()


class Uaf3Uax1Tests(unittest.TestCase):
    def test_positive_uaf3_uax1_roundtrip(self):
        props = synthetic_uax1_profile()
        text = uc.uaf3_encode(build_uax1(props))
        result = uc.decode(text)
        self.assertEqual(result["properties"], props)
        self.assertEqual(result["encoding"]["transport"], "uaf3")
        self.assertEqual(result["encoding"]["payload"], "UAX1")
        self.assertEqual(result["properties"]["file.appVersionCode"], "168")

    def test_positive_tls_allow_insecure_present(self):
        # New property key in 15.18 (86th key vs 15.7's 85).
        props = synthetic_uax1_profile()
        text = uc.uaf3_encode(build_uax1(props))
        self.assertEqual(uc.decode(text)["properties"]["tlsAllowInsecure"], "1")

    def test_positive_uaf3_xml_roundtrip(self):
        result = uc.decode(uc.uaf3_encode(sample_xml()))
        self.assertEqual(result["properties"]["file.profileName"], "Test")
        self.assertEqual(result["encoding"]["transport"], "uaf3")

    def test_positive_uaf2_xml_backward_compat(self):
        # The 15.18 app still decodes UAF2; the decoder must too.
        result = uc.decode(uc.uaf2_encode(sample_xml()))
        self.assertEqual(result["properties"]["file.profileName"], "Test")
        self.assertEqual(result["encoding"]["transport"], "uaf2")
        self.assertEqual(result["encoding"]["payload"], "XML")

    def test_negative_cross_prefix_rejected(self):
        relabelled = uc.uaf2_encode(sample_xml()).replace("!UAF2=:", "!UAF3=:", 1)
        with self.assertRaises(uc.DecodeError) as cm:
            uc.decode(relabelled)
        self.assertEqual(cm.exception.code, "AUTH_FAILED")

    def test_negative_tampered_tag_rejected(self):
        props = synthetic_uax1_profile()
        text = uc.uaf3_encode(build_uax1(props))
        with self.assertRaises(uc.DecodeError) as cm:
            uc.decode(tamper_uaf3(text))
        self.assertEqual(cm.exception.code, "AUTH_FAILED")

    def test_negative_truncated_rejected(self):
        props = synthetic_uax1_profile()
        text = uc.uaf3_encode(build_uax1(props))
        with self.assertRaises(uc.DecodeError):
            uc.decode(text[:20])

    def test_negative_garbage_rejected(self):
        with self.assertRaises(uc.DecodeError):
            uc.decode("not a ua file")

    def test_negative_uax1_trailing_bytes_rejected(self):
        props = synthetic_uax1_profile()
        container = build_uax1(props) + b"\x00"
        with self.assertRaises(uc.DecodeError) as cm:
            uc.decode(uc.uaf3_encode(container))
        self.assertEqual(cm.exception.code, "FORMAT_ERROR")

    def test_engine_ua_uaf3_route(self):
        props = synthetic_uax1_profile()
        text = uc.uaf3_encode(build_uax1(props))
        result = engine.decode_file("ua", text.encode("utf-8"))
        self.assertEqual(result["structuredJson"]["properties"], props)

    def test_engine_ua_uaf2_route(self):
        result = engine.decode_file("ua", uc.uaf2_encode(sample_xml()).encode("utf-8"))
        self.assertEqual(result["structuredJson"]["properties"]["file.profileName"],
                         "Test")

    def test_engine_ua_rejects_garbage(self):
        with self.assertRaises(DecodeFailure):
            engine.decode_file("ua", b"not a ua file")


if __name__ == "__main__":
    unittest.main()
