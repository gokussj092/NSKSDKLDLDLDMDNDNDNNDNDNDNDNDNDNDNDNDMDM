"""Tests del formato UAF3 + UAX1 de Ultra Custom 15.18 (build 168).

Vectores SINTETICOS sellados en tiempo de test con las claves de
formato UAF3/UAF2 del decoder; ninguna muestra real, ningun
servidor real, ninguna credencial real. El contenedor UAX1 se
construye aqui (magia + version 1 + count 1 + pares clave/valor
con longitud int32) y se sella con `uaf3_encode`. Todos los valores
son ficticios (test.invalid).
"""
import base64
import json
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))

import UltraCustom_archivos as uc

FIXTURES = os.path.join(os.path.dirname(__file__), "fixtures")


def load_fixture(name):
    with open(os.path.join(FIXTURES, name), encoding="utf-8") as fh:
        return json.load(fh)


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


class TestUaf3Uax1(unittest.TestCase):
    def test_positive_uaf3_uax1_roundtrip(self):
        props = load_fixture("synthetic_uax1_profile.json")
        text = uc.uaf3_encode(build_uax1(props))
        result = uc.decode(text)
        self.assertEqual(result["properties"], props)
        self.assertEqual(result["encoding"]["transport"], "uaf3")
        self.assertEqual(result["encoding"]["payload"], "UAX1")
        self.assertEqual(result["properties"]["file.appVersionCode"], "168")

    def test_positive_tls_allow_insecure_present(self):
        # New property key in 15.18 (86th key vs 15.7's 85).
        props = load_fixture("synthetic_uax1_profile.json")
        text = uc.uaf3_encode(build_uax1(props))
        self.assertEqual(uc.decode(text)["properties"]["tlsAllowInsecure"], "1")

    def test_positive_uaf3_xml_roundtrip(self):
        xml = ('<?xml version="1.0" encoding="UTF-8"?>\n<properties>\n'
               '<entry key="file.profileName">Test</entry>\n'
               '<entry key="sshServer">test.invalid</entry>\n</properties>\n').encode()
        result = uc.decode(uc.uaf3_encode(xml))
        self.assertEqual(result["properties"]["file.profileName"], "Test")
        self.assertEqual(result["encoding"]["transport"], "uaf3")

    def test_positive_uaf2_xml_backward_compat(self):
        # The 15.18 app still decodes UAF2; the decoder must too.
        xml = ('<?xml version="1.0" encoding="UTF-8"?>\n<properties>\n'
               '<entry key="file.profileName">Test</entry>\n'
               '<entry key="sshServer">test.invalid</entry>\n</properties>\n').encode()
        result = uc.decode(uc.uaf2_encode(xml))
        self.assertEqual(result["properties"]["file.profileName"], "Test")
        self.assertEqual(result["encoding"]["transport"], "uaf2")
        self.assertEqual(result["encoding"]["payload"], "XML")

    def test_negative_cross_prefix_rejected(self):
        xml = ('<?xml version="1.0" encoding="UTF-8"?>\n<properties>\n'
               '<entry key="file.profileName">Test</entry>\n</properties>\n').encode()
        relabelled = uc.uaf2_encode(xml).replace("!UAF2=:", "!UAF3=:", 1)
        with self.assertRaises(uc.DecodeError) as cm:
            uc.decode(relabelled)
        self.assertEqual(cm.exception.code, "AUTH_FAILED")

    def test_negative_tampered_tag_rejected(self):
        props = load_fixture("synthetic_uax1_profile.json")
        text = uc.uaf3_encode(build_uax1(props))
        with self.assertRaises(uc.DecodeError) as cm:
            uc.decode(tamper_uaf3(text))
        self.assertEqual(cm.exception.code, "AUTH_FAILED")

    def test_negative_truncated_rejected(self):
        props = load_fixture("synthetic_uax1_profile.json")
        text = uc.uaf3_encode(build_uax1(props))
        with self.assertRaises(uc.DecodeError):
            uc.decode(text[:20])

    def test_negative_garbage_rejected(self):
        with self.assertRaises(uc.DecodeError):
            uc.decode("not a ua file")

    def test_negative_uax1_trailing_bytes_rejected(self):
        props = load_fixture("synthetic_uax1_profile.json")
        container = build_uax1(props) + b"\x00"
        with self.assertRaises(uc.DecodeError) as cm:
            uc.decode(uc.uaf3_encode(container))
        self.assertEqual(cm.exception.code, "FORMAT_ERROR")

    def test_fixture_schema(self):
        props = load_fixture("synthetic_uax1_profile.json")
        self.assertEqual(props["file.profileName"], "SYNTHETIC TEST")
        self.assertEqual(props["sshServer"], "test.invalid")
        self.assertIn("tlsAllowInsecure", props)


if __name__ == "__main__":
    unittest.main()
