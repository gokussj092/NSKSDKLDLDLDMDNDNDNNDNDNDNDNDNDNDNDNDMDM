"""LONGX2 VPN 4.1 .fj files + longx2:// text: synthetic fixtures through the real worker.

Fixtures are built with the envelope's own inverse (fuji_envelope
encode_envelope). All values are fictitious (test.invalid); no live
catalog bytes or decrypted credentials are stored here.

Verified real (2026-12-06, local only, not stored here): 3 real .fj
files from the public catalog repo history (trojan/vmess/wireguard SG)
and 1 real longx2:// link supplied by the owner (SSH profile
APPLE-GREEN). The live catalog is dead (repo empty since 2026-09-04);
no live catalog is registered.
"""
import base64
import json
import unittest
from pathlib import Path

from cloud.workers.python import engine
from cloud.workers.python.text_bridge import dispatch as text_dispatch
from decoders.Python.apps.LONGX2_VPN import fuji_envelope
from decoders.Python.apps.LONGX2_VPN import file_decoder

ROOT = Path(__file__).resolve().parents[1]


def envelope(descriptor_name: str, doc: dict) -> bytes:
    descriptor = {"FJC1": fuji_envelope.FJC1,
                  "FJF1": fuji_envelope.FJF1}[descriptor_name]
    return fuji_envelope.encode_envelope(
        descriptor, json.dumps(doc).encode("utf-8"),
        salt=bytes(range(descriptor.salt_len)))


def link_for(doc: dict) -> str:
    blob = envelope("FJC1", doc)
    body = base64.urlsafe_b64encode(blob).decode().rstrip("=")
    return "longx2://" + body


def synthetic_profile() -> dict:
    return {
        "kind": "ssh", "protocol": "SSH", "remark": "SYNTHETIC - TEST",
        "address": "test.invalid", "port": 80,
        "username": "synthetic-user", "password": "synthetic-pass",
        "payload": "GET / HTTP/1.1",
    }


class Longx2VpnFileTest(unittest.TestCase):
    def test_fj_round_trip(self):
        blob = envelope("FJF1", synthetic_profile())
        result = engine.decode_file("fj", blob)
        self.assertEqual(result["status"], "success")
        structured = result["structuredJson"]
        self.assertEqual(structured["remark"], "SYNTHETIC - TEST")
        self.assertEqual(structured["address"], "test.invalid")

    def test_fj_tampered_rejected(self):
        blob = bytearray(envelope("FJF1", synthetic_profile()))
        blob[-1] ^= 0xFF
        with self.assertRaises(engine.DecodeFailure):
            engine.decode_file("fj", bytes(blob))

    def test_fj_garbage_rejected(self):
        with self.assertRaises(engine.DecodeFailure):
            engine.decode_file("fj", b"not an envelope")


class Longx2VpnTextTest(unittest.TestCase):
    def test_longx2_round_trip(self):
        result = text_dispatch(link_for(synthetic_profile()))
        self.assertIsNotNone(result)
        payload = json.loads(result)
        self.assertEqual(payload["remark"], "SYNTHETIC - TEST")
        self.assertEqual(payload["address"], "test.invalid")

    def test_longx2_tampered_rejected(self):
        link = link_for(synthetic_profile())
        tampered = link[:-2] + ("AA" if link[-2:] != "AA" else "BB")
        self.assertIsNone(text_dispatch(tampered))

    def test_longx2_wrong_scheme_ignored(self):
        self.assertIsNone(text_dispatch("https://test.invalid/x"))

    def test_decode_text_direct(self):
        out = file_decoder.decode_text(link_for(synthetic_profile()))
        self.assertIsNotNone(out)
        self.assertEqual(json.loads(out)["remark"], "SYNTHETIC - TEST")


if __name__ == "__main__":
    unittest.main()
