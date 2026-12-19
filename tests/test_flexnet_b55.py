"""FlexNet V 2.5 / build 55: builtin FBS1 catalog and build gate."""
import hashlib
import json
import struct
import unittest

from Crypto.Cipher import AES

from decoders.Python import flexnet_b42 as codec


def builtin(doc):
    key = hashlib.sha256(b"flexnet-builtin-servers-v1\0" + codec.CATALOG_PASSWORD).digest()
    nonce = b"\x01" * 12
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    cipher.update(b"FBS1")
    body, tag = cipher.encrypt_and_digest(json.dumps(doc).encode())
    return b"FBS1" + nonce + body + tag


class FlexB55(unittest.TestCase):
    def test_client_build_is_55(self):
        self.assertEqual(codec.CLIENT_BUILD, 55)

    def test_builtin_catalog_all_fields_no_whitelist(self):
        doc = {"version": "builtin", "serversVersion": "builtin-tls-20261008-1",
               "servers": [{"id": -7101, "name": "TLS", "host": "h.example.invalid",
                            "unknownFutureField": {"nested": [1, 2, 3]}}]}
        self.assertEqual(codec.decode_builtin_catalog(builtin(doc)), doc)
        self.assertEqual(codec.decode(builtin(doc)), doc)

    def test_builtin_catalog_tamper_fails(self):
        raw = bytearray(builtin({"servers": []}))
        raw[-1] ^= 1
        with self.assertRaises(codec.DecodeError) as e:
            codec.decode_builtin_catalog(bytes(raw))
        self.assertEqual(e.exception.code, "AUTH_FAILED")

    def test_minimum_build_55_accepted_56_rejected(self):
        header = bytearray(45 + 16)
        header[:6] = b"FLXCFG"
        header[6], header[7], header[8] = 6, 1, 1
        struct.pack_into(">I", header, 9, 55)
        struct.pack_into(">I", header, 41, 16)
        self.assertEqual(codec.inspect_profile(bytes(header))["minimumClientBuild"], 55)
        struct.pack_into(">I", header, 9, 56)
        with self.assertRaises(codec.DecodeError) as e:
            codec.inspect_profile(bytes(header))
        self.assertEqual(e.exception.code, "MINIMUM_BUILD")

    def test_live_catalog_envelope_requires_device_rsa_key(self):
        envelope = json.dumps({"ok": True, "mode": "flexnet-servers-v1"}).encode()
        with self.assertRaises(codec.DecodeError) as e:
            codec.decode_server_envelope(envelope)
        self.assertEqual(e.exception.code, "PRIVATE_KEY_REQUIRED")


if __name__ == "__main__":
    unittest.main()
