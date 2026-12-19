"""FlexNet FLXCFG v7: ordinary-epoch outer envelope around v5 offline."""
import gzip
import struct
import unittest

from Crypto.Cipher import AES

from decoders.Python import flexnet_b42 as codec


def seal(key, nonce, plain, aad):
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    cipher.update(aad)
    body, tag = cipher.encrypt_and_digest(plain)
    return body + tag


def v5_offline_inner(min_build=53):
    xml = (b'<?xml version="1.0" encoding="UTF-8"?>\n'
           b'<properties><entry key="file.sshHost">h.example.invalid</entry>'
           b'<entry key="file.sshPort">443</entry></properties>')
    wrap_id, salt = b"\x11" * 16, b"\x22" * 32
    head = (b"FLXCFG" + bytes([5, 1, 1]) + struct.pack(">I", min_build)
            + struct.pack(">I", 1) + wrap_id + salt)
    wrap_key = codec._hkdf(codec.WRAP_ROOT, salt, codec.WRAP_LABEL + head[:33])
    key, n1, n2 = b"\x33" * 32, b"\x44" * 12, b"\x55" * 12
    wrapped = seal(wrap_key, n1, key, head + n1)
    gz = gzip.compress(xml, mtime=0)
    aad2 = head + n1 + wrapped + n2 + struct.pack(">I", len(gz) + 16)
    return aad2 + seal(key, n2, gz, aad2)


def v7(inner, epoch_key, min_build=53):
    epoch, nonce = bytes.fromhex("acb3235980f0ea408b297f9657b340be"), b"\x66" * 12
    head = (b"FLXCFG" + bytes([7, 1, 1]) + struct.pack(">I", min_build)
            + epoch + nonce + struct.pack(">I", len(inner) + 16))
    return head + seal(epoch_key, nonce, inner, head)


class FlexV7(unittest.TestCase):
    def setUp(self):
        self.key = b"\x77" * 32
        self.raw = v7(v5_offline_inner(), self.key)

    def test_inspect_v7_ordinary_epoch(self):
        info = codec.inspect_profile(self.raw)
        self.assertEqual(info["format"], "FLXCFG-v7")
        self.assertEqual(info["mode"], "device-offline")
        self.assertEqual(info["epochKind"], "ordinary")
        self.assertEqual(info["epochId"], "acb3235980f0ea408b297f9657b340be")
        self.assertEqual(info["minimumClientBuild"], 53)
        self.assertTrue(info["requiresAuthorizedOfflineKey"])

    def test_v7_without_key_is_offline_key_required_not_unsupported(self):
        with self.assertRaises(codec.DecodeError) as e:
            codec.decode_profile(self.raw)
        self.assertEqual(e.exception.code, "OFFLINE_KEY_REQUIRED")
        self.assertIn("ordinary", str(e.exception))

    def test_v7_with_epoch_key_opens_v5_inner_complete(self):
        result = codec.decode_profile(self.raw, offline_key=self.key)
        self.assertEqual(result["format"], "FLXCFG-v7")
        self.assertEqual(result["rawProperties"]["file.sshHost"], "h.example.invalid")
        self.assertEqual(result["rawProperties"]["file.sshPort"], "443")

    def test_v7_wrong_key_and_tamper_fail_auth(self):
        for raw, key in ((self.raw, b"\x88" * 32),
                         (self.raw[:-1] + bytes([self.raw[-1] ^ 1]), self.key)):
            with self.assertRaises(codec.DecodeError) as e:
                codec.decode_profile(raw, offline_key=key)
            self.assertEqual(e.exception.code, "AUTH_FAILED")

    def test_v7_build_gate_and_bad_mode(self):
        with self.assertRaises(codec.DecodeError) as e:
            codec.inspect_profile(v7(v5_offline_inner(56), self.key, min_build=56))
        self.assertEqual(e.exception.code, "MINIMUM_BUILD")
        bad = bytearray(self.raw)
        bad[7] = 2
        with self.assertRaises(codec.DecodeError) as e:
            codec.inspect_profile(bytes(bad))
        self.assertEqual(e.exception.code, "UNSUPPORTED_MODE")


if __name__ == "__main__":
    unittest.main()
