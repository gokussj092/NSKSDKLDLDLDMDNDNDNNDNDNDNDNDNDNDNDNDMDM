"""Kays VPN 0.1.67/code167 (CAT 161): synthetic containers, honest
partials and isolated worker routes. No vendor network, no real
secrets: local/boot keys below are synthetic test values."""
import base64
import hashlib
import hmac
import json
import os
import struct
import sys
import unicodedata
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "decoders/Python/apps/Kays_VPN"))

LOCAL = bytes(range(32))
BOOT = bytes(range(32, 64))
os.environ["SPDECODE_KAYS_LOCAL_SECRET"] = LOCAL.hex()
os.environ["SPDECODE_KAYS_BOOT_KEYS"] = json.dumps(
    [{"epoch": 1, "k": base64.b64encode(BOOT).decode()}])

import codec  # noqa: E402
from cloud.workers.python.engine import (  # noqa: E402
    DecodeFailure, decode_file, decode_provider_catalog, decode_text)

META = {"v": 1, "nm": "Synthetic", "fl": "", "sb": "Exported file",
        "ht": "", "ex": 0, "lm": 0,
        "sc": {"r": False, "d": False, "s": False}, "lk": False,
        "cf": "vless://00000000-0000-0000-0000-000000000001@example.com:443"
              "?security=tls&type=ws&host=example.com&path=%2Fws"
              "&sni=example.com#Synthetic",
        "ct": 0, "id": "11111111-1111-4111-8111-111111111111",
        "px": "vless"}


def _gcm_encrypt(key, nonce, plain, aad):
    try:
        from Crypto.Cipher import AES
    except ImportError:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        return AESGCM(key).encrypt(nonce, plain, aad)
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    cipher.update(aad)
    ct, tag = cipher.encrypt_and_digest(plain)
    return ct + tag


def _mac(key, message):
    return hmac.new(key, message, hashlib.sha256).digest()


def _xp(root, label):
    return _mac(root, label.encode() + b"\x01")


def encode_v2(secret, epoch, meta, extra=None):
    salt = os.urandom(32)
    env = bytearray(os.urandom(32))
    env[0], env[1], env[2] = 2, 1 if extra else 0, epoch
    env[3:19] = bytes.fromhex(meta["id"].replace("-", ""))
    env_nonce = os.urandom(12)
    env_ct = _gcm_encrypt(_xp(_mac(salt, secret), "kv2/env"),
                          env_nonce, bytes(env), salt + b"kv2")
    header = salt + env_nonce + env_ct
    root = _mac(salt, secret + (extra or b""))
    plain = json.dumps(meta, separators=(",", ":")).encode()
    padded = bytearray(os.urandom(((len(plain) + 4 + 127) // 128) * 128))
    struct.pack_into(">I", padded, 0, len(plain))
    padded[4:4 + len(plain)] = plain
    n1 = os.urandom(12)
    inner = n1 + _gcm_encrypt(_xp(root, "kv2/p1"), n1, bytes(padded), header)
    n2 = os.urandom(12)
    body = header + n2 + _gcm_encrypt(_xp(root, "kv2/p2"), n2, inner, header)
    return body + _mac(_xp(root, "kv2/mac"), body)


def encode_v1(secret, meta, extra=None, epoch=1, total=600000):
    zero = bytes(32)

    def hk(key, label):
        return _mac(_mac(zero, key), label.encode() + b"\x01")

    def pbkdf(password, salt):
        return hashlib.pbkdf2_hmac("sha256", password, salt, 30000, 32)

    def loc(key, label, blob):
        value = struct.unpack(">I", hk(key, label)[:4])[0]
        return value % ((total - 32 - 16 - blob) + 1) + 32

    for _attempt in range(100):
        salt = os.urandom(32)
        master = pbkdf(secret + zero, salt)
        key = master if not extra else pbkdf(secret + extra, salt)
        plain = json.dumps(meta, separators=(",", ":")).encode()
        padded = bytearray(os.urandom(((len(plain) + 4 + 127) // 128) * 128))
        struct.pack_into(">I", padded, 0, len(plain))
        padded[4:4 + len(plain)] = plain
        n1, n2 = os.urandom(12), os.urandom(12)
        blob = _gcm_encrypt(hk(key, "kvpn/p2"), n2,
                            _gcm_encrypt(hk(key, "kvpn/p1"), n1,
                                         bytes(padded), salt), salt)
        env_off, idx_off, chunk_off = loc(master, "kvpn/locA", 92), \
            loc(key, "kvpn/locI", 668), 1000
        zones = [(env_off, env_off + 92), (idx_off, idx_off + 668),
                 (chunk_off, chunk_off + len(blob)), (0, 32)]
        if not all(zones[i][1] <= zones[j][0] or zones[j][1] <= zones[i][0]
                   for i in range(4) for j in range(i + 1, 4)):
            continue
        data = bytearray(os.urandom(total))
        data[:32] = salt
        data[chunk_off:chunk_off + len(blob)] = blob
        index = bytearray(640)
        index[1] = 1
        struct.pack_into(">I", index, 2, len(blob))
        index[6:18], index[18:30] = n1, n2
        struct.pack_into(">II", index, 30, chunk_off, len(blob))
        idx_nonce = os.urandom(12)
        data[idx_off:idx_off + 12] = idx_nonce
        data[idx_off + 12:idx_off + 668] = _gcm_encrypt(
            hk(key, "kvpn/idx"), idx_nonce, bytes(index), salt)
        env = bytearray(os.urandom(64))
        env[0], env[1], env[2] = 1, 1 if extra else 0, epoch
        env[3:19] = bytes.fromhex(meta["id"].replace("-", ""))
        env_nonce = os.urandom(12)
        data[env_off:env_off + 12] = env_nonce
        data[env_off + 12:env_off + 92] = _gcm_encrypt(
            hk(master, "kvpn/env"), env_nonce, bytes(env), salt)
        return bytes(data)
    raise AssertionError("no v1 layout")


def seal_kvp3(passphrase, meta):
    salt, nonce = os.urandom(16), os.urandom(12)
    head = b"KVP3" + bytes([3, 15, 8, 1]) + salt + nonce
    plain = json.dumps(meta, separators=(",", ":")).encode()
    padded = bytearray(((len(plain) + 4 + 255) // 256) * 256)
    struct.pack_into(">I", padded, 0, len(plain))
    padded[4:4 + len(plain)] = plain
    key = hashlib.scrypt(unicodedata.normalize("NFKC", passphrase).encode(),
                         salt=salt, n=1 << 15, r=8, p=1, dklen=32,
                         maxmem=64 * 1024 * 1024)
    return head + _gcm_encrypt(key, nonce, bytes(padded), head)


class KaysCodecTests(unittest.TestCase):
    def test_v2_local_and_server_key_reopen(self):
        for secret, epoch in ((LOCAL, 0), (BOOT, 1)):
            doc, stats = codec.decode_bytes(encode_v2(secret, epoch, META))
            self.assertEqual(stats, {"sealed": 0, "complete": True})
            self.assertEqual(doc["meta"], META)
            self.assertEqual(doc["config"]["protocol"], "vless")
            self.assertEqual(doc["config"]["address"], "example.com")
            self.assertEqual(doc["epoch"], epoch)

    def test_v1_and_kvp3_and_kvpn1_reopen(self):
        doc, stats = codec.decode_bytes(encode_v1(BOOT, META))
        self.assertTrue(stats["complete"])
        self.assertEqual(doc["meta"], META)
        sealed = seal_kvp3("synthetic-passphrase-123", META)
        doc, stats = codec.decode_bytes(
            sealed, password="synthetic-passphrase-123")
        self.assertTrue(stats["complete"])
        self.assertEqual(doc["format"], "kvpn-kvp3")
        with self.assertRaises(codec.KaysError) as ctx:
            codec.decode_bytes(sealed)
        self.assertEqual(ctx.exception.code, "PASSWORD_REQUIRED")
        with self.assertRaises(codec.KaysError) as ctx:
            codec.decode_bytes(sealed, password="wrong-passphrase-123")
        self.assertEqual(ctx.exception.code, "AUTH_FAILED")
        text = "kvpn1:" + base64.b64encode(
            encode_v2(BOOT, 1, META)).decode()
        doc, stats = codec.decode_text(text)
        self.assertTrue(stats["complete"])
        self.assertEqual(doc["meta"], META)

    def test_locked_and_unknown_key_are_honest_partials(self):
        locked = encode_v2(BOOT, 1, dict(META, lk=True),
                           extra=os.urandom(32))
        doc, stats = codec.decode_bytes(locked)
        self.assertFalse(stats["complete"])
        self.assertTrue(doc["lock"])
        self.assertFalse(doc["decryptionStatus"]["complete"])
        unknown = encode_v2(os.urandom(32), 9, META)
        doc, stats = codec.decode_bytes(unknown)
        self.assertFalse(stats["complete"])
        self.assertIn("decryptionStatus", doc)

    def test_catalog_bundle_requestable_missing_and_no_ads(self):
        plug = "11111111-1111-4111-8111-111111111111"
        server = "22222222-2222-4222-8222-222222222222"
        requestable = "33333333-3333-4333-8333-333333333333"
        bundle = {
            "kind": "spdecode-kays-catalog-v1",
            "catalog": {
                "plugs": [{"id": plug, "name": "Plug", "kind": "plug"}],
                "servers": [{"id": server, "name": "Server",
                             "kind": "server"}],
                "requestable": [{"id": requestable, "name": "Req",
                                 "kind": "plug"}],
                "profile": {"allowed": True, "deviceId": "synthetic"},
            },
            "payloads": {
                plug: META["cf"],
                server: "kvpn1:" + base64.b64encode(
                    encode_v2(BOOT, 1, META)).decode(),
            },
            "missing": {},
            "bootKeys": [{"epoch": 1,
                          "k": base64.b64encode(BOOT).decode()}],
        }
        doc, stats = codec.decode_catalog_bundle(
            json.dumps(bundle).encode())
        self.assertEqual(stats["sealed"], 1)
        self.assertFalse(doc["decryptionStatus"]["complete"])
        self.assertTrue(doc["requestable"][0]["payloadMissing"])
        self.assertEqual(doc["counts"]["payloadsOpened"], 2)
        self.assertNotIn("deviceId", doc["profile"])
        self.assertEqual(doc["servers"][0]["payload"]["meta"], META)


class KaysWorkerRouteTests(unittest.TestCase):
    def test_file_text_and_catalog_routes_through_engine(self):
        result = decode_file("kvpn", encode_v2(LOCAL, 0, META))
        self.assertFalse(result["isPartial"])
        self.assertEqual(result["structuredJson"]["meta"], META)

        locked = encode_v2(BOOT, 1, dict(META, lk=True),
                           extra=os.urandom(32))
        result = decode_file("kvpn", locked)
        self.assertTrue(result["isPartial"])
        self.assertEqual(result["warnings"], ["ENCRYPTED_FIELDS_PENDING"])

        sealed = seal_kvp3("synthetic-passphrase-123", META)
        with self.assertRaises(DecodeFailure) as ctx:
            decode_file("kvpn", sealed)
        self.assertEqual(ctx.exception.code, "PASSWORD_REQUIRED")
        result = decode_file(
            "kvpn", sealed,
            credentials={"password": "synthetic-passphrase-123"})
        self.assertEqual(result["structuredJson"]["meta"], META)
        with self.assertRaises(DecodeFailure) as ctx:
            decode_file("kvpn", sealed,
                        credentials={"password": "wrong-passphrase-123"})
        self.assertEqual(ctx.exception.code, "AUTH_FAILED")

        text = "kvpn1:" + base64.b64encode(
            encode_v2(BOOT, 1, META)).decode()
        result = decode_text(text)
        self.assertFalse(result["isPartial"])
        self.assertEqual(result["structuredJson"]["meta"], META)

        bundle = {
            "kind": "spdecode-kays-catalog-v1",
            "catalog": {"plugs": [{"id": META["id"], "name": "Plug"}],
                        "servers": [],
                        "requestable": [{"id": META["id"].replace(
                            "1111", "3333", 1), "name": "Req"}]},
            "payloads": {META["id"]: META["cf"]},
            "missing": {}, "bootKeys": [],
        }
        result = decode_provider_catalog(
            "kays-vpn", json.dumps(bundle).encode())
        self.assertTrue(result["isPartial"])
        self.assertEqual(result["warnings"], ["ENCRYPTED_FIELDS_PENDING"])
        self.assertTrue(
            result["structuredJson"]["requestable"][0]["payloadMissing"])


if __name__ == "__main__":
    unittest.main()
