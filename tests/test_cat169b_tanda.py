"""CAT169 same tanda: 1FTunnel 152, VIP file/text, Vertex cloud, counts.

Synthetic fixtures only; no real samples, credentials or network.
"""
import base64
import hashlib
import importlib.util
import json
import struct
import unittest
from pathlib import Path

from Crypto.Cipher import AES
from Crypto.Util.Padding import pad

ROOT = Path(__file__).resolve().parents[1]


def load(name, relative):
    spec = importlib.util.spec_from_file_location(name, ROOT / relative)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


codec = load("oneftunnel_codec_152", "decoders/Python/apps/OneFTunnel/codec.py")
decoder = load("oneftunnel_decoder_152", "decoders/Python/apps/OneFTunnel/1FTunnel.py")
renz = load("renz_cat169b", "decoders/Python/renz.py")
vertex = load("vertex_cat169b",
              "decoders/Python/apps/VertexSnipher/VertexSnipher_archivos.py")

CREATED = 1792000000000


def _s(text):
    raw = text.encode()
    return struct.pack(">i", len(raw)) + raw


def cfg1(username="usuario152", password="clave-sintetica"):
    return (b"CFG1" + bytes([8]) + _s("id-sintetico") + _s("Perfil 152")
            + struct.pack(">q", CREATED) + struct.pack(">i", -1)
            + struct.pack(">i", 0) + b"\x01" + _s("ssh.ejemplo.test")
            + struct.pack(">i", 443) + _s(username) + _s(password)
            + b"\x00\x00\x00\x00")


def envelope(version=5, slot=2, lock=0, password=None, plain=None):
    plain = cfg1() if plain is None else plain
    package, signature = codec.PACKAGE.encode(), codec.SIGNATURE_CANDIDATES[0].encode()
    aad = (bytes([version]) + struct.pack(">H", len(package)) + package
           + struct.pack(">H", len(signature)) + signature
           + struct.pack(">IIqqqBBB", 8, slot, 152, CREATED, -1, 0, lock, 1))
    salt, nonce = bytes(range(16)), bytes(range(12))
    key = codec.derive_key(version, salt, aad,
                           password if lock == 2 else None, slot)
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce, mac_len=16)
    cipher.update(aad)
    ct, tag = cipher.encrypt_and_digest(plain)
    raw = (b"1FT1" + bytes([version, 1, 1, 0]) + salt + nonce
           + struct.pack(">II", len(aad), len(ct) + 16) + aad + ct + tag)
    return raw, salt, nonce, ct + tag


def text_form(raw):
    return "1FTnl." + base64.urlsafe_b64encode(raw[4:]).decode().rstrip("=")


def varint(value):
    out = bytearray()
    while True:
        byte = value & 127
        value >>= 7
        out.append(byte | (128 if value else 0))
        if not value:
            return bytes(out)


def compact_form(version, slot, lock, salt, nonce, ciphertext):
    flags = lock | (1 << 2)
    body = (bytes([flags]) + varint(8) + varint(slot) + varint(152)
            + varint(CREATED) + salt + nonce + ciphertext)
    compact = bytes([version]) + varint(len(body)) + body
    alphabet = codec._B62
    encoded = ""
    for offset in range(0, len(compact), 32):
        chunk = compact[offset:offset + 32]
        value = int.from_bytes(chunk, "big")
        width = codec._b62_chars(len(chunk))
        part = ""
        for _ in range(width):
            value, digit = divmod(value, 62)
            part = alphabet[digit] + part
        encoded += part
    return "1ftunnel://c/" + encoded, compact


def qr_form(prefix, data):
    alphabet = codec._B45
    out = prefix
    for offset in range(0, len(data), 2):
        chunk = data[offset:offset + 2]
        value = int.from_bytes(chunk, "big")
        if len(chunk) == 2:
            out += (alphabet[value % 45] + alphabet[(value // 45) % 45]
                    + alphabet[value // 2025])
        else:
            out += alphabet[value % 45] + alphabet[value // 45]
    return out


class OneFTunnel152Tests(unittest.TestCase):
    def test_slot2_envelope45_file_and_text(self):
        for version in (4, 5):
            raw, *_ = envelope(version=version)
            for module in (codec, decoder):
                result = module.decode(text_form(raw))
                self.assertEqual(result["metadata"]["keySlot"], 2)
                self.assertEqual(result["metadata"]["version"], version)
                self.assertEqual(result["config"]["ssh"]["username"],
                                 "usuario152")
                self.assertFalse(result["isPartial"])

    def test_slot2_compact_and_qr(self):
        raw, salt, nonce, ciphertext = envelope(version=5)
        link, compact = compact_form(5, 2, 0, salt, nonce, ciphertext)
        for module in (codec, decoder):
            self.assertEqual(module.decode(link)["metadata"]["transport"],
                             "compact")
            self.assertEqual(
                module.decode(qr_form("1FTC:", compact))["metadata"]["transport"],
                "qr-compact")
            self.assertEqual(
                module.decode(qr_form("1FTNL:", raw[4:]))["metadata"]["transport"],
                "qr-full")

    def test_lockmode2_password_required(self):
        raw, *_ = envelope(version=3, lock=2, password="secreto-sintetico")
        with self.assertRaises(codec.DecodeError) as caught:
            codec.decode(text_form(raw))
        self.assertEqual(caught.exception.code, "PASSWORD_REQUIRED")
        result = codec.decode(text_form(raw), password="secreto-sintetico")
        self.assertFalse(result["isPartial"])

    def test_backup_1ftnb(self):
        raw, *_ = envelope(version=4)
        backup = json.dumps({"format": "1ftunnel-config-backup", "version": 1,
                             "createdAt": CREATED,
                             "entries": [text_form(raw)]})
        for module in (codec, decoder):
            result = module.decode(backup)
            self.assertEqual(len(result["entries"]), 1)
            self.assertFalse(result["isPartial"])

    def test_seal_v2_honest_partial(self):
        seal = "1FTSEAL1:" + base64.urlsafe_b64encode(json.dumps(
            {"v": 2, "id": "0" * 32, "api": "https://seal.ejemplo.test",
             "iv": "AA", "ct": "AA", "m": "AA"}).encode()).decode().rstrip("=")
        raw, *_ = envelope(version=5, plain=cfg1("sealed", seal))
        result = codec.decode(text_form(raw))
        self.assertTrue(result["isPartial"])
        self.assertEqual(result["serverSecurity"]["version"], 2)
        self.assertTrue(result["serverSecurity"]["hiddenFieldsSealed"])
        self.assertTrue(result["serverSecurity"]["visibleFieldsMayBeFake"])
        self.assertIn("SERVER_SECURITY_HIDDEN_FIELDS_FAKE_VALUES",
                      result["warnings"])


def threefish_encrypt_block(key, data):
    mask = 0xFFFFFFFFFFFFFFFF
    words = list(struct.unpack("<4Q", data))
    sub = renz.threefish_set_key(256, list(struct.unpack("<4Q", key)), [0, 0])
    for j in range(4):
        words[j] = (words[j] + sub[0][j]) & mask
    for group in range(18):
        for step in range(4):
            r0, r1 = renz.RENZ_THREEFISH256_ROTATIONS[(group * 4 + step) % 8]

            def mix(x0, x1, rotation):
                y0 = (x0 + x1) & mask
                y1 = (((x1 << rotation) | (x1 >> (64 - rotation))) & mask) ^ y0
                return y0, y1

            words[0], words[1] = mix(words[0], words[1], r0)
            words[2], words[3] = mix(words[2], words[3], r1)
            words = [words[i] for i in renz.RENZ_THREEFISH256_PERMUTE]
        for j in range(4):
            words[j] = (words[j] + sub[group + 1][j]) & mask
    return struct.pack("<4Q", *words)


def vip_special(clear):
    spec = renz.RENZ_KEYS["vipsnipherpro"]
    key16 = renz.renz_generate_hkdf_key(spec["KEY_SEED"], spec["FIXED_SALT"])
    key32 = renz.renz_generate_hkdf32_key(spec["KEY_SEED"], spec["FIXED_SALT"])
    blob = AES.new(key16, AES.MODE_CBC, iv=spec["IV"]).encrypt(
        pad(clear.encode(), 16))
    assert blob.endswith(b"\0"), "fixture must end in a ciphertext zero"
    blob += bytes(-len(blob) % 32)
    cipher = b"".join(threefish_encrypt_block(key32, blob[i:i + 32])
                      for i in range(0, len(blob), 32))
    return base64.b64encode(cipher).decode()


def vip_zero_clear(prefix):
    spec = renz.RENZ_KEYS["vipsnipherpro"]
    key16 = renz.renz_generate_hkdf_key(spec["KEY_SEED"], spec["FIXED_SALT"])
    for i in range(100000):
        clear = "%s-%d.ejemplo.test" % (prefix, i)
        blob = AES.new(key16, AES.MODE_CBC, iv=spec["IV"]).encrypt(
            pad(clear.encode(), 16))
        if blob.endswith(b"\0") and not blob.endswith(b"\0\0"):
            return clear
    raise AssertionError("no zero-ending fixture found")


class VipSnipherTests(unittest.TestCase):
    def test_zero_ciphertext_fields_open_file_and_text(self):
        sni = vip_zero_clear("sni")
        payload = vip_zero_clear("payload")
        config = {"Version": "3.0.22",
                  "Servers": [{"Name": "S1"}],
                  "Networks": [{"Name": "N1", "SNIHost": vip_special(sni),
                                "Payload": vip_special(payload)}]}
        # Outer RENZ main envelope, as in an exported file/text.
        spec = renz.RENZ_KEYS["vipsnipherpro"]
        key = hashlib.sha256(spec["KEY_SEED"]).digest()[:16]
        data = json.dumps(config).encode()
        transformed = bytes((b + 2) & 255 for b in data)
        # XXTEA encrypt inverse (fixture only, mirrors test_renz_family).
        words = renz.renz_xxtea_to_uint32(transformed, True)
        n = len(words)
        k = renz.renz_prepare_key_xxtea(key)
        rounds = 52 // n + 6
        total = 0
        for _ in range(rounds):
            total = (total + renz.RENZ_DELTA_V2) & 0xFFFFFFFF
            e = (total >> 2) & 3
            z = words[-1]
            for p in range(n - 1):
                y = words[p + 1]
                words[p] = (words[p] + renz.renz_mx(
                    total, y, z, p, e, k)) & 0xFFFFFFFF
                z = words[p]
            words[-1] = (words[-1] + renz.renz_mx(
                total, words[0], z, n - 1, e, k)) & 0xFFFFFFFF
        xxtea = struct.pack("<%dI" % n, *words)
        outer = base64.b64encode(AES.new(
            key, AES.MODE_CBC, iv=spec["IV"]).encrypt(pad(xxtea, 16))).decode()
        for result in (renz.decode_file(outer.encode(), "vipsnipherpro"),
                       renz.decode_text("vipsnipherpro://" + outer)):
            self.assertIsNotNone(result)
            doc = json.loads(result)["config"]
            self.assertEqual(doc["Networks"][0]["SNIHost"], sni)
            self.assertEqual(doc["Networks"][0]["Payload"], payload)


class VertexCloudTests(unittest.TestCase):
    def test_cloud_flattening(self):
        checks = vertex._self_test()
        self.assertTrue(all(checks.values()), checks)
        self.assertTrue(checks["cloud_xray_uuid_flattened"])
        self.assertTrue(checks["cloud_ssh_credentials_flattened"])


class RegistryCountsTests(unittest.TestCase):
    def test_counts_and_registrations(self):
        supplied = json.loads((ROOT / "cloud/web/content/"
                               "supplied-integrations.json").read_text())
        self.assertEqual(len(supplied["apps"]), 168)
        entry = next(a for a in supplied["apps"] if a["id"] == "oneftunnel")
        self.assertEqual((entry["versionName"], entry["versionCode"]),
                         ("0.7.26", 152))
        self.assertEqual(entry["extensions"], ["1ftnl", "1ftnb"])
        self.assertFalse(any(a["id"] == "never-vpn" for a in supplied["apps"]))
        formats = json.loads((ROOT / "cloud/web/content/"
                              "file-formats.json").read_text())["formats"]
        self.assertEqual(len(formats), 364)
        self.assertIn("1ftnb", {f["suffix"] for f in formats})
        self.assertNotIn("mvgl", {f["suffix"] for f in formats})
        texts = json.loads((ROOT / "cloud/web/content/"
                            "text-formats.json").read_text())["formats"]
        self.assertEqual(len(texts), 167)
        self.assertIn("vipsnipherpro://", {f["prefix"] for f in texts})
        catalog = (ROOT / "cloud/web/lib/server-vpn-catalog.mjs").read_text()
        self.assertIn("CATALOG_VERSION = 176", catalog)
        self.assertIn("apps/cards 236->237", catalog)
        amber = json.loads((ROOT / "decoders/Python/apps/Amber_V2Ray/"
                            "manifest.json").read_text())
        self.assertEqual((amber["versionName"], amber["versionCode"]),
                         ("1.8.9-sample", 37))


if __name__ == "__main__":
    unittest.main()
