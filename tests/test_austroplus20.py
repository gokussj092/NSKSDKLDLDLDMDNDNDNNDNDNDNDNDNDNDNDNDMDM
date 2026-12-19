"""AustroPlus VPN 20.0.0: APVC v2 .aro, fa3 fields, ovpn catalog fields.

Synthetic fixtures only, built with the exact build-20 algorithms
(dc0 envelope + fa3 field encryption + XXTEA/XOR catalog). No live
catalog, credentials or APK code. A real build-20 .aro export is still
pending from the device; build-15 real exports were verified locally
against this codec (29 CONFIG keys, Server present/absent).
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import unittest

from Crypto.Cipher import AES

from decoders.Python.apps.AustroPlus_VPN import codec, file_decoder as files, server_catalog_decoder as catalog


def _gcm_encrypt(key, nonce, plain, aad=None):
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce, mac_len=16)
    if aad is not None:
        cipher.update(aad)
    body, tag = cipher.encrypt_and_digest(plain)
    return body + tag


def _field_encrypt(text, cert_hex):
    salt, nonce = bytes(range(16)), bytes(range(12))
    digest = hashlib.sha256(cert_hex.encode()).digest()
    prk = hmac.new(salt, digest, hashlib.sha256).digest()
    key = hmac.new(prk, codec.FIELD_INFO + b"\x01", hashlib.sha256).digest()
    return base64.b64encode(salt + nonce + _gcm_encrypt(key, nonce, text.encode())).decode()


def _xor_encode(text):
    raw = text.encode()
    return base64.b64encode(bytes(b ^ codec.XOR_KEY[i % 6] for i, b in enumerate(raw))).decode()


def _double_b64(text):
    return base64.b64encode(base64.b64encode(text.encode())).decode()


def _v2_profile(cert_hex):
    server = {
        "name": "Synthetic", "server_host": _xor_encode("fake-host.example.invalid"),
        "username": _xor_encode("fake-user"), "password": _xor_encode("fake-pass"),
        "server_port": "22", "ovpn_server": _xor_encode("fake-ovpn.example.invalid"),
        "ovpn_port": "1194", "ovpn_user": _xor_encode("fake-ovpn-user"),
        "ovpn_pass": _xor_encode("fake-ovpn-pass"), "use_grpc": False,
    }
    config = {
        "file.appVersionCode": "20", "ExpireDate": 0, "TunType": 2,
        "isPassON": True,
        "CFGMessage": _field_encrypt("hola ñ", cert_hex),
        "MyPass": _field_encrypt("fake-file-pass", cert_hex),
        "xSavedPayload": _field_encrypt("GET / HTTP/1.1", cert_hex),
        "xSavedV2ray": _field_encrypt("vless://fake@example.invalid:443", cert_hex),
        "xSavedProxyPort": "8080", "UDPPorts": "20000-50000",
        "UDPServer": _field_encrypt("fake-udp.example.invalid", cert_hex),
        "Server": _double_b64(json.dumps(server)),
    }
    plain = json.dumps({"CONFIG": config}).encode()
    header = codec.PROFILE_V2_MAGIC + bytes([codec.PROFILE_V2_VERSION])
    nonce = bytes(range(12, 24))
    blob = header + nonce + _gcm_encrypt(codec.PROFILE_V2_KEY, nonce, plain, aad=header)
    return base64.b64encode(blob).decode()


def _encrypt_xxtea(plain, key=codec.CATALOG_KEY):
    """Standard XXTEA encrypt with 4-byte length trailer (fixture only)."""
    import struct
    mask, delta = 0xFFFFFFFF, 0x9E3779B9
    key = key[:16].ljust(16, b"\x00")
    padded = plain + b"\x00" * ((4 - len(plain) % 4) % 4)
    v = list(struct.unpack("<%dI" % (len(padded) // 4), padded)) + [len(plain)]
    k = struct.unpack("<4I", key)
    n = len(v) - 1
    total = 0
    for _ in range(6 + 52 // (n + 1)):
        total = (total + delta) & mask
        e = (total >> 2) & 3
        z = v[n]
        for i in range(n):
            y = v[i + 1]
            mx = (((z >> 5) ^ (y << 2)) + ((y >> 3) ^ (z << 4))) ^ ((total ^ y) + (k[(i & 3) ^ e] ^ z))
            v[i] = (v[i] + mx) & mask
            z = v[i]
        y = v[0]
        mx = (((z >> 5) ^ (y << 2)) + ((y >> 3) ^ (z << 4))) ^ ((total ^ y) + (k[(n & 3) ^ e] ^ z))
        v[n] = (v[n] + mx) & mask
    return struct.pack("<%dI" % len(v), *v)


class AustroPlus20ProfileTests(unittest.TestCase):
    def test_apvc_v2_profile_decodes_all_nested_fields_both_certs(self):
        for cert_hex in codec.FIELD_CERT_SHA256:
            with self.subTest(cert=cert_hex[:8]):
                result = json.loads(files.run(_v2_profile(cert_hex).encode()))
                cfg = result["CONFIG"]
                self.assertEqual(cfg["CFGMessage"], "hola ñ")
                self.assertEqual(cfg["MyPass"], "fake-file-pass")
                self.assertEqual(cfg["xSavedPayload"], "GET / HTTP/1.1")
                self.assertTrue(cfg["xSavedV2ray"].startswith("vless://"))
                self.assertEqual(cfg["xSavedProxyPort"], "8080")
                self.assertEqual(cfg["UDPPorts"], "20000-50000")
                server = json.loads(cfg["Server"])
                self.assertEqual(server["server_host"], "fake-host.example.invalid")
                self.assertEqual(server["ovpn_server"], "fake-ovpn.example.invalid")
                self.assertEqual(server["ovpn_user"], "fake-ovpn-user")
                self.assertEqual(server["ovpn_port"], "1194")

    def test_apvc_v2_rejects_tampering_and_wrong_version(self):
        raw = bytearray(base64.b64decode(_v2_profile(codec.FIELD_CERT_SHA256[0])))
        for index in (4, 5, len(raw) - 1):
            damaged = bytearray(raw); damaged[index] ^= 1
            with self.subTest(index=index), self.assertRaises(codec.DecodeError):
                files.run(base64.b64encode(damaged))

    def test_legacy_v15_envelope_still_decodes(self):
        config = {
            "file.appVersionCode": "15", "ExpireDate": 0, "TunType": 8,
            "CFGMessage": _double_b64("legacy"), "MyPass": "",
            "xSavedV2ray": _double_b64("vless://fake@example.invalid:443"),
            "xSavedProxyPort": "80", "Server": "",
        }
        plain = json.dumps({"CONFIG": config}).encode()
        nonce = bytes(range(12))
        blob = nonce + _gcm_encrypt(codec.PROFILE_KEY_V15, nonce, plain)
        result = json.loads(files.run(base64.b64encode(blob)))
        self.assertEqual(result["CONFIG"]["CFGMessage"], "legacy")
        self.assertEqual(result["CONFIG"]["xSavedProxyPort"], "80")


class AustroPlus20CatalogTests(unittest.TestCase):
    def test_catalog_url_is_build20_updater(self):
        self.assertEqual(
            catalog.CATALOG_URL,
            "https://raw.githubusercontent.com/spkhexx/vpnupdates/main/update-v16.json")

    def test_ovpn_fields_decoded_and_apis_ad_ids_stripped(self):
        plain = {
            "version": "0.2", "message": "synthetic",
            "url_updater": _xor_encode("https://example.invalid/catalog"),
            "banner_id": "ca-app-pub-0000000000000000/0000000000",
            "interst_id": "x", "reward_id": "x", "reward_interst_id": "x",
            "app_open_id": "x", "app_update_url": "https://example.invalid/app",
            "card_redirect_link": "https://example.invalid/card",
            "Servers": [{
                "name": "VPN SERVER [01]", "flag": "xx",
                "server_host": _xor_encode("fake-host.example.invalid"),
                "ovpn_server": _xor_encode("fake-ovpn.example.invalid"),
                "ovpn_port": "53",
                "ovpn_user": _xor_encode("fake-ovpn-user"),
                "ovpn_pass": _xor_encode("fake-ovpn-pass"),
                "ovpn_cert": _xor_encode("fake-cert"),
            }],
            "Tweaks": [{"name": "Synthetic tweak", "flag": "xx", "tun_mode": 1,
                        "custom_sni": _xor_encode("fake-sni.example.invalid")}],
        }
        blob = base64.b64encode(
            _encrypt_xxtea(json.dumps(plain).encode()))
        result = codec.decode_catalog(blob)
        for key in codec.CATALOG_STRIPPED_KEYS:
            self.assertNotIn(key, result)
        server = result["Servers"][0]
        self.assertEqual(server["ovpn_server"], "fake-ovpn.example.invalid")
        self.assertEqual(server["ovpn_user"], "fake-ovpn-user")
        self.assertEqual(server["ovpn_pass"], "fake-ovpn-pass")
        self.assertEqual(server["ovpn_cert"], "fake-cert")
        self.assertEqual(server["ovpn_port"], "53")
        self.assertEqual(result["Tweaks"][0]["custom_sni"], "fake-sni.example.invalid")
        self.assertNotIn("ca-app-pub", json.dumps(result))


if __name__ == "__main__":
    unittest.main()
