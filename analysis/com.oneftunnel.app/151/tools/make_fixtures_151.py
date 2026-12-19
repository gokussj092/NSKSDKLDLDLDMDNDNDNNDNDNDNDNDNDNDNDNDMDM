#!/usr/bin/env python3
"""Synthetic 1FTunnel 151 fixtures: compact link, QR texts, sealed field.

All hosts, users, passwords and seal bytes are invented. The static 1FT1
root key and the legacy v6 vector are imported from the repo decoder; no
real profile, session key or credential is stored here.
Run from the repo root with a Python that has pycryptodome:
  python analysis/com.oneftunnel.app/151/tools/make_fixtures_151.py
"""
import base64
import hashlib
import hmac
import importlib.util
import json
import struct
import sys
from pathlib import Path

from Crypto.Cipher import AES

ROOT = Path(__file__).resolve().parents[4]
DECODER = ROOT / "decoders/Python/apps/OneFTunnel/1FTunnel.py"
spec = importlib.util.spec_from_file_location("oneftunnel_decoder", DECODER)
ft = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ft)

ROOT_KEY = ft.ROOT_KEY
PKG = "com.oneftunnel.app"
SIG = "d5d6665868244981a7ce3e9ea543610af83ed3b9c00322f0a7ffed88d327d589"
B62 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
B45 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:"


def chars_for(count):
    chars, power = 0, 1
    while power < 256 ** count:
        power *= 62
        chars += 1
    return chars


def b62_encode(data):
    out = []
    for index in range(0, len(data), 32):
        chunk = data[index:index + 32]
        value = int.from_bytes(chunk, "big")
        width = chars_for(len(chunk))
        chars = ""
        for _ in range(width):
            chars = B62[value % 62] + chars
            value //= 62
        assert value == 0
        out.append(chars)
    return "".join(out)


def b45_encode(data):
    out = []
    for index in range(0, len(data) - 1, 2):
        value = data[index] * 256 + data[index + 1]
        out.append(B45[value % 45] + B45[(value // 45) % 45] + B45[value // 2025])
    if len(data) % 2:
        value = data[-1]
        out.append(B45[value % 45] + B45[value // 45])
    return "".join(out)


def varint(number):
    out = bytearray()
    while True:
        byte = number & 127
        number >>= 7
        if number:
            out.append(byte | 128)
        else:
            out.append(byte)
            return bytes(out)


def envelope_to_compact(raw):
    assert raw[:4] == b"1FT1" and raw[5:8] == b"\x01\x01\x00"
    version = raw[4]
    salt, nonce = raw[8:24], raw[24:36]
    aad_len, cipher_len = struct.unpack(">II", raw[36:44])
    aad = raw[44:44 + aad_len]
    ciphertext = raw[44 + aad_len:44 + aad_len + cipher_len]
    reader = ft.Reader(aad)
    assert reader.number("B") == version
    package = reader.string(short=True)
    signature = reader.string(short=True)
    config_version = reader.number("I")
    key_slot = reader.number("I")
    minimum_build = reader.number("q")
    created_at = reader.number("q")
    expired_at = reader.number("q")
    config_type = reader.number("B")
    lock_mode = reader.number("B")
    block_root = reader.number("B")
    reader.end()
    flags = ((config_type << 4) | lock_mode | (4 if block_root else 0)
             | (8 if expired_at != -1 else 0))
    body = (bytes([flags]) + varint(config_version) + varint(key_slot)
            + varint(minimum_build) + varint(created_at))
    if expired_at != -1:
        body += varint(expired_at)
    body += salt + nonce + ciphertext
    return bytes([version]) + varint(len(body)) + body, package, signature


def string_field(text, nullable=False):
    if text is None:
        assert nullable
        return struct.pack(">i", -1)
    raw = text.encode()
    return struct.pack(">i", len(raw)) + raw


def cfg1_v8_ssh(password_field, username="sealed"):
    out = b"CFG1" + bytes([8])
    out += string_field("test-id-151") + string_field("Sealed 151")
    out += struct.pack(">q", 1792000000000)
    out += string_field(None, nullable=True) + struct.pack(">i", 511)
    out += b"\x01" + string_field("ssh.ejemplo.test")
    out += struct.pack(">i", 22) + string_field(username)
    out += string_field(password_field)
    out += b"\x00\x00\x00\x00"  # inject, dns, xray, slowDns absent
    return out


def envelope(plaintext, *, lock_mode=0, password=None, minimum_build=151):
    salt, nonce = bytes(range(16)), bytes(range(12))
    aad = bytes([3]) + struct.pack(">H", len(PKG)) + PKG.encode()
    aad += struct.pack(">H", len(SIG)) + SIG.encode()
    aad += struct.pack(">IIqqqBBB", 1, 1, minimum_build,
                       1792000000000, -1, 0, lock_mode, 1)
    ikm = ROOT_KEY
    if password:
        ikm = hmac.digest(
            ikm, b"1FT1 password v2" + password.encode("utf-16-be"), "sha256")
    prk = hmac.digest(salt, ikm, "sha256")
    key = hmac.digest(prk, b"1FT1 HKDF AES-256-GCM v2" + aad + b"\x01",
                      "sha256")
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce, mac_len=16)
    cipher.update(aad)
    ciphertext, tag = cipher.encrypt_and_digest(plaintext)
    return (b"1FT1" + bytes([3, 1, 1, 0]) + salt + nonce
            + struct.pack(">II", len(aad), len(ciphertext) + 16)
            + aad + ciphertext + tag)


def text_form(raw):
    return "1FTnl." + base64.urlsafe_b64encode(raw[4:]).decode().rstrip("=")


def forms(raw):
    compact, _package, _signature = envelope_to_compact(raw)
    return {
        "file": text_form(raw),
        "compact": "1ftunnel://c/" + b62_encode(compact),
        "qr_compact": "1FTC:" + b45_encode(compact),
        "qr_full": "1FTNL:" + b45_encode(raw[4:]),
    }


seal_envelope = {
    "v": 1,
    "id": "0123456789abcdef0123456789abcdef",
    "api": "https://ssh.ejemplo.test",
    "iv": "AAECAwQFBgcICQoL",
    "ct": "c2ludGV0aWMtc2VhbGVkLWNyZWRlbnRpYWxz",
}
seal_field = "1FTSEAL1:" + base64.urlsafe_b64encode(
    json.dumps(seal_envelope, separators=(",", ":")).encode()
).decode().rstrip("=")

FIXTURES = {
    "sealed": forms(envelope(cfg1_v8_ssh(seal_field))),
    "plain": forms(envelope(cfg1_v8_ssh(
        "clave-sintetica", username="usuario151"))),
    "locked": forms(envelope(
        cfg1_v8_ssh("clave-sintetica", username="usuario151"),
        lock_mode=2, password="Ghost151")),
}
_raw6 = ft.unwrap(ft._V6_1FTNL)
FIXTURES["v6"] = forms(_raw6)
FIXTURES["v6"]["file"] = ft._V6_1FTNL

EXPECTED = {
    "plain": {"payloadVersion": 8, "minimumAppBuild": 151,
              "username": "usuario151", "isPartial": False},
    "locked": {"payloadVersion": 8, "minimumAppBuild": 151,
               "username": "usuario151", "isPartial": False,
               "password": "Ghost151"},
    "sealed": {"payloadVersion": 8, "minimumAppBuild": 151,
               "username": "sealed", "isPartial": True,
               "sealedField": "ssh.password"},
    "v6": {"payloadVersion": 6, "isPartial": False},
}


def main():
    default = Path(__file__).resolve().parents[1] / "tests/fixtures"
    out = Path(sys.argv[1]) if len(sys.argv) > 1 else default
    out.mkdir(parents=True, exist_ok=True)
    for name, group in FIXTURES.items():
        for form, text in group.items():
            (out / f"{name}_{form}.txt").write_text(text + "\n")
    (out / "expected.json").write_text(
        json.dumps(EXPECTED, indent=2) + "\n")
    print(json.dumps(
        {name: {form: len(text) for form, text in group.items()}
         for name, group in FIXTURES.items()}, indent=1))


if __name__ == "__main__":
    main()
