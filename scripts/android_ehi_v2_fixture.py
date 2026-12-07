#!/usr/bin/env python3
"""Build a synthetic .ehi v2 (HTTP Injector 7.0.0 beta) fixture and verify
it round-trips through the pure-Python v2 decoder.

This is the ENCRYPT direction of the v2 pipeline (the inverse of
decoders/Python/httpinjector_v2.py), written only to produce test
fixtures. No real profile, no real key, no real file: every value is
synthetic and labelled as such.

Pipeline (inverse of the decoder):
    inner profile JSON (compact)
      -> field-encode string fields (XOR salt -> hex upper -> custom
         b64 -> reverse, '?' padding markers at the end)
      -> shell-encrypt: keys96 + ctx MAC -> envelope key
         HMAC-SHA256(K2, ctx_mac) -> outer-envelope-encrypt
         -> configData (custom-b64 alphabet derived per key_id+salt)
      -> outer JSON (compact) -> outer-envelope-encrypt with the
         publisher certificate -> payload
      -> frame: magic "ehi", version 2, code 248, ver_str "7.0.0",
         timestamp, payload length, adler32, payload.

The custom deflate compressor emits stored blocks only (the custom
inflate's stored branch: LEN ^ NLEN == 0xa53c). That also exercises
a branch no real file uses.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import struct
import zlib
from pathlib import Path

from decoders.Python.httpinjector_v2 import (
    PUBLISHER_CERT_B64,
    V2_PROFILE_FIELDS,
    _alphabet,
    _arr1,
    _ctx_mac,
    _hmac_sha256,
    _kdf,
    _keys96,
    _stage1,
    _stage2,
    _S1_TABLES,
    _S2_TABLES,
    decrypt_config_shell,
    decrypt_outer,
)
from decoders.Python.HTTPINJECTOR import (
    EHIConstants as C,
    EHIDecryptor,
    _format_top_level_json,
    run,
)

SALT = "T3stS4"
KEY_ID = 0
_MASK32 = 0xFFFFFFFF


def _compact(value: object) -> bytes:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def encode_field(clear: str, salt: str) -> str:
    """Inverse of the native field layer (0x32A08): XOR salt, hex upper,
    standard b64, translate to the custom alphabet, reverse, and move
    the '=' padding to the end as '?' markers (the decoder strips them
    from the front after reversing)."""
    encrypted = bytes(
        value ^ ord(salt[i % len(salt)]) for i, value in enumerate(clear.encode("utf-8"))
    )
    standard = base64.b64encode(encrypted.hex().upper().encode("ascii")).decode("ascii")
    core = standard.rstrip("=")
    pads = len(standard) - len(core)
    return core.translate(str.maketrans(C.STD_ALPHABET, C.CUSTOM_ALPHABET))[::-1] + "?" * pads


def _xxtea_encrypt_v2(plain: bytes, key16: bytes, delta: int, perm) -> bytes:
    """Inverse of the v2 XXTEA-decrypt: same framing (plaintext words +
    a trailing length word), sum rising from 0, permuted key index."""
    n0 = (len(plain) + 3) // 4
    v = list(struct.unpack("<%dI" % n0, plain.ljust(n0 * 4, b"\0"))) + [len(plain)]
    n = len(v)
    k = struct.unpack("<4I", key16.ljust(16, b"\0")[:16])
    rounds = 6 + 52 // n
    su = 0
    z = v[-1]
    for _ in range(rounds):
        su = (su + delta) & _MASK32
        e = (su >> 2) & 3
        for p in range(n - 1):
            y = v[p + 1]
            mx = (
                ((((z >> 5) ^ ((y << 2) & _MASK32)) + (((y >> 3) ^ ((z << 4) & _MASK32))) & _MASK32)
                 ^ ((((su ^ y) & _MASK32) + ((k[perm[(p & 3) ^ e]] ^ z) & _MASK32)) & _MASK32))
                & _MASK32
            )
            v[p] = (v[p] + mx) & _MASK32
            z = v[p]
        y = v[0]
        mx = (
            ((((z >> 5) ^ ((y << 2) & _MASK32)) + (((y >> 3) ^ ((z << 4) & _MASK32))) & _MASK32)
             ^ ((((su ^ y) & _MASK32) + ((k[perm[((n - 1) & 3) ^ e]] ^ z) & _MASK32)) & _MASK32))
            & _MASK32
        )
        v[-1] = (v[-1] + mx) & _MASK32
        z = v[-1]
    return struct.pack("<%dI" % n, *v)


class _BitWriter:
    """LSB-first bit writer (mirror of the custom inflate's BitReader)."""

    def __init__(self):
        self.buf = bytearray()
        self.acc = 0
        self.nbits = 0

    def put(self, value: int, count: int) -> None:
        for i in range(count):
            self.acc |= ((value >> i) & 1) << self.nbits
            self.nbits += 1
            if self.nbits == 8:
                self.buf.append(self.acc)
                self.acc = 0
                self.nbits = 0

    def align(self) -> None:
        if self.nbits:
            self.buf.append(self.acc)
            self.acc = 0
            self.nbits = 0

    def bytes(self) -> bytes:
        self.align()
        return bytes(self.buf)


def _deflate_stored(data: bytes) -> bytes:
    """Custom-deflate stored blocks: 3-bit header (BFINAL|BTYPE<<1) XOR 5
    (4 = stored+last, 5 = stored), LEN + NLEN with LEN ^ NLEN == 0xa53c."""
    w = _BitWriter()
    pos = 0
    first = True
    while first or pos < len(data):
        first = False
        chunk = data[pos:pos + 0xFFFF]
        pos += len(chunk)
        last = pos >= len(data)
        w.put(4 if last else 5, 3)
        w.align()
        w.buf += struct.pack("<H", len(chunk))
        w.buf += struct.pack("<H", len(chunk) ^ 0xA53C)
        w.buf += chunk
    return w.bytes()


def _encrypt_outer(plain: bytes, key: bytes, key_id: int, header16: bytes) -> bytes:
    """Inverse of decrypt_outer: deflate-stored -> XXTEA-encrypt ->
    stage 2 CTR -> stage 1 CTR -> payload + HMAC tag."""
    comp = _deflate_stored(plain)
    kdf = _kdf(header16, key, key_id)
    delta = struct.unpack_from("<I", kdf, 0x80)[0]
    perm = list(kdf[0x84:0x88])
    xx = _xxtea_encrypt_v2(comp, kdf[0x00:0x10], delta, perm)
    s2_entry = _S2_TABLES[key_id * 0x190:(key_id + 1) * 0x190]
    s1_entry = _S1_TABLES[key_id * 0x113:(key_id + 1) * 0x113]
    s2 = _stage2(kdf[0x10:0x20], kdf[0x20:0x30], xx, s2_entry)
    s1 = _stage1(kdf[0x30:0x50], kdf[0x50:0x60], s2, s1_entry)
    body = b"\x00\x00\x00\x00" + struct.pack(">H", key_id) + b"\x00\x03" + header16 + s1
    tag = _hmac_sha256(kdf[0x60:0x80], body)
    return body + tag


def _b64_encode_custom(raw: bytes, alphabet: bytes, pad: bytes) -> str:
    """Standard b64 with the custom alphabet; trailing '=' becomes the
    pad character (0, 1 or 2 of them)."""
    standard = base64.b64encode(raw).decode("ascii")
    core = standard.rstrip("=")
    pads = len(standard) - len(core)
    return core.translate(str.maketrans(C.STD_ALPHABET, alphabet.decode("ascii"))) + pad.decode("ascii") * pads


def _encrypt_shell(inner_json: bytes, outer: dict, key_id: int) -> str:
    """Inverse of decrypt_config_shell (chunk_count == 0 route)."""
    salt = outer["configSalt"]
    arr1 = _arr1(outer)
    keys = _keys96(key_id)
    ctx_mac = _ctx_mac(keys, 0, arr1)
    env_key = _hmac_sha256(keys[64:], ctx_mac)
    payload = _encrypt_outer(inner_json, env_key, key_id, header16=b"SHELLSYNTHDR00\x00\x00")
    raw = b"\x00" + payload
    alphabet, pad = _alphabet(key_id, salt)
    return _b64_encode_custom(raw, alphabet, pad)


def make() -> tuple[bytes, bytes]:
    """Build (synthetic .ehi v2 bytes, expected decoder text bytes)."""
    inner = {
        "host": encode_field("example.org", SALT),
        "user": encode_field("synthetic-user", SALT),
        "password": encode_field("synthetic-pass", SALT),
        "port": 8080,
        "payload": encode_field("CONNECT [host_port] [protocol][crlf][crlf]", SALT),
        "sniHostname": encode_field("example.org", SALT),
        "tunnelType": encode_field("proxy_payload_ssh", SALT),
        "configSalt": "",
        "configTimestamp": 1720000000,
        "configExpiryTimestamp": 0,
        "configVersionCode": 0,
        "lockModes": '["none"]',
        "lockModesHash": "0123456789abcdef0123456789abcdef",
        "htrQuicRecvWindowSize": "8",
        "htrTc": "1",
        "isConfigLock": True,
        "isDefaultRoute": True,
        "dnsType": 3,
        "customRoutes": encode_field("10.0.0.0/8", SALT),
        "excludedRoutes": encode_field("192.168.0.0/16", SALT),
        "remoteProxy": "",
        "remoteProxyAuth": False,
        "customDns1": "",
        "customDns2": "",
        "bhprelayVersion": "",
        "isPublicKey": False,
        "isSshPrivateKey": False,
    }
    outer = {
        "configAesKey": "SyntheticAesKey0123456789abcdef0",
        "configIdentifier": "0123456789ABCDEF0123456789ABCDEF",
        "configSalt": SALT,
        "configTimestamp": 1720000000,
        "configExpiryTimestamp": 0,
        "lockModes": '["none"]',
        "lockModesHash": hashlib.sha256(('["none"]' + SALT).encode("utf-8")).hexdigest(),
        "configHwid": "",
        "configLockMobileOperatorId": "",
    }
    outer["configData"] = _encrypt_shell(_compact(inner), outer, KEY_ID)

    outer_json = _compact(outer)
    payload = _encrypt_outer(outer_json, PUBLISHER_CERT_B64, KEY_ID,
                             header16=b"OUTERSYNTHDR0000")

    def java_utf(value: bytes) -> bytes:
        return struct.pack(">H", len(value)) + value

    framed = (
        java_utf(b"ehi")
        + struct.pack(">II", 2, 248)
        + java_utf(b"7.0.0")
        + struct.pack(">Q", 1720000000)
        + struct.pack(">I", len(payload))
        + struct.pack(">Q", zlib.adler32(payload) & 0xFFFFFFFF)
        + payload
    )
    # Expected text is built from the KNOWN synthetic profile (not from
    # run()): the decoder must reproduce these exact values.
    clear_profile = {
        "host": "example.org",
        "user": "synthetic-user",
        "password": "synthetic-pass",
        "port": 8080,
        "payload": "CONNECT [host_port] [protocol][crlf][crlf]",
        "sniHostname": "example.org",
        "tunnelType": "proxy_payload_ssh",
        "configSalt": "",
        "configTimestamp": 1720000000,
        "configExpiryTimestamp": 0,
        "configVersionCode": 0,
        "lockModes": '["none"]',
        "lockModesHash": "0123456789abcdef0123456789abcdef",
        "htrQuicRecvWindowSize": "8",
        "htrTc": "1",
        "isConfigLock": True,
        "isDefaultRoute": True,
        "dnsType": 3,
        "customRoutes": "10.0.0.0/8",
        "excludedRoutes": "192.168.0.0/16",
        "remoteProxy": "",
        "remoteProxyAuth": False,
        "customDns1": "",
        "customDns2": "",
        "bhprelayVersion": "",
        "isPublicKey": False,
        "isSshPrivateKey": False,
    }
    clear_profile = {k: v for k, v in clear_profile.items() if k in V2_PROFILE_FIELDS}
    # The decoder must reproduce the known profile field by field.
    got_profile = {
        k: v for k, v in EHIDecryptor._decode_inner_fields(
            json.loads(decrypt_config_shell(
                json.loads(decrypt_outer(payload, PUBLISHER_CERT_B64).decode("utf-8")),
                KEY_ID).decode("utf-8")),
            SALT).items()
        if k in V2_PROFILE_FIELDS
    }
    if got_profile != clear_profile:
        diffs = [(k, got_profile.get(k), clear_profile.get(k))
                 for k in set(got_profile) | set(clear_profile)
                 if got_profile.get(k) != clear_profile.get(k)]
        raise AssertionError("Synthetic v2 profile mismatch: %r" % (diffs,))
    expected = (
        "┌───────────────\n│𝗦𝗣 - 𝗗𝗘𝗖𝗢𝗗𝗘 (.ehi)\n"
        "│𝗗𝗘𝗩𝗘𝗟𝗢𝗣𝗘𝗥 : https://bit.ly/3TOrZEu\n├───────────────\n"
        + _format_top_level_json(clear_profile)
        + "\n\n├───────────────\n│[۞] 𝗚𝗥𝗢𝗨𝗣 : @CodeBreakersHub\n"
        "│[۞] 𝗖𝗛𝗔𝗡𝗡𝗘𝗟 : @GhostDeve\n└───────────────\n"
    )
    # CLI stdout includes print(result), which appends one terminal newline.
    return framed, (expected + "\n").encode("utf-8")


def write(out: Path) -> None:
    source, text = make()
    out.mkdir(parents=True, exist_ok=True)
    (out / "ehi-v2-synthetic.ehi").write_bytes(source)
    (out / "ehi-v2-synthetic.txt").write_bytes(text)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", type=Path, required=True)
    args = parser.parse_args()
    write(args.output_dir)
    print("Verified synthetic .ehi v2 against the pure-Python v2 decoder")


if __name__ == "__main__":
    main()
