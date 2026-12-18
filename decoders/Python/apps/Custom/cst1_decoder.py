#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Custom 1.4 (xyz.arjienx.custom, versionCode 525) -- CST1 file/link codec.

Decodes the CST1 format introduced in Custom 1.4 (build 475), which
replaces the old CC 5A E1 07 / AES-256-GCM .cst format of build 455.
Reverse engineered from the 475 APK (Go native library libgojni.so,
package cstdecrypt/cstcore) and verified against two real .cst files
(HMAC tag verifies) and the live catalog.

Envelope (sealBytes/openBytes in the Go code):
    offset  0: magic 4 B = "CST1" (43 53 54 31)
    offset  4: salt 16 B (random per file/link, KDF info)
    offset 20: IV 16 B (random per file/link, AES-CTR counter)
    offset 36: ciphertext, AES-256-CTR (no padding)
    last 32 B: HMAC-SHA256 tag over everything before it
  Minimum length 68 bytes. A .cst file holds exactly one envelope;
  its plaintext is the import text (usually one arjienx://C1... link).

Key derivation (derive in the Go code):
  1. Static master secret, reconstructed at load (reconstructSecret):
     two 5-word seeds expanded with the same ChaCha-like stream the
     old format used (quarter-round, 10 double rounds per 32 B block),
     XORed with two embedded 32-byte tables.
  2. material = pkg + "|" + cert, where cert is the lowercase hex
     SHA-256 of the release signing certificate (first entry of the
     app's expected-signature list) and pkg is "xyz.arjienx.custom".
  3. PRK = HMAC-SHA256(secret, material)
     K1 = HMAC-SHA256(PRK, 0x01 || salt)   (AES-256 key)
     K2 = HMAC-SHA256(PRK, 0x02 || salt)   (HMAC key)
  No password, no device salt. The Go code also XORs the PRK with a
  fixed stream when a hook framework (frida/libgadget/linjector) is
  detected in /proc/self/maps; on a clean device that step is the
  identity, which is what this decoder implements.

Share links (SealLink/OpenLink in the Go code):
  arjienx://C1<base64url-nopad(envelope)>  -- "C1" prefix + the same
  CST1 envelope, base64url without padding. The JSON inside is the
  v5 share format: {"version":5,"remarks":...,"locked":...,
  "binaryName":...,"arguments":[...],"tunnel":{...}}.

Requires: Python 3 stdlib + PyCryptodome (AES-CTR). No other deps.

Usage:
  cst1_decoder.py <file.cst>            decrypt a .cst file, print text
  cst1_decoder.py link <arjienx://C1..> decrypt a share link, print JSON
  cst1_decoder.py seal <text> <out>     build a .cst file (round-trip)
  cst1_decoder.py selftest              decrypt sample files if present
"""

import base64
import hashlib
import hmac as hmac_mod
import json
import os
import struct
import sys

APP = "Custom"
PACKAGE = "xyz.arjienx.custom"
VERSION_NAME = "1.4"
VERSION_CODE = 525

# Lowercase hex SHA-256 of the release signing certificate (the first
# entry of the app's expected-signature list). NOT the certificate of
# the 475 APK file itself (that build is signed with another key and
# cannot open files sealed by the release build).
CERT_SHA256_HEX = "c73e5d8033930d7ee9840bd9a0b22cf68dd7cec9d887b5d25b50375141e3702d"

CST1_MAGIC = b"CST1"
CST1_MIN_LEN = 68

# Master-secret reconstruction constants (embedded in libgojni.so).
_SEED_A = [-1640531527, 2135587861, -207830944, 1559087156, 978398365]
_SEED_B = [510365485, -1266806443, -1603456063, -1028477387, 668265263]
_TABLE_A = bytes.fromhex(
    "e53f2c110bd62926a8cfe25eaa39726a59d276a1582e375a8450a7bb8d6f7064")
_TABLE_B_475 = bytes.fromhex(
    "5c9ccf759d94b33e71e88393db53659791308a651859dba7de13763e49af3fab")
# Build 525 rotated the second table (seeds, first table and the
# expected-cert material are unchanged) and inserted a flags byte
# after the magic: salt/IV/ciphertext shift by one byte.
_TABLE_B_525 = bytes.fromhex(
    "457736a8572f3290012d60c8094d5b9a843519835165618b4d2a724c40ac7b0c")
_TABLE_B = _TABLE_B_525


# ---------------------------------------------------------------- ChaCha-like stream (same quarter-round as the old format)

def _rotl32(x, n):
    x &= 0xFFFFFFFF
    return ((x << n) | (x >> (32 - n))) & 0xFFFFFFFF


def _qr(s, a, b, c, d):
    s[a] = (s[a] + s[b]) & 0xFFFFFFFF
    s[d] = _rotl32(s[d] ^ s[a], 16)
    s[c] = (s[c] + s[d]) & 0xFFFFFFFF
    s[b] = _rotl32(s[b] ^ s[c], 12)
    s[a] = (s[a] + s[b]) & 0xFFFFFFFF
    s[d] = _rotl32(s[d] ^ s[a], 8)
    s[c] = (s[c] + s[d]) & 0xFFFFFFFF
    s[b] = _rotl32(s[b] ^ s[c], 7)


def _mix_stream(seed, n):
    """ChaCha-like stream of n bytes from a list of int32 seeds."""
    s = [0] * 8
    for i in range(8):
        s[i] = (seed[i % len(seed)] ^
                ((2146121005 * (i + 1)) & 0xFFFFFFFF)) & 0xFFFFFFFF
    out = bytearray()
    ctr = 0
    while len(out) < n:
        s[7] ^= ctr
        for _ in range(10):
            _qr(s, 0, 2, 4, 6)
            _qr(s, 1, 3, 5, 7)
            _qr(s, 0, 3, 4, 7)
            _qr(s, 1, 2, 5, 6)
        for w in s:
            for k in range(4):
                if len(out) < n:
                    out.append((w >> (k * 8)) & 0xFF)
        ctr += 1
    return bytes(out)


def _master_secret(table_b=_TABLE_B_525):
    s1 = _mix_stream(_SEED_A, 32)
    s2 = _mix_stream(_SEED_B, 32)
    return bytes(_TABLE_A[i] ^ s1[i] ^ table_b[i] ^ s2[i]
                 for i in range(32))


def _hmac(key, msg):
    return hmac_mod.new(key, msg, hashlib.sha256).digest()


def derive_keys(cert=CERT_SHA256_HEX, pkg=PACKAGE, salt=None, table_b=_TABLE_B_525):
    """-> (aes_key, mac_key) for one envelope (salt = bytes 4..20)."""
    if salt is None or len(salt) != 16:
        raise ValueError("derive_keys needs the 16-byte salt")
    secret = _master_secret(table_b)
    material = (pkg + "|" + cert).encode("utf-8")
    prk = _hmac(secret, material)
    k1 = _hmac(prk, b"\x01" + salt)
    k2 = _hmac(prk, b"\x02" + salt)
    return k1, k2


# ---------------------------------------------------------------- AES-256-CTR (PyCryptodome)

def _aes_ctr(key, iv, data):
    from Crypto.Cipher import AES
    c = AES.new(key, AES.MODE_CTR, nonce=b"",
                initial_value=int.from_bytes(iv, "big"))
    return c.decrypt(data)


# ---------------------------------------------------------------- CST1 envelope

def decrypt_envelope(data, cert=CERT_SHA256_HEX, pkg=PACKAGE):
    """Decrypt CST1 envelope bytes -> plaintext bytes (tag verified).

    Build 525 envelope: magic + flags byte + salt 16 + IV 16 + ct +
    HMAC tag, master secret with the rotated second table. Build 475
    envelope (no flags byte, old table) is tried as fallback; the
    HMAC tag decides which generation a blob belongs to.
    """
    if len(data) < CST1_MIN_LEN or data[:4] != CST1_MAGIC:
        raise ValueError("not a CST1 envelope (bad magic or too short)")
    attempts = []
    if len(data) >= CST1_MIN_LEN + 1:
        attempts.append((data[5:21], data[21:37], data[37:-32], _TABLE_B_525))
    attempts.append((data[4:20], data[20:36], data[36:-32], _TABLE_B_475))
    for salt, iv, ct, table_b in attempts:
        k1, k2 = derive_keys(cert, pkg, salt, table_b)
        if hmac_mod.compare_digest(_hmac(k2, data[:-32]), data[-32:]):
            return _aes_ctr(k1, iv, ct)
    raise ValueError("auth failed (HMAC tag mismatch)")


def encrypt_envelope(text, cert=CERT_SHA256_HEX, pkg=PACKAGE, flags=0):
    """Build a build-525 CST1 envelope from import text (bytes or str)."""
    raw = text.encode("utf-8") if isinstance(text, str) else bytes(text)
    salt, iv = os.urandom(16), os.urandom(16)
    k1, k2 = derive_keys(cert, pkg, salt, _TABLE_B_525)
    ct = _aes_ctr(k1, iv, raw)
    blob = CST1_MAGIC + bytes([flags]) + salt + iv + ct
    return blob + _hmac(k2, blob)


def decrypt_cst_bytes(data, cert=CERT_SHA256_HEX, pkg=PACKAGE):
    """Decrypt .cst file bytes -> the imported text (usually a link)."""
    return decrypt_envelope(data, cert, pkg).decode("utf-8")


def decrypt_cst(path, cert=CERT_SHA256_HEX, pkg=PACKAGE):
    with open(path, "rb") as f:
        return decrypt_cst_bytes(f.read(), cert, pkg)


# ---------------------------------------------------------------- share links (C1)

def _b64url_dec(s):
    s = s.strip().rstrip("=")
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def decode_link(link, cert=CERT_SHA256_HEX, pkg=PACKAGE):
    """Decode an arjienx://C1... share link -> the JSON dict.

    Build 525 locked links append "." + base64url(plain JSON metadata:
    remarks/binaryName/tunnel summary); when present it is preserved
    verbatim under "linkMetadata" so no field is dropped.
    """
    link = link.strip()
    if not link.startswith("arjienx://C1"):
        raise ValueError("not a C1 share link: %s" % link[:40])
    payload = link[len("arjienx://C1"):]
    metadata = None
    if "." in payload:
        payload, meta_b64 = payload.split(".", 1)
        metadata = json.loads(_b64url_dec(meta_b64).decode("utf-8"))
    env = _b64url_dec(payload)
    text = decrypt_envelope(env, cert, pkg).decode("utf-8")
    obj = json.loads(text)
    if metadata is not None and isinstance(obj, dict):
        obj = dict(obj)
        obj["linkMetadata"] = metadata
    return obj


def encode_link(obj, cert=CERT_SHA256_HEX, pkg=PACKAGE):
    """Encode a config dict -> arjienx://C1... share link (build 525)."""
    metadata = None
    if isinstance(obj, dict) and "linkMetadata" in obj:
        obj = dict(obj)
        metadata = obj.pop("linkMetadata")
    text = obj if isinstance(obj, str) else json.dumps(
        obj, separators=(",", ":"), ensure_ascii=False)
    env = encrypt_envelope(text, cert, pkg)
    link = "arjienx://C1" + base64.urlsafe_b64encode(env).decode().rstrip("=")
    if metadata is not None:
        meta = json.dumps(metadata, separators=(",", ":"),
                          ensure_ascii=False).encode("utf-8")
        link += "." + base64.urlsafe_b64encode(meta).decode().rstrip("=")
    return link


def decrypt_text(text, cert=CERT_SHA256_HEX, pkg=PACKAGE):
    """Decrypt whatever a .cst plaintext holds: a C1 link -> dict,
    anything else -> the raw text."""
    text = text.strip()
    if text.startswith("arjienx://C1"):
        return decode_link(text, cert, pkg)
    return text


# ---------------------------------------------------------------- CLI

def main(argv):
    if len(argv) == 2 and argv[1] == "selftest":
        import pathlib
        base = pathlib.Path.home() / "workspace/user/files"
        ok = True
        for name in ("__Vless_Dito_LUPS_DataMaxx_6_5qrs.cst",
                     "__Vless_STS_NoLoad_NewHost_2_cprb.cst"):
            p = base / name
            if not p.exists():
                print("selftest %s: SKIPPED (no sample)" % name)
                continue
            obj = decrypt_text(decrypt_cst(str(p)))
            assert isinstance(obj, dict) and obj.get("version") == 5, obj
            # round-trip: re-seal the JSON and re-open it
            link = encode_link(obj)
            assert decode_link(link) == obj
            blob = encrypt_envelope(link)
            assert decrypt_cst_bytes(blob) == link
            print("selftest %s: OK (%s)" % (name, obj.get("remarks")))
        print("selftest: ALL OK" if ok else "selftest: FAILED")
        return 0 if ok else 1

    if len(argv) >= 2 and argv[1] == "link":
        print(json.dumps(decode_link(argv[2]), indent=1, ensure_ascii=False))
        return 0

    if len(argv) >= 3 and argv[1] == "seal":
        with open(argv[2], encoding="utf-8") as f:
            text = f.read()
        blob = encrypt_envelope(text)
        with open(argv[3], "wb") as f:
            f.write(blob)
        print("wrote %s (%d B)" % (argv[3], len(blob)))
        return 0

    if len(argv) == 2:
        text = decrypt_cst(argv[1])
        print(text)
        obj = decrypt_text(text)
        if isinstance(obj, dict):
            print(json.dumps(obj, indent=1, ensure_ascii=False))
        return 0

    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
