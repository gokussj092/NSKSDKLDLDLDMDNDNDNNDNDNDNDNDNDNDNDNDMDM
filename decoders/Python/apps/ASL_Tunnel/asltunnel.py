#!/usr/bin/env python3
"""
ASL TUNNEL VPN 3.0 (com.asltunnel.vpn, versionCode 3): catalog + .asl
file decoder, standard library only.

REPETITION revalidated 2026-12-18 against CAT 143 (head 17d3792d,
183 apps / 329 formats / 107 supplied): the received
ASL_TUNNEL_VPN_3.0_17_47oh.apks is the same build already integrated
(versionName 3.0, versionCode 3, same .apks size 49,672,320 B as the
2026-11-27 sample). No new card, format or supplied entry: this
refresh only brings the existing decoder up to current owner rules
(generic recursive scan, data-only result, sealed fields reported in
decryptionStatus, password gate) and fixes two real defects found on
revalidation:

1. The native NoobCrypt key was stored as the 32 ASCII characters
   "0123456789abcdef1032547698badcfe"; the bytes at libwg-pro.so
   .rodata 0x185223 are the hex-decoded 32 bytes
   0123456789abcdef1032547698badcfe554433221100aabbccddeeff99887766.
   The old synthetic round-trip masked it (it sealed and opened with
   the same wrong key); a real exported .asl would not have opened.
2. The old catalog decoder used field whitelists and left
   DefUpdateURL/updater/cardLink and the five ad-unit IDs in the
   result JSON. Both are gone now.

Catalog (live, revalidated 2026-12-18, fetched twice byte-identical,
464,408 B, SHA-256 8c4ed65a...a449f):
    GET https://raw.githubusercontent.com/th3fre/Testing/refs/heads/main/Alt
    plain GET, no app headers, no auth (broker adds the SP-DECODE UA).
Outer envelope Base64(XXTEA-custom(JSON)): delta 0x9A7393B4, key =
first 16 bytes of UTF-8(33 x U+3164), little-endian words, trailing
length word. Live Version 20.14, 35 Servers (all NoobLevel 0),
293 Tweaks (125 with Payload), 3,929/3,929 field envelopes open,
0 sealed. Bundled seed res/raw/noobdev.js: Version 1.0.1,
1 Server / 1 Tweak, 27/27 envelopes open, 0 sealed.

Inner catalog fields, two Java ciphers (Lln.H / Lln.I in this APK):
  E (top level + Servers, incl. nested V2ray/SlowDNS/UDP):
    Base64(AES-256-CFB128/NoPadding), key = SHA-256 of an 83-char
    space/apostrophe/dot literal, fixed 16 B IV.
  F (Tweaks): Base64(AES-256-CBC/PKCS7), key = hex(MD5 of a 63-char
    space/dot literal) as 32 ASCII bytes, fixed 16 B IV.
The generic scan tries F first (PKCS#7 padding authenticates), then
E (UTF-8 + printable check; CFB has no MAC), on every non-empty
Base64-shaped string -- no whitelist, nothing dropped. The printable
check also accepts Unicode format characters (category Cf): the live
Message field contains a zero-width space and is real decrypted
text, not a sealed field. The 293 remaining plain strings are the
Tweaks Flag "NOOB_DEV".

Result JSON is data only: DefUpdateURL/updater/cardLink and the five
ad-unit ID fields are dropped (owner rule); every other key is
preserved. A field that stays sealed is left encoded and reported
in decryptionStatus (partial honest), never invented or dropped.

File exports (.asl, ExportActivity.n): NoobCrypt native mode 1 =
Base64(IV[16] || AES-256-CBC/PKCS7(native key, IV,
"ASL TUNNEL VPN" || JSON)), random IV per file, app name as plain
prefix with no separator. Inner profile fields are sealed with
mode 0 = Base64(nonce[12] || AES-256-GCM ct || tag[16]) under the
same native key (Xp1.m(0, ...) in ExportActivity.n; the final outer
seal is Xp1.m(1, ...)); the optional embedded Server JSON string
carries Name/Flag/Info sealed with the catalog CFB cipher E
(ExportActivity.j, Lln.M). The generic file scan tries GCM (tag
authenticates), then F (padding), then E (printable) on every
Base64-shaped string. isPassON/MyPass is an app gate, not file
encryption: the password travels in clear inside the JSON, so
decode_file() verifies a supplied password against it and raises
PASSWORD_REQUIRED / AUTH_FAILED instead of inventing access.
Verified by deterministic synthetic round-trips sealed with the real
method; a REAL .asl exported by the app on a phone is still missing.

Texts: vmess://, vless://, trojan://, ss:// are standard v2rayNG
imports, already handled generically -- no own text scheme to
register. asl://<20 chars> is the app's cloud-export link
(ExportActivity.l generates the 20-char id); its resolution endpoint
was never identified and no real link sample exists, so it is NOT
registered and NOT connected (would promise a broken route).

Key material below is public app format constants recovered from
this APK, not account credentials.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import math
import re
import struct
import sys
import unicodedata
import urllib.request
from pathlib import Path

MAX_BYTES = 8 * 1024 * 1024
MAX_DEPTH = 64
MAX_NODES = 1_000_000

CATALOG_URL = "https://raw.githubusercontent.com/th3fre/Testing/refs/heads/main/Alt"
USER_AGENT = "SP-DECODE/1.0 (+https://spdecode.xyz)"

_PREFIX = "ASL TUNNEL VPN"
# Outer XXTEA-custom key: first 16 bytes of UTF-8(33 x U+3164).
_XXTEA_KEY = ("ㅤ" * 33).encode("utf-8")[:16]
_XXTEA_DELTA = 0x9A7393B4
# NoobCrypt native key (libwg-pro.so .rodata 0x185223, hex-decoded
# 32 bytes), modes 0 (GCM) and 1 (CBC).
_NATIVE_KEY = bytes.fromhex(
    "0123456789abcdef1032547698badcfe554433221100aabbccddeeff99887766")
# Field cipher E (CFB): SHA-256 of the 83-char literal in classes.dex.
_KEY_E = hashlib.sha256((" " * 61 + "'" + " " * 12 + "." + " " * 8)
                        .encode("utf-8")).digest()
_IV_E = bytes.fromhex("4e6a2c8153d9b4a7903f685ca1ef2479")
# Field cipher F (CBC): hex(MD5 of the 63-char literal) as ASCII.
_KEY_F = hashlib.md5((" " * 29 + "." + " " * 33)
                     .encode("utf-8")).hexdigest().encode("ascii")
_IV_F = bytes.fromhex("3c7f1a9d55e3c0b28e216d4a97ff1362")

# Download APIs / ad IDs: never in the result JSON (owner rule).
_DROP_KEYS = ("DefUpdateURL", "updater", "cardLink", "Banner_ID",
              "AppOpenAd", "Interstitial_ID", "RewardAd_ID",
              "RewardInter_ID")

_B64_RE = re.compile(r"[A-Za-z0-9+/]+={0,2}\Z")


class DecodeError(ValueError):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code


def _text(data: bytes | str) -> str:
    if not isinstance(data, (bytes, str)):
        raise DecodeError("FORMAT_ERROR", "Se esperaba texto o bytes UTF-8.")
    if len(data) > MAX_BYTES:
        raise DecodeError("SIZE_LIMIT", "La entrada supera el límite de tamaño.")
    try:
        value = data.decode("utf-8-sig") if isinstance(data, bytes) \
            else data.removeprefix("﻿")
    except UnicodeError as exc:
        raise DecodeError("FORMAT_ERROR", "La entrada no es UTF-8 válido.") from exc
    return value.strip()


# ------------------------------------------------------------- AES (pure)
def _make_sbox():
    sbox = []
    for i in range(256):
        if i == 0:
            inv = 0
        else:
            inv = None
            for y in range(1, 256):
                p, aa, bb = 0, i, y
                while bb:
                    if bb & 1:
                        p ^= aa
                    aa = ((aa << 1) ^ (0x1B if aa & 0x80 else 0)) & 0xFF
                    bb >>= 1
                if p == 1:
                    inv = y
                    break
        s = inv ^ ((inv << 1) | (inv >> 7)) ^ ((inv << 2) | (inv >> 6)) \
            ^ ((inv << 3) | (inv >> 5)) ^ ((inv << 4) | (inv >> 4)) ^ 0x63
        sbox.append(s & 0xFF)
    return sbox


_SBOX = _make_sbox()
_INV_SBOX = [0] * 256
for _i, _v in enumerate(_SBOX):
    _INV_SBOX[_v] = _i
_RCON = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36]


def _xtime(x):
    return ((x << 1) ^ (0x1B if x & 0x80 else 0)) & 0xFF


def _mul(x, n):
    r = 0
    while n:
        if n & 1:
            r ^= x
        x = _xtime(x)
        n >>= 1
    return r


def _key_expand(key: bytes):
    nk = len(key) // 4
    nr = nk + 6
    w = [list(key[i:i + 4]) for i in range(0, len(key), 4)]
    for i in range(nk, 4 * (nr + 1)):
        temp = list(w[i - 1])
        if i % nk == 0:
            temp = [_SBOX[temp[1]] ^ _RCON[i // nk - 1], _SBOX[temp[2]],
                    _SBOX[temp[3]], _SBOX[temp[0]]]
        elif nk > 6 and i % nk == 4:
            temp = [_SBOX[b] for b in temp]
        w.append([a ^ b for a, b in zip(w[i - nk], temp)])
    return w, nr


def _shift_rows(s):
    return [s[0], s[5], s[10], s[15], s[4], s[9], s[14], s[3],
            s[8], s[13], s[2], s[7], s[12], s[1], s[6], s[11]]


def _inv_shift_rows(s):
    return [s[0], s[13], s[10], s[7], s[4], s[1], s[14], s[11],
            s[8], s[5], s[2], s[15], s[12], s[9], s[6], s[3]]


def _mix_columns(s):
    out = [0] * 16
    for c in range(4):
        a = s[4 * c:4 * c + 4]
        out[4 * c] = _mul(a[0], 2) ^ _mul(a[1], 3) ^ a[2] ^ a[3]
        out[4 * c + 1] = a[0] ^ _mul(a[1], 2) ^ _mul(a[2], 3) ^ a[3]
        out[4 * c + 2] = a[0] ^ a[1] ^ _mul(a[2], 2) ^ _mul(a[3], 3)
        out[4 * c + 3] = _mul(a[0], 3) ^ a[1] ^ a[2] ^ _mul(a[3], 2)
    return out


def _inv_mix_columns(s):
    out = [0] * 16
    for c in range(4):
        a = s[4 * c:4 * c + 4]
        out[4 * c] = _mul(a[0], 14) ^ _mul(a[1], 11) ^ _mul(a[2], 13) ^ _mul(a[3], 9)
        out[4 * c + 1] = _mul(a[0], 9) ^ _mul(a[1], 14) ^ _mul(a[2], 11) ^ _mul(a[3], 13)
        out[4 * c + 2] = _mul(a[0], 13) ^ _mul(a[1], 9) ^ _mul(a[2], 14) ^ _mul(a[3], 11)
        out[4 * c + 3] = _mul(a[0], 11) ^ _mul(a[1], 13) ^ _mul(a[2], 9) ^ _mul(a[3], 14)
    return out


def _add_round_key(s, w, rnd):
    return [s[i] ^ w[4 * rnd + i // 4][i % 4] for i in range(16)]


def _aes_encrypt_block(key: bytes, block: bytes) -> bytes:
    w, nr = _key_expand(key)
    s = _add_round_key(list(block), w, 0)
    for rnd in range(1, nr):
        s = _mix_columns(_shift_rows([_SBOX[b] for b in s]))
        s = _add_round_key(s, w, rnd)
    s = _shift_rows([_SBOX[b] for b in s])
    return bytes(_add_round_key(s, w, nr))


def _aes_decrypt_block(key: bytes, block: bytes) -> bytes:
    w, nr = _key_expand(key)
    s = _add_round_key(list(block), w, nr)
    for rnd in range(nr - 1, 0, -1):
        s = [_INV_SBOX[b] for b in _inv_shift_rows(s)]
        s = _inv_mix_columns(_add_round_key(s, w, rnd))
    s = [_INV_SBOX[b] for b in _inv_shift_rows(s)]
    return bytes(_add_round_key(s, w, 0))


def _aes_cbc_decrypt(key: bytes, iv: bytes, ciphertext: bytes) -> bytes:
    if len(ciphertext) % 16 or not ciphertext:
        raise ValueError("CBC length")
    out, prev = bytearray(), iv
    for i in range(0, len(ciphertext), 16):
        blk = ciphertext[i:i + 16]
        out += bytes(a ^ b for a, b in zip(_aes_decrypt_block(key, blk), prev))
        prev = blk
    pad = out[-1]
    if pad < 1 or pad > 16 or out[-pad:] != bytes([pad]) * pad:
        raise ValueError("PKCS#7 padding")
    return bytes(out[:-pad])


def _aes_cfb128_decrypt(key: bytes, iv: bytes, ciphertext: bytes) -> bytes:
    out, prev = bytearray(), iv
    for i in range(0, len(ciphertext), 16):
        blk = ciphertext[i:i + 16]
        keystream = _aes_encrypt_block(key, prev)
        out += bytes(a ^ b for a, b in zip(blk, keystream))
        prev = blk if len(blk) == 16 else prev
    return bytes(out)


# ------------------------------------------------------- XXTEA (custom)
def _xxtea_decrypt(data: bytes, key: bytes) -> bytes:
    if len(data) < 8 or len(data) % 4:
        raise DecodeError("DECRYPT_FAILED", "Sobre XXTEA con longitud inválida.")
    n = len(data) // 4
    v = list(struct.unpack("<%dI" % n, data))
    k = list(struct.unpack("<4I", key[:16].ljust(16, b"\0")))
    mask = 0xFFFFFFFF

    def mx(s, y, z, p, e):
        return ((((s ^ y) + (k[(p & 3) ^ e] ^ z)) & mask)
                ^ ((((z >> 5) ^ ((y << 2) & mask))
                    + ((y >> 3) ^ ((z << 4) & mask))) & mask)) & mask

    rounds = 52 // n + 6
    s = (rounds * _XXTEA_DELTA) & mask
    y = v[0]
    while s:
        e = (s >> 2) & 3
        z = y
        for p in range(n - 1, 0, -1):
            z = v[p] = (v[p] - mx(s, z, v[p - 1], p, e)) & mask
        y = v[0] = (v[0] - mx(s, z, v[n - 1], 0, e)) & mask
        s = (s - _XXTEA_DELTA) & mask
    out = struct.pack("<%dI" % n, *v)
    length = v[-1]
    if length < n * 4 - 7 or length > n * 4 - 4:
        raise DecodeError("DECRYPT_FAILED",
                          "El sobre XXTEA no verifica (longitud interna).")
    return out[:length]


def _gf_mul(x: int, y: int) -> int:
    z = 0
    for i in range(128):
        if (y >> (127 - i)) & 1:
            z ^= x
        x = (x >> 1) ^ (0xE1000000000000000000000000000000 if x & 1 else 0)
    return z


def _ghash(h: int, data: bytes) -> int:
    y = 0
    for i in range(0, len(data), 16):
        y = _gf_mul(y ^ int.from_bytes(data[i:i + 16].ljust(16, b"\0"), "big"), h)
    return y


def _gcm_crypt(key: bytes, nonce: bytes, data: bytes) -> bytes:
    out = bytearray()
    counter = 2
    for i in range(0, len(data), 16):
        block = nonce + counter.to_bytes(4, "big")
        keystream = _aes_encrypt_block(key, block)
        chunk = data[i:i + 16]
        out += bytes(a ^ b for a, b in zip(chunk, keystream))
        counter += 1
    return bytes(out)


def _gcm_tag(key: bytes, nonce: bytes, ciphertext: bytes) -> bytes:
    h = int.from_bytes(_aes_encrypt_block(key, bytes(16)), "big")
    lengths = (0).to_bytes(8, "big") + (len(ciphertext) * 8).to_bytes(8, "big")
    s = _ghash(h, ciphertext + lengths)
    return bytes(a ^ b for a, b in zip(
        _aes_encrypt_block(key, nonce + (1).to_bytes(4, "big")),
        s.to_bytes(16, "big")))


def _aes_gcm_decrypt(key: bytes, nonce: bytes, ciphertext: bytes,
                     tag: bytes) -> bytes:
    if _gcm_tag(key, nonce, ciphertext) != tag:
        raise ValueError("GCM tag")
    return _gcm_crypt(key, nonce, ciphertext)


def _aes_gcm_encrypt(key: bytes, nonce: bytes, plaintext: bytes) -> bytes:
    ciphertext = _gcm_crypt(key, nonce, plaintext)
    return ciphertext + _gcm_tag(key, nonce, ciphertext)


def _aes_cbc_encrypt(key: bytes, iv: bytes, plaintext: bytes) -> bytes:
    pad = 16 - len(plaintext) % 16
    data = plaintext + bytes([pad]) * pad
    out, prev = bytearray(), iv
    for i in range(0, len(data), 16):
        prev = _aes_encrypt_block(
            key, bytes(a ^ b for a, b in zip(data[i:i + 16], prev)))
        out += prev
    return bytes(out)


# ------------------------------------------------------------- fields

# ------------------------------------------------------------- fields
def _printable(text: str) -> bool:
    # Cf (zero-width space/joiner etc.) is real text in the live
    # Message field; control characters other than \n\r\t are not.
    return all(c.isprintable() or c in "\n\r\t"
               or unicodedata.category(c) == "Cf" for c in text)


def _is_envelope(value) -> bool:
    return (isinstance(value, str) and len(value) >= 4
            and len(value) % 4 == 0 and bool(_B64_RE.match(value)))


def _open_field(value: str, file_mode: bool = False) -> str | None:
    """Open one field envelope or None.

    Catalog: F/CBC first (padding authenticates), then E/CFB.
    File: GCM mode 0 first (tag authenticates), then F, then E.
    """
    try:
        raw = base64.b64decode(value, validate=True)
    except Exception:
        return None
    if file_mode and len(raw) >= 28:
        try:
            text = _aes_gcm_decrypt(_NATIVE_KEY, raw[:12], raw[12:-16],
                                    raw[-16:]).decode("utf-8")
            if _printable(text):
                return text
        except Exception:
            pass
    if len(raw) >= 16 and len(raw) % 16 == 0:
        try:
            text = _aes_cbc_decrypt(_KEY_F, _IV_F, raw).decode("utf-8")
            if _printable(text):
                return text
        except Exception:
            pass
    # E: AES-256-CFB128, no MAC; UTF-8 + printable is the check the
    # app itself relies on (it decrypts blindly and displays).
    try:
        text = _aes_cfb128_decrypt(_KEY_E, _IV_E, raw).decode("utf-8")
        if _printable(text):
            return text
    except Exception:
        pass
    return None


def decode_fields(doc: dict, workers: int = 0, strict: bool = True,
                  file_mode: bool = False) -> tuple[dict, dict]:
    """Generic recursive scan: open every field envelope in the doc.

    Every key is preserved and scanned (no whitelist). A decrypted
    string that is itself a JSON object/array string is scanned
    inside and re-serialized only if something inside opened.
    Returns (document, stats) with counts/locations only, never
    credential values. In strict mode a sealed field raises; in
    lenient mode it stays encoded and is reported in the stats.
    """
    stats = {"locations": 0, "unique": 0, "decoded": 0, "failed": 0,
             "failed_fields": []}
    cache: dict[str, str | None] = {}

    def open_cached(value: str):
        if value not in cache:
            cache[value] = _open_field(value, file_mode=file_mode)
            stats["unique"] += 1
        return cache[value]

    def walk(node, where, envelope=True):
        if isinstance(node, dict):
            return {name: walk(value, f"{where}.{name}" if where else str(name))
                    for name, value in node.items()}
        if isinstance(node, list):
            return [walk(value, f"{where}[{index}]")
                    for index, value in enumerate(node)]
        if isinstance(node, str) and node:
            if envelope and _is_envelope(node):
                stats["locations"] += 1
                opened = open_cached(node)
                if opened is None:
                    stats["failed_fields"].append(where)
                    return node
                stats["decoded"] += 1
                return walk(opened, where, envelope=False)
            stripped = node.strip()
            if stripped[:1] in ("{", "["):
                try:
                    inner = json.loads(stripped)
                except Exception:
                    return node
                if isinstance(inner, (dict, list)):
                    before = stats["decoded"]
                    scanned = walk(inner, where)
                    if stats["decoded"] != before:
                        return json.dumps(scanned, ensure_ascii=False)
            return node
        return node

    result = walk(doc, "")
    stats["failed_fields"] = sorted(set(stats["failed_fields"]))
    stats["failed"] = len(stats["failed_fields"])
    if stats["failed"] and strict:
        raise DecodeError(
            "FIELD_DECRYPT_FAILED",
            f"{stats['failed']} campos protegidos no abrieron "
            f"(ej. {stats['failed_fields'][0]}); no se devuelve parcial.")
    return result, stats


# ------------------------------------------------------------- JSON
def _unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate key")
        result[key] = value
    return result


def _validate(doc):
    pending, count = [(doc, 0)], 0
    while pending:
        value, depth = pending.pop()
        count += 1
        if depth > MAX_DEPTH or count > MAX_NODES:
            raise DecodeError("SIZE_LIMIT", "El JSON supera el límite de complejidad.")
        if isinstance(value, dict):
            pending.extend((v, depth + 1) for v in value.values())
            pending.extend((k, depth + 1) for k in value)
        elif isinstance(value, list):
            pending.extend((v, depth + 1) for v in value)
        elif isinstance(value, float) and not math.isfinite(value):
            raise DecodeError("INVALID_JSON", "Número JSON no finito.")
        elif isinstance(value, str):
            try:
                value.encode("utf-8")
            except UnicodeError as exc:
                raise DecodeError("INVALID_JSON", "Unicode JSON inválido.") from exc
    return doc


def _json(data: bytes) -> dict:
    try:
        doc = json.loads(data.decode("utf-8"), object_pairs_hook=_unique,
                         parse_constant=lambda c: (_ for _ in ()).throw(
                             ValueError("nonfinite")))
    except DecodeError:
        raise
    except Exception as exc:
        raise DecodeError("INVALID_JSON", "JSON inválido o con claves duplicadas.") from exc
    if not isinstance(doc, dict):
        raise DecodeError("WRONG_DOCUMENT", "El documento debe ser un objeto JSON.")
    return _validate(doc)


def _catalog_document(text: str) -> dict:
    compact = "".join(text.split())
    if compact.startswith("{"):
        return _json(compact.encode("utf-8"))
    try:
        raw = base64.b64decode(compact, validate=True)
    except Exception as exc:
        raise DecodeError("DECRYPT_FAILED", "El catálogo no es Base64 válido.") from exc
    return _json(_xxtea_decrypt(raw, _XXTEA_KEY))


def _file_document(text: str) -> dict:
    compact = "".join(text.split())
    try:
        raw = base64.b64decode(compact, validate=True)
    except Exception as exc:
        raise DecodeError("DECRYPT_FAILED", "El archivo no es Base64 válido.") from exc
    if len(raw) < 32 or (len(raw) - 16) % 16:
        raise DecodeError("DECRYPT_FAILED",
                          "Sobre NoobCrypt modo 1 con longitud inválida.")
    try:
        plain = _aes_cbc_decrypt(_NATIVE_KEY, raw[:16], raw[16:])
    except Exception as exc:
        raise DecodeError("DECRYPT_FAILED",
                          "El archivo no verifica (padding CBC).") from exc
    if not plain.startswith(_PREFIX.encode("utf-8")):
        raise DecodeError("WRONG_DOCUMENT",
                          "El prefijo no es el de ASL TUNNEL VPN.")
    return _json(plain[len(_PREFIX):])


def _with_status(result: dict, stats: dict) -> dict:
    if stats["failed"]:
        result["decryptionStatus"] = {
            "complete": False,
            "unresolvedFields": stats["failed"],
            "locations": stats["failed_fields"],
        }
    return result


def decode(data: bytes | str) -> dict:
    """Open a catalog body (live or bundled seed), fields included.

    Download APIs and ad IDs are dropped; a field that stays sealed
    is reported in decryptionStatus instead of being hidden.
    """
    doc = _catalog_document(_text(data))
    result, stats = decode_fields(doc, strict=False)
    for key in _DROP_KEYS:
        result.pop(key, None)
    return _with_status(result, stats)


def decode_file(data: bytes | str, password: str | None = None) -> dict:
    """Open a .asl export (or pasted CONFIG KEY), inner fields included.

    If the export is password-gated (isPassON), the password the
    exporter set must be supplied; it is checked against MyPass,
    exactly like the app import dialog.
    """
    doc = _file_document(_text(data))
    if doc.get("isPassON"):
        if password is None:
            raise DecodeError("PASSWORD_REQUIRED",
                              "Este archivo pide la contraseña de exportación.")
        if str(password) != str(doc.get("MyPass", "")):
            raise DecodeError("AUTH_FAILED", "Contraseña de exportación incorrecta.")
    result, stats = decode_fields(doc, strict=False, file_mode=True)
    return _with_status(result, stats)


def run(file_bytes: bytes | str) -> str | None:
    """Catalog bridge entry point: envelope bytes -> JSON string."""
    try:
        return json.dumps(decode(file_bytes), ensure_ascii=False,
                          indent=2, allow_nan=False) + "\n"
    except DecodeError:
        return None


def fetch_catalog(url: str = CATALOG_URL) -> bytes:
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(request, timeout=30) as response:
        if response.status != 200:
            raise DecodeError("REMOTE_RESPONSE_INVALID",
                              f"HTTP {response.status} al descargar el catálogo.")
        body = response.read(MAX_BYTES + 1)
    if len(body) > MAX_BYTES:
        raise DecodeError("SIZE_LIMIT", "El catálogo supera el límite de tamaño.")
    return body


# ------------------------------------------------- synthetic (tests)
def _seal_gcm(value: str, nonce: bytes) -> str:
    return base64.b64encode(
        nonce + _aes_gcm_encrypt(_NATIVE_KEY, nonce,
                                 value.encode("utf-8"))).decode()


def _seal_cfb(value: str) -> str:
    data = value.encode("utf-8")
    out, prev = bytearray(), _IV_E
    for i in range(0, len(data), 16):
        chunk = data[i:i + 16]
        sealed = bytes(a ^ b for a, b in zip(
            chunk, _aes_encrypt_block(_KEY_E, prev)))
        out += sealed
        if len(chunk) == 16:
            prev = sealed
    return base64.b64encode(bytes(out)).decode()


def _seal_file(doc: dict, iv: bytes = bytes(range(16))) -> str:
    plain = _PREFIX.encode("utf-8") + json.dumps(doc).encode("utf-8")
    return base64.b64encode(
        iv + _aes_cbc_encrypt(_NATIVE_KEY, iv, plain)).decode()


def _synthetic() -> str:
    """Deterministic .asl sealed with the real method (self-test)."""
    server = {"Name": _seal_cfb("Synthetic"), "Flag": "NOOB_DEV",
              "isImportedServer": True}
    profile = {
        "TunnelType": 0, "Payload": _seal_gcm("GET / HTTP/1.1", bytes(12)),
        "SNIHost": _seal_gcm("example.invalid", bytes([1]) * 12),
        "isPassON": False, "MyPass": "", "NoobDev": 3,
        "Server": json.dumps(server),
    }
    return _seal_file(profile)


def _self_test() -> str:
    seed = Path(__file__).with_name("noobdev.js").read_bytes()
    doc = decode(seed)
    assert doc["Version"] == "1.0.1", doc.get("Version")
    assert len(doc["Servers"]) == 1 and len(doc["Tweaks"]) == 1
    assert "decryptionStatus" not in doc
    assert "DefUpdateURL" not in doc and "updater" not in doc
    opened = decode_file(_synthetic())
    assert opened["Payload"] == "GET / HTTP/1.1"
    assert opened["SNIHost"] == "example.invalid"
    assert json.loads(opened["Server"])["Name"] == "Synthetic"
    assert "decryptionStatus" not in opened
    return ("self-test OK: seed noobdev.js Version 1.0.1, 1 servidor / "
            "1 tweak, 27/27 campos abiertos, sin APIs de descarga; "
            ".asl sintético (CBC modo 1 + GCM modo 0 + Server CFB) "
            "abre completo; falta muestra real")


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        description="Decodificador ASL TUNNEL VPN 3.0 "
                    "(com.asltunnel.vpn): catálogo y archivos .asl.")
    parser.add_argument("command", nargs="?", default="catalog",
                        choices=("catalog", "asl", "self-test"))
    parser.add_argument("path", nargs="?", default=None,
                        help="Archivo .asl (comando asl) o salida (catalog).")
    parser.add_argument("--url", nargs="?", const=CATALOG_URL, default=None,
                        help="Descarga el catálogo vivo (URL por defecto).")
    parser.add_argument("--file", default=None,
                        help="Lee un cuerpo de catálogo local.")
    parser.add_argument("--password", default=None,
                        help="Contraseña de exportación, si el .asl la pide.")
    parser.add_argument("-o", "--output", default=None)
    args = parser.parse_args(argv)
    try:
        if args.command == "self-test":
            print(_self_test())
            return 0
        if args.command == "asl":
            if not args.path:
                parser.error("usa: asltunnel.py asl <archivo.asl>")
                return 2
            doc = decode_file(Path(args.path).read_bytes(),
                              password=args.password)
            out = json.dumps(doc, ensure_ascii=False, indent=2,
                             allow_nan=False) + "\n"
        else:
            if args.url:
                raw = fetch_catalog(args.url)
            elif args.file:
                raw = Path(args.file).read_bytes()
            else:
                raw = fetch_catalog()
            out = json.dumps(decode(raw), ensure_ascii=False, indent=2,
                             allow_nan=False) + "\n"
    except DecodeError as exc:
        print(f"error [{exc.code}]: {exc}", file=sys.stderr)
        return 1
    except Exception as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    if args.output:
        Path(args.output).write_text(out, encoding="utf-8")
        print(f"guardado en {args.output}")
    else:
        sys.stdout.write(out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
