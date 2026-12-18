#!/usr/bin/env python3
"""Fat Tunnel Lite (vpn.jx.strongudp, versionCode 12, versionName Fat V1.12):
catalog decoder, local or explicit HTTPS.

Revalidated 2026-12-18 against Fat_Tunnel_Lite_Fat_V1.12_13_aoze.apks
(base.apk SHA-256 f7ee5c42dc005d228b22a49a1c0527ccf9713f0aa51cdf3381452973228a7764,
byte-identical to the build already integrated in SP-DECODE as
fat-tunnel-lite / .fat, CONNECTED; this staging does not push or integrate).

Method (verified in this APK: manifest + libgojni.so strings + live GET):
  * Download: GET https://strongteam.co/api/fattunnel/ with exactly
    User-Agent: Fat Tunnel Lite (without it the endpoint answers 404).
    No auth, token, signature or parameters. The response is chunked;
    fetch_catalog uses http.client with Connection: keep-alive (never
    urllib's Connection: close, which truncated the body through the
    egress proxy in earlier testing) and honours https_proxy/HTTPS_PROXY
    CONNECT when the environment provides one.
  * Outer envelope: Base64 -> salt[16] || nonce[12] || ciphertext || tag[16]
    -> Argon2id (t=3, m=8192 KiB, p=1, 32 B, v0x13) -> AES-256-GCM,
    AAD = salt. Current format password opens the live catalog and .fat
    exports; legacy password opens the bundled assets/configfile.json,
    older .fat files and the inner field envelopes (below).
  * Inner field envelopes: in the live catalog, 702 string fields
    (Servers/Networks) are themselves Base64 envelopes of the same layout
    under the legacy password (m=8192). decode() opens every one of them
    (generic recursive scan, no field whitelist, every key preserved) and
    returns the complete clear JSON. Verified 2026-12-18: live Version
    2.881, 16 Servers, 217 Networks, 4,798 key occurrences, 702/702 field
    envelopes open, 0 sealed. Bundled asset: Version 1.01, 1 Server,
    156 Networks, 28/28 field envelopes open, 0 sealed.
  * No own text/link scheme: the manifest only declares the generic
    v2rayng://install-config and v2rayng://install-sub, plus .fat file
    import (application/x-fat, pathPattern .*\\.fat). textPrefixes = [].

Python 3.10+, standard library only (pure-Python Argon2id + AES-256-GCM
below, verified against argon2-cffi/PyCryptodome and NIST/FIPS vectors).
Optional fast path: argon2-cffi + PyCryptodome when available (the worker
also patches _argon2id with its pinned argon2-cffi, same signature); it is
effectively required to open the 702 field envelopes in reasonable time
(pure Python needs tens of seconds per Argon2id m=8192 envelope). Without
the fast Argon2 path, decode() still opens the outer envelope and reports
the field envelopes as sealed in the stats instead of dropping them.
"""
from __future__ import annotations

import argparse
import base64
import binascii
from concurrent.futures import ThreadPoolExecutor
import hashlib
from http.client import HTTPException, HTTPSConnection, IncompleteRead
import json
import os
from pathlib import Path
import re
import ssl
import struct
import sys
from urllib.parse import urlsplit
import zipfile

MAX_BYTES = 32 * 1024 * 1024
MASK64 = (1 << 64) - 1
MASK32 = (1 << 32) - 1

CATALOG_URL = "https://strongteam.co/api/fattunnel/"
USER_AGENT = "Fat Tunnel Lite"  # Required: without it the endpoint answers 404.
BUNDLED_ASSET = "assets/configfile.json"
ARGON_TIME = 3
ARGON_MEMORY_KIB = 8192
ARGON_THREADS = 1
ARGON_KEY_LEN = 32
# Format constants of the app (libgojni.so .rodata), not account credentials.
CATALOG_PASSWORD = b"FatTUNNELP@AssWodII"  # current: live catalog + .fat export
BUNDLED_PASSWORD = b"FatTUNNELP@AssWod"    # legacy: bundled asset + field envelopes
PASSWORDS = (CATALOG_PASSWORD, BUNDLED_PASSWORD)

try:  # Optional fast path (see module docstring).
    from argon2.low_level import Type as _Argon2Type, hash_secret_raw as _argon2_fast
    _FAST_ARGON2 = True
except Exception:  # pragma: no cover - optional dependency
    _FAST_ARGON2 = False
try:
    from Crypto.Cipher import AES as _AES_FAST
    _FAST_AES = True
except Exception:  # pragma: no cover - optional dependency
    _FAST_AES = False


class DecodeError(ValueError):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code


# ---------------------------------------------------------------- Argon2id
def _blake2b(data: bytes, digest_size: int = 64) -> bytes:
    return hashlib.blake2b(data, digest_size=digest_size).digest()


def _h_prime(data: bytes, out_len: int) -> bytes:
    """Argon2 variable-length hash H' (RFC 9106 section 3.2.2)."""
    prefix = struct.pack("<I", out_len) + data
    if out_len <= 64:
        return _blake2b(prefix, out_len)
    out = bytearray()
    block = _blake2b(prefix, 64)
    out += block[:32]
    remaining = out_len - 32
    while remaining > 64:
        block = _blake2b(block, 64)
        out += block[:32]
        remaining -= 32
    out += _blake2b(block, remaining)
    return bytes(out)


def _blamka(v: list, a: int, b: int, c: int, d: int) -> None:
    va, vb, vc, vd = v[a], v[b], v[c], v[d]
    va = (va + vb + 2 * (va & MASK32) * (vb & MASK32)) & MASK64
    vd ^= va; vd = (vd >> 32) | ((vd << 32) & MASK64)
    vc = (vc + vd + 2 * (vc & MASK32) * (vd & MASK32)) & MASK64
    vb ^= vc; vb = (vb >> 24) | ((vb << 40) & MASK64)
    va = (va + vb + 2 * (va & MASK32) * (vb & MASK32)) & MASK64
    vd ^= va; vd = (vd >> 16) | ((vd << 48) & MASK64)
    vc = (vc + vd + 2 * (vc & MASK32) * (vd & MASK32)) & MASK64
    vb ^= vc; vb = (vb >> 63) | ((vb << 1) & MASK64)
    v[a], v[b], v[c], v[d] = va, vb, vc, vd


def _round_p(v: list) -> None:
    _blamka(v, 0, 4, 8, 12); _blamka(v, 1, 5, 9, 13)
    _blamka(v, 2, 6, 10, 14); _blamka(v, 3, 7, 11, 15)
    _blamka(v, 0, 5, 10, 15); _blamka(v, 1, 6, 11, 12)
    _blamka(v, 2, 7, 8, 13); _blamka(v, 3, 4, 9, 14)


def _compress(x: list, y: list) -> list:
    """Argon2 compression G(X, Y) over 128-word blocks."""
    r = [a ^ b for a, b in zip(x, y)]
    q = list(r)
    for row in range(8):
        seg = q[row * 16:(row + 1) * 16]
        _round_p(seg)
        q[row * 16:(row + 1) * 16] = seg
    for col in range(8):
        idx = [16 * k + 2 * col + j for k in range(8) for j in (0, 1)]
        seg = [q[i] for i in idx]
        _round_p(seg)
        for i, value in zip(idx, seg):
            q[i] = value
    return [a ^ b for a, b in zip(q, r)]


def _argon2id(password: bytes, salt: bytes, time_cost: int,
              memory_kib: int, parallelism: int, tag_len: int,
              secret: bytes = b"", ad: bytes = b"",
              version: int = 0x13) -> bytes:
    """Pure-Python Argon2id (RFC 9106). Signature matches the pattern
    supplied_bridge patches with the pinned argon2-cffi in the worker."""
    if secret or ad or version != 0x13:
        raise DecodeError("FORMAT_ERROR", "Variante Argon2 no usada por esta app.")
    lanes = parallelism
    segment_length = max(memory_kib // (lanes * 4), 2)
    memory_blocks = segment_length * lanes * 4
    lane_length = segment_length * 4
    h0 = _blake2b(struct.pack(
        "<6I", lanes, tag_len, memory_kib, time_cost, 0x13, 2)
        + struct.pack("<I", len(password)) + password
        + struct.pack("<I", len(salt)) + salt
        + struct.pack("<II", 0, 0), 64)
    blocks = [[None] * lane_length for _ in range(lanes)]
    for lane in range(lanes):
        for i in (0, 1):
            raw = _h_prime(h0 + struct.pack("<II", i, lane), 1024)
            blocks[lane][i] = list(struct.unpack("<128Q", raw))
    zero = [0] * 128
    for pass_no in range(time_cost):
        for slice_no in range(4):
            for lane in range(lanes):
                data_independent = pass_no == 0 and slice_no < 2
                start_index = 0
                address_block = None
                input_block = [0] * 128
                if data_independent:
                    input_block[0] = pass_no
                    input_block[1] = lane
                    input_block[2] = slice_no
                    input_block[3] = memory_blocks
                    input_block[4] = time_cost
                    input_block[5] = 2  # Argon2id
                    if slice_no == 0:
                        start_index = 2
                        input_block[6] += 1
                        address_block = _compress(
                            zero, _compress(zero, input_block))
                for idx in range(start_index, segment_length):
                    curr = slice_no * segment_length + idx
                    prev = curr - 1 if curr > 0 else lane_length - 1
                    if data_independent:
                        if idx % 128 == 0:
                            input_block[6] += 1
                            address_block = _compress(
                                zero, _compress(zero, input_block))
                        pseudo = address_block[idx % 128]
                    else:
                        pseudo = blocks[lane][prev][0]
                    ref_lane = (pseudo >> 32) % lanes
                    if pass_no == 0 and slice_no == 0:
                        ref_lane = lane
                    same_lane = ref_lane == lane
                    if pass_no == 0:
                        if slice_no == 0:
                            area = idx - 1
                        elif same_lane:
                            area = slice_no * segment_length + idx - 1
                        else:
                            area = slice_no * segment_length + (-1 if idx == 0 else 0)
                    elif same_lane:
                        area = 3 * segment_length + idx - 1
                    else:
                        area = 3 * segment_length + (-1 if idx == 0 else 0)
                    rel = pseudo & MASK32
                    rel = (rel * rel) >> 32
                    rel = area - 1 - ((area * rel) >> 32)
                    start_pos = 0
                    if pass_no != 0:
                        start_pos = ((slice_no + 1) * segment_length
                                     if slice_no != 3 else 0)
                    ref_index = (start_pos + rel) % lane_length
                    new_block = _compress(blocks[lane][prev],
                                          blocks[ref_lane][ref_index])
                    if pass_no != 0:  # version 0x13: XOR with the old block
                        old = blocks[lane][curr]
                        new_block = [a ^ b for a, b in zip(new_block, old)]
                    blocks[lane][curr] = new_block
    final = list(blocks[0][lane_length - 1])
    for lane in range(1, lanes):
        final = [a ^ b for a, b in zip(final, blocks[lane][lane_length - 1])]
    return _h_prime(struct.pack("<128Q", *final), tag_len)


def _derive_key(password: bytes, salt: bytes,
                memory_kib: int = ARGON_MEMORY_KIB) -> bytes:
    if _FAST_ARGON2:
        return _argon2_fast(password, salt, ARGON_TIME, memory_kib,
                            ARGON_THREADS, ARGON_KEY_LEN, _Argon2Type.ID)
    return _argon2id(password, salt, ARGON_TIME, memory_kib,
                     ARGON_THREADS, ARGON_KEY_LEN)


# ---------------------------------------------------------------- AES-256-GCM
def _gf_mul(a: int, b: int) -> int:
    result = 0
    while b:
        if b & 1:
            result ^= a
        a = ((a << 1) ^ 0x1B) & 0xFF if a & 0x80 else a << 1
        b >>= 1
    return result


def _make_sbox() -> list:
    sbox = []
    for x in range(256):
        inv = 0
        if x:
            inv = 1
            for _ in range(254):  # x^254 = inverse in GF(2^8)
                inv = _gf_mul(inv, x)
        s = inv
        for shift in (1, 2, 3, 4):
            s ^= ((inv << shift) | (inv >> (8 - shift))) & 0xFF
        sbox.append((s ^ 0x63) & 0xFF)
    return sbox


_SBOX = _make_sbox()
_RCON = (1, 2, 4, 8, 16, 32, 64, 128, 27, 54, 108, 216, 171, 77)


def _aes256_encrypt_block(key: bytes, block: bytes) -> bytes:
    words = [list(key[i:i + 4]) for i in range(0, 32, 4)]
    for i in range(8, 60):
        temp = list(words[i - 1])
        if i % 8 == 0:
            temp = [_SBOX[temp[1]] ^ _RCON[i // 8 - 1], _SBOX[temp[2]],
                    _SBOX[temp[3]], _SBOX[temp[0]]]
        elif i % 8 == 4:
            temp = [_SBOX[b] for b in temp]
        words.append([a ^ b for a, b in zip(words[i - 8], temp)])
    state = [block[i] ^ words[i // 4][i % 4] for i in range(16)]
    for round_no in range(1, 15):
        state = [_SBOX[b] for b in state]
        # ShiftRows on the column-major state (index = col*4 + row):
        # new[col][row] = old[(col + row) % 4][row].
        state = [state[((i // 4 + i % 4) % 4) * 4 + i % 4] for i in range(16)]
        if round_no < 14:
            mixed = [0] * 16
            for col in range(4):
                a = state[col * 4:col * 4 + 4]
                mixed[col * 4 + 0] = _gf_mul(a[0], 2) ^ _gf_mul(a[1], 3) ^ a[2] ^ a[3]
                mixed[col * 4 + 1] = a[0] ^ _gf_mul(a[1], 2) ^ _gf_mul(a[2], 3) ^ a[3]
                mixed[col * 4 + 2] = a[0] ^ a[1] ^ _gf_mul(a[2], 2) ^ _gf_mul(a[3], 3)
                mixed[col * 4 + 3] = _gf_mul(a[0], 3) ^ a[1] ^ a[2] ^ _gf_mul(a[3], 2)
            state = mixed
        state = [state[i] ^ words[round_no * 4 + i // 4][i % 4] for i in range(16)]
    return bytes(state)


def _ghash(h: bytes, aad: bytes, ciphertext: bytes) -> bytes:
    def mul(x: int, y: int) -> int:
        z = 0
        v = y
        for i in range(128):
            if (x >> (127 - i)) & 1:
                z ^= v
            v = (v >> 1) ^ (0xE1000000000000000000000000000000 if v & 1 else 0)
        return z
    h_int = int.from_bytes(h, "big")
    acc = 0
    for data in (aad, ciphertext):
        for off in range(0, len(data), 16):
            chunk = data[off:off + 16].ljust(16, b"\x00")
            acc = mul(acc ^ int.from_bytes(chunk, "big"), h_int)
    lengths = struct.pack(">QQ", len(aad) * 8, len(ciphertext) * 8)
    acc = mul(acc ^ int.from_bytes(lengths, "big"), h_int)
    return acc.to_bytes(16, "big")


def _aes_gcm(key: bytes, nonce: bytes, aad: bytes, data: bytes,
             decrypt: bool) -> tuple:
    """Return (output, tag) encrypting, or (plaintext, expected_tag)."""
    if _FAST_AES:
        cipher = _AES_FAST.new(key, _AES_FAST.MODE_GCM, nonce=nonce)
        cipher.update(aad)
        if decrypt:
            return None, cipher  # handled by caller via _open_envelope fast path
        ciphertext, tag = cipher.encrypt_and_digest(data)
        return ciphertext, tag
    h = _aes256_encrypt_block(key, b"\x00" * 16)
    j0 = nonce + struct.pack(">I", 1)
    out = bytearray()
    counter = 2
    for off in range(0, len(data), 16):
        keystream = _aes256_encrypt_block(key, nonce + struct.pack(">I", counter))
        counter += 1
        chunk = data[off:off + 16]
        out += bytes(a ^ b for a, b in zip(chunk, keystream))
    ciphertext = bytes(out) if not decrypt else data
    s = _ghash(h, aad, ciphertext)
    tag = bytes(a ^ b for a, b in zip(s, _aes256_encrypt_block(key, j0)))
    return bytes(out), tag


# ---------------------------------------------------------------- envelope
def _text(data) -> str:
    if not isinstance(data, (bytes, str)):
        raise DecodeError("FORMAT_ERROR", "Se esperaba texto o bytes UTF-8.")
    if len(data) > MAX_BYTES:
        raise DecodeError("SIZE_LIMIT", "La entrada supera el límite de tamaño.")
    try:
        value = data.decode("utf-8-sig") if isinstance(data, bytes) \
            else data.removeprefix("\ufeff")
    except UnicodeError as exc:
        raise DecodeError("FORMAT_ERROR", "La entrada no es UTF-8 válido.") from exc
    return value.strip()


def _base64_blob(text: str) -> bytes:
    compact = re.sub(r"[ \t\r\n]", "", text)
    if not re.fullmatch(r"[A-Za-z0-9+/]+={0,2}", compact) or len(compact) % 4 == 1:
        raise DecodeError("FORMAT_ERROR", "Se esperaba Base64 estándar.")
    try:
        return base64.b64decode(compact + "=" * (-len(compact) % 4), validate=True)
    except (ValueError, binascii.Error) as exc:
        raise DecodeError("FORMAT_ERROR", "Base64 inválido.") from exc


def _open_blob(blob: bytes, password: bytes,
               memory_kib: int = ARGON_MEMORY_KIB) -> bytes:
    if len(blob) < 16 + 12 + 16:
        raise DecodeError("FORMAT_ERROR", "Sobre demasiado corto.")
    salt, nonce, rest = blob[:16], blob[16:28], blob[28:]
    ciphertext, tag = rest[:-16], rest[-16:]
    key = _derive_key(password, salt, memory_kib)
    if _FAST_AES:
        cipher = _AES_FAST.new(key, _AES_FAST.MODE_GCM, nonce=nonce)
        cipher.update(salt)
        try:
            return cipher.decrypt_and_verify(ciphertext, tag)
        except ValueError as exc:
            raise DecodeError("AUTH_FAILED", "El sobre no autentica.") from exc
    plaintext, expected = _aes_gcm(key, nonce, salt, ciphertext, decrypt=True)
    if not _constant_time_eq(expected, tag):
        raise DecodeError("AUTH_FAILED", "El sobre no autentica.")
    return plaintext


def _constant_time_eq(a: bytes, b: bytes) -> bool:
    return len(a) == len(b) and not any(x ^ y for x, y in zip(a, b))


def _encrypt_blob(plaintext: bytes, password: bytes, salt: bytes, nonce: bytes,
                  memory_kib: int = ARGON_MEMORY_KIB) -> str:
    """Seal exactly like the app (synthetic tests / round-trips)."""
    key = _derive_key(password, salt, memory_kib)
    if _FAST_AES:
        cipher = _AES_FAST.new(key, _AES_FAST.MODE_GCM, nonce=nonce)
        cipher.update(salt)
        ciphertext, tag = cipher.encrypt_and_digest(plaintext)
    else:
        ciphertext, tag = _aes_gcm(key, nonce, salt, plaintext, decrypt=False)
    return base64.b64encode(salt + nonce + ciphertext + tag).decode("ascii")


def open_envelope_text(text: str, passwords=PASSWORDS) -> bytes:
    blob = _base64_blob(text)
    last = None
    for password in passwords:
        try:
            return _open_blob(blob, password)
        except DecodeError as exc:
            last = exc
    raise last or DecodeError("AUTH_FAILED", "El sobre no autentica.")


# ---------------------------------------------------------------- fields
_FIELD_RE = re.compile(r"[A-Za-z0-9+/]+={0,2}")


def _is_field_candidate(value) -> bool:
    # Shortest envelope is 44 bytes (empty plaintext) -> 60 Base64 chars.
    return (isinstance(value, str) and len(value) >= 60
            and _FIELD_RE.fullmatch(value.strip()) is not None)


def _try_field(value: str):
    try:
        blob = base64.b64decode(value.strip(), validate=True)
    except (ValueError, binascii.Error):
        return None
    if len(blob) < 44:
        return None
    try:
        return _open_blob(blob, BUNDLED_PASSWORD).decode("utf-8")
    except (DecodeError, UnicodeError):
        return None


def decode_fields(doc, workers: int = 8):
    """Open every inner field envelope; return (doc, stats).

    Generic recursive scan (no whitelist): unknown keys are preserved and
    scanned too. Values that do not authenticate stay as-is and are
    counted as sealed; nothing is dropped or invented.
    """
    stats = {"field_candidates": 0, "field_opened": 0, "field_sealed": 0,
             "field_unique": 0, "fast_argon2": _FAST_ARGON2}
    attempted = set()
    first_pass = True
    for _ in range(3):  # allow one nested layer, never loop forever
        locations = []

        def collect(node):
            if isinstance(node, dict):
                for item in node.values():
                    collect(item)
            elif isinstance(node, list):
                for item in node:
                    collect(item)
            elif _is_field_candidate(node) and node not in attempted:
                locations.append(node)
        collect(doc)
        if not locations:
            break
        unique = list(dict.fromkeys(locations))
        attempted.update(unique)
        if not _FAST_ARGON2:
            # Pure Python would need ~15-20 s per envelope: report sealed.
            if first_pass:
                stats["field_candidates"] += len(locations)
                stats["field_unique"] += len(unique)
                stats["field_sealed"] += len(locations)
            break
        with ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
            opened = dict(zip(unique, pool.map(_try_field, unique)))
        if first_pass:
            stats["field_candidates"] += len(locations)
            stats["field_unique"] += len(unique)
            stats["field_opened"] += sum(
                1 for value in locations if opened[value] is not None)
            stats["field_sealed"] += sum(
                1 for value in locations if opened[value] is None)
        if all(value is None for value in opened.values()):
            break

        def apply(node):
            if isinstance(node, dict):
                return {key: apply(item) for key, item in node.items()}
            if isinstance(node, list):
                return [apply(item) for item in node]
            if isinstance(node, str) and opened.get(node) is not None:
                return opened[node]
            return node
        doc = apply(doc)
        first_pass = False
    return doc, stats


# ---------------------------------------------------------------- catalog
def _catalog_json(plaintext: bytes) -> dict:
    try:
        doc = json.loads(plaintext.decode("utf-8"))
    except (UnicodeError, ValueError) as exc:
        raise DecodeError("FORMAT_ERROR", "El catálogo no es JSON UTF-8.") from exc
    if not isinstance(doc, dict) or not isinstance(doc.get("Servers"), list) \
            or not isinstance(doc.get("Networks"), list):
        raise DecodeError("FORMAT_ERROR", "JSON sin Servers/Networks.")
    return doc


def decode_with_stats(data, *, passwords=PASSWORDS, fields: bool = True,
                      workers: int = 8):
    """Offline API: complete clear catalog dict + field stats."""
    text = _text(data)
    if text.startswith("{"):
        doc = _catalog_json(text.encode("utf-8"))
    else:
        doc = _catalog_json(open_envelope_text(text, passwords))
    if fields:
        return decode_fields(doc, workers=workers)
    return doc, {"field_candidates": 0, "field_opened": 0,
                 "field_sealed": 0, "field_unique": 0,
                 "fast_argon2": _FAST_ARGON2, "fields_skipped": True}


def decode(data, *, passwords=PASSWORDS, fields: bool = True) -> dict:
    return decode_with_stats(data, passwords=passwords, fields=fields)[0]


def count_fields(node) -> int:
    """Every key occurrence in the document (containers included)."""
    if isinstance(node, dict):
        return sum(1 + count_fields(item) for item in node.values())
    if isinstance(node, list):
        return sum(count_fields(item) for item in node)
    return 0


def summary(doc: dict, stats: dict | None = None) -> dict:
    result = {
        "Version": doc.get("Version"),
        "servers": len(doc.get("Servers", [])),
        "networks": len(doc.get("Networks", [])),
        "field_occurrences": count_fields(doc),
        "top_keys": list(doc.keys()),
    }
    if stats is not None:
        result["fields"] = stats
    return result


def run(data) -> str | None:
    """Worker contract: complete JSON text, or None if not a catalog."""
    try:
        doc = decode(data)
    except Exception:
        return None
    return json.dumps(doc, ensure_ascii=False, allow_nan=False)


def fetch_catalog(url: str = CATALOG_URL, attempts: int = 6) -> bytes:
    """Exact app request: GET + User-Agent, keep-alive, chunked-safe."""
    parts = urlsplit(url)
    if parts.scheme != "https" or not parts.hostname:
        raise DecodeError("FORMAT_ERROR", "URL de catálogo no válida.")
    path = parts.path or "/"
    if parts.query:
        path += "?" + parts.query
    proxy = os.environ.get("https_proxy") or os.environ.get("HTTPS_PROXY")
    last_error = None
    for _ in range(attempts):
        try:
            if proxy:
                proxy_parts = urlsplit(proxy)
                conn = HTTPSConnection(proxy_parts.hostname,
                                       proxy_parts.port or 8080, timeout=60,
                                       context=ssl.create_default_context())
                headers = {}
                if proxy_parts.username:
                    auth = f"{proxy_parts.username}:{proxy_parts.password or ''}"
                    headers["Proxy-Authorization"] = "Basic " + base64.b64encode(
                        auth.encode()).decode()
                conn.set_tunnel(parts.hostname, parts.port or 443, headers)
            else:
                conn = HTTPSConnection(parts.hostname, parts.port or 443,
                                       timeout=60,
                                       context=ssl.create_default_context())
            conn.request("GET", path, headers={
                "User-Agent": USER_AGENT,
                "Accept-Encoding": "identity",
                "Connection": "keep-alive",
            })
            response = conn.getresponse()
            body = response.read()
            conn.close()
            if response.status != 200:
                raise DecodeError("HTTP_ERROR",
                                  f"El catálogo respondió HTTP {response.status}.")
            if body:
                return body
            last_error = DecodeError("HTTP_ERROR", "Respuesta vacía.")
        except (HTTPException, IncompleteRead, OSError) as exc:
            last_error = exc
    raise DecodeError("HTTP_ERROR", f"No se pudo descargar el catálogo: {last_error}")


def bundled_catalog(apks_path) -> bytes:
    """assets/configfile.json from a .apks bundle or a plain base.apk."""
    with zipfile.ZipFile(apks_path) as bundle:
        names = bundle.namelist()
        if BUNDLED_ASSET in names:
            return bundle.read(BUNDLED_ASSET)
        for name in names:
            if name.endswith(".apk"):
                import io
                with zipfile.ZipFile(io.BytesIO(bundle.read(name))) as apk:
                    if BUNDLED_ASSET in apk.namelist():
                        return apk.read(BUNDLED_ASSET)
    raise DecodeError("FORMAT_ERROR", "Sin assets/configfile.json en el paquete.")


def _self_test() -> int:
    cases = []

    def check(name, ok):
        cases.append((name, bool(ok)))

    # RFC 9106-style sanity via a small-memory round-trip (fast, pure path).
    doc = {"Version": "9.99", "Servers": [{"Name": "S"}],
           "Networks": [{"Name": "N", "Payload": "x"}]}
    raw = json.dumps(doc).encode()
    for label, password in (("current", CATALOG_PASSWORD),
                            ("legacy", BUNDLED_PASSWORD)):
        blob = _encrypt_blob(raw, password, b"\x01" * 16, b"\x02" * 12,
                             memory_kib=64)
        # decode() uses the real m=8192; open the small blob directly.
        check(f"round-trip envelope ({label})",
              json.loads(_open_blob(base64.b64decode(blob), password,
                                    memory_kib=64)) == doc)
    check("field candidate shape", _is_field_candidate("A" * 60)
          and not _is_field_candidate("short"))
    check("count_fields", count_fields(doc) == 6)
    passed = sum(1 for _, ok in cases if ok)
    print(json.dumps({"self_test": "pass" if passed == len(cases) else "fail",
                      "passed": passed, "total": len(cases),
                      "cases": [name for name, _ in cases]}))
    return 0 if passed == len(cases) else 1


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("file", nargs="?", type=Path, help="Respuesta guardada")
    source.add_argument("--url", action="store_true", help="Descargar el catálogo vivo")
    source.add_argument("--apks", type=Path, help="Asset incrustado de un .apks/.apk")
    source.add_argument("--stdin", action="store_true")
    source.add_argument("--self-test", action="store_true")
    parser.add_argument("--summary", action="store_true",
                        help="Solo versión y recuentos, sin valores")
    parser.add_argument("--no-fields", action="store_true",
                        help="No abrir los sobres de campo internos")
    parser.add_argument("-o", "--output", type=Path,
                        help="Guardar JSON completo; no sobrescribe")
    args = parser.parse_args(argv)
    if args.self_test:
        return _self_test()
    try:
        if args.url:
            raw, passwords = fetch_catalog(), PASSWORDS
        elif args.apks:
            raw = bundled_catalog(args.apks)
            passwords = (BUNDLED_PASSWORD, CATALOG_PASSWORD)
        elif args.stdin:
            raw, passwords = sys.stdin.buffer.read(MAX_BYTES + 1), PASSWORDS
        else:
            raw, passwords = args.file.read_bytes(), PASSWORDS
        doc, stats = decode_with_stats(raw, passwords=passwords,
                                       fields=not args.no_fields)
        rendered = json.dumps(summary(doc, stats) if args.summary else doc,
                              ensure_ascii=False, indent=2,
                              allow_nan=False) + "\n"
        if args.output:
            with open(args.output, "x", encoding="utf-8") as handle:
                handle.write(rendered)
            os.chmod(args.output, 0o600)
        else:
            sys.stdout.write(rendered)
        return 0
    except DecodeError as exc:
        print(json.dumps({"error": exc.code, "message": str(exc)},
                         ensure_ascii=False), file=sys.stderr)
        return 1
    except OSError:
        print(json.dumps({"error": "IO_ERROR",
                          "message": "No se pudo leer o escribir el archivo."}),
              file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
