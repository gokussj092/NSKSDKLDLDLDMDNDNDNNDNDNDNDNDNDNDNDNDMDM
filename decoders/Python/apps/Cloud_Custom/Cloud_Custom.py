#!/usr/bin/env python3
"""
Cloud Custom 2.0.0 (org.cloudcustom.com, versionCode 2) codec.

Distinct app from Custom (xyz.arjienx.custom, .cst/CST1) and from
HTTP Custom: own package, own .cld file format and own public
catalog. Verified statically from the supplied .apks and against
the live catalog bodies on 2026-12-18.

File (.cld): text = Base64(TCC3 blob). TCC3 header is
"TCC3" | flags | PBKDF2 iterations (BE32) | salt[16] | nonce[12],
then AES-256-GCM with the 37-byte header as AAD. Flags: 1 =
password, 2 = bound to the official signing certificate, 4 = link
key (cloud IDs only). The app secret is SHA-256 over a domain
string plus XOR-unmasked constant tables from the APK; the bound
variant mixes in the official certificate SHA-256 (also a constant
in the APK). TCC2 (older exports) is the same idea with a 33-byte
header and 100k PBKDF2 iterations. Plaintext is the profile JSON.
A password export keeps the public metadata fields outside and
seals the rest in "sealed" (another TCC3 blob, password flag);
configPassword is then "*". Legacy non-TCC files fall back to
AES-256-CBC with a fixed key/IV from the APK, as in the app.

Text: "cld." + Base64url(gzip(JSON envelope)) is the offline share
code; the envelope "data" is the .cld text above. Cloud IDs
(gh-<uuid>, dp-<id>, bare jsonblob id, optional ".<link key>"
suffix) need a network fetch and are NOT decoded here.

Catalog: two private GitHub repos read with the app token
(custom-codes1/public = user public configs, custom-codes1/servers
= operator servers). The broker expands the two directory listings
and fetches every .json file; decode_catalog_bundle() opens each
entry (public "data"/"cloud" payloads and server "cred" blobs are
TCC blobs) with a generic recursive scan. Result JSON carries
only decrypted data: no download URLs, no token.

Stdlib only. A field that stays sealed (password/link-key) is left
encoded and reported in decryptionStatus (partial honest).
"""
from __future__ import annotations

import argparse
import base64
import gzip
import hashlib
import hmac
import json
import math
import re
import sys

MAX_BYTES = 8 * 1024 * 1024
MAX_DEPTH = 64
MAX_NODES = 1_000_000

# TCC constant tables (APK format constants, XOR-masked in pairs).
_E = bytes([x & 0xFF for x in (-36, 76, 14, 66, -52, -104, -68, -6, 44, -118, -41, -95, -76, -58, -122, -8, -95, -106, -69, 45, -31, 13, 65, -54, -3, -21, 10, -114, -79, 91, 45, -57)])
_F = bytes([x & 0xFF for x in (-40, -78, 123, 99, -7, 14, -23, 100, -77, 71, -89, 97, -59, 122, 93, -113, 100, -31, 82, -45, 58, 120, -23, -84, -98, 6, 79, -95, -114, 81, -126, -44)])
_G = bytes([x & 0xFF for x in (111, 115, -48, 73, 97, -119, 37, -99, 65, 92, -73, -92, 17, -56, 49, -98, 54, -119, 48, -75, -6, -2, 5, 93, -32, 16, 119, -63, -30, -16, -18, -41)])
_H = bytes([x & 0xFF for x in (59, 30, -104, -24, -105, -11, -126, -68, -120, -68, 79, 64, -27, -17, 55, -71, -33, -110, 98, 42, 93, -78, 55, -115, -78, 58, 27, 127, 101, -59, 19, 15)])
_I = bytes([x & 0xFF for x in (117, -30, 39, -115, 60, -7, -60, 83, 101, -90, -70, -41, 6, 4, 30, 47, 117, 14, -59, 84, -49, -42, 52, 42, -76, 63, 55, 33, 86, 121, 28, -66)])
_J = bytes([x & 0xFF for x in (48, 6, -84, 44, -51, 43, 32, -20, -39, -90, -50, -11, -28, -102, -24, -49, -55, 9, -89, 75, 5, 9, -85, -16, 104, -120, 35, 71, 58, 27, 44, -5)])
_K = bytes([x & 0xFF for x in (32, -74, -53, -15, 62, 121, 86, 121, -83, -111, 52, -107, 45, 76, -83, -106, 64, 96, 36, 78, -8, -17, 44, 20, -80, 41, -77, 127, -7, 35, -55, -75)])
_L = bytes([x & 0xFF for x in (-106, -24, 69, 100, -78, -82, -56, 15, -115, 64, -49, 61, 12, -40, -16, 97, 120, -55, -68, -125, 109, 70, 94, 71, 37, -91, -123, 75, 29, 18, 9, 81)])
_M = bytes([x & 0xFF for x in (46, 2, 15, 53, -40, 4, -117, 111, 51, -26, 35, -13, -96, 90, -106, -41, 47, -77, -128, -79, -41, 3, -98, -40, 2, 127, -65, 74, -11, -89, -120, 75)])
# Official signing-certificate SHA-256 (constant in the APK; the
# "bound" flag mixes it into the secret).
_CERT_SHA256 = bytes.fromhex(
    "e86c2725e292fa12a9534e599624ed7712d38b6e7fc585347ed531cbb8bafcbd")
# Legacy CBC fallback key material (binary-string constant in the APK).
_LEGACY_KEY = hashlib.sha256(
    ("110101 110100 101100 110101 110001 101100 110101 110100 101100 "
     "110101 110110 101100 110101 110100 101100 110100 111001 101100 "
     "110101 110100 101100 110101 110010 101100 110101 110100 101100 "
     "110101 110010 101100 110101 110100 101100 110101 110011 101100 "
     "110101 110101 101100 110101 110100 101100 110101 110101 101100 "
     "110110 110101 101100 110101 110000 101100 110100 111000 101100 "
     "110011 110010 101100 100000 ").encode("utf-8")).digest()

_B64_RE = re.compile(r"[A-Za-z0-9+/]+={0,2}\Z")
_PUBLIC_FIELDS = ("cloudExportOption", "importLimit", "expirationDate",
                  "isDeviceID", "DeviceID", "isLockProvider", "ProviderName",
                  "ProviderCodes", "ProviderCode", "configFilename",
                  "fileName", "CreatorFile", "Community", "isServerDisabled",
                  "ServerDisabledMessage", "ServerMsgMode")


class DecodeError(ValueError):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code


def _text(data) -> str:
    if not isinstance(data, (bytes, str)):
        raise DecodeError("FORMAT_ERROR", "Se esperaba texto o bytes UTF-8.")
    if len(data) > MAX_BYTES:
        raise DecodeError("SIZE_LIMIT", "La entrada supera el límite.")
    try:
        value = data.decode("utf-8-sig") if isinstance(data, bytes) \
            else data.removeprefix("\ufeff")
    except UnicodeError as exc:
        raise DecodeError("FORMAT_ERROR", "La entrada no es UTF-8.") from exc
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



# ------------------------------------------------------------- GCM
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


def _gcm_tag(key: bytes, nonce: bytes, ciphertext: bytes,
             aad: bytes = b"") -> bytes:
    h = int.from_bytes(_aes_encrypt_block(key, bytes(16)), "big")
    lengths = (len(aad) * 8).to_bytes(8, "big") + \
        (len(ciphertext) * 8).to_bytes(8, "big")
    pad = lambda b: b + bytes(-len(b) % 16)
    s = _ghash(h, pad(aad) + pad(ciphertext) + lengths)
    return bytes(a ^ b for a, b in zip(
        _aes_encrypt_block(key, nonce + (1).to_bytes(4, "big")),
        s.to_bytes(16, "big")))


def _aes_gcm_decrypt(key: bytes, nonce: bytes, ciphertext: bytes,
                     tag: bytes, aad: bytes = b"") -> bytes:
    if _gcm_tag(key, nonce, ciphertext, aad) != tag:
        raise ValueError("GCM tag")
    return _gcm_crypt(key, nonce, ciphertext)


def _aes_gcm_encrypt(key: bytes, nonce: bytes, plaintext: bytes,
                     aad: bytes = b"") -> bytes:
    ciphertext = _gcm_crypt(key, nonce, plaintext)
    return ciphertext + _gcm_tag(key, nonce, ciphertext, aad)


def _aes_cbc_encrypt(key: bytes, iv: bytes, plaintext: bytes) -> bytes:
    pad = 16 - len(plaintext) % 16
    data = plaintext + bytes([pad]) * pad
    out, prev = bytearray(), iv
    for i in range(0, len(data), 16):
        prev = _aes_encrypt_block(
            key, bytes(a ^ b for a, b in zip(data[i:i + 16], prev)))
        out += prev
    return bytes(out)



# ---------------------------------------------------------------- TCC
def _app_secret(version: int) -> bytes:
    if version == 2:
        domain, tables, mask = b"tcc2-app-secret", (_F, _G, _H), _E
    else:
        domain, tables, mask = b"tcc3-app-secret", (_J, _K, _L, _M), _I
    digest = hashlib.sha256(domain)
    for table in tables:
        digest.update(bytes(a ^ b for a, b in zip(table, mask)))
    return digest.digest()


def _hkdf(info: bytes, salt: bytes, ikm: bytes) -> bytes:
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    return hmac.new(prk, info + b"\x01", hashlib.sha256).digest()


def tcc_version(blob: bytes) -> int:
    if len(blob) > 53 and blob[:4] == b"TCC3":
        return 3
    if len(blob) > 49 and blob[:4] == b"TCC2":
        return 2
    return 0


def tcc_decrypt(blob: bytes, password: str | None = None,
                link_key: bytes | None = None) -> bytes:
    version = tcc_version(blob)
    if not version:
        raise DecodeError("FORMAT_ERROR", "No es un blob TCC2/TCC3.")
    flags = blob[4]
    has_password = bool(flags & 1)
    bound = bool(flags & 2)
    has_link = version == 3 and bool(flags & 4)
    if version == 2 and flags & ~3:
        raise DecodeError("FORMAT_ERROR", "Flags TCC2 desconocidos.")
    if version == 3 and flags & ~7:
        raise DecodeError("FORMAT_ERROR", "Flags TCC3 desconocidos.")
    secret = _app_secret(version)
    if bound:
        secret = hashlib.sha256(
            (b"tcc3-bound" if version == 3 else b"tcc2-bound")
            + secret + _CERT_SHA256).digest()
    if has_link and (link_key is None or len(link_key) != 16):
        raise DecodeError("LINK_KEY_REQUIRED",
                          "Falta la clave del enlace (código tras el punto).")
    if has_password and not password:
        raise DecodeError("PASSWORD_REQUIRED",
                          "La configuración está protegida con contraseña.")
    if version == 3:
        iterations = int.from_bytes(blob[5:9], "big")
        if has_password and not 100_000 <= iterations <= 2_000_000:
            raise DecodeError("FORMAT_ERROR", "Iteraciones PBKDF2 no válidas.")
        if not has_password and iterations != 0:
            raise DecodeError("FORMAT_ERROR", "Iteraciones PBKDF2 no válidas.")
        header_len, salt = 37, blob[9:25]
        nonce = blob[25:37]
        ikm = secret
        if has_password:
            ikm += hashlib.pbkdf2_hmac(
                "sha256", password.encode("utf-8"), salt, iterations, 32)
        if has_link:
            ikm += link_key
        key = _hkdf(b"tcc3|aes256gcm", salt, ikm)
    else:
        header_len, salt = 33, blob[5:21]
        nonce = blob[21:33]
        ikm = secret
        if has_password:
            ikm += hashlib.pbkdf2_hmac(
                "sha256", password.encode("utf-8"), salt, 100_000, 32)
        key = _hkdf(b"tcc2|aes256gcm", salt, ikm)
    try:
        return _aes_gcm_decrypt(key, nonce, blob[header_len:-16],
                                blob[-16:], blob[:header_len])
    except ValueError as exc:
        raise DecodeError(
            "AUTH_FAILED" if has_password else "FORMAT_ERROR",
            "Contraseña incorrecta o datos alterados." if has_password
            else "El blob TCC no autentica.") from exc


def tcc_encrypt(plaintext: bytes, password: str | None = None,
                salt: bytes = bytes(16), nonce: bytes = bytes(12),
                bound: bool = True) -> bytes:
    """Synthetic TCC3 writer (tests only; mirrors the app export)."""
    flags = (1 if password else 0) | (2 if bound else 0)
    iterations = 300_000 if password else 0
    header = (b"TCC3" + bytes([flags])
              + iterations.to_bytes(4, "big") + salt + nonce)
    secret = _app_secret(3)
    if bound:
        secret = hashlib.sha256(b"tcc3-bound" + secret
                                + _CERT_SHA256).digest()
    ikm = secret
    if password:
        ikm += hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"),
                                   salt, iterations, 32)
    key = _hkdf(b"tcc3|aes256gcm", salt, ikm)
    return header + _aes_gcm_encrypt(key, nonce, plaintext, header)


# ------------------------------------------------------------- scanning
def _printable(text: str) -> bool:
    return all(c.isprintable() or c in "\n\r\t" for c in text)


def _b64_blob(value: str) -> bytes | None:
    compact = "".join(value.split())
    if len(compact) < 56 or len(compact) % 4 or not _B64_RE.match(compact):
        return None
    try:
        return base64.b64decode(compact, validate=True)
    except Exception:
        return None


def _open_string(value: str, password: str | None) -> str | None:
    """Open one TCC blob string; None when it is not one / stays sealed."""
    blob = _b64_blob(value)
    if blob is None or not tcc_version(blob):
        return None
    try:
        text = tcc_decrypt(blob, password=password).decode("utf-8")
    except Exception:
        return None
    return text if _printable(text) else None


def _is_tcc_string(value) -> bool:
    if not isinstance(value, str):
        return False
    blob = _b64_blob(value)
    return blob is not None and bool(tcc_version(blob))


def scan_fields(doc, password: str | None = None):
    """Generic recursive scan: every TCC blob string, no whitelist.

    Returns (doc, stats). Sealed blobs stay encoded and are listed.
    """
    stats = {"locations": 0, "decoded": 0, "failed": 0, "failed_fields": []}
    cache: dict[str, str | None] = {}

    def walk(node, where):
        if isinstance(node, dict):
            return {k: walk(v, f"{where}.{k}" if where else str(k))
                    for k, v in node.items()}
        if isinstance(node, list):
            return [walk(v, f"{where}[{i}]") for i, v in enumerate(node)]
        if isinstance(node, str) and node:
            if _is_tcc_string(node):
                stats["locations"] += 1
                if node not in cache:
                    cache[node] = _open_string(node, password)
                opened = cache[node]
                if opened is None:
                    stats["failed_fields"].append(where)
                    return node
                stats["decoded"] += 1
                return walk(opened, where)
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
    return result, stats


def _validate(doc):
    pending, count = [(doc, 0)], 0
    while pending:
        value, depth = pending.pop()
        count += 1
        if depth > MAX_DEPTH or count > MAX_NODES:
            raise DecodeError("SIZE_LIMIT", "JSON demasiado complejo.")
        if isinstance(value, dict):
            pending.extend((v, depth + 1) for v in value.values())
        elif isinstance(value, list):
            pending.extend((v, depth + 1) for v in value)
        elif isinstance(value, float) and not math.isfinite(value):
            raise DecodeError("FORMAT_ERROR", "Número JSON no finito.")
    return doc


def _json_doc(text: str) -> dict:
    try:
        doc = json.loads(text)
    except Exception as exc:
        raise DecodeError("FORMAT_ERROR", "El contenido no es JSON.") from exc
    if not isinstance(doc, dict) or not doc:
        raise DecodeError("FORMAT_ERROR", "Se esperaba un objeto JSON.")
    return _validate(doc)


def _finish(doc: dict, password: str | None) -> dict:
    """Open the sealed inner part + generic scan; honest partial."""
    sealed = doc.get("sealed")
    if isinstance(sealed, str) and sealed:
        blob = _b64_blob(sealed)
        if blob is not None and tcc_version(blob):
            if not password:
                raise DecodeError(
                    "PASSWORD_REQUIRED",
                    "La configuración está protegida con contraseña.")
            inner = _json_doc(tcc_decrypt(blob, password=password)
                              .decode("utf-8"))
            merged = {k: v for k, v in doc.items() if k != "sealed"}
            merged.update(inner)
            if merged.get("configPassword") == "*":
                merged["configPassword"] = ""
            doc = merged
    elif isinstance(doc.get("configPassword"), str) \
            and doc["configPassword"] not in ("", "*"):
        # Plain-text gate (older exports): verify, never invent access.
        if not password:
            raise DecodeError("PASSWORD_REQUIRED",
                              "La configuración pide contraseña.")
        if not hmac.compare_digest(doc["configPassword"], password):
            raise DecodeError("AUTH_FAILED", "Contraseña incorrecta.")
    result, stats = scan_fields(doc, password=password)
    if stats["failed"]:
        result["decryptionStatus"] = {
            "complete": False, "unresolvedFields": stats["failed"],
            "locations": stats["failed_fields"]}
    return result


# ------------------------------------------------------------- routes
def decode_file_text(text: str, password: str | None = None,
                     link_key: bytes | None = None) -> dict:
    compact = "".join(text.split()).strip("\ufeff\u200b")
    if not compact:
        raise DecodeError("FORMAT_ERROR", "El archivo está vacío.")
    if compact.startswith("{"):
        return _finish(_json_doc(compact), password)
    blob = _b64_blob(compact)
    if blob is not None and tcc_version(blob):
        plain = tcc_decrypt(blob, password=None, link_key=link_key)
        return _finish(_json_doc(plain.decode("utf-8")), password)
    if blob is not None:
        # Legacy AES-256-CBC fallback, exactly as the app import.
        try:
            plain = _aes_cbc_decrypt(_LEGACY_KEY, bytes(16), blob)
            return _finish(_json_doc(plain.decode("utf-8")), password)
        except DecodeError:
            raise
        except Exception:
            pass
    raise DecodeError("FORMAT_ERROR",
                      "No es un archivo .cld válido de Cloud Custom.")


def decode(data, password: str | None = None) -> dict:
    """File route (.cld) and offline text route (cld. share code)."""
    text = _text(data)
    if text.lower().startswith("cld."):
        return decode_text(text, password=password)
    return decode_file_text(text, password=password)


def decode_text(text: str, password: str | None = None) -> dict:
    value = "".join(_text(text).split())
    if not value.lower().startswith("cld."):
        raise DecodeError("FORMAT_ERROR", "No es un código cld. válido.")
    payload = value[4:]
    try:
        raw = base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4))
        envelope = _json_doc(gzip.decompress(raw).decode("utf-8"))
    except DecodeError:
        raise
    except Exception as exc:
        raise DecodeError("FORMAT_ERROR",
                          "El código cld. está incompleto o dañado.") from exc
    if envelope.get("app") == "cld-cloud" and isinstance(
            envelope.get("data"), str):
        result = decode_file_text(envelope["data"], password=password)
        meta = {k: v for k, v in envelope.items() if k != "data"}
        if meta:
            result = {"cloudEnvelope": meta, "config": result}
        return result
    return _finish(envelope, password)


def decode_catalog_entry(entry: dict, password: str | None = None) -> dict:
    """One public/server catalog JSON, all fields opened, data only."""
    doc = {k: v for k, v in entry.items()
           if k not in ("download_url", "html_url", "git_url", "url",
                        "sha", "_sha", "_serverTime")}
    result, stats = scan_fields(doc, password=password)
    # Public "data" is the .cld text: replace it with the opened
    # profile so no encoded blob remains when it opens.
    data = result.get("data")
    if isinstance(data, str) and _is_tcc_string(data):
        pass  # sealed (password/link-key): stays, reported below
    elif isinstance(data, str) and data.strip().startswith("{"):
        try:
            result["data"] = _finish(_json_doc(data), password)
        except DecodeError:
            pass
    if stats["failed"]:
        result["decryptionStatus"] = {
            "complete": False, "unresolvedFields": stats["failed"],
            "locations": stats["failed_fields"]}
    return result


def decode_catalog_bundle(bundle: dict) -> dict:
    """Broker bundle: {public: [entry...], servers: [entry...]}.

    Each entry is {name, content} with content the file JSON text.
    """
    out: dict = {}
    total = opened = sealed = 0
    for source in ("public", "servers"):
        entries = []
        for item in bundle.get(source) or []:
            content = item.get("content") if isinstance(item, dict) else None
            if isinstance(content, str):
                try:
                    content = json.loads(content)
                except Exception:
                    content = None
            if not isinstance(content, dict):
                entries.append({"name": item.get("name"),
                                "status": "UNREADABLE"})
                sealed += 1
                continue
            decoded = decode_catalog_entry(content)
            decoded = {"fileName": item.get("name"), **decoded}
            entries.append(decoded)
            total += 1
            status = decoded.get("decryptionStatus")
            if status and not status.get("complete", True):
                sealed += status.get("unresolvedFields", 0)
            else:
                opened += 1
        out[source] = entries
    out["counts"] = {"entries": total, "completeEntries": opened,
                     "sealedFields": sealed}
    if sealed:
        out["decryptionStatus"] = {"complete": False,
                                   "unresolvedFields": sealed}
    return out


def decode_catalog(payload) -> dict:
    """Catalog route: broker bundle JSON (see decode_catalog_bundle)."""
    if isinstance(payload, (bytes, str)):
        payload = json.loads(_text(payload))
    if not isinstance(payload, dict):
        raise DecodeError("FORMAT_ERROR", "Bundle de catálogo no válido.")
    return decode_catalog_bundle(payload)


# ------------------------------------------------------------- synthetic
def _synthetic(password: str | None = None) -> str:
    profile = {"configFilename": "synthetic.cld", "CreatorFile": "test",
               "Server": "example.invalid", "ServerPort": "443",
               "Payload": "GET / HTTP/1.1[crlf]Host: example.invalid",
               "SNI": "example.invalid", "username": "u", "password": "p"}
    if password:
        public = {k: profile[k] for k in ("configFilename", "CreatorFile")}
        inner = {k: v for k, v in profile.items() if k not in public}
        sealed = base64.b64encode(tcc_encrypt(
            json.dumps(inner).encode(), password=password,
            salt=bytes(range(16)), nonce=bytes(range(12)))).decode()
        doc = {**public, "configPassword": "*", "sealed": sealed}
    else:
        doc = profile
    blob = tcc_encrypt(json.dumps(doc).encode(),
                       salt=bytes(range(16, 32)), nonce=bytes(range(12, 24)))
    return base64.b64encode(blob).decode()


def _self_test() -> str:
    plain = decode(_synthetic())
    assert plain["Server"] == "example.invalid" and "decryptionStatus" not in plain
    try:
        decode(_synthetic("secret"))
        raise AssertionError("password gate missing")
    except DecodeError as exc:
        assert exc.code == "PASSWORD_REQUIRED"
    opened = decode(_synthetic("secret"), password="secret")
    assert opened["Payload"].startswith("GET /") and "sealed" not in opened
    envelope = {"app": "cld-cloud", "v": 1, "data": _synthetic()}
    code = "cld." + base64.urlsafe_b64encode(
        gzip.compress(json.dumps(envelope).encode())).decode().rstrip("=")
    assert decode_text(code)["config"]["SNI"] == "example.invalid"
    return "Cloud Custom self-test OK"


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Cloud Custom 2.0.0 decoder")
    parser.add_argument("path", nargs="?", help=".cld file / bundle JSON")
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args(argv)
    if args.self_test:
        print(_self_test())
        return 0
    if not args.path:
        parser.error("path required")
    with open(args.path, "rb") as handle:
        raw = handle.read()
    try:
        text = raw.decode("utf-8-sig").strip()
        if text.startswith("{") and '"public"' in text[:200]:
            result = decode_catalog(raw)
        else:
            result = decode(raw)
    except DecodeError as exc:
        print(json.dumps({"status": "error", "code": exc.code,
                          "message": str(exc)}, ensure_ascii=False))
        return 3 if exc.code in ("PASSWORD_REQUIRED", "AUTH_FAILED") else 1
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
