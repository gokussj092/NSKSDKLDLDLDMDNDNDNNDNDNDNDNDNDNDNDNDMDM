"""MAYA TUN PRO 43.0 (43) live catalog, ``.maya`` files and ``maya://``.

Standard library only (revalidated 2026-12-18 against the 43.0/code 43
APKS ``maya.tun.udp``; the previous revision needed ``cryptography``
and the shared ``_noobcrypt`` module). No new crypto is invented: the
NoobCrypt primitives are exactly the ones reverse-engineered from the
43.0 build and verified against the bundled catalog
(``res/raw/noobdev.js``) and, on 2026-11-22, against the live catalog:

- Outer catalog layer (NoobCrypt mode 5): Base64 -> AES-256-XTS,
  tweak = first 16 bytes, ciphertext = the rest (ciphertext stealing
  for the final partial block). The 64-byte XTS key is derived in
  native code from masked blocks in ``libovpn3.so`` ``.rodata``; the
  derived key is embedded below as ``XTS_KEY_HEX``.
- Inner string fields (modes 0 / 1 / 4) use the 32-byte ``maya`` key
  (``MAYA_KEY_HEX``, byte-identical to ``decoders/Python/_noobcrypt.py``
  ``KEYS["maya"]`` and to the 43.0 native derivation). Mode 0 is
  AES-256-GCM, Base64(nonce[12] + ciphertext + tag[16]); modes 1/4 are
  AES-256-CBC, Base64(IV[16] + ciphertext), PKCS#7 (or trailing
  newline/NUL) padding. GCM is tried first (its tag authenticates),
  then CBC with a printability + re-encryption check.
- ``.maya`` files: Base64 -> AES-256-CBC (IV prefix) -> JSON, inner
  fields mode 0 (same generic scan as the catalog).
- Text links (mode 3): ``maya://`` + Base64 of the ChaCha20-Poly1305
  encryption of the ``.maya`` file bytes, envelope
  Base64(nonce[12] + ciphertext + tag[16]). No real ``maya://`` link
  or real ``.maya`` export has been supplied: both routes are
  VERIFIED_SYNTHETIC.

Generic recursive scan, no field-name whitelist: every string with
the shape of a NoobCrypt envelope, at any depth (including inside a
decrypted JSON string), is opened; a candidate that does not open
stays encoded as-is and is reported in ``decryptionStatus`` (honest
partial, never invented, never dropped). Plain look-alikes (hex,
UUIDs, ports, URLs, words, empty strings) are data, not sealed.

Result is decrypted data only: download/update APIs and ad IDs are
stripped (``_DROP_KEYS``); everything else is preserved in order,
including empty values, nulls and unknown types.

Live endpoint note (2026-12-18): ``CATALOG_URL`` now answers
HTTP 302 to a YouTube video for every User-Agent tried (plain, app
name, Dalvik, okhttp, browser), so the live catalog cannot be
fetched from here any more; the broker refuses redirects, so the
card fails honestly instead of serving the redirect target. The
bundled catalog in this build still opens complete (see README /
manifest). If the operator revives the endpoint the same decoder
opens it; until then the downloaded/local catalog has to come from
the phone through the channel.
"""
from __future__ import annotations

import base64
import hmac
import json
import re
import struct

MAX_BYTES = 8 * 1024 * 1024
CATALOG_URL = "https://jezvpn.xyz/api/app?json=38FD5AC7020E09D8203F"
SCHEME = "maya://"

# AES-256-XTS key (64 bytes), NoobCrypt mode 5, derived from the 43.0
# libovpn3.so .rodata. Verified against the bundled catalog and the
# 2026-11-22 live catalog (Version 1.3.41, 27 servers / 376 tweaks).
XTS_KEY_HEX = (
    "f76cece731b39b5c0c4f33824a77307dd3ff8c826e11a78f051d3699bdf78288"
    "0f33dd731fa8ed043e97f8c20aa45186ce9efd3108dceabf8b5ef74a76a96048"
)

# NoobCrypt mode-0/1/3/4 key ("maya"), 32 bytes. Byte-identical to
# decoders/Python/_noobcrypt.py KEYS["maya"]; embedded here so this
# module is standard-library only and does not import the shared
# module (which still needs Crypto/cryptography for the frozen C0
# .maya route, kept as engine fallback).
MAYA_KEY_HEX = "360b82639d6fb4642dc69a1e7b9c720644f9227c7c2f1cc6da14ba9a7dcfead0"
MAYA_KEY = bytes.fromhex(MAYA_KEY_HEX)

# Result-only rule: download/update APIs and ad IDs never leave in
# the result JSON. Names are matched case-insensitively, at any depth.
_DROP_KEYS = frozenset({
    "defupdateurl", "updateurl", "update_url", "update_api",
    "downloadurl", "download_url", "download_api", "auth_api",
    "notice_api", "banner_ad", "interstitial_ad", "rewarded_ad",
    "rewarded_int_ad", "app_open_ad", "native_ad", "admob",
    "bannerad", "interstitialad", "rewardedad",
    # Names seen in the 43.0 bundled catalog (res/raw/noobdev.js):
    "updater", "banner_id", "interstitial_id", "rewardad_id",
    "rewardinter_id", "appopenad",
})


class DecodeError(ValueError):
    pass


# --------------------------------------------------------------------------
# AES-256 (FIPS-197, pure standard library, round keys cached)

def _make_sbox():
    sbox = []
    for i in range(256):
        if i == 0:
            inv = 0
        else:
            inv = 0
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


def _mul_table(n):
    table = []
    for x in range(256):
        r, aa, bb = 0, x, n
        while bb:
            if bb & 1:
                r ^= aa
            aa = ((aa << 1) ^ (0x1B if aa & 0x80 else 0)) & 0xFF
            bb >>= 1
        table.append(r)
    return table


_M2, _M3 = _mul_table(2), _mul_table(3)
_M9, _M11, _M13, _M14 = (_mul_table(9), _mul_table(11),
                         _mul_table(13), _mul_table(14))
_KEY_CACHE = {}


def _round_keys(key):
    cached = _KEY_CACHE.get(key)
    if cached is not None:
        return cached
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
    rks = [[w[4 * rnd + i // 4][i % 4] for i in range(16)]
           for rnd in range(nr + 1)]
    _KEY_CACHE[key] = (rks, nr)
    return rks, nr


def _aes_encrypt_block(key, block):
    rks, nr = _round_keys(key)
    s = [b ^ k for b, k in zip(block, rks[0])]
    for rnd in range(1, nr):
        s = [_SBOX[b] for b in s]
        s = [s[0], s[5], s[10], s[15], s[4], s[9], s[14], s[3],
             s[8], s[13], s[2], s[7], s[12], s[1], s[6], s[11]]
        out = [0] * 16
        for c in range(4):
            a = s[4 * c:4 * c + 4]
            out[4 * c] = _M2[a[0]] ^ _M3[a[1]] ^ a[2] ^ a[3]
            out[4 * c + 1] = a[0] ^ _M2[a[1]] ^ _M3[a[2]] ^ a[3]
            out[4 * c + 2] = a[0] ^ a[1] ^ _M2[a[2]] ^ _M3[a[3]]
            out[4 * c + 3] = _M3[a[0]] ^ a[1] ^ a[2] ^ _M2[a[3]]
        s = [b ^ k for b, k in zip(out, rks[rnd])]
    s = [_SBOX[b] for b in s]
    s = [s[0], s[5], s[10], s[15], s[4], s[9], s[14], s[3],
         s[8], s[13], s[2], s[7], s[12], s[1], s[6], s[11]]
    return bytes(b ^ k for b, k in zip(s, rks[nr]))


def _aes_decrypt_block(key, block):
    rks, nr = _round_keys(key)
    s = [b ^ k for b, k in zip(block, rks[nr])]
    for rnd in range(nr - 1, 0, -1):
        s = [s[0], s[13], s[10], s[7], s[4], s[1], s[14], s[11],
             s[8], s[5], s[2], s[15], s[12], s[9], s[6], s[3]]
        s = [_INV_SBOX[b] for b in s]
        s = [b ^ k for b, k in zip(s, rks[rnd])]
        out = [0] * 16
        for c in range(4):
            a = s[4 * c:4 * c + 4]
            out[4 * c] = _M14[a[0]] ^ _M11[a[1]] ^ _M13[a[2]] ^ _M9[a[3]]
            out[4 * c + 1] = _M9[a[0]] ^ _M14[a[1]] ^ _M11[a[2]] ^ _M13[a[3]]
            out[4 * c + 2] = _M13[a[0]] ^ _M9[a[1]] ^ _M14[a[2]] ^ _M11[a[3]]
            out[4 * c + 3] = _M11[a[0]] ^ _M13[a[1]] ^ _M9[a[2]] ^ _M14[a[3]]
        s = out
    s = [s[0], s[13], s[10], s[7], s[4], s[1], s[14], s[11],
         s[8], s[5], s[2], s[15], s[12], s[9], s[6], s[3]]
    s = [_INV_SBOX[b] for b in s]
    return bytes(b ^ k for b, k in zip(s, rks[0]))


# --------------------------------------------------------------------------
# AES-256-GCM (NIST SP 800-38D, no AAD), AES-256-CBC, AES-256-XTS

def _gf_mul(x, y):
    z = 0
    for i in range(128):
        if (y >> (127 - i)) & 1:
            z ^= x
        x = (x >> 1) ^ (0xE1000000000000000000000000000000 if x & 1 else 0)
    return z


def _ghash(h, data):
    y = 0
    for i in range(0, len(data), 16):
        y = _gf_mul(y ^ int.from_bytes(
            data[i:i + 16].ljust(16, b"\0"), "big"), h)
    return y


def _gcm_crypt(key, nonce, data):
    out = bytearray()
    counter = 2
    for i in range(0, len(data), 16):
        keystream = _aes_encrypt_block(
            key, nonce + counter.to_bytes(4, "big"))
        chunk = data[i:i + 16]
        out += bytes(a ^ b for a, b in zip(chunk, keystream))
        counter += 1
    return bytes(out)


def _gcm_tag(key, nonce, ciphertext):
    h = int.from_bytes(_aes_encrypt_block(key, bytes(16)), "big")
    lengths = (0).to_bytes(8, "big") + (len(ciphertext) * 8).to_bytes(8, "big")
    padded = ciphertext + bytes(-len(ciphertext) % 16)
    s = _ghash(h, padded + lengths)
    return bytes(a ^ b for a, b in zip(
        _aes_encrypt_block(key, nonce + (1).to_bytes(4, "big")),
        s.to_bytes(16, "big")))


def _aes_gcm_decrypt(key, nonce, ciphertext, tag):
    if not hmac.compare_digest(_gcm_tag(key, nonce, ciphertext), tag):
        raise DecodeError("etiqueta GCM no valida")
    return _gcm_crypt(key, nonce, ciphertext)


def _aes_gcm_encrypt(key, nonce, plaintext):
    ciphertext = _gcm_crypt(key, nonce, plaintext)
    return ciphertext + _gcm_tag(key, nonce, ciphertext)


def _cbc_encrypt(key, iv, plaintext):
    out = bytearray()
    prev = iv
    for i in range(0, len(plaintext), 16):
        block = bytes(a ^ b for a, b in zip(plaintext[i:i + 16], prev))
        prev = _aes_encrypt_block(key, block)
        out += prev
    return bytes(out)


def _cbc_decrypt(key, iv, ciphertext):
    out = bytearray()
    prev = iv
    for i in range(0, len(ciphertext), 16):
        block = ciphertext[i:i + 16]
        out += bytes(a ^ b for a, b in
                     zip(_aes_decrypt_block(key, block), prev))
        prev = block
    return bytes(out)


def _xts_tweak_next(tweak):
    # Multiply by x in GF(2^128), little-endian, poly x^128+x^7+x^2+x+1.
    carry = 0
    out = bytearray(16)
    for i in range(16):
        out[i] = ((tweak[i] << 1) | carry) & 0xFF
        carry = tweak[i] >> 7
    if carry:
        out[0] ^= 0x87
    return bytes(out)


def _xts_crypt(key, tweak, data, encrypt):
    """AES-XTS with ciphertext stealing (IEEE 1619)."""
    if len(data) < 16:
        raise DecodeError("datos XTS demasiado cortos")
    key1, key2 = key[:32], key[32:]
    tweak = _aes_encrypt_block(key2, tweak)
    full, rem = divmod(len(data), 16)
    blocks = full if rem == 0 else full - 1
    out = bytearray()
    for i in range(blocks):
        block = data[16 * i:16 * i + 16]
        mixed = bytes(a ^ b for a, b in zip(block, tweak))
        done = (_aes_encrypt_block(key1, mixed) if encrypt
                else _aes_decrypt_block(key1, mixed))
        out += bytes(a ^ b for a, b in zip(done, tweak))
        tweak = _xts_tweak_next(tweak)
    if rem:
        # Final partial block: CTS swaps the last two blocks.
        last_full = data[16 * blocks:16 * blocks + 16]
        partial = data[16 * blocks + 16:]
        tweak_next = _xts_tweak_next(tweak)
        if encrypt:
            mixed = bytes(a ^ b for a, b in zip(last_full, tweak))
            cc = bytes(a ^ b for a, b in
                       zip(_aes_encrypt_block(key1, mixed), tweak))
            padded = partial + cc[rem:]
            mixed2 = bytes(a ^ b for a, b in zip(padded, tweak_next))
            dd = bytes(a ^ b for a, b in
                       zip(_aes_encrypt_block(key1, mixed2), tweak_next))
            out += dd + cc[:rem]
        else:
            mixed = bytes(a ^ b for a, b in zip(last_full, tweak_next))
            pp = bytes(a ^ b for a, b in
                       zip(_aes_decrypt_block(key1, mixed), tweak_next))
            padded = partial + pp[rem:]
            mixed2 = bytes(a ^ b for a, b in zip(padded, tweak))
            qq = bytes(a ^ b for a, b in
                       zip(_aes_decrypt_block(key1, mixed2), tweak))
            out += qq + pp[:rem]
    return bytes(out)


# --------------------------------------------------------------------------
# ChaCha20-Poly1305 (RFC 8439, no AAD) — NoobCrypt mode 3

def _rotl32(v, n):
    return ((v << n) | (v >> (32 - n))) & 0xFFFFFFFF


def _quarter_round(x, a, b, c, d):
    x[a] = (x[a] + x[b]) & 0xFFFFFFFF
    x[d] = _rotl32(x[d] ^ x[a], 16)
    x[c] = (x[c] + x[d]) & 0xFFFFFFFF
    x[b] = _rotl32(x[b] ^ x[c], 12)
    x[a] = (x[a] + x[b]) & 0xFFFFFFFF
    x[d] = _rotl32(x[d] ^ x[a], 8)
    x[c] = (x[c] + x[d]) & 0xFFFFFFFF
    x[b] = _rotl32(x[b] ^ x[c], 7)


def _chacha20_block(key, counter, nonce):
    consts = struct.unpack("<4I", b"expand 32-byte k")
    state = list(consts) + list(struct.unpack("<8I", key)) \
        + [counter] + list(struct.unpack("<3I", nonce))
    work = list(state)
    for _ in range(10):
        _quarter_round(work, 0, 4, 8, 12)
        _quarter_round(work, 1, 5, 9, 13)
        _quarter_round(work, 2, 6, 10, 14)
        _quarter_round(work, 3, 7, 11, 15)
        _quarter_round(work, 0, 5, 10, 15)
        _quarter_round(work, 1, 6, 11, 12)
        _quarter_round(work, 2, 7, 8, 13)
        _quarter_round(work, 3, 4, 9, 14)
    return struct.pack("<16I", *[((a + b) & 0xFFFFFFFF)
                                  for a, b in zip(work, state)])


def _chacha20_crypt(key, nonce, data, counter=1):
    out = bytearray()
    for i in range(0, len(data), 64):
        keystream = _chacha20_block(key, counter, nonce)
        chunk = data[i:i + 64]
        out += bytes(a ^ b for a, b in zip(chunk, keystream))
        counter += 1
    return bytes(out)


def _poly1305_mac(key32, data):
    r = int.from_bytes(key32[:16], "little") & 0x0FFFFFFC0FFFFFFC0FFFFFFC0FFFFFFF
    s = int.from_bytes(key32[16:], "little")
    p = (1 << 130) - 5
    acc = 0
    for i in range(0, len(data), 16):
        chunk = data[i:i + 16]
        acc = ((acc + int.from_bytes(chunk, "little")
                + (1 << (8 * len(chunk)))) * r) % p
    return ((acc + s) % (1 << 128)).to_bytes(16, "little")


def _chacha_poly_tag(key, nonce, ciphertext):
    poly_key = _chacha20_block(key, 0, nonce)[:32]
    mac_data = (ciphertext + bytes(-len(ciphertext) % 16)
                + (0).to_bytes(8, "little")
                + len(ciphertext).to_bytes(8, "little"))
    return _poly1305_mac(poly_key, mac_data)


def _chacha_decrypt(raw, key=MAYA_KEY):
    """NoobCrypt mode 3: nonce[12] + ciphertext + tag[16]."""
    if len(raw) < 28:
        raise DecodeError("Enlace maya:// inválido.")
    nonce, ciphertext, tag = raw[:12], raw[12:-16], raw[-16:]
    if not hmac.compare_digest(_chacha_poly_tag(key, nonce, ciphertext), tag):
        raise DecodeError("Enlace maya:// inválido.")
    return _chacha20_crypt(key, nonce, ciphertext)


def _chacha_encrypt(plaintext, nonce, key=MAYA_KEY):
    ciphertext = _chacha20_crypt(key, nonce, plaintext)
    return nonce + ciphertext + _chacha_poly_tag(key, nonce, ciphertext)


# --------------------------------------------------------------------------
# Inner fields: generic recursive scan (modes 0 GCM / 1-4 CBC)

_B64_RE = re.compile(r"[A-Za-z0-9+/]+={0,2}\Z")
_HEX_RE = re.compile(r"[0-9a-fA-F]+\Z")


def _is_printable_text(data):
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return False
    return all(ch.isprintable() or ch in "\n\r\t" for ch in text)


def _open_cbc(raw, key):
    """Modes 1/4: IV[16] + CBC ciphertext. Returns text or None.

    Accepted only when the plaintext is printable UTF-8 with PKCS#7
    padding or a trailing newline/NUL run (the two paddings the app
    writes) and re-encrypting the recovered plaintext reproduces the
    input byte for byte — a plain Base64 look-alike does not pass.
    """
    if len(raw) < 32 or (len(raw) - 16) % 16:
        return None
    iv, ciphertext = raw[:16], raw[16:]
    plaintext = _cbc_decrypt(key, iv, ciphertext)
    body = None
    if plaintext:
        pad = plaintext[-1]
        if 1 <= pad <= 16 and plaintext[-pad:] == bytes([pad]) * pad:
            body = plaintext[:-pad]
            padded = body + bytes([pad]) * pad
        elif plaintext[-1:] in (b"\n", b"\x00"):
            body = plaintext.rstrip(b"\n\x00")
            padded = body + plaintext[len(body):]
    if body is None or not _is_printable_text(body):
        return None
    if _cbc_encrypt(key, iv, padded) != ciphertext:
        return None
    return body.decode("utf-8")


def _open_field(value, key=MAYA_KEY):
    """Open one NoobCrypt envelope string; None when sealed/plain."""
    encoded = "".join(value.split())
    if len(encoded) < 28:
        return None
    encoded += "=" * ((4 - len(encoded) % 4) % 4)
    try:
        raw = base64.b64decode(encoded, validate=True)
    except Exception:
        return None
    if len(raw) < 28:
        return None
    try:
        plain = _aes_gcm_decrypt(key, raw[:12], raw[12:-16], raw[-16:])
        if _is_printable_text(plain):
            return plain.decode("utf-8")
        return None
    except DecodeError:
        pass
    return _open_cbc(raw, key)


def _is_candidate(value):
    """Shape of a NoobCrypt envelope (Base64, raw >= 28 bytes)."""
    if not isinstance(value, str) or len(value) < 40 or len(value) % 4:
        return False
    if not _B64_RE.match(value):
        return False
    try:
        return len(base64.b64decode(value, validate=True)) >= 28
    except Exception:
        return False


def try_decrypt_inner_string(value, key=MAYA_KEY):
    """Decrypt one inner string; returns the original when it is not
    a valid encrypted value (kept for API compatibility)."""
    opened = _open_field(value, key) if isinstance(value, str) else None
    return value if opened is None else opened


def decode_fields(doc, key=MAYA_KEY):
    """Generic recursive scan with counts. Returns (result, stats).

    Opens every envelope-shaped string at any depth (no whitelist: a
    future field opens too), strips download APIs / ad IDs, and a
    candidate that does not open stays encoded and is reported by
    location. Hex-only look-alikes are plain data, not sealed. A
    decrypted string that is itself a JSON object/array is scanned
    inside and only re-serialized when something opened. The input
    is not mutated.
    """
    stats = {"locations": 0, "unique": 0, "decoded": 0, "failed": 0,
             "failed_fields": []}
    cache = {}

    def open_cached(value):
        if value not in cache:
            cache[value] = _open_field(value, key)
            stats["unique"] += 1
        return cache[value]

    def walk(node, where, envelope=True):
        if isinstance(node, dict):
            return {name: walk(value, "%s.%s" % (where, name) if where
                               else str(name))
                    for name, value in node.items()
                    if str(name).lower() not in _DROP_KEYS}
        if isinstance(node, list):
            return [walk(value, "%s[%d]" % (where, index))
                    for index, value in enumerate(node)]
        if isinstance(node, str) and node:
            if envelope and _is_candidate(node):
                opened = open_cached(node)
                if opened is not None:
                    stats["locations"] += 1
                    stats["decoded"] += 1
                    return walk(opened, where, envelope=False)
                if not _HEX_RE.match(node):
                    stats["locations"] += 1
                    stats["failed"] += 1
                    stats["failed_fields"].append(where)
                    return node
                return node
            stripped = node.strip()
            if stripped[:1] in ("{", "["):
                try:
                    inner = json.loads(stripped)
                except ValueError:
                    inner = None
                if isinstance(inner, (dict, list)):
                    before = stats["decoded"]
                    scanned = walk(inner, where)
                    if stats["decoded"] > before:
                        return json.dumps(scanned, ensure_ascii=False)
            return node
        return node

    return walk(doc, ""), stats


def decode_inner_values(value, key=MAYA_KEY):
    """Recursively decrypt every inner string field (API compat)."""
    return decode_fields(value, key)[0]


def _with_status(result, stats):
    if stats["failed"] and isinstance(result, dict):
        result = dict(result)
        result["decryptionStatus"] = {
            "complete": False,
            "unresolvedFields": stats["failed"],
            "locations": stats["failed_fields"],
        }
    return result


# --------------------------------------------------------------------------
# Catalog envelope (mode 5 XTS)

def _unique(pairs):
    out = {}
    for key, value in pairs:
        if key in out:
            raise DecodeError("JSON ambiguo.")
        out[key] = value
    return out


def _invalid_constant(value):
    raise DecodeError("Constante JSON inválida.")


def decrypt_outer_blob(blob, xts_key=bytes.fromhex(XTS_KEY_HEX)):
    """Raw blob (tweak[16] + XTS ciphertext) -> catalog JSON dict."""
    if not isinstance(blob, bytes) or len(blob) < 32:
        raise DecodeError("Sobre exterior inválido para MAYA TUN PRO 43.0.")
    try:
        plaintext = _xts_crypt(xts_key, blob[:16], blob[16:], encrypt=False)
        doc = json.loads(plaintext.decode("utf-8"),
                         object_pairs_hook=_unique,
                         parse_constant=_invalid_constant)
    except DecodeError:
        raise
    except (ValueError, UnicodeError):
        raise DecodeError(
            "Sobre exterior inválido para MAYA TUN PRO 43.0.") from None
    if not isinstance(doc, dict):
        raise DecodeError("Sobre exterior sin JSON válido.")
    return doc


def encrypt_outer_blob(doc, tweak, xts_key=bytes.fromhex(XTS_KEY_HEX)):
    """Inverse of decrypt_outer_blob (synthetic fixtures/self-test)."""
    plaintext = json.dumps(doc, ensure_ascii=False).encode("utf-8")
    if len(plaintext) < 16:
        plaintext = plaintext.ljust(16, b" ")
    return tweak + _xts_crypt(xts_key, tweak, plaintext, encrypt=True)


def open_outer(data):
    if not isinstance(data, bytes) or not data or len(data) > MAX_BYTES:
        raise DecodeError("Entrada vacía o superior a 8 MiB.")
    if data.lstrip().startswith(b"<"):
        raise DecodeError("Sobre exterior inválido para MAYA TUN PRO 43.0.")
    try:
        blob = base64.b64decode(b"".join(data.split()), validate=True)
    except Exception:
        raise DecodeError(
            "Sobre exterior inválido para MAYA TUN PRO 43.0.") from None
    doc = decrypt_outer_blob(blob)
    if (not isinstance(doc.get("Version"), str) or not doc["Version"]
            or not isinstance(doc.get("Servers"), list) or not doc["Servers"]
            or not isinstance(doc.get("Tweaks"), list) or not doc["Tweaks"]):
        raise DecodeError("Faltan secciones completas del catálogo.")
    return doc


def decode_catalog_with_stats(data):
    """Catalog body -> (result dict, field stats)."""
    try:
        doc = open_outer(data)
        result, stats = decode_fields(doc)
        if (not isinstance(result.get("Servers"), list)
                or not result["Servers"]
                or not isinstance(result.get("Tweaks"), list)
                or not result["Tweaks"]):
            raise DecodeError("Faltan secciones completas del catálogo.")
        return _with_status(result, stats), stats
    except DecodeError:
        raise
    except (ValueError, UnicodeError, KeyError, TypeError,
            RecursionError, OverflowError):
        raise DecodeError(
            "Catálogo inválido o incompatible con MAYA TUN PRO 43.0.") from None


def decode_catalog(data):
    return decode_catalog_with_stats(data)[0]


def render(doc):
    return json.dumps(doc, ensure_ascii=False, indent=2,
                      allow_nan=False) + "\n"


# --------------------------------------------------------------------------
# .maya files and maya:// links

def encrypt_field(plaintext, nonce, key=MAYA_KEY):
    """Mode-0 envelope for a field (synthetic fixtures/self-test)."""
    if isinstance(plaintext, str):
        plaintext = plaintext.encode("utf-8")
    return base64.b64encode(
        nonce + _aes_gcm_encrypt(key, nonce, plaintext)).decode("ascii")


def encrypt_field_cbc(plaintext, iv, key=MAYA_KEY):
    """Mode-1/4 envelope for a field (synthetic fixtures/self-test)."""
    if isinstance(plaintext, str):
        plaintext = plaintext.encode("utf-8")
    pad = 16 - len(plaintext) % 16
    padded = plaintext + bytes([pad]) * pad
    return base64.b64encode(iv + _cbc_encrypt(key, iv, padded)).decode("ascii")


def build_maya_file(profile, iv, key=MAYA_KEY):
    """Synthetic .maya file bytes (outer CBC + profile as given)."""
    blob = json.dumps(profile, ensure_ascii=False).encode("utf-8")
    pad = 16 - len(blob) % 16
    blob += bytes([pad]) * pad
    return base64.b64encode(iv + _cbc_encrypt(key, iv, blob))


def decode_profile_with_stats(file_bytes, key=MAYA_KEY):
    """Open a .maya file: Base64 -> CBC (IV prefix) -> JSON + scan."""
    if not isinstance(file_bytes, bytes) or not file_bytes \
            or len(file_bytes) > MAX_BYTES:
        raise DecodeError("Archivo .maya vacío o superior a 8 MiB.")
    encoded = b"".join(file_bytes.split())
    encoded += b"=" * ((4 - len(encoded) % 4) % 4)
    try:
        raw = base64.b64decode(encoded, validate=True)
    except Exception:
        raise DecodeError("Base64 exterior inválido en .maya.") from None
    if len(raw) < 32 or (len(raw) - 16) % 16:
        raise DecodeError("Contenedor .maya incompleto.")
    plaintext = _cbc_decrypt(key, raw[:16], raw[16:])
    if plaintext:
        pad = plaintext[-1]
        if 1 <= pad <= 16 and plaintext[-pad:] == bytes([pad]) * pad:
            plaintext = plaintext[:-pad]
    try:
        text = plaintext.decode("utf-8")
    except UnicodeDecodeError:
        raise DecodeError("JSON .maya inválido.") from None
    start = text.find("{")
    if start < 0:
        raise DecodeError("No se encontró el objeto JSON .maya.")
    try:
        payload, consumed = json.JSONDecoder(
            object_pairs_hook=_unique).raw_decode(text[start:])
    except (ValueError, DecodeError):
        raise DecodeError("JSON .maya inválido.") from None
    if not isinstance(payload, dict):
        raise DecodeError("La configuración .maya no es un objeto.")
    if text[start + consumed:].strip():
        raise DecodeError("Datos inesperados después del JSON .maya.")
    result, stats = decode_fields(payload, key)
    return _with_status(result, stats), stats


def decode_profile(file_bytes, key=MAYA_KEY):
    return decode_profile_with_stats(file_bytes, key)[0]


def decode_text(text):
    """Decrypt a ``maya://`` link (case-insensitive scheme).

    Returns the JSON document, or None when the text is not a
    ``maya://`` link, the payload is empty, or decryption fails — so
    the text bridge treats None as final for this unambiguous scheme.
    """
    if not isinstance(text, str):
        return None
    value = text.strip()
    if not value.lower().startswith(SCHEME):
        return None
    payload = value[len(SCHEME):].strip()
    if not payload:
        return None
    try:
        encoded = "".join(payload.split())
        encoded += "=" * ((4 - len(encoded) % 4) % 4)
        raw = base64.b64decode(encoded, validate=True)
        file_bytes = _chacha_decrypt(raw)
        profile = decode_profile(file_bytes)
    except Exception:
        return None
    return json.dumps({"application": "Maya Tunnel", "extension": ".maya",
                       "protocol": SCHEME, "config": profile},
                      ensure_ascii=False, indent=2)


def build_maya_link(profile, iv, nonce, key=MAYA_KEY):
    """Synthetic maya:// link (fixtures/self-test)."""
    sealed = _chacha_encrypt(build_maya_file(profile, iv, key), nonce, key)
    return SCHEME + base64.b64encode(sealed).decode("ascii")


# --------------------------------------------------------------------------
# Self-test (synthetic, no real catalog values)

def self_test():
    checks = []

    def check(name, cond):
        checks.append((name, bool(cond)))

    # AES-256 known answer (FIPS-197) + decrypt inverse.
    key = bytes(range(32))
    block = bytes.fromhex("00112233445566778899aabbccddeeff")
    ct = _aes_encrypt_block(key, block)
    check("aes256-kat", ct.hex() == "8ea2b7ca516745bfeafc49904b496089")
    check("aes256-decrypt-inverse", _aes_decrypt_block(key, ct) == block)

    # XTS round-trip incl. ciphertext stealing lengths.
    xts_key = bytes.fromhex(XTS_KEY_HEX)
    for size in (16, 17, 31, 32, 100, 305509 % 1000 + 16):
        data = bytes((i * 7) % 256 for i in range(size))
        enc = _xts_crypt(xts_key, bytes(16), data, encrypt=True)
        dec = _xts_crypt(xts_key, bytes(16), enc, encrypt=False)
        check("xts-roundtrip-%d" % size, dec == data and len(enc) == size)

    # Catalog synthetic: GCM + CBC fields, future field, sealed field,
    # plain look-alikes, dropped API/ad keys.
    sealed = base64.b64encode(bytes(range(48))).decode("ascii")
    doc = {
        "Version": "9.9.9-test",
        "DefUpdateURL": "https://example.invalid/api/app?json=X",
        "banner_ad": "ca-app-pub-0000000000000000/0000000000",
        "Servers": [{
            "Name": encrypt_field("Test Server", bytes(12)),
            "ServerIPHost": encrypt_field("test.invalid", b"\x01" * 12),
            "Flag": "xx", "OpenVPNUDPPort": "1194",
            "FutureField": encrypt_field_cbc("future-value", bytes(16)),
            "HexNonce": "a" * 64,
        }],
        "Tweaks": [{
            "Name": encrypt_field_cbc("Test Tweak", b"\x02" * 16),
            "Payload": encrypt_field_cbc("GET / HTTP/1.1", b"\x03" * 16),
            "Sealed": sealed,
        }],
    }
    body = base64.b64encode(encrypt_outer_blob(doc, bytes(16)))
    result, stats = decode_catalog_with_stats(body)
    check("catalog-version", result["Version"] == "9.9.9-test")
    check("catalog-gcm", result["Servers"][0]["Name"] == "Test Server"
          and result["Servers"][0]["ServerIPHost"] == "test.invalid")
    check("catalog-cbc-future",
          result["Servers"][0]["FutureField"] == "future-value"
          and result["Tweaks"][0]["Payload"] == "GET / HTTP/1.1")
    check("catalog-plain-lookalikes",
          result["Servers"][0]["HexNonce"] == "a" * 64
          and result["Servers"][0]["OpenVPNUDPPort"] == "1194")
    check("catalog-drop-api-ads",
          "DefUpdateURL" not in result and "banner_ad" not in result)
    check("catalog-sealed-reported",
          result["Tweaks"][0]["Sealed"] == sealed
          and result["decryptionStatus"]["complete"] is False
          and result["decryptionStatus"]["locations"] == ["Tweaks[0].Sealed"]
          and stats["failed"] == 1 and stats["decoded"] == 5)

    # Complete catalog: no decryptionStatus.
    doc2 = {"Version": "1", "Servers": [{"Name": encrypt_field("S", bytes(12))}],
            "Tweaks": [{"Name": encrypt_field_cbc("T", bytes(16))}]}
    result2, stats2 = decode_catalog_with_stats(
        base64.b64encode(encrypt_outer_blob(doc2, b"\x04" * 16)))
    check("catalog-complete-no-status",
          "decryptionStatus" not in result2 and stats2["failed"] == 0
          and stats2["decoded"] == 2)

    # Corruption rejects the whole catalog.
    for bad in (b"", b"<html/>", body[:-5]):
        try:
            decode_catalog(bad)
            check("catalog-reject-%d" % len(bad), False)
        except DecodeError:
            check("catalog-reject-%d" % len(bad), True)

    # .maya file + maya:// link round-trips.
    profile = {"Name": "SYNTHETIC MAYA", "Protocol": 1,
               "ServerIPHost": encrypt_field("example.org", bytes(12))}
    opened = decode_profile(build_maya_file(profile, b"\x01" * 16))
    check("maya-file", opened["Name"] == "SYNTHETIC MAYA"
          and opened["ServerIPHost"] == "example.org")
    link = build_maya_link(profile, b"\x01" * 16, bytes(12))
    text_doc = json.loads(decode_text(link))
    check("maya-link", text_doc["config"]["Name"] == "SYNTHETIC MAYA"
          and text_doc["config"]["ServerIPHost"] == "example.org")
    check("maya-link-case", decode_text(link.replace("maya://", "MAYA://", 1))
          is not None)
    check("maya-link-tampered",
          decode_text(link[:-4] + "AAAA") is None
          and decode_text("maya://") is None
          and decode_text("netfluxvpn://AAAA") is None)

    failed = [name for name, ok in checks if not ok]
    for name, ok in checks:
        print(("OK  " if ok else "FAIL"), name)
    print("self-test: %d/%d" % (len(checks) - len(failed), len(checks)))
    return 0 if not failed else 1


if __name__ == "__main__":
    raise SystemExit(self_test())
