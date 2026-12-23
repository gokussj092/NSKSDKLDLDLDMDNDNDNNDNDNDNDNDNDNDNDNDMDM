#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
ATR TUNNEL 1.3/code 13 — decodificador de catalogo SP-DECODE.
App nueva (dev.speedx.vip.vip, codigo interno renz.javacodez.vpn),
familia RENZ. Catalogo vivo: GET https://habibipro.xyz/api/app con
el token en el parametro json; el token NO vive en git: lo aporta
el broker desde el env SPDECODE_ATR_TUNNEL_CATALOG_TOKEN
(secretQuery en supplied-integrations.json). Sin token, fail-closed.
Fetch fresco verificado 2026-12-22: HTTP 200, 982636 B, Version
2.1.79, 31 Servers, 1035 Networks, 17187 hojas, 6343 sobres de
campo abiertos, 0 sellados, completo.

Esquema (libovpn3.so arm64, RenzUtils.encrypt/decrypt; material
contiguo en .rodata: FIXED_SALT 0x205ac0, SEED 0x205ae0, IV
0x205b00):
  Modo 0 (catalogo, archivo .js/.rj de actualizacion, texto
  atrtunnel:// y la mayoria de campos): Base64 -> AES-128-CBC
  (key SHA-256(seed)[:16], IV fijo, PKCS#7) -> XXTEA custom
  (delta 0x7a56d3e1, offset 0x21f708ba, rondas 0x34//n+6,
  ultima palabra = longitud). Sin desplazamiento de bytes.
  Modo 1 (ServerIPHost, SNIHost, Payload, V2Ray): Base64 ->
  Threefish-256 por bloques de 32 B (tweak (n, n*192), key
  HKDF-SHA256 salt fijo, IKM seed, info vacio) -> quitar NULs ->
  AES-128-CBC (key HKDF salt[:16], mismo IV).
  Modo 2 (Username/Password): portador invisible Unicode
  (U+200B/U+200C bits, U+200D separador, swap nibble ^0x5a) ->
  XXTEA custom (key PBKDF2-HMAC-SHA256 seed/salt 100000, 32 B)
  -> AES-256-CBC con IV = primeros 16 B descifrados.
Escaneo generico recursivo sin whitelist, segunda capa JSON; un
sellado queda codificado y se reporta en decryptionStatus (parcial
honesto). JSON resultado solo datos, nada se quita. PyCryptodome si esta
presente (catalogo de ~1 MB), fallback AES puro stdlib.
Cloud zam:// NO conectada: exige el token de GitHub incrustado en
el APK (no se usa ni se publica) y falta enlace real.
Uso: python3 ATR_TUNNEL.py --body cuerpo.txt [--out JSON]
     python3 ATR_TUNNEL.py --self-test
"""
import base64
import hashlib
import hmac
import json
import os
import re
import struct
import sys
import urllib.parse
import urllib.request

CATALOG_BASE_URL = "https://habibipro.xyz/api/app"
CATALOG_TOKEN_ENV = "SPDECODE_ATR_TUNNEL_CATALOG_TOKEN"
USER_AGENT = "Dalvik/2.1.0 (Linux; U; Android 14; Redmi 14C Build/UP1A.231005.007)"
SEED = bytes.fromhex("3dcc0fee525778169cd146ff47586f7fc2872d8dcf3e0e6b5a2f54e96b4429d1")
FIXED_SALT = bytes.fromhex("a849c01dddd4cec804f8c2b50a40780d7ce22ad378b9735c04e86305da09ee1f")
IV = bytes.fromhex("21a645b79d42aa3d80024d223b8444a1")
AES_KEY = hashlib.sha256(SEED).digest()[:16]

_M32 = 0xFFFFFFFF
_M64 = (1 << 64) - 1

# --------------------------------------------------------------------------
# AES-128 (FIPS-197, implementacion pura en stdlib)


def _gf_mul(a, b):
    p = 0
    for _ in range(8):
        if b & 1:
            p ^= a
        hi = a & 0x80
        a = (a << 1) & 0xFF
        if hi:
            a ^= 0x1B
        b >>= 1
    return p


def _make_sbox():
    sbox = [0] * 256
    p = q = 1
    while True:
        p = p ^ ((p << 1) & 0xFF) ^ (0x1B if p & 0x80 else 0)
        q ^= q << 1
        q ^= q << 2
        q ^= q << 4
        q &= 0xFF
        if q & 0x80:
            q ^= 0x09
        xformed = q ^ ((q << 1) | (q >> 7)) ^ ((q << 2) | (q >> 6)) \
            ^ ((q << 3) | (q >> 5)) ^ ((q << 4) | (q >> 4))
        xformed = (xformed ^ 0x63) & 0xFF
        sbox[p] = xformed
        if p == 1:
            break
    sbox[0] = 0x63  # el generador no toca p=0; 0x63 es el valor FIPS-197
    return sbox


_SBOX = _make_sbox()
_INV_SBOX = [0] * 256
for _i, _v in enumerate(_SBOX):
    _INV_SBOX[_v] = _i

_RCON = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36]


def _aes_key_expand(key):
    """AES key expansion (128/192/256) -> palabras de 32 bits."""
    nk = len(key) // 4
    w = list(struct.unpack(">%dI" % nk, key))
    for i in range(nk, 4 * (nk + 7)):
        temp = w[i - 1]
        if i % nk == 0:
            rot = ((temp << 8) | (temp >> 24)) & _M32
            sub = (_SBOX[(rot >> 24) & 0xFF] << 24) | (_SBOX[(rot >> 16) & 0xFF] << 16) \
                | (_SBOX[(rot >> 8) & 0xFF] << 8) | _SBOX[rot & 0xFF]
            temp = sub ^ (_RCON[i // nk - 1] << 24)
        elif nk > 6 and i % nk == 4:
            temp = (_SBOX[(temp >> 24) & 0xFF] << 24) | (_SBOX[(temp >> 16) & 0xFF] << 16) \
                | (_SBOX[(temp >> 8) & 0xFF] << 8) | _SBOX[temp & 0xFF]
        w.append((w[i - nk] ^ temp) & _M32)
    return w


def _aes_encrypt_block(rk, block):
    s = bytearray(block)
    for c in range(4):
        for r in range(4):
            s[4 * c + r] ^= (rk[c] >> (24 - 8 * r)) & 0xFF
    nr = len(rk) // 4 - 1
    for rnd in range(1, nr):
        # SubBytes + ShiftRows
        t = bytearray(16)
        for r in range(4):
            for c in range(4):
                t[4 * c + r] = _SBOX[s[4 * ((c + r) % 4) + r]]
        s = t
        # MixColumns
        t = bytearray(16)
        for c in range(4):
            a0, a1, a2, a3 = s[4 * c], s[4 * c + 1], s[4 * c + 2], s[4 * c + 3]
            t[4 * c] = _gf_mul(a0, 2) ^ _gf_mul(a1, 3) ^ a2 ^ a3
            t[4 * c + 1] = a0 ^ _gf_mul(a1, 2) ^ _gf_mul(a2, 3) ^ a3
            t[4 * c + 2] = a0 ^ a1 ^ _gf_mul(a2, 2) ^ _gf_mul(a3, 3)
            t[4 * c + 3] = _gf_mul(a0, 3) ^ a1 ^ a2 ^ _gf_mul(a3, 2)
        s = t
        # AddRoundKey
        for c in range(4):
            for r in range(4):
                s[4 * c + r] ^= (rk[4 * rnd + c] >> (24 - 8 * r)) & 0xFF
    # ronda final: SubBytes + ShiftRows + AddRoundKey
    t = bytearray(16)
    for r in range(4):
        for c in range(4):
            t[4 * c + r] = _SBOX[s[4 * ((c + r) % 4) + r]]
    s = t
    for c in range(4):
        for r in range(4):
            s[4 * c + r] ^= (rk[4 * nr + c] >> (24 - 8 * r)) & 0xFF
    return bytes(s)


def _aes_decrypt_block(rk, block):
    s = bytearray(block)
    nr = len(rk) // 4 - 1
    for c in range(4):
        for r in range(4):
            s[4 * c + r] ^= (rk[4 * nr + c] >> (24 - 8 * r)) & 0xFF
    for rnd in range(nr - 1, 0, -1):
        # InvShiftRows + InvSubBytes
        t = bytearray(16)
        for r in range(4):
            for c in range(4):
                t[4 * c + r] = _INV_SBOX[s[4 * ((c - r) % 4) + r]]
        s = t
        # AddRoundKey
        for c in range(4):
            for r in range(4):
                s[4 * c + r] ^= (rk[4 * rnd + c] >> (24 - 8 * r)) & 0xFF
        # InvMixColumns
        t = bytearray(16)
        for c in range(4):
            a0, a1, a2, a3 = s[4 * c], s[4 * c + 1], s[4 * c + 2], s[4 * c + 3]
            t[4 * c] = _gf_mul(a0, 14) ^ _gf_mul(a1, 11) ^ _gf_mul(a2, 13) ^ _gf_mul(a3, 9)
            t[4 * c + 1] = _gf_mul(a0, 9) ^ _gf_mul(a1, 14) ^ _gf_mul(a2, 11) ^ _gf_mul(a3, 13)
            t[4 * c + 2] = _gf_mul(a0, 13) ^ _gf_mul(a1, 9) ^ _gf_mul(a2, 14) ^ _gf_mul(a3, 11)
            t[4 * c + 3] = _gf_mul(a0, 11) ^ _gf_mul(a1, 13) ^ _gf_mul(a2, 9) ^ _gf_mul(a3, 14)
        s = t
    # ronda final: InvShiftRows + InvSubBytes + AddRoundKey
    t = bytearray(16)
    for r in range(4):
        for c in range(4):
            t[4 * c + r] = _INV_SBOX[s[4 * ((c - r) % 4) + r]]
    s = t
    for c in range(4):
        for r in range(4):
            s[4 * c + r] ^= (rk[c] >> (24 - 8 * r)) & 0xFF
    return bytes(s)


try:
    from Crypto.Cipher import AES as _CryptoAES
except Exception:  # fallback stdlib puro de abajo
    _CryptoAES = None


def _aes128_cbc_encrypt(data, key, iv):
    if len(data) % 16 != 0:
        pad = 16 - (len(data) % 16)
        data = data + bytes([pad]) * pad
    else:
        data = data + bytes([16]) * 16
    if _CryptoAES is not None:
        return _CryptoAES.new(key, _CryptoAES.MODE_CBC, iv).encrypt(data)
    rk = _aes_key_expand(key)
    out = bytearray()
    prev = iv
    for off in range(0, len(data), 16):
        block = bytes(a ^ b for a, b in zip(data[off:off + 16], prev))
        enc = _aes_encrypt_block(rk, block)
        out.extend(enc)
        prev = enc
    return bytes(out)


def _aes128_cbc_decrypt(data, key, iv):
    """AES-128-CBC con unpadding PKCS#7. Devuelve b"" si falla."""
    if not data or len(data) % 16 != 0:
        return b""
    if _CryptoAES is not None:
        out = bytearray(_CryptoAES.new(key, _CryptoAES.MODE_CBC, iv).decrypt(data))
        pad = out[-1]
        if pad < 1 or pad > 16 or out[-pad:] != bytes([pad]) * pad:
            return b""
        return bytes(out[:-pad])
    rk = _aes_key_expand(key)
    out = bytearray()
    prev = iv
    for off in range(0, len(data), 16):
        block = data[off:off + 16]
        dec = _aes_decrypt_block(rk, block)
        out.extend(bytes(a ^ b for a, b in zip(dec, prev)))
        prev = block
    if not out:
        return b""
    pad = out[-1]
    if pad < 1 or pad > 16 or out[-pad:] != bytes([pad]) * pad:
        return b""
    return bytes(out[:-pad])



def _prepare_xxtea_key(key16):
    """El codigo nativo trunca la clave en el primer byte NUL."""
    k = bytearray(key16[:16].ljust(16, b"\x00"))
    for i in range(15):
        if k[i] == 0:
            for j in range(i + 1, 16):
                k[j] = 0
            break
    return list(struct.unpack("<4I", bytes(k)))


XXTEA_DELTA = 0x7A56D3E1
XXTEA_OFFSET = 0x21F708BA


def _xxtea_mx(z, y, total, k):
    return ((((z >> 5) ^ ((y << 2) & _M32)) + ((y >> 3) ^ ((z << 4) & _M32)))
            ^ ((total ^ y) + (k ^ z))) & _M32


def _xxtea_sums(n):
    """Sumas del bucle nativo: empieza en delta*(0x34//n)-offset y
    resta delta hasta llegar a delta (0x34//n+6 rondas)."""
    total = (XXTEA_DELTA * (0x34 // n) - XXTEA_OFFSET) & _M32
    sums = []
    while total != 0:
        sums.append(total)
        total = (total - XXTEA_DELTA) & _M32
    return sums


def _xxtea_decrypt(data, key16):
    """Puerto exacto de xxtea_decrypt custom (libovpn3.so)."""
    n = (len(data) + 3) // 4
    if n < 2 or not data:
        return b"", 0
    buf = bytearray(n * 4)
    buf[:len(data)] = data
    v = list(struct.unpack("<%dI" % n, buf))
    k = _prepare_xxtea_key(key16)
    for total in _xxtea_sums(n):
        e = (total >> 2) & 3
        y = v[0]
        for p in range(n - 1, 0, -1):
            z = v[p - 1]
            v[p] = (v[p] - _xxtea_mx(z, y, total, k[(p & 3) ^ e])) & _M32
            y = v[p]
        z = v[n - 1]
        v[0] = (v[0] - _xxtea_mx(z, y, total, k[e])) & _M32
    total_bytes = n * 4
    last = v[-1]
    if total_bytes - 7 <= last <= total_bytes - 4:
        return struct.pack("<%dI" % n, *v)[:last], last
    return b"", 0


def _xxtea_encrypt(data, key16):
    """Inverso exacto de _xxtea_decrypt (para --self-test)."""
    n = (len(data) + 3) // 4 + 1  # +1: la ultima palabra guarda la longitud
    if n < 2:
        return data
    buf = bytearray(n * 4)
    buf[:len(data)] = data
    v = list(struct.unpack("<%dI" % n, buf))
    v[-1] = len(data)
    k = _prepare_xxtea_key(key16)
    for total in reversed(_xxtea_sums(n)):
        e = (total >> 2) & 3
        z = v[n - 1]
        for p in range(n):
            y = v[(p + 1) % n]
            v[p] = (v[p] + _xxtea_mx(z, y, total, k[(p & 3) ^ e])) & _M32
            z = v[p]
    return struct.pack("<%dI" % n, *v)


_C240 = 0x1BD11BDAA9FC1A22
_TF_ROT = [[14, 16], [52, 57], [23, 40], [5, 37],
           [25, 33], [46, 12], [58, 22], [32, 32]]
_TF_PERM = [0, 3, 2, 1]


def _tf_subkeys(key32, tweak):
    k = list(struct.unpack("<4Q", key32))
    k.append(_C240 ^ k[0] ^ k[1] ^ k[2] ^ k[3])
    t = [tweak[0], tweak[1], tweak[0] ^ tweak[1]]
    sk = []
    for s in range(19):
        sk.append([
            k[s % 5],
            (k[(s + 1) % 5] + t[s % 3]) & _M64,
            (k[(s + 2) % 5] + t[(s + 1) % 3]) & _M64,
            (k[(s + 3) % 5] + s) & _M64,
        ])
    return sk


def _rotl64(x, r):
    return ((x << r) | (x >> (64 - r))) & _M64


def _rotr64(x, r):
    return ((x >> r) | (x << (64 - r))) & _M64


def _threefish256_decrypt_block(key32, tweak, block32):
    sk = _tf_subkeys(key32, tweak)
    v = list(struct.unpack("<4Q", block32))
    for r in range(71, -1, -1):
        if (r + 1) % 4 == 0:
            s = (r + 1) // 4
            v = [(v[i] - sk[s][i]) & _M64 for i in range(4)]
        v = [v[_TF_PERM[i]] for i in range(4)]
        r0, r1 = _TF_ROT[r % 8]
        x1 = _rotr64((v[1] ^ v[0]) & _M64, r0)
        x0 = (v[0] - x1) & _M64
        x3 = _rotr64((v[3] ^ v[2]) & _M64, r1)
        x2 = (v[2] - x3) & _M64
        v = [x0, x1, x2, x3]
    v = [(v[i] - sk[0][i]) & _M64 for i in range(4)]
    return struct.pack("<4Q", *v)


def _threefish256_encrypt_block(key32, tweak, block32):
    sk = _tf_subkeys(key32, tweak)
    v = list(struct.unpack("<4Q", block32))
    v = [(v[i] + sk[0][i]) & _M64 for i in range(4)]
    for r in range(72):
        r0, r1 = _TF_ROT[r % 8]
        y0 = (v[0] + v[1]) & _M64
        y1 = _rotl64(v[1], r0) ^ y0
        y2 = (v[2] + v[3]) & _M64
        y3 = _rotl64(v[3], r1) ^ y2
        v = [y0, y1, y2, y3]
        v = [v[_TF_PERM[i]] for i in range(4)]
        if (r + 1) % 4 == 0:
            s = (r + 1) // 4
            v = [(v[i] + sk[s][i]) & _M64 for i in range(4)]
    return struct.pack("<4Q", *v)



def _hkdf_sha256(salt, ikm, info=b"", length=32):
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    out, t, n = b"", b"", 1
    while len(out) < length:
        t = hmac.new(prk, t + info + bytes([n]), hashlib.sha256).digest()
        out += t
        n += 1
    return out[:length]



HKDF16 = _hkdf_sha256(FIXED_SALT[:16], SEED, b"", 16)
HKDF32 = _hkdf_sha256(FIXED_SALT, SEED, b"", 32)


def _b64_clean(text):
    if isinstance(text, bytes):
        text = text.decode("ascii", "ignore")
    return "".join(text.split())


def decrypt_mode0(value):
    """Base64 -> AES-128-CBC -> XXTEA custom. Bytes o None."""
    if not value:
        return None
    try:
        raw = base64.b64decode(_b64_clean(value), validate=False)
    except Exception:
        return None
    if len(raw) < 16 or len(raw) % 16 != 0:
        return None
    aes_plain = _aes128_cbc_decrypt(raw, AES_KEY, IV)
    if not aes_plain:
        return None
    plain, _ = _xxtea_decrypt(aes_plain, AES_KEY)
    if not plain:
        return None
    return plain


def encrypt_mode0(plain):
    """Inverso de decrypt_mode0 (self-test / sinteticos)."""
    x = _xxtea_encrypt(plain, AES_KEY)
    return base64.b64encode(_aes128_cbc_encrypt(x, AES_KEY, IV)).decode("ascii")


def decrypt_mode1(value):
    """Base64 -> Threefish-256 tweak (n, n*192) -> NULs -> AES-128-CBC."""
    if not value:
        return None
    try:
        raw = base64.b64decode(_b64_clean(value), validate=False)
    except Exception:
        return None
    if len(raw) % 8 != 0 or not raw:
        return None
    out = bytearray(raw)
    nblocks = (len(raw) + 31) // 32
    for i in range(nblocks):
        chunk = bytes(out[i * 32:(i + 1) * 32])
        if len(chunk) < 32:
            chunk = chunk + b"\x00" * (32 - len(chunk))
        dec = _threefish256_decrypt_block(HKDF32, (i, i * 192), chunk)
        out[i * 32:(i + 1) * 32] = dec[:len(out[i * 32:(i + 1) * 32])]
    stripped = bytes(out).rstrip(b"\x00")
    if not stripped:
        return None
    candidates = []
    if len(stripped) % 16 != 0:
        candidates.append(stripped + b"\x00" * ((16 - len(stripped) % 16) % 16))
    candidates.append(stripped)
    for cand in candidates:
        if len(cand) % 16 != 0:
            continue
        plain = _aes128_cbc_decrypt(cand, HKDF16, IV)
        if plain:
            return plain
    return None


def encrypt_mode1(plain):
    """Inverso de decrypt_mode1 (self-test / sinteticos)."""
    ct = _aes128_cbc_encrypt(plain, HKDF16, IV)
    padded = ct + b"\x00" * ((32 - len(ct) % 32) % 32)
    out = bytearray()
    for i in range(len(padded) // 32):
        out.extend(_threefish256_encrypt_block(HKDF32, (i, i * 192),
                                               padded[i * 32:(i + 1) * 32]))
    return base64.b64encode(bytes(out)).decode("ascii")


PBKDF32 = hashlib.pbkdf2_hmac("sha256", SEED, FIXED_SALT, 100000, 32)
_INVISIBLE = "\u200b\u200c\u200d"


def _decode_invisible(text):
    if not text or any(c not in _INVISIBLE for c in text):
        return None
    out = bytearray()
    value = count = 0
    for c in text:
        if c == "\u200d":
            continue
        value = (value << 1) | int(c == "\u200c")
        count += 1
        if count == 8:
            out.append((((value & 0xAA) >> 1) | ((value & 0x55) << 1)) ^ 0x5A)
            value = count = 0
    if count or not out:
        return None
    return bytes(out)


def _encode_invisible(raw):
    out = []
    for byte in raw:
        value = (((byte ^ 0x5A) & 0xAA) >> 1) | (((byte ^ 0x5A) & 0x55) << 1)
        for shift in range(7, -1, -1):
            out.append("\u200c" if (value >> shift) & 1 else "\u200b")
        out.append("\u200d")
    return "".join(out)


def decrypt_mode2(value):
    """Portador invisible -> XXTEA custom -> AES-256-CBC (IV prefijo)."""
    if not value:
        return None
    raw = _decode_invisible(value) if any(c in value for c in _INVISIBLE) else None
    if raw is None:
        try:
            raw = base64.b64decode(_b64_clean(value), validate=True)
        except Exception:
            return None
    clear, length = _xxtea_decrypt(raw, PBKDF32)
    if not length or len(clear) < 32 or len(clear) % 16 != 0:
        return None
    # _xxtea_decrypt recorta a la longitud guardada; el sobre AES es
    # multiplo de 16 con el IV en los primeros 16 bytes.
    plain = _aes128_cbc_decrypt(clear[16:], PBKDF32, clear[:16])
    return plain or None


def encrypt_mode2(plain):
    """Inverso de decrypt_mode2 (self-test / sinteticos)."""
    iv = bytes(range(16))
    ct = _aes128_cbc_encrypt(plain, PBKDF32, iv)
    return _encode_invisible(_xxtea_encrypt(iv + ct, PBKDF32))


def fetch_catalog(token=None):
    """GET del catalogo; token solo desde env, nunca en git/chat."""
    token = token or os.environ.get(CATALOG_TOKEN_ENV, "")
    if not re.fullmatch(r"[A-Za-z0-9._~-]{8,256}", token or ""):
        raise ValueError("catalog token env not configured")
    url = CATALOG_BASE_URL + "?json=" + urllib.parse.quote(token, safe="")
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT,
                                                "Accept": "*/*"})
    with urllib.request.urlopen(req, timeout=60) as resp:
        return resp.read().decode("utf-8", "ignore")


def decode_envelope(body_text):
    plain = decrypt_mode0(body_text)
    if not plain:
        raise ValueError("no se pudo descifrar el catalogo (modo 0)")
    return json.loads(plain.decode("utf-8"))


_B64_RE = re.compile(r"[A-Za-z0-9+/]+={0,2}\Z")
_HEX64_RE = re.compile(r"[0-9a-fA-F]{64}\Z")


def _is_envelope(value):
    if isinstance(value, str) and len(value) >= 24 and \
            all(c in _INVISIBLE for c in value):
        return True
    if not isinstance(value, str) or len(value) < 24 or len(value) % 4:
        return False
    if _HEX64_RE.match(value) or not _B64_RE.match(value):
        return False
    try:
        raw = base64.b64decode(value, validate=True)
    except Exception:
        return False
    return len(raw) >= 16 and len(raw) % 16 == 0


def _open_field(value):
    if any(c in value for c in _INVISIBLE):
        plain = decrypt_mode2(value)
        if plain:
            try:
                text = plain.decode("utf-8")
            except UnicodeDecodeError:
                return None
            if all(c in "\n\r\t" or (ord(c) >= 32 and ord(c) != 127) for c in text):
                return text
        return None
    raw_len = len(base64.b64decode(value, validate=True))
    order = (decrypt_mode1, decrypt_mode0, decrypt_mode2) if raw_len % 32 == 0 else (decrypt_mode0, decrypt_mode1, decrypt_mode2)
    for fn in order:
        try:
            plain = fn(value)
        except Exception:
            plain = None
        if not plain:
            continue
        try:
            text = plain.decode("utf-8")
        except UnicodeDecodeError:
            continue
        # UTF-8 imprimible incl. emoji en Name; sin controles.
        if all(c in "\n\r\t" or (ord(c) >= 32 and ord(c) != 127) for c in text):
            return text
    return None


def decode_fields(doc, strict=False):
    """Escaneo generico recursivo con conteos; segunda capa JSON."""
    stats = {"locations": 0, "unique": 0, "decoded": 0, "failed": 0,
             "failed_fields": []}
    cache = {}

    def open_cached(value):
        if value not in cache:
            cache[value] = _open_field(value)
            stats["unique"] += 1
        return cache[value]

    def walk(node, where, envelope=True):
        if isinstance(node, dict):
            return {name: walk(value, "%s.%s" % (where, name) if where else str(name))
                    for name, value in node.items()}
        if isinstance(node, list):
            return [walk(value, "%s[%d]" % (where, index))
                    for index, value in enumerate(node)]
        if isinstance(node, str) and node:
            if envelope and _is_envelope(node):
                stats["locations"] += 1
                opened = open_cached(node)
                if opened is None:
                    stats["failed"] += 1
                    stats["failed_fields"].append(where)
                    return node
                stats["decoded"] += 1
                return walk(opened, where, envelope=False)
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

    result = walk(doc, "")
    if strict and stats["failed"]:
        raise ValueError("campos internos sin abrir: " + ", ".join(stats["failed_fields"][:10]))
    return result, stats


def decode_value(value, field_name=None):
    if isinstance(value, (dict, list)):
        return decode_fields(value)[0]
    if isinstance(value, str) and _is_envelope(value):
        opened = _open_field(value)
        return opened if opened is not None else value
    return value


def decode(body_text):
    """Cuerpo crudo -> dict solo-datos; sellados en decryptionStatus."""
    if isinstance(body_text, bytes):
        body_text = body_text.decode("utf-8", "ignore")
    text = body_text.strip()
    envelope = json.loads(text) if text.startswith("{") else decode_envelope(text)
    result, stats = decode_fields(envelope)
    if stats["failed"]:
        result["decryptionStatus"] = {"complete": False,
                                      "unresolvedFields": stats["failed"],
                                      "locations": stats["failed_fields"]}
    return result


def self_test():
    ok = True
    def check(name, cond):
        nonlocal ok
        print(("OK  " if cond else "FAIL") + " " + name)
        if not cond:
            ok = False
    key = bytes(range(16)); pt = bytes.fromhex("00112233445566778899aabbccddeeff")
    rk = _aes_key_expand(key)
    check("AES-128 FIPS-197", _aes_encrypt_block(rk, pt).hex() == "69c4e0d86a7b0430d8cdb78070b4c55a")
    check("AES-128 decrypt", _aes_decrypt_block(rk, _aes_encrypt_block(rk, pt)) == pt)
    sample = bytes(range(100))
    back, _ = _xxtea_decrypt(_xxtea_encrypt(sample, AES_KEY), AES_KEY)
    check("XXTEA round-trip", back == sample)
    blk = bytes(range(32))
    check("Threefish tweak 192 round-trip",
          _threefish256_decrypt_block(HKDF32, (3, 576),
              _threefish256_encrypt_block(HKDF32, (3, 576), blk)) == blk)
    doc = {"Version": "17.7", "Servers": [{"Name": "Test"}], "Networks": []}
    check("modo 0 round-trip", decrypt_mode0(encrypt_mode0(json.dumps(doc).encode())) == json.dumps(doc).encode())
    check("modo 1 corto", decrypt_mode1(encrypt_mode1(b"host.example")) == b"host.example")
    check("modo 1 largo", decrypt_mode1(encrypt_mode1(b"A" * 100)) == b"A" * 100)
    check("modo 2 credencial", decrypt_mode2(encrypt_mode2(b"user-pass")) == b"user-pass")
    sealed = base64.b64encode(bytes(range(48))).decode("ascii")
    inner = json.dumps({"Deep": encrypt_mode0(b"deep.example")})
    sample2 = {"Servers": [{"Name": encrypt_mode0("VIP \U0001f600".encode()),
                            "ServerIPHost": encrypt_mode1(b"host.example"),
                            "Future": encrypt_mode1(b"future.example"),
                            "Payload": sealed, "Username": encrypt_mode2(b"arabin"), "PubKey": "a" * 64,
                            "Port": "8080", "NestedJson": inner}]}
    out, stats = decode_fields(sample2)
    check("generico modo0 emoji", out["Servers"][0]["Name"] == "VIP \U0001f600")
    check("generico modo1", out["Servers"][0]["ServerIPHost"] == "host.example")
    check("generico futuro", out["Servers"][0]["Future"] == "future.example")
    check("segunda capa JSON", json.loads(out["Servers"][0]["NestedJson"])["Deep"] == "deep.example")
    check("generico modo2", out["Servers"][0]["Username"] == "arabin")
    check("sellado reportado", out["Servers"][0]["Payload"] == sealed and stats["failed"] == 1
          and stats["failed_fields"] == ["Servers[0].Payload"])
    check("parecidos intactos", out["Servers"][0]["PubKey"] == "a" * 64 and out["Servers"][0]["Port"] == "8080")
    check("decode sintetico", decode(encrypt_mode0(json.dumps(doc).encode()))["Version"] == "17.7")
    print("SELF-TEST:", "TODO OK" if ok else "HAY FALLOS")
    return ok


def main(argv):
    import argparse
    ap = argparse.ArgumentParser(description="ATR TUNNEL 1.3 — catalogo")
    ap.add_argument("--body", help="cuerpo guardado en vez de descargar")
    ap.add_argument("--out", help="guardar JSON legible")
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args(argv)
    if args.self_test:
        return 0 if self_test() else 1
    body = open(args.body, encoding="utf-8", errors="ignore").read() if args.body else fetch_catalog()
    envelope = decode_envelope(body)
    data, stats = decode_fields(envelope)
    if stats["failed"]:
        data["decryptionStatus"] = {"complete": False, "unresolvedFields": stats["failed"],
                                    "locations": stats["failed_fields"]}
    if args.out:
        with open(args.out, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=1, ensure_ascii=False)
    print("Version:", data.get("Version"))
    print("Servidores:", len(data.get("Servers", [])))
    print("Redes:", len(data.get("Networks", [])))
    print("Campos: %d/%d abiertos, %d sellados" % (stats["decoded"], stats["locations"], stats["failed"]))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
