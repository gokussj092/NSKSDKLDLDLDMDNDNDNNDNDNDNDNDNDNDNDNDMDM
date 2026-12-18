#!/usr/bin/env python3
"""VLX Tunnel VPN (dev.jx.clickconnect) v1.11.24.2: decodificador de archivos de perfil .vlx.

Python 3.10+, solo biblioteca estándar: Argon2id (RFC 9106) y AES-256-GCM
están implementados en Python puro en este archivo (verificados contra
argon2-cffi y PyCryptodome). Un descifrado tarda ~15-20 s.
Package dev.jx.clickconnect, versionCode 19, versionName "v1.11.24.2". En
Google Play y APKPure figura como "VLX Tunnel VPN" (desarrollador
sando--k, +500,000 descargas; actualizada 7 nov 2026).

Formato .vlx (importación declarada en el manifest:
application/x-vlx, pathPattern .*\\.vlx, activity
com.v2ray.ang.ui.ConfigFileParser). Dos formas (batch 32,
2026-12-07, Libv2ray.parseConfig / Hometab.a):
  Forma A (parseConfig): el texto del archivo es base64 -> decode
  -> transport-decrypt (esquema 3) -> JSON del perfil/config.
  Forma B (fallback): el texto es un JSON de un solo perfil de red
  (Name, TunnelType, Payload, SNI, ...) cifrado con el esquema 1
  (o en claro). Este script prueba AMBAS formas y reporta cuál abrió
  el sobre:

    Forma A: Base64( Base64-con-letra( salt[16] || nonce[12] ||
             AES-256-GCM(key, nonce, AAD=salt) ) )   [clave TRANSPORT]
    Forma B: Base64( salt[16] || nonce[12] ||
             AES-256-GCM(key, nonce, AAD=salt) )     [clave DO]
    key = Argon2id(password, salt, time=3, memory=1024 KiB, threads=1, 32 B)

CON letra marcadora en la Forma A: el núcleo inserta UNA letra
ASCII aleatoria en el índice 3 del Base64 interior (el cuerpo mide
1 mod 4); al descifrar se descarta. La Forma B no lleva letra.
Las contraseñas de formato viven en libgojni.so .rodata de ESTE
APK (constantes de formato, no credenciales de cuenta) y sus
valores literales viven SOLO en las constantes KEY_DO (32 B) y
KEY_TRANSPORT (32 B) de este archivo, nunca en la documentación.
El texto descifrado es el perfil en JSON (el JSON Gson de un
NetworkList: Name, TunnelType, Payload, SNI, V2rayConfig, etc.).
Las protecciones (contraseña, HWID, bloqueo de red) viven DENTRO
del JSON descifrado y se verifican después del descifrado, no
forman parte de la derivación de la clave. Como respaldo se siguen
probando las claves heredadas II/FIELD (Argon2id memory=8192 KiB)
de v14, por si un .vlx antiguo las usa.

ESTADO DE VERIFICACIÓN (v1.11.24.2, batch 32, 2026-12-07): el sobre
está VERIFICADO por round-trip con las propias construcciones
EO/Encrypt de la app (un perfil de muestra cifrado con cada forma
vuelve a abrirse por ambas vías), más los esquemas DO/SHA de campo
y el transporte en vivo. Lo que FALTA es la confirmación de extremo
a extremo con un archivo .vlx real exportado por la app v1.11.24.2
en un teléfono; si un .vlx real no abre con este script, el
bloqueador es que el archivo no usa este sobre o usa otra clave, y
habría que contrastarlo con ese archivo concreto. (La muestra
muestra.vlx de v14 abría con la clave en vivo II; esa generación
queda cubierta por el respaldo legacy.) Los archivos .sks están
EXCLUIDOS por indicación del usuario y no se implementan aquí (esta
app tampoco los usa).
"""
from __future__ import annotations

import argparse
import base64
import binascii
import hashlib
import struct
import json
import math
from pathlib import Path
import re
import sys

MAX_BYTES = 8 * 1024 * 1024
MAX_DEPTH = 64
MAX_NODES = 1_000_000
MASK64 = (1 << 64) - 1
MASK32 = (1 << 32) - 1

# Argon2id parameters, fixed in the Go core (DO/Encrypt).
# Current generation (batch 32, 2026-12-07): memory=1024 KiB.
ARGON_TIME = 3
ARGON_MEMORY_KIB = 1024
ARGON_THREADS = 1
ARGON_KEY_LEN = 32
# The current .vlx/export keys (Encrypt()/decrypt()/EO()/DO()),
# libgojni.so .rodata of v1.11.24.2. App format constants, not
# account credentials. Their literal values live ONLY here.
KEY_DO = b"s4AV2zu5j2lqd7Xww7XETlCP//qSrMuZ"  # 32 B: EO()/DO() (Form B)
KEY_TRANSPORT = b"SAwfmAJ2o8Lvws7fk4VqHyAbvv10qLr/"  # 32 B: decrypt()/Encrypt() (Form A)
SHA_KEY = hashlib.sha256(b"omOi5jZj6EGtbFNxTj04qRWJ3PrmdVC8").digest()
# Legacy keys (v14 .rodata; Argon2id memory=8192 KiB). Kept so old
# .vlx files still open.
LEGACY_ARGON_MEMORY_KIB = 8192
KEY_FILE = b"VLXTeamTunnelVPNP@SSII"  # 22 B: "II"
KEY_ALT = b"VLXTeamTunnelVPNP@SS"  # 20 B: "FIELD"

# Fast path for field envelopes (argon2-cffi + PyCryptodome). The pure
# stdlib Argon2id below needs ~15-20 s per envelope; a .bbtun profile
# has few fields, so the pure path is a viable fallback here.
try:
    from argon2.low_level import Type as _Argon2Type, hash_secret_raw as _argon2_fast
    from Crypto.Cipher import AES as _AES_FAST
    _FAST_CRYPTO = True
except Exception:  # pragma: no cover - optional dependency
    _FAST_CRYPTO = False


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
        value = data.decode("utf-8-sig") if isinstance(data, bytes) else data.removeprefix("\ufeff")
        if len(value.encode("utf-8")) > MAX_BYTES:
            raise DecodeError("SIZE_LIMIT", "La entrada supera el límite de tamaño.")
    except UnicodeError as exc:
        raise DecodeError("FORMAT_ERROR", "La entrada no es UTF-8 válido.") from exc
    return value.strip()


def _base64_candidates(text: str) -> list[bytes]:
    compact = re.sub(r"[ \t\r\n]", "", text)
    out: list[bytes] = []
    seen: set[bytes] = set()
    cands = [compact, compact[1:], compact[:-1]]
    if len(compact) % 4 == 1 and len(compact) > 4:
        cands.append(compact[:3] + compact[4:])
    for cand in cands:
        if not cand or len(cand) % 4 == 1:
            continue
        if not re.fullmatch(r"[A-Za-z0-9+/]+={0,2}", cand):
            continue
        try:
            blob = base64.b64decode(cand + "=" * (-len(cand) % 4), validate=True)
        except (ValueError, binascii.Error):
            continue
        if blob not in seen:
            seen.add(blob)
            out.append(blob)
    if not out:
        raise DecodeError("FORMAT_ERROR", "Se esperaba Base64 estándar del archivo .vlx.")
    return out



# ------------------------------------------------------- Argon2id (RFC 9106)
def _rotr64(x, n):
    return ((x >> n) | (x << (64 - n))) & MASK64


def _blamka_g1(a, b, c, d):
    a = (a + b + 2 * (a & MASK32) * (b & MASK32)) & MASK64
    d = _rotr64(d ^ a, 32)
    c = (c + d + 2 * (c & MASK32) * (d & MASK32)) & MASK64
    b = _rotr64(b ^ c, 24)
    return a, b, c, d


def _blamka_g2(a, b, c, d):
    a = (a + b + 2 * (a & MASK32) * (b & MASK32)) & MASK64
    d = _rotr64(d ^ a, 16)
    c = (c + d + 2 * (c & MASK32) * (d & MASK32)) & MASK64
    b = _rotr64(b ^ c, 63)
    return a, b, c, d


def _blake2_round(v):
    """One BlaMka round on a 16-word list (mutated in place)."""
    v[0], v[4], v[8], v[12] = _blamka_g1(v[0], v[4], v[8], v[12])
    v[0], v[4], v[8], v[12] = _blamka_g2(v[0], v[4], v[8], v[12])
    v[1], v[5], v[9], v[13] = _blamka_g1(v[1], v[5], v[9], v[13])
    v[1], v[5], v[9], v[13] = _blamka_g2(v[1], v[5], v[9], v[13])
    v[2], v[6], v[10], v[14] = _blamka_g1(v[2], v[6], v[10], v[14])
    v[2], v[6], v[10], v[14] = _blamka_g2(v[2], v[6], v[10], v[14])
    v[3], v[7], v[11], v[15] = _blamka_g1(v[3], v[7], v[11], v[15])
    v[3], v[7], v[11], v[15] = _blamka_g2(v[3], v[7], v[11], v[15])
    v[0], v[5], v[10], v[15] = _blamka_g1(v[0], v[5], v[10], v[15])
    v[0], v[5], v[10], v[15] = _blamka_g2(v[0], v[5], v[10], v[15])
    v[1], v[6], v[11], v[12] = _blamka_g1(v[1], v[6], v[11], v[12])
    v[1], v[6], v[11], v[12] = _blamka_g2(v[1], v[6], v[11], v[12])
    v[2], v[7], v[8], v[13] = _blamka_g1(v[2], v[7], v[8], v[13])
    v[2], v[7], v[8], v[13] = _blamka_g2(v[2], v[7], v[8], v[13])
    v[3], v[4], v[9], v[14] = _blamka_g1(v[3], v[4], v[9], v[14])
    v[3], v[4], v[9], v[14] = _blamka_g2(v[3], v[4], v[9], v[14])


def _compress_block(prev, ref):
    """G(prev, ref): 1024-byte blocks as lists of 128 uint64 (little-endian).

    R = prev XOR ref; Z = R; apply the BlaMka round first to the 8 groups
    of 16 consecutive words, then to the 8 interleaved pairs strided by 16
    (2i, 2i+1, 16+2i, 17+2i, ..., 112+2i, 113+2i); return R XOR Z.
    """
    r = [p ^ q for p, q in zip(prev, ref)]
    z = list(r)
    for i in range(8):
        w = z[16 * i:16 * i + 16]
        _blake2_round(w)
        z[16 * i:16 * i + 16] = w
    for i in range(8):
        idx = [2 * i + 16 * k + b for k in range(8) for b in (0, 1)]
        w = [z[j] for j in idx]
        _blake2_round(w)
        for j, val in zip(idx, w):
            z[j] = val
    return [a ^ b for a, b in zip(r, z)]


def _blake2b_long(outlen, data):
    """H' variable-length Blake2b (RFC 9106 3.2.2): the output length is
    PREPENDED (LE32) to the input."""
    if outlen <= 64:
        return hashlib.blake2b(struct.pack("<I", outlen) + data,
                               digest_size=outlen).digest()
    r = (outlen + 31) // 32 - 2
    v = hashlib.blake2b(struct.pack("<I", outlen) + data,
                        digest_size=64).digest()
    out = bytearray(v[:32])
    for _ in range(2, r + 1):
        v = hashlib.blake2b(v, digest_size=64).digest()
        out += v[:32]
    out += hashlib.blake2b(v, digest_size=outlen - 32 * r).digest()
    return bytes(out)


def _argon2id(password, salt, time_cost, memory_kib, parallelism, tag_len,
              secret=b"", ad=b"", version=0x13):
    """Argon2id key derivation (RFC 9106). Returns tag_len bytes."""
    p, t, m = parallelism, time_cost, memory_kib
    h0 = hashlib.blake2b(
        struct.pack("<I", p) + struct.pack("<I", tag_len)
        + struct.pack("<I", m) + struct.pack("<I", t)
        + struct.pack("<I", version) + struct.pack("<I", 2)  # y = 2 (id)
        + struct.pack("<I", len(password)) + password
        + struct.pack("<I", len(salt)) + salt
        + struct.pack("<I", len(secret)) + secret
        + struct.pack("<I", len(ad)) + ad,
        digest_size=64).digest()
    m_prime = 4 * p * (m // (4 * p))
    q = m_prime // p  # blocks per lane
    seg_len = q // 4
    mem = []
    for lane in range(p):
        lane_mem = []
        for blk in (0, 1):
            raw = _blake2b_long(1024, h0 + struct.pack("<I", blk) + struct.pack("<I", lane))
            lane_mem.append(list(struct.unpack("<128Q", raw)))
        lane_mem += [None] * (q - 2)
        mem.append(lane_mem)
    zero = [0] * 128
    for pass_n in range(t):
        for slice_n in range(4):
            data_independent = (pass_n == 0 and slice_n < 2)
            addr_block = [0] * 128
            input_block = [0] * 128
            if data_independent:
                input_block[0] = pass_n
                input_block[2] = slice_n
                input_block[3] = m_prime
                input_block[4] = t
                input_block[5] = 2  # y = id
            start = 0 if (pass_n != 0 or slice_n != 0) else 2
            for lane in range(p):
                if data_independent:
                    input_block[1] = lane
                    input_block[6] = 0
                    addr_block = None
                for index in range(start, seg_len):
                    abs_index = slice_n * seg_len + index
                    prev_index = (abs_index - 1) % q
                    prev = mem[lane][prev_index]
                    if data_independent:
                        if addr_block is None or index % 128 == 0:
                            input_block[6] += 1
                            ib = list(struct.unpack("<128Q", struct.pack("<128Q", *input_block)))
                            tmp = _compress_block(zero, ib)
                            addr_block = _compress_block(zero, tmp)
                        j = addr_block[index % 128]
                        j1 = j & MASK32
                        j2 = (j >> 32) & MASK32
                    else:
                        j1 = prev[0] & MASK32
                        j2 = (prev[0] >> 32) & MASK32
                    ref_lane = j2 % p
                    if pass_n == 0 and slice_n == 0:
                        ref_lane = lane  # first slice: same lane only
                    same_lane = (ref_lane == lane)
                    if pass_n == 0:
                        if slice_n == 0:
                            ref_area = index - 1
                        elif same_lane:
                            ref_area = slice_n * seg_len + index - 1
                        else:
                            ref_area = slice_n * seg_len + (-1 if index == 0 else 0)
                    elif same_lane:
                        ref_area = q - seg_len + index - 1
                    else:
                        ref_area = q - seg_len + (-1 if index == 0 else 0)
                    rel = j1
                    rel = (rel * rel) >> 32
                    rel = ref_area - 1 - ((ref_area * rel) >> 32)
                    start_pos = 0 if pass_n == 0 else ((slice_n + 1) * seg_len) % q
                    ref_index = (start_pos + rel) % q
                    ref = mem[ref_lane][ref_index]
                    cur = _compress_block(prev, ref)
                    if pass_n != 0:
                        cur = [a ^ b for a, b in zip(cur, mem[lane][abs_index])]
                    mem[lane][abs_index] = cur
    final = mem[0][q - 1][:]
    for lane in range(1, p):
        final = [a ^ b for a, b in zip(final, mem[lane][q - 1])]
    return _blake2b_long(tag_len, struct.pack("<128Q", *final))


# ------------------------------------------------------------- AES-256-GCM
def _make_sbox():
    sbox = []
    for i in range(256):
        if i == 0:
            inv = 0
        else:
            inv = None
            for y in range(1, 256):
                p = 0
                aa, bb = i, y
                while bb:
                    if bb & 1:
                        p ^= aa
                    aa = ((aa << 1) ^ (0x1b if aa & 0x80 else 0)) & 0xff
                    bb >>= 1
                if p == 1:
                    inv = y
                    break
        s = inv ^ ((inv << 1) | (inv >> 7)) ^ ((inv << 2) | (inv >> 6)) \
            ^ ((inv << 3) | (inv >> 5)) ^ ((inv << 4) | (inv >> 4)) ^ 0x63
        sbox.append(s & 0xff)
    return sbox


_SBOX = _make_sbox()
_RCON = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36]
_GCM_R = 0xe1000000000000000000000000000000


def _aes_key_expand(key):
    w = [x for grp in (struct.unpack(">4I", key[i:i + 16]) for i in range(0, 32, 16)) for x in grp]
    for i in range(8, 60):
        temp = w[i - 1]
        if i % 8 == 0:
            rot = ((temp << 8) | (temp >> 24)) & 0xffffffff
            sub = (_SBOX[(rot >> 24) & 0xff] << 24) | (_SBOX[(rot >> 16) & 0xff] << 16) \
                | (_SBOX[(rot >> 8) & 0xff] << 8) | _SBOX[rot & 0xff]
            temp = sub ^ (_RCON[i // 8 - 1] << 24)
        elif i % 8 == 4:
            temp = (_SBOX[(temp >> 24) & 0xff] << 24) | (_SBOX[(temp >> 16) & 0xff] << 16) \
                | (_SBOX[(temp >> 8) & 0xff] << 8) | _SBOX[temp & 0xff]
        w.append(w[i - 8] ^ temp)
    return w


def _aes_encrypt_block(key_words, block):
    s = list(struct.unpack(">4I", block))
    rk = key_words
    for i in range(4):
        s[i] ^= rk[i]
    for rnd in range(1, 14):
        b = bytearray(16)
        for i in range(4):
            for j in range(4):
                b[4 * j + i] = _SBOX[(s[j] >> (24 - 8 * i)) & 0xff]
        sb = bytearray(16)
        for r in range(4):
            for c in range(4):
                sb[4 * c + r] = b[4 * ((c + r) % 4) + r]

        def xtime(x):
            return ((x << 1) ^ (0x1b if x & 0x80 else 0)) & 0xff
        out = [0] * 4
        for c in range(4):
            a0, a1, a2, a3 = sb[4 * c], sb[4 * c + 1], sb[4 * c + 2], sb[4 * c + 3]
            out[c] = (xtime(a0) ^ (xtime(a1) ^ a1) ^ a2 ^ a3) << 24 \
                | (a0 ^ xtime(a1) ^ (xtime(a2) ^ a2) ^ a3) << 16 \
                | (a0 ^ a1 ^ xtime(a2) ^ (xtime(a3) ^ a3)) << 8 \
                | ((xtime(a0) ^ a0) ^ a1 ^ a2 ^ xtime(a3))
        s = out
        for i in range(4):
            s[i] ^= rk[4 * rnd + i]
    b = bytearray(16)
    for i in range(4):
        for j in range(4):
            b[4 * j + i] = _SBOX[(s[j] >> (24 - 8 * i)) & 0xff]
    sb = bytearray(16)
    for r in range(4):
        for c in range(4):
            sb[4 * c + r] = b[4 * ((c + r) % 4) + r]
    s = list(struct.unpack(">4I", bytes(sb)))
    for i in range(4):
        s[i] ^= rk[56 + i]
    return struct.pack(">4I", *s)


def _gf_mul(x, y):
    z = 0
    v = y
    for _ in range(128):
        if (x >> 127) & 1:
            z ^= v
        v = (v >> 1) ^ _GCM_R if v & 1 else v >> 1
        x = (x << 1) & ((1 << 128) - 1)
    return z


def _ghash(h, data):
    y = 0
    for i in range(0, len(data), 16):
        y = _gf_mul(y ^ int.from_bytes(data[i:i + 16], "big"), h)
    return y


def _aes_gcm_decrypt(key, nonce, ciphertext, tag, aad=b""):
    """AES-256-GCM decrypt (pure stdlib). nonce: 12 bytes."""
    if len(nonce) != 12:
        raise ValueError("nonce must be 12 bytes")
    kw = _aes_key_expand(key)
    h = int.from_bytes(_aes_encrypt_block(kw, b"\x00" * 16), "big")
    j0 = nonce + b"\x00\x00\x00\x01"
    pt = bytearray()
    counter = 1
    for i in range(0, len(ciphertext), 16):
        chunk = ciphertext[i:i + 16]
        ctr = nonce + struct.pack(">I", counter + 1)
        ks = _aes_encrypt_block(kw, ctr)
        pt += bytes(a ^ b for a, b in zip(chunk, ks))
        counter += 1

    def pad16(d):
        return d + b"\x00" * ((-len(d)) % 16)
    s = _ghash(h, pad16(aad) + pad16(ciphertext)
               + struct.pack(">QQ", len(aad) * 8, len(ciphertext) * 8))
    ej0 = _aes_encrypt_block(kw, j0)
    calc_tag = (s ^ int.from_bytes(ej0, "big")).to_bytes(16, "big")
    if calc_tag != tag:
        raise ValueError("GCM tag mismatch")
    return bytes(pt)


def _aes_gcm_encrypt(key, nonce, plaintext, aad=b""):
    """AES-256-GCM encrypt (pure stdlib). Returns (ciphertext, tag)."""
    kw = _aes_key_expand(key)
    h = int.from_bytes(_aes_encrypt_block(kw, b"\x00" * 16), "big")
    j0 = nonce + b"\x00\x00\x00\x01"
    ct = bytearray()
    counter = 1
    for i in range(0, len(plaintext), 16):
        chunk = plaintext[i:i + 16]
        ctr = nonce + struct.pack(">I", counter + 1)
        ks = _aes_encrypt_block(kw, ctr)
        ct += bytes(a ^ b for a, b in zip(chunk, ks))
        counter += 1

    def pad16(d):
        return d + b"\x00" * ((-len(d)) % 16)
    s = _ghash(h, pad16(aad) + pad16(bytes(ct))
               + struct.pack(">QQ", len(aad) * 8, len(ct) * 8))
    ej0 = _aes_encrypt_block(kw, j0)
    tag = (s ^ int.from_bytes(ej0, "big")).to_bytes(16, "big")
    return bytes(ct), tag


def _derive_key(password, salt, memory_kib):
    """Argon2id (time=3, threads=1, 32 B): fast path (argon2-cffi)
    when available, else the pure-stdlib implementation below.
    Only called at runtime, after the whole module is loaded."""
    if _FAST_CRYPTO:
        return _argon2_fast(password, salt, time_cost=ARGON_TIME,
                            memory_cost=memory_kib,
                            parallelism=ARGON_THREADS,
                            hash_len=ARGON_KEY_LEN, type=_Argon2Type.ID,
                            version=19)
    return _argon2id(password, salt, time_cost=ARGON_TIME,
                     memory_kib=memory_kib, parallelism=ARGON_THREADS,
                     tag_len=ARGON_KEY_LEN)


def _gcm_decrypt(key, nonce, ciphertext, tag, aad=b""):
    """AES-256-GCM decrypt-and-verify: fast path when available,
    else the pure-stdlib implementation below."""
    if _FAST_CRYPTO:
        cipher = _AES_FAST.new(key, _AES_FAST.MODE_GCM, nonce=nonce)
        if aad:
            cipher.update(aad)
        return cipher.decrypt_and_verify(ciphertext, tag)
    return _aes_gcm_decrypt(key, nonce, ciphertext, tag, aad=aad)


def _encrypt_blob(plaintext: bytes, password: bytes, salt: bytes, nonce: bytes,
                  memory_kib: int = ARGON_MEMORY_KIB) -> str:
    """Inverse of decrypt_catalog_bytes (mirrors AndroidLibXrayLite.Encrypt)."""
    key = _argon2id(password, salt, time_cost=3, memory_kib=memory_kib,
                    parallelism=1, tag_len=32)
    ciphertext, tag = _aes_gcm_encrypt(key, nonce, plaintext, aad=salt)
    return base64.b64encode(salt + nonce + ciphertext + tag).decode("ascii")


def _encrypt_transport(plaintext: bytes, salt: bytes, nonce: bytes) -> str:
    """Inverse of the Form A transport: Encrypt() output (base64 with
    one random letter inserted at index 3), outer-base64 encoded --
    exactly the bytes of a Form A .vlx file."""
    import secrets
    inner = _encrypt_blob(plaintext, KEY_TRANSPORT, salt, nonce)
    letter = secrets.choice("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ")
    return base64.b64encode((inner[:3] + letter + inner[3:]).encode()).decode("ascii")


def decrypt_envelope(blob: bytes) -> tuple[bytes, str]:
    """Open one Argon2id + AES-256-GCM envelope. Returns (plaintext, key name).
    Tries the current keys ("DO", then "TRANSPORT") first, then the legacy
    keys ("II", "FIELD") so old .vlx files still open."""
    if len(blob) < 44:
        raise DecodeError("TRUNCATED", "El sobre cifrado es demasiado corto (mínimo 44 bytes).")
    salt, nonce, rest = blob[:16], blob[16:28], blob[28:]
    ciphertext, tag = rest[:-16], rest[-16:]
    for password, memory_kib, name in (
            (KEY_DO, ARGON_MEMORY_KIB, "DO"),
            (KEY_TRANSPORT, ARGON_MEMORY_KIB, "TRANSPORT"),
            (KEY_FILE, LEGACY_ARGON_MEMORY_KIB, "II"),
            (KEY_ALT, LEGACY_ARGON_MEMORY_KIB, "FIELD")):
        key = _derive_key(password, salt, memory_kib)
        try:
            return _gcm_decrypt(key, nonce, ciphertext, tag, aad=salt), name
        except ValueError:
            continue
    raise DecodeError("DECRYPT_FAILED", "El tag GCM no verifica con la clave DO, la de transporte ni las heredadas en vivo / de campos.")


def _transport_decode(text: str) -> tuple[bytes, str] | None:
    """Form A: file text is base64 -> decode -> transport string
    (one random letter at index 3) -> drop it, base64-decode, open
    the envelope. Returns (plaintext, key name) or None when the
    text is not a Form A file."""
    try:
        inner = base64.b64decode(text).decode("ascii")
    except Exception:
        return None
    t = inner.strip()
    if len(t) > 3:
        t = t[:3] + t[4:]
    try:
        blob = base64.b64decode(t)
    except Exception:
        return None
    try:
        return decrypt_envelope(blob)
    except DecodeError:
        return None


def _is_field_envelope(value) -> bool:
    # DO envelopes are >= 44 bytes (>= 59 base64 chars stripped);
    # SHA envelopes are >= 28 bytes (>= 38 base64 chars stripped --
    # a 28-byte blob is 38 chars + '=='). The SHA fields use URL-safe
    # base64 (with '-'/'_' and stripped '=' padding), so the alphabet
    # must accept both variants. Plaintext values in these fields
    # contain characters outside either base64 alphabet.
    if not isinstance(value, str):
        return False
    normalized = value.replace("\r", "").replace("\n", "")
    # A pure-hex string is a plaintext digest/key (the bundled
    # catalog ships SlowDNSKey as a 64-char hex key in clear), never
    # a base64 envelope: without this guard it was misreported as a
    # sealed field (bundled v1.01: 15/15 envelopes open, 1 hex key).
    if re.fullmatch(r"[0-9a-fA-F]+", normalized):
        return False
    return len(normalized) >= 38 and re.fullmatch(r"[A-Za-z0-9+/=_-]*={0,2}", normalized) is not None


def _b64decode_field(value: str) -> bytes:
    """Base64 (standard or URL-safe, padding kept or stripped) -> bytes."""
    compact = value.replace("\r", "").replace("\n", "")
    return base64.urlsafe_b64decode(compact + "=" * (-len(compact) % 4))


def _open_field(value: str) -> str:
    """Open one field envelope inside a profile: DO first, then SHA.
    Fast path if available, else pure stdlib."""
    raw = _b64decode_field(value)
    if len(raw) >= 44:
        salt, nonce = raw[:16], raw[16:28]
        try:
            key = _derive_key(KEY_DO, salt, ARGON_MEMORY_KIB)
            return _gcm_decrypt(key, nonce, raw[28:-16], raw[-16:],
                                aad=salt).decode("utf-8")
        except Exception:
            pass
    if len(raw) >= 28:
        try:
            return _gcm_decrypt(SHA_KEY, raw[:12], raw[12:-16],
                                raw[-16:]).decode("utf-8")
        except Exception:
            pass
    raise ValueError("field envelope opens under neither DO nor SHA")


def _decode_profile_fields(doc: dict) -> dict:
    """Decode field envelopes anywhere inside a .vlx document.

    Regla SP-DECODE (2026-11-15): el JSON de resultado lleva solo los
    datos, todo descifrado. Un perfil real puede traer campos cifrados
    con la clave de campos (en el asset, p. ej. BugDNS va cifrado).
    The scan is recursive over every string (2026-12-18): nested
    profiles and catalog-shaped docs (Servers/Networks) are decoded
    too, instead of being returned with their fields still encrypted.
    No key is dropped or renamed. Envelopes that do not open stay
    as-is (no inventar contenido); identical envelopes open once."""
    if not isinstance(doc, dict):
        return doc
    cache: dict[str, str] = {}

    def walk(value):
        if isinstance(value, dict):
            return {key: walk(item) for key, item in value.items()}
        if isinstance(value, list):
            return [walk(item) for item in value]
        if _is_field_envelope(value):
            if value not in cache:
                try:
                    cache[value] = _open_field(value)
                except Exception:
                    cache[value] = value
            return cache[value]
        return value

    return walk(doc)


def _unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate key")
        result[key] = value
    return result


def _nonfinite(_value):
    raise ValueError("nonfinite number")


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


def _json(data):
    try:
        doc = json.loads(data, object_pairs_hook=_unique, parse_constant=_nonfinite)
    except (ValueError, UnicodeError, RecursionError) as exc:
        raise DecodeError("INVALID_JSON", "JSON inválido o con claves duplicadas.") from exc
    if not isinstance(doc, dict):
        raise DecodeError("WRONG_DOCUMENT", "El documento debe contener un objeto JSON.")
    return _validate(doc)


def decode(data: bytes | str) -> dict:
    """Offline API: decrypt a .vlx file and return the dict.
    Tries Form A (transport) first, then Form B (direct DO envelope),
    then plain JSON. Also accepts the bundled asset configfile.json
    (same envelope, DO). The returned profile JSON has its field
    envelopes decoded (regla SP-DECODE 2026-11-15: solo datos, todo
    descifrado)."""
    text = _text(data)
    if text.startswith("{"):
        return _decode_profile_fields(_json(text.encode("utf-8")))
    transport = _transport_decode(text)
    if transport is not None:
        plain, _key = transport
        return _decode_profile_fields(_json(plain))
    last_error: DecodeError | None = None
    for blob in _base64_candidates(text):
        try:
            plain, _key = decrypt_envelope(blob)
            return _decode_profile_fields(_json(plain))
        except DecodeError as exc:
            last_error = exc
    if last_error is not None:
        raise last_error
    raise DecodeError("DECRYPT_FAILED", "No se pudo descifrar el archivo .vlx.")


def decode_with_key(data: bytes | str) -> tuple[dict, str]:
    """Like decode(), but also returns which key opened the envelope
    ("DO"/"TRANSPORT"/"II"/"FIELD"/"plain")."""
    text = _text(data)
    if text.startswith("{"):
        return _decode_profile_fields(_json(text.encode("utf-8"))), "plain"
    transport = _transport_decode(text)
    if transport is not None:
        plain, key = transport
        return _decode_profile_fields(_json(plain)), key
    last_error: DecodeError | None = None
    for blob in _base64_candidates(text):
        try:
            plain, key = decrypt_envelope(blob)
            return _decode_profile_fields(_json(plain)), key
        except DecodeError as exc:
            last_error = exc
    if last_error is not None:
        raise last_error
    raise DecodeError("DECRYPT_FAILED", "No se pudo descifrar el archivo .vlx.")


def run(file_bytes: bytes | str) -> str | None:
    """Offline API: complete profile JSON or None; never a partial document."""
    try:
        return json.dumps(decode(file_bytes), ensure_ascii=False, indent=2, allow_nan=False) + "\n"
    except DecodeError:
        return None


def _read(path: Path) -> bytes:
    with path.open("rb") as stream:
        data = stream.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise DecodeError("SIZE_LIMIT", "El archivo supera el límite de tamaño.")
    return data


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("file", nargs="?", type=Path, help="Archivo .vlx (también acepta configfile.json)")
    parser.add_argument("-o", "--output", type=Path, help="Guardar JSON completo; por defecto stdout")
    parser.add_argument("--self-test", action="store_true",
                        help="Verifica el sobre con el asset incluido (requiere configfile.json junto al script)")
    args = parser.parse_args(argv)
    try:
        if args.self_test:
            asset = Path(__file__).with_name("configfile.json")
            if not asset.exists():
                # The ZIP ships no configfile.json. Warn and still run
                # the synthetic round-trips, which verify the crypto
                # without any fixture.
                print(json.dumps({"warning": "SELF_TEST_NO_ASSET",
                                  "message": "configfile.json no está junto al script; se omite la comprobación del asset."},
                                 ensure_ascii=False), file=sys.stderr)
            else:
                doc, key = decode_with_key(_read(asset))
                print(json.dumps({"self_test": "OK", "key": key, "version": doc.get("Version"),
                                  "servers": len(doc.get("Servers", [])),
                                  "networks": len(doc.get("Networks", []))}, ensure_ascii=False))
            # Synthetic round-trip: a NetworkList profile JSON, encrypted
            # exactly as the app's export does (Form A transport, and
            # Form B DO); decode() must open both. Form A carries the
            # random letter at index 3 of the inner Base64.
            import os as _os
            profile = {"Name": "Test", "TunnelType": "SSH",
                       "Payload": "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n",
                       "SNI": "example.com"}
            plain = json.dumps(profile, ensure_ascii=False).encode("utf-8")
            _blob_a = _encrypt_transport(plain, _os.urandom(16), _os.urandom(12))
            _doc_a, _k_a = decode_with_key(_blob_a)
            assert _k_a == "TRANSPORT" and _doc_a == profile, "round-trip Form A failed"
            print(json.dumps({"round_trip": "OK", "form": "A", "key": _k_a, "marker": True}, ensure_ascii=False))
            _blob_b = _encrypt_blob(plain, KEY_DO, _os.urandom(16), _os.urandom(12))
            _doc_b, _k_b = decode_with_key(_blob_b)
            assert _k_b == "DO" and _doc_b == profile, "round-trip Form B failed"
            print(json.dumps({"round_trip": "OK", "form": "B", "key": _k_b, "marker": False}, ensure_ascii=False))
            # A profile whose Payload is itself a DO envelope must come
            # back fully decoded (regla SP-DECODE: todo descifrado).
            _inner = _encrypt_blob(b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n",
                                   KEY_DO, _os.urandom(16), _os.urandom(12))
            _profile2 = dict(profile, Payload=_inner)
            _plain2 = json.dumps(_profile2, ensure_ascii=False).encode("utf-8")
            _blob2 = _encrypt_transport(_plain2, _os.urandom(16), _os.urandom(12))
            _doc2, _k2 = decode_with_key(_blob2)
            assert _k2 == "TRANSPORT" and _doc2["Payload"] == profile["Payload"], "field-in-profile failed"
            print(json.dumps({"field_in_profile": "OK", "key": _k2}, ensure_ascii=False))
            return 0
        if args.file is None:
            parser.error("se requiere un archivo .vlx (o --self-test)")
        doc, key = decode_with_key(_read(args.file))
        rendered = json.dumps(doc, ensure_ascii=False, indent=2, allow_nan=False) + "\n"
        if args.output:
            args.output.write_text(rendered, encoding="utf-8")
        else:
            sys.stdout.write(rendered)
        print(json.dumps({"key": key,
                          "top_keys": sorted(doc.keys())},
                         ensure_ascii=False), file=sys.stderr)
        return 0
    except DecodeError as exc:
        print(json.dumps({"error": exc.code, "message": str(exc)}, ensure_ascii=False), file=sys.stderr)
        return 1
    except OSError:
        print(json.dumps({"error": "IO_ERROR", "message": "No se pudo leer o escribir el archivo."}),
              file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
