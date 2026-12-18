#!/usr/bin/env python3
"""VLX Tunnel VPN (dev.jx.clickconnect) v1.11.24.2: catalog decoder, local or explicit HTTPS.

Python 3.10+, standard library only: Argon2id (RFC 9106) and AES-256-GCM
are implemented in pure Python in this file (verified against argon2-cffi
and PyCryptodome). One envelope decryption takes ~2-3 s in pure stdlib
at the current memory=1024 KiB (was ~15-20 s at the old 8192 KiB); the
1,315 field envelopes still need the fast path (argon2-cffi +
PyCryptodome). Regla SP-DECODE (2026-11-15): el JSON de resultado
lleva solo los datos del catalogo, todo descifrado, asi que por
defecto tambien se decodifican los sobres de campo cuando la via
rapida esta disponible (--no-fields deja la salida con los campos
cifrados).
Package dev.jx.clickconnect, versionCode 19, versionName "v1.11.24.2".
On Google Play and APKPure it appears as "VLX Tunnel VPN" (developer
sando--k, +500,000 downloads; updated 7 Nov 2026). Fork of v2rayNG
(com.v2ray.ang) with Sandok/Ultra core (AndroidLibXrayLite, Go,
project "VLXTeamTunnelVPNP@SS"), strings obfuscated. StrongTeam/Marvs
family (sister of Marvs V2Ray / RH Tunnel Secure vpn.marvs.v2ray, Marvs
SSH / T20-VPN vpn.marvs.ssh and MM Tunnel / Marvs UDP
co.strongteam.marvsudp) -- the catalog method is the SAME shape as Marvs
V2Ray (plain GET of a static file, Argon2id + AES-256-GCM envelope) but
with a different URL, a different User-Agent and different keys, and
WITHOUT the random marker letter Marvs inserts at Base64 index 3:

    GET https://strongteam.co/api/vlx/v1/
    User-Agent: VLX Tunnel VPN

is SUPERSEDED (2026-12-07, batch 32): the live endpoint is now

    POST https://strongteam.co/api/vlxnew/
    Content-Type: application/x-www-form-urlencoded
    User-Agent: Go-http-client/1.1
    Body: hash=xsandokUpdatex

No auth, no cookies, no extra headers. The response body is a
scheme-3 transport string: base64 with ONE random letter inserted
at index 3 (length 1 mod 4). Drop the letter, base64-decode, then
open the DO envelope below with the transport password. It is one
Argon2id + AES-256-GCM envelope (the same envelope the app's
Encrypt() produces):

    Base64( salt[16] || nonce[12] || AES-256-GCM(key, nonce, AAD=salt) )
    key = Argon2id(password, salt, time=3, memory=1024 KiB, threads=1, 32 B)

Three format passwords / key materials live in THIS APK's
libgojni.so .rodata (format constants, not account credentials),
recovered by disassembly of decrypt()/Encrypt()/EO()/DO() of the
v1.11.24.2 APK and verified by opening the real envelopes. Their
literal values live ONLY in the KEY_* constants below, never in
documentation: KEY_DO opens the catalog blob and most field
envelopes; KEY_TRANSPORT opens the live transport body; SHA_KEY
(SHA-256 of a fixed material string) opens the ServerIPHost /
V2rayUUID / V2raySNI / V2rayAddress fields (blob = nonce(12) + ct +
tag(16), no AAD). This decoder tries DO first, then TRANSPORT, then
the legacy keys. The decrypted JSON is the Sandok/Ultra-family
schema: Version (str), ReleaseNotes, Telegram, WhatsApp, Facebook,
DefOVPNUser, DefOVPNPass, HysteriaUser, HysteriaOBFS,
DefaultOVPNCert, isTimerOn, timetoadd, Servers[] and Networks[]
(NOT the XXTEA-family Free_servers/Payloads schema of the other
providers).

Bundled asset assets/configfile.json (680,700 B, Version 1.01, 16
servers, 731 networks) opens with KEY_DO + SHA fields (verified:
GCM tags authenticate, JSON parses).

LIVE STATUS (revalidated 2026-12-18 against Pedro's APKS, whose
base.apk + arm64 split are byte-identical to the batch-32 analysis):
the endpoint above answers HTTP 200 and the live body OPENS with
KEY_TRANSPORT -- Version "1.68", 30 Servers, 736 Networks. Field
envelopes: 1,488 occurrences (all unique) open, 0 sealed, scanned
over EVERY string in the document (no field-name whitelist, no key
dropped). Previously (2026-12-07): Version "1.54", 31/715, 1,315
fields, 0 sealed. If the server rotates the
live key, this script reports the live download honestly instead
of pretending it opened.

SUPERSEDED (2026-11-28 and earlier): GET
https://strongteam.co/api/vlx/v1/ with User-Agent "VLX Tunnel
VPN", Argon2id memory=8192 KiB, keys KEY_LIVE ("II",
22 B) and KEY_BUNDLED ("FIELD", 20 B), no marker letter (body
length 0 mod 4). Live then: Version "23.794", 16 Servers, 731
Networks; 4,549/4,549 field envelopes opened with FIELD. The old
endpoint and keys are still tried as a fallback (decrypt_envelope
tries DO, TRANSPORT, II, FIELD) so old blobs still open, but the
live catalog now comes from /api/vlxnew/.

Network Icon values (icon_wifi.png, ...) are local asset file names,
not URLs; there is no download API anywhere in the catalog (root keys
verified: Version, ReleaseNotes, Telegram, WhatsApp, Facebook,
DefOVPNUser, DefOVPNPass, HysteriaUser, HysteriaOBFS, DefaultOVPNCert,
isTimerOn, timetoadd, Servers, Networks).
"""
from __future__ import annotations

import argparse
import base64
import binascii
import gzip
import hashlib
import struct
import json
import math
from http.client import HTTPException
from pathlib import Path
import re
import sys
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit

MAX_BYTES = 8 * 1024 * 1024
MAX_DEPTH = 64
MAX_NODES = 1_000_000
MASK64 = (1 << 64) - 1
MASK32 = (1 << 32) - 1

CATALOG_URL = "https://strongteam.co/api/vlxnew/"
# The app POSTs exactly like this (CU): form body hash=xsandokUpdatex,
# Content-Type application/x-www-form-urlencoded, Go default User-Agent.
CATALOG_METHOD = "POST"
CATALOG_BODY = b"hash=xsandokUpdatex"
CATALOG_CONTENT_TYPE = "application/x-www-form-urlencoded"
USER_AGENT = "Go-http-client/1.1"
# Superseded live endpoint (2026-11-28 and earlier; still tried as a
# fallback only in the sense that old blobs still open -- the broker
# no longer fetches it): GET https://strongteam.co/api/vlx/v1/ with
# User-Agent "VLX Tunnel VPN".
OLD_CATALOG_URL = "https://strongteam.co/api/vlx/v1/"
OLD_USER_AGENT = "VLX Tunnel VPN"
# Argon2id parameters, fixed in the Go core (decrypt/DO/Encrypt).
# Current generation (batch 32, 2026-12-07): memory=1024 KiB.
ARGON_TIME = 3
ARGON_MEMORY_KIB = 1024
ARGON_THREADS = 1
ARGON_KEY_LEN = 32
# The current format passwords / key material, recovered from the
# v1.11.24.2 libgojni.so .rodata by disassembly of
# decrypt()/Encrypt()/EO()/DO() and verified by opening the real
# envelopes (batch 32, 2026-12-07). They are app format constants,
# not account credentials. Their literal values live ONLY in the
# KEY_* constants below, never in documentation (see the dossier
# for derivation + SHA-256 fingerprints).
KEY_DO = b"s4AV2zu5j2lqd7Xww7XETlCP//qSrMuZ"  # 32 B: EO()/DO()
KEY_TRANSPORT = b"SAwfmAJ2o8Lvws7fk4VqHyAbvv10qLr/"  # 32 B: decrypt()/Encrypt()
SHA_KEY = hashlib.sha256(b"omOi5jZj6EGtbFNxTj04qRWJ3PrmdVC8").digest()
# Legacy format passwords (v14 .rodata; live until 2026-11-28,
# Argon2id memory=8192 KiB). Kept so old blobs still open:
# KEY_LIVE ("II") opened the old live catalog, KEY_BUNDLED ("FIELD")
# opened the old bundled asset and the old field envelopes.
LEGACY_ARGON_MEMORY_KIB = 8192
KEY_LIVE = b"VLXTeamTunnelVPNP@SSII"  # 22 B: decrypt()/Encrypt() (v14 .rodata 0x3a0e2d)
KEY_BUNDLED = b"VLXTeamTunnelVPNP@SS"  # 20 B: EO()/DO() (v14 .rodata 0x39da53)
LIST_FIELDS = ("Servers", "Networks")

# Fields opened with the SHA scheme (not DO): ServerIPHost, V2rayUUID
# (servers) and V2raySNI, V2rayAddress (networks). Every other field
# envelope uses DO. Both are tried for every candidate; the GCM tag
# decides which one opens.
SHA_FIELDS = ("ServerIPHost", "V2rayUUID", "V2raySNI", "V2rayAddress")

# Fast path for field decoding (argon2-cffi + PyCryptodome). The pure
# stdlib Argon2id below needs ~15-20 s per envelope, so decoding the
# 4,549 field envelopes is only feasible with the fast path.
try:
    from argon2.low_level import Type as _Argon2Type, hash_secret_raw as _argon2_fast
    from Crypto.Cipher import AES as _AES_FAST
    _FAST_CRYPTO = True
except Exception:  # pragma: no cover - optional dependency
    _FAST_CRYPTO = False

TOP_FIELDS = ("DefaultOVPNCert",)
SERVER_FIELDS = ("ServerIPHost", "OVPNUser", "OVPNPass", "UDP_obfs", "UDP_user",
                 "Default_cert", "CustomCertificate", "SlowDNSHost", "SlowDNSKey",
                 "V2rayUUID", "V2rayPath", "H2pass", "ServerInfo", "TrojanPass")
NETWORK_FIELDS = ("Payload", "SNI", "CustomProxy", "V2rayConfig", "V2rayAddress",
                  "V2rayHost", "V2raySNI", "VinJect", "Info", "BugDNS")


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
    """Decode the Base64 body. The live response is 1,082,108 Base64
    chars on 2026-11-15 (length 0 mod 4, NO marker letter: this app's
    core has no randomLetter, unlike Marvs V2Ray). Try the body as-is
    first, then dropping a leading/trailing byte, then (for robustness
    against a future letter-marked body) dropping an index-3 letter when
    the length is 1 mod 4, and return every decoding. Duplicate
    decodings (same bytes) are returned only once."""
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
        raise DecodeError("FORMAT_ERROR", "Se esperaba Base64 estándar del catálogo.")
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


def decrypt_envelope(blob: bytes) -> tuple[bytes, str]:
    """Open one Argon2id + AES-256-GCM envelope. Returns (plaintext, key name).
    Tries the current keys ("DO", then "TRANSPORT") first, then the legacy
    keys ("II", "FIELD") so old blobs still open. Fast path when available,
    else pure stdlib crypto."""
    if len(blob) < 44:
        raise DecodeError("TRUNCATED", "El sobre cifrado es demasiado corto (mínimo 44 bytes).")
    salt, nonce, rest = blob[:16], blob[16:28], blob[28:]
    ciphertext, tag = rest[:-16], rest[-16:]
    for password, memory_kib, name in (
            (KEY_DO, ARGON_MEMORY_KIB, "DO"),
            (KEY_TRANSPORT, ARGON_MEMORY_KIB, "TRANSPORT"),
            (KEY_LIVE, LEGACY_ARGON_MEMORY_KIB, "II"),
            (KEY_BUNDLED, LEGACY_ARGON_MEMORY_KIB, "FIELD")):
        key = _derive_key(password, salt, memory_kib)
        try:
            return _gcm_decrypt(key, nonce, ciphertext, tag, aad=salt), name
        except ValueError:
            continue
    raise DecodeError(
        "LIVE_DECRYPT_FAILED",
        "El cuerpo remoto no verifica con la clave DO, la de transporte "
        "ni las claves en vivo / de campos heredadas. El servidor parece "
        "haber rotado la clave del catálogo en vivo.",
    )



def _is_field_envelope(value) -> bool:
    # DO envelopes are >= 44 bytes (>= 59 base64 chars stripped);
    # SHA envelopes are >= 28 bytes (>= 38 base64 chars stripped --
    # a 28-byte blob is 38 chars + '=='). The SHA fields use URL-safe
    # base64 (with '-'/'_' and stripped '=' padding), so the alphabet
    # must accept both variants. Plaintext values in these fields
    # (hostnames, "[host]" placeholders, vmess:// URIs, PEM certs)
    # contain characters outside either base64 alphabet, so the
    # alphabet check keeps them out.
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


def _open_field_fast(value: str) -> str:
    """Open one field envelope: DO first, then SHA. Fast path only."""
    raw = _b64decode_field(value)
    if len(raw) >= 44:
        salt, nonce = raw[:16], raw[16:28]
        try:
            key = _argon2_fast(KEY_DO, salt, time_cost=ARGON_TIME,
                               memory_cost=ARGON_MEMORY_KIB, parallelism=ARGON_THREADS,
                               hash_len=ARGON_KEY_LEN, type=_Argon2Type.ID, version=19)
            cipher = _AES_FAST.new(key, _AES_FAST.MODE_GCM, nonce=nonce)
            cipher.update(salt)
            return cipher.decrypt_and_verify(raw[28:-16], raw[-16:]).decode("utf-8")
        except Exception:
            pass
    if len(raw) >= 28:
        try:
            cipher = _AES_FAST.new(SHA_KEY, _AES_FAST.MODE_GCM, nonce=raw[:12])
            return cipher.decrypt_and_verify(raw[12:-16], raw[-16:]).decode("utf-8")
        except Exception:
            pass
    raise ValueError("field envelope opens under neither DO nor SHA")


def _decode_one_field(value: str) -> tuple[bool, str | None]:
    """Module-level worker for multiprocessing: (ok, plaintext)."""
    try:
        return True, _open_field_fast(value)
    except Exception:
        return False, None


def decode_fields(doc: dict, workers: int = 0, strict: bool = True) -> tuple[dict, dict]:
    """Decode every protected field envelope in a catalog document.
    Requires argon2-cffi + PyCryptodome: 1,315 envelopes x ~2-3 s in
    pure stdlib is not viable. In strict mode (default, --fields) it
    fails closed: a single bad tag aborts the whole document instead of
    returning partial credentials. In lenient mode (--fields-partial)
    it decodes every envelope that opens, leaves the ones that fail
    encoded as-is, and reports them by location in the stats. Returns
    (decoded document, stats); never returns credential values here,
    only counts and locations. Each envelope is tried as DO first,
    then SHA (ServerIPHost / V2rayUUID / V2raySNI / V2rayAddress use
    SHA); the GCM tag decides which one opens."""
    if not _FAST_CRYPTO:
        raise DecodeError(
            "FAST_CRYPTO_REQUIRED",
            "Decodificar los campos protegidos requiere argon2-cffi y "
            "PyCryptodome (1,315 sobres x ~2-3 s en stdlib puro no es "
            "viable). Instálalos y repite con --fields.",
        )
    order: list[str] = []
    seen: set[str] = set()
    locations: dict[str, list[str]] = {}
    occurrences = 0

    # Scan EVERY string in the document, not a field-name whitelist
    # (2026-12-18 revalidation, live v1.68): a future catalog field
    # carrying a DO/SHA envelope under a new name must be decoded --
    # or reported sealed through the stats -- never silently left
    # encrypted. No key is dropped or renamed; structure is preserved
    # exactly. Verified on live v1.68: 1,488 envelope occurrences
    # (all unique), 0 envelope-like strings outside the historical
    # TOP/SERVER/NETWORK field names, 0 sealed.
    def collect(value, where):
        nonlocal occurrences
        if isinstance(value, dict):
            for key, item in value.items():
                collect(item, f"{where}.{key}" if where else str(key))
        elif isinstance(value, list):
            for index, item in enumerate(value):
                collect(item, f"{where}[{index}]")
        elif _is_field_envelope(value):
            occurrences += 1
            locations.setdefault(value, []).append(where)
            if value not in seen:
                seen.add(value)
                order.append(value)

    collect(doc, "")
    if not order:
        return doc, {"unique": 0, "decoded": 0, "failed": 0, "occurrences": 0, "failed_fields": []}
    if workers and workers > 1:
        from multiprocessing import Pool
        with Pool(processes=workers) as pool:
            results = pool.map(_decode_one_field, order)
    else:
        results = [_decode_one_field(value) for value in order]
    failed = [value for value, (ok, _plain) in zip(order, results) if not ok]
    failed_fields = sorted({loc for value in failed for loc in locations.get(value, [])})
    if failed and strict:
        raise DecodeError(
            "FIELD_DECRYPT_FAILED",
            f"{len(failed)} de {len(order)} campos protegidos no verifican "
            f"el tag GCM (ej. {failed[0][:24]}...). El documento no se "
            "devuelve parcial.",
        )
    plain = {value: text for value, (ok, text) in zip(order, results) if ok}

    def apply(value):
        if isinstance(value, dict):
            return {key: apply(item) for key, item in value.items()}
        if isinstance(value, list):
            return [apply(item) for item in value]
        if isinstance(value, str) and value in plain:
            return plain[value]
        return value

    result = apply(doc)
    return result, {"unique": len(order), "decoded": len(plain), "failed": len(failed),
                    "occurrences": occurrences,
                    "failed_fields": failed_fields}


def decode_fields_sample(doc: dict, servers: int = 3, networks: int = 3) -> dict:
    """Decode the protected fields of a small sample (top fields + the
    first N servers/networks) to prove the field envelopes open.
    Returns stats (counts only, never credential values)."""
    sample = {key: doc.get(key) for key in TOP_FIELDS if key in doc}
    sample["Servers"] = list(doc.get("Servers", []))[:servers]
    sample["Networks"] = list(doc.get("Networks", []))[:networks]
    _decoded, stats = decode_fields(sample)
    return stats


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


def _catalog_json(data: bytes) -> dict:
    doc = _json(data)
    if not isinstance(doc.get("Version"), str) or not doc["Version"]:
        raise DecodeError("WRONG_DOCUMENT", "El catálogo no trae una Version válida.")
    if any(not isinstance(doc.get(k), list) for k in LIST_FIELDS):
        raise DecodeError("WRONG_DOCUMENT", "Faltan las listas Servers o Networks del catálogo.")
    if not any(doc[k] for k in LIST_FIELDS):
        raise DecodeError("WRONG_DOCUMENT", "El catálogo no trae servidores ni redes.")
    return doc


def decode(data: bytes | str) -> dict:
    """Offline API: decrypt the complete catalog envelope and return the dict.
    Accepts the raw HTTP body (Base64 text) or a local asset (configfile.json)."""
    text = _text(data)
    if text.startswith("{"):
        return _catalog_json(text.encode("utf-8"))
    last_error: DecodeError | None = None
    for blob in _base64_candidates(text):
        try:
            plain, _key = decrypt_envelope(blob)
            return _catalog_json(plain)
        except DecodeError as exc:
            last_error = exc
    if last_error is not None:
        raise last_error
    raise DecodeError("DECRYPT_FAILED", "No se pudo descifrar el catálogo.")


def decode_with_key(data: bytes | str) -> tuple[dict, str]:
    """Like decode(), but also returns which key opened the envelope ("II"/"FIELD")."""
    text = _text(data)
    if text.startswith("{"):
        return _catalog_json(text.encode("utf-8")), "plain"
    last_error: DecodeError | None = None
    for blob in _base64_candidates(text):
        try:
            plain, key = decrypt_envelope(blob)
            return _catalog_json(plain), key
        except DecodeError as exc:
            last_error = exc
    if last_error is not None:
        raise last_error
    raise DecodeError("DECRYPT_FAILED", "No se pudo descifrar el catálogo.")


def run(file_bytes: bytes | str) -> str | None:
    """Offline API: complete catalog JSON or None; never a partial list."""
    try:
        return json.dumps(decode(file_bytes), ensure_ascii=False, indent=2, allow_nan=False) + "\n"
    except DecodeError:
        return None


def _https_url(url: str):
    parsed = urlsplit(url)
    if (parsed.scheme != "https" or not parsed.hostname or parsed.username is not None
            or parsed.password is not None or parsed.fragment):
        raise ValueError("invalid HTTPS URL")
    return parsed


def _proxy_for(host: str):
    """Return (proxy_host, proxy_port, proxy_auth) from the environment, or
    None for a direct connection. Respects no_proxy."""
    import os
    from urllib.parse import urlsplit as _split
    no_proxy = os.environ.get("no_proxy", "") or os.environ.get("NO_PROXY", "")
    for entry in [e.strip().lower() for e in no_proxy.split(",") if e.strip()]:
        if host.lower() == entry or host.lower().endswith("." + entry.lstrip(".")):
            return None
    raw = os.environ.get("https_proxy") or os.environ.get("HTTPS_PROXY") or ""
    if not raw:
        return None
    parsed = _split(raw)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return None
    auth = None
    if parsed.username:
        import base64 as _b64
        auth = _b64.b64encode(
            f"{parsed.username}:{parsed.password or ''}".encode("utf-8")).decode("ascii")
    return parsed.hostname, parsed.port or 3128, auth


def fetch_catalog(url: str = CATALOG_URL, retries: int = 8) -> bytes:
    """POST exactly as the app does (CU): form body hash=xsandokUpdatex,
    Content-Type application/x-www-form-urlencoded, User-Agent
    Go-http-client/1.1, no auth. The response is the scheme-3
    transport string (base64 with one random letter at index 3).
    Implemented with http.client (not urllib) for the same proxy
    handling as the other Marvs scripts; the whole POST is retried
    until a complete body arrives."""
    parsed = _https_url(url)
    host = parsed.hostname
    path = parsed.path or "/"
    if parsed.query:
        path += "?" + parsed.query
    last_error: Exception | None = None
    for attempt in range(max(1, retries)):
        try:
            import http.client as _http
            proxy = _proxy_for(host)
            if proxy is not None:
                proxy_host, proxy_port, proxy_auth = proxy
                conn = _http.HTTPSConnection(proxy_host, proxy_port, timeout=30)
                tunnel_headers = {}
                if proxy_auth:
                    tunnel_headers["Proxy-Authorization"] = "Basic " + proxy_auth
                conn.set_tunnel(host, 443, headers=tunnel_headers)
            else:
                conn = _http.HTTPSConnection(host, 443, timeout=30)
            try:
                conn.putrequest("POST", path, skip_host=False, skip_accept_encoding=False)
                conn.putheader("Host", host)
                conn.putheader("User-Agent", USER_AGENT)
                conn.putheader("Content-Type", CATALOG_CONTENT_TYPE)
                conn.putheader("Content-Length", str(len(CATALOG_BODY)))
                conn.putheader("Accept-Encoding", "gzip")
                conn.endheaders(CATALOG_BODY)
                resp = conn.getresponse()
                if resp.status != 200:
                    raise OSError("unexpected HTTP status")
                raw = resp.read(MAX_BYTES + 1)
                if resp.getheader("Content-Encoding", "identity") == "gzip":
                    raw = gzip.decompress(raw)
            finally:
                conn.close()
        except HTTPError as exc:
            code = "ACCESS_DENIED" if exc.code in (401, 403) else "DOWNLOAD_FAILED"
            raise DecodeError(code, "El endpoint no devolvió un catálogo accesible.") from exc
        except (OSError, ValueError, URLError, HTTPException, gzip.BadGzipFile) as exc:
            last_error = exc
            if attempt + 1 < max(1, retries):
                import time
                time.sleep(1 + attempt)
            continue
        if not raw or len(raw) > MAX_BYTES or raw.lstrip().startswith(b"<"):
            raise DecodeError("DOWNLOAD_FAILED", "Catálogo vacío, incompatible o superior a 8 MiB.")
        return raw
    raise DecodeError("DOWNLOAD_FAILED", "No se pudo descargar el catálogo mediante HTTPS.") from last_error


def _read(path: Path) -> bytes:
    with path.open("rb") as stream:
        data = stream.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise DecodeError("SIZE_LIMIT", "El archivo supera el límite de tamaño.")
    return data


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group(required=False)
    source.add_argument("file", nargs="?", type=Path,
                        help="Respuesta del catálogo guardada localmente (también acepta el asset configfile.json)")
    source.add_argument("--url", nargs="?", const=CATALOG_URL,
                        help="Descarga explícita (POST /api/vlxnew/ por defecto)")
    source.add_argument("--stdin", action="store_true", help="Leer la respuesta cifrada desde stdin")
    parser.add_argument("-o", "--output", type=Path, help="Guardar JSON completo; por defecto stdout")
    parser.add_argument("--fields", action="store_true",
                        help="Decodificar los campos protegidos (requiere argon2-cffi + PyCryptodome; es la salida por defecto cuando la via rapida esta disponible)")
    parser.add_argument("--fields-partial", action="store_true",
                        help="Como --fields, pero devuelve lo que abre y reporta lo que falla")
    parser.add_argument("--no-fields", action="store_true",
                        help="No decodificar los sobres de campo (salida con el sobre exterior abierto y los campos cifrados)")
    parser.add_argument("--workers", type=int, default=0,
                        help="Procesos paralelos para --fields (0 = secuencial)")
    parser.add_argument("--self-test", action="store_true",
                        help="Verifica el sobre con el asset incluido (requiere configfile.json junto al script)")
    args = parser.parse_args(argv)
    try:
        if args.self_test:
            asset = Path(__file__).with_name("configfile.json")
            doc = None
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
            # Round-trip: seal a small catalog JSON with the DO key
            # exactly as EO() does (plain Base64, no marker letter on
            # the envelope itself) and open it again.
            import os as _os
            _sample = {"Version": "9.99", "Servers": [{"Name": "Test"}],
                       "Networks": [{"Name": "TestNet"}]}
            _plain = json.dumps(_sample, ensure_ascii=False).encode("utf-8")
            _blob = _encrypt_blob(_plain, KEY_DO, _os.urandom(16), _os.urandom(12))
            _doc, _k = decode_with_key(_blob)
            assert _k == "DO" and _doc == _sample, "round-trip failed"
            print(json.dumps({"round_trip": "OK", "key": _k, "marker": False}, ensure_ascii=False))
            # Transport round-trip: the live body is the same envelope
            # (transport password) with one random letter inserted at
            # index 3 of its Base64.
            _inner = _encrypt_blob(_plain, KEY_TRANSPORT, _os.urandom(16), _os.urandom(12))
            _transport = _inner[:3] + "Q" + _inner[3:]
            _doc2, _k2 = decode_with_key(_transport)
            assert _k2 == "TRANSPORT" and _doc2 == _sample, "transport round-trip failed"
            print(json.dumps({"transport_round_trip": "OK", "key": _k2, "marker": True}, ensure_ascii=False))
            # Field sample from the asset (fast path only; skipped when
            # there is no asset next to the script).
            if doc is None:
                print(json.dumps({"field_sample": "SKIPPED",
                                  "message": "sin configfile.json junto al script"},
                                 ensure_ascii=False))
            elif _FAST_CRYPTO:
                _stats = decode_fields_sample(doc)
                print(json.dumps({"field_sample": "OK", **_stats}, ensure_ascii=False))
            else:
                print(json.dumps({"field_sample": "SKIPPED",
                                  "message": "argon2-cffi/PyCryptodome no disponibles"},
                                 ensure_ascii=False))
            return 0
        if args.url is not None:
            raw = fetch_catalog(args.url)
        elif args.stdin:
            raw = sys.stdin.buffer.read(MAX_BYTES + 1)
        elif args.file is not None:
            raw = _read(args.file)
        else:
            parser.error("se requiere un archivo, --url o --stdin (o --self-test)")
        doc, key = decode_with_key(raw)
        # Regla SP-DECODE (2026-11-15): el JSON de resultado lleva solo los
        # datos del catalogo, todo descifrado. Por defecto tambien se
        # decodifican los sobres de campo (via rapida); --no-fields deja la
        # salida con el sobre exterior abierto y los campos cifrados.
        if args.fields or args.fields_partial:
            doc, stats = decode_fields(doc, workers=args.workers, strict=bool(args.fields))
            print(json.dumps({"fields": stats}, ensure_ascii=False), file=sys.stderr)
        elif getattr(args, "no_fields", False):
            pass
        elif _FAST_CRYPTO:
            doc, stats = decode_fields(doc, workers=args.workers, strict=True)
            print(json.dumps({"fields": stats}, ensure_ascii=False), file=sys.stderr)
        else:
            print(json.dumps({"fields": {"warning": "FAST_CRYPTO_MISSING",
                                         "message": "Sin argon2-cffi/PyCryptodome los sobres de campo NO se descifraron; el resultado lleva los campos cifrados. Instala la via rapida y repite."}},
                             ensure_ascii=False), file=sys.stderr)
        rendered = json.dumps(doc, ensure_ascii=False, indent=2, allow_nan=False) + "\n"
        if args.output:
            args.output.write_text(rendered, encoding="utf-8")
        else:
            sys.stdout.write(rendered)
        print(json.dumps({"key": key, "version": doc.get("Version"),
                          "servers": len(doc.get("Servers", [])),
                          "networks": len(doc.get("Networks", []))},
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
