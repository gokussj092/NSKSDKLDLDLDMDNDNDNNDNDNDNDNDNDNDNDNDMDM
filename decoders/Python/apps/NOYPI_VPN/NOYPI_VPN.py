#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
NOYPI VPN — decodificador de catalogo para SP-DECODE.
=====================================================
App:        org.noypivpn.xyz 1.8 (build 18), familia RENZ
            (renz.javacodez.vpn.activities.NOYPIVPNMain).
            App NUEVA en el catalogo SP-DECODE: sin tarjeta,
            supplied, icono, sufijo ni carpeta propia en CAT 146
            (889a4f93, 186 apps / 332 formatos / 110 supplied).
Catalogo:   la app (NOYPIVPNMain.P, Volley StringRequest GET)
            pide https://raw.githubusercontent.com/Civ3snipher/
            NOYPI-VPN-PRO/refs/heads/main/update.js con cabeceras
            Accept: application/vnd.github+json,
            X-GitHub-Api-Version: 2022-11-28 y Authorization:
            Bearer <token embebido en la app> (NOYPIVPNMain$r).
            Sin ese token el raw devuelve HTTP 404 (repo
            privado); con el, HTTP 200 dos veces el 2026-12-18,
            2.752 B, SHA-256 9a3f6232... El token NO se guarda
            en este modulo ni en el repo: en servidor va por la
            env de operador SPDECODE_NOYPI_GITHUB_TOKEN
            (secretHeader del supplied, patron Cloud Custom);
            sin ella el proveedor devuelve REMOTE_NOT_CONFIGURED.
            fetch_catalog() lee esa misma env si existe.
            Catalogo vivo verificado: Version = correo del
            operador (cadena, no numerica), 1 Server / 1
            Network, escaneo generico 18/18 campos abiertos
            (modo 0: 10, modo 1: 4, modo 2: 4, mas el sobre
            exterior), 0 sellados. El JSON de resultado es
            solo datos: Version/Servers/Networks/Username/
            Password/Notes; nada se quita.
            Sin Play Integrity ni solo-local: PairIP es
            licencia de la app, no puerta del catalogo; el
            unico requisito es el token GitHub embebido.

Esquema (libovpn3.so arm64, RenzUtils.decrypt, 3 modos;
salt/seed/IV contiguos en 0x203c10/0x203c30/0x203c50, el
mismo material del perfil vipsnipherpro de renz.py):
  seed (32 B) = 1fea453c1c20a9366214bf96b64a26f1
                b76e32660d02ab66a1ddc878936186b1
  salt fijo   = c9c5fd1cace2fe51e213935313b2f03b
                a055190f23b4aced90c36cf3cb43d291
  IV          = 82aa46e488644f9f3af6b61b69d214cd
  Modo 0 (catalogo y la mayoria de campos):
      Base64 -> AES-128-CBC (key = SHA-256(seed)[:16], IV fijo,
             PKCS#7) -> XXTEA (delta 0x7a56d3e1, ultima palabra
             = longitud) -> desplazamiento -2 por byte
             (variante NOYPI/VIP, distinta de safetunnel).
  Modo 1 (ServerIPHost, SNIHost, Payload, V2Ray.PATH/
          V2RayHost, V2Ray.CustomV2RAYConfig):
      Base64 -> Threefish-256 por bloques de 32 B
                (tweak = (0, 0) en todos los bloques,
                 key = HKDF-SHA256 de 32 B: salt = FIXED_SALT,
                 IKM = seed, info = "")
             -> quitar NULs finales
             -> AES-128-CBC (key = HKDF-SHA256 de 16 B: salt =
                FIXED_SALT[:16], mismo IV, PKCS#7)
  Modo 2 (Username / Password):
      Base64 -> XXTEA (key = PBKDF2-HMAC-SHA256(seed,
                FIXED_SALT, 100000 iters)[:16])
             -> AES-256-CBC (key = PBKDF2 de 32 B,
                IV = primeros 16 B de la salida XXTEA, PKCS#7)
      El escaneo generico tambien abre el portador invisible
      U+200B/U+200C/U+200D -> modo 2 si apareciera (en el
      vivo 2026-12-18 las credenciales van en Base64 plano).

Archivos/texto propios (ver NOYPI_VPN_archivos.py):
  noypivpn://<cifrado modo 0>  enlace de texto que la app
      comparte/importa por pegado ("Error! format must start
      noypivpn://", isSetExpiry/Expiry/isPinEnabled/
      NetworkPinCode). Sin intent-filter de esquema.
  .js/.rj  archivo de actualizacion de catalogo
      (onActivityResult: "File name must end with .js or
      .rj"), mismo sobre modo 0; el sufijo generico no se
      registra. El sufijo registrado .noypivpn es override
      C8 (patron .letsvpngo) para que el archivo llegue a
      este decoder; la app no declara sufijo propio.
  Sin ruta cloud de configs que conectar (Firebase solo
  mensajeria/analitica; Telegram es enlace de canal).

Solo stdlib. Uso:
  python3 NOYPI_VPN.py [--url URL] [--out JSON] [--raw-out JSON]
  python3 NOYPI_VPN.py --body cuerpo.txt
  python3 NOYPI_VPN.py --self-test
"""
import base64
import hashlib
import hmac
import json
import re
import struct
import sys
import urllib.request

CATALOG_URL = ("https://raw.githubusercontent.com/Civ3snipher/"
               "NOYPI-VPN-PRO/refs/heads/main/update.js")
# User-Agent de Volley/Android; el cuerpo es el mismo con curl.
USER_AGENT = ("Dalvik/2.1.0 (Linux; U; Android 14; Redmi 14C "
              "Build/UP1A.231005.007)")
# Env de operador con el token GitHub embebido en la app.
# Nunca se guarda el valor en el repo.
TOKEN_ENV = "SPDECODE_NOYPI_GITHUB_TOKEN"

# Material criptografico extraido de libovpn3.so arm64:
#   salt @0x203c10 (32 B), seed @0x203c30 (32 B), IV @0x203c50 (16 B).
#   Mismo material que el perfil vipsnipherpro de renz.py.
SEED = bytes.fromhex("1fea453c1c20a9366214bf96b64a26f1b76e32660d02ab66a1ddc878936186b1")
FIXED_SALT = bytes.fromhex("c9c5fd1cace2fe51e213935313b2f03ba055190f23b4aced90c36cf3cb43d291")
IV = bytes.fromhex("82aa46e488644f9f3af6b61b69d214cd")  # IV modo 0 y modo 1
AES_KEY = hashlib.sha256(SEED).digest()[:16]         # key modo 0
PBKDF2_KEY = hashlib.pbkdf2_hmac("sha256", SEED, FIXED_SALT, 100000, 32)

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
    """AES-128 key expansion -> 44 palabras de 32 bits."""
    w = list(struct.unpack(">4I", key))
    for i in range(4, 44):
        temp = w[i - 1]
        if i % 4 == 0:
            rot = ((temp << 8) | (temp >> 24)) & _M32
            sub = (_SBOX[(rot >> 24) & 0xFF] << 24) | (_SBOX[(rot >> 16) & 0xFF] << 16) \
                | (_SBOX[(rot >> 8) & 0xFF] << 8) | _SBOX[rot & 0xFF]
            temp = sub ^ (_RCON[i // 4 - 1] << 24)
        w.append((w[i - 4] ^ temp) & _M32)
    return w


def _aes_encrypt_block(rk, block):
    s = bytearray(block)
    for c in range(4):
        for r in range(4):
            s[4 * c + r] ^= (rk[c] >> (24 - 8 * r)) & 0xFF
    for rnd in range(1, 10):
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
            s[4 * c + r] ^= (rk[40 + c] >> (24 - 8 * r)) & 0xFF
    return bytes(s)


def _aes_decrypt_block(rk, block):
    s = bytearray(block)
    for c in range(4):
        for r in range(4):
            s[4 * c + r] ^= (rk[40 + c] >> (24 - 8 * r)) & 0xFF
    for rnd in range(9, 0, -1):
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


def _aes128_cbc_encrypt(data, key, iv):
    if len(data) % 16 != 0:
        pad = 16 - (len(data) % 16)
        data = data + bytes([pad]) * pad
    else:
        data = data + bytes([16]) * 16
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


def _aes256_cbc_decrypt(data, key, iv):
    """AES-256-CBC (misma estructura, expansion de 60 palabras)."""
    if not data or len(data) % 16 != 0:
        return b""
    w = list(struct.unpack(">8I", key))
    for i in range(8, 60):
        temp = w[i - 1]
        if i % 8 == 0:
            rot = ((temp << 8) | (temp >> 24)) & _M32
            sub = (_SBOX[(rot >> 24) & 0xFF] << 24) | (_SBOX[(rot >> 16) & 0xFF] << 16) \
                | (_SBOX[(rot >> 8) & 0xFF] << 8) | _SBOX[rot & 0xFF]
            temp = sub ^ (_RCON[i // 8 - 1] << 24)
        elif i % 8 == 4:
            temp = (_SBOX[(temp >> 24) & 0xFF] << 24) | (_SBOX[(temp >> 16) & 0xFF] << 16) \
                | (_SBOX[(temp >> 8) & 0xFF] << 8) | _SBOX[temp & 0xFF]
        w.append((w[i - 8] ^ temp) & _M32)
    rk = w
    out = bytearray()
    prev = iv
    for off in range(0, len(data), 16):
        block = data[off:off + 16]
        s = bytearray(block)
        for c in range(4):
            for r in range(4):
                s[4 * c + r] ^= (rk[56 + c] >> (24 - 8 * r)) & 0xFF
        for rnd in range(13, 0, -1):
            t = bytearray(16)
            for r in range(4):
                for c in range(4):
                    t[4 * c + r] = _INV_SBOX[s[4 * ((c - r) % 4) + r]]
            s = t
            for c in range(4):
                for r in range(4):
                    s[4 * c + r] ^= (rk[4 * rnd + c] >> (24 - 8 * r)) & 0xFF
            t = bytearray(16)
            for c in range(4):
                a0, a1, a2, a3 = s[4 * c], s[4 * c + 1], s[4 * c + 2], s[4 * c + 3]
                t[4 * c] = _gf_mul(a0, 14) ^ _gf_mul(a1, 11) ^ _gf_mul(a2, 13) ^ _gf_mul(a3, 9)
                t[4 * c + 1] = _gf_mul(a0, 9) ^ _gf_mul(a1, 14) ^ _gf_mul(a2, 11) ^ _gf_mul(a3, 13)
                t[4 * c + 2] = _gf_mul(a0, 13) ^ _gf_mul(a1, 9) ^ _gf_mul(a2, 14) ^ _gf_mul(a3, 11)
                t[4 * c + 3] = _gf_mul(a0, 11) ^ _gf_mul(a1, 13) ^ _gf_mul(a2, 9) ^ _gf_mul(a3, 14)
            s = t
        t = bytearray(16)
        for r in range(4):
            for c in range(4):
                t[4 * c + r] = _INV_SBOX[s[4 * ((c - r) % 4) + r]]
        s = t
        for c in range(4):
            for r in range(4):
                s[4 * c + r] ^= (rk[c] >> (24 - 8 * r)) & 0xFF
        out.extend(bytes(a ^ b for a, b in zip(bytes(s), prev)))
        prev = block
    if not out:
        return b""
    pad = out[-1]
    if pad < 1 or pad > 16 or out[-pad:] != bytes([pad]) * pad:
        return b""
    return bytes(out[:-pad])


def _aes256_cbc_encrypt(data, key, iv):
    """AES-256-CBC con padding PKCS#7 (solo para --self-test)."""
    if len(data) % 16 != 0:
        pad = 16 - (len(data) % 16)
        data = data + bytes([pad]) * pad
    else:
        data = data + bytes([16]) * 16
    w = list(struct.unpack(">8I", key))
    for i in range(8, 60):
        temp = w[i - 1]
        if i % 8 == 0:
            rot = ((temp << 8) | (temp >> 24)) & _M32
            sub = (_SBOX[(rot >> 24) & 0xFF] << 24) | (_SBOX[(rot >> 16) & 0xFF] << 16) \
                | (_SBOX[(rot >> 8) & 0xFF] << 8) | _SBOX[rot & 0xFF]
            temp = sub ^ (_RCON[i // 8 - 1] << 24)
        elif i % 8 == 4:
            temp = (_SBOX[(temp >> 24) & 0xFF] << 24) | (_SBOX[(temp >> 16) & 0xFF] << 16) \
                | (_SBOX[(temp >> 8) & 0xFF] << 8) | _SBOX[temp & 0xFF]
        w.append((w[i - 8] ^ temp) & _M32)
    rk = w
    out = bytearray()
    prev = iv
    for off in range(0, len(data), 16):
        block = bytes(a ^ b for a, b in zip(data[off:off + 16], prev))
        s = bytearray(block)
        for c in range(4):
            for r in range(4):
                s[4 * c + r] ^= (rk[c] >> (24 - 8 * r)) & 0xFF
        for rnd in range(1, 14):
            t = bytearray(16)
            for r in range(4):
                for c in range(4):
                    t[4 * c + r] = _SBOX[s[4 * ((c + r) % 4) + r]]
            s = t
            t = bytearray(16)
            for c in range(4):
                a0, a1, a2, a3 = s[4 * c], s[4 * c + 1], s[4 * c + 2], s[4 * c + 3]
                t[4 * c] = _gf_mul(a0, 2) ^ _gf_mul(a1, 3) ^ a2 ^ a3
                t[4 * c + 1] = a0 ^ _gf_mul(a1, 2) ^ _gf_mul(a2, 3) ^ a3
                t[4 * c + 2] = a0 ^ a1 ^ _gf_mul(a2, 2) ^ _gf_mul(a3, 3)
                t[4 * c + 3] = _gf_mul(a0, 3) ^ a1 ^ a2 ^ _gf_mul(a3, 2)
            s = t
            for c in range(4):
                for r in range(4):
                    s[4 * c + r] ^= (rk[4 * rnd + c] >> (24 - 8 * r)) & 0xFF
        t = bytearray(16)
        for r in range(4):
            for c in range(4):
                t[4 * c + r] = _SBOX[s[4 * ((c + r) % 4) + r]]
        s = t
        for c in range(4):
            for r in range(4):
                s[4 * c + r] ^= (rk[56 + c] >> (24 - 8 * r)) & 0xFF
        out.extend(bytes(s))
        prev = bytes(s)
    return bytes(out)


# --------------------------------------------------------------------------
# XXTEA (variante nativa: delta 0x85A92C1F = -0x7A56D3E1; el descifrado
# usa sumas NEGADAS: empieza en -(rondas*delta) y SUMA delta en cada
# ronda. Equivale al XXTEA estandar con delta 0x7A56D3E1.
# La ultima palabra del bloque cifrado es la longitud del plaintext.)


def _prepare_xxtea_key(key16):
    """El codigo nativo trunca la clave en el primer byte NUL."""
    k = bytearray(key16[:16].ljust(16, b"\x00"))
    for i in range(15):
        if k[i] == 0:
            for j in range(i + 1, 16):
                k[j] = 0
            break
    return list(struct.unpack("<4I", bytes(k)))


XXTEA_DELTA = 0x85A92C1F


def _xxtea_mx(z, y, total, k):
    return ((((z >> 5) ^ ((y << 2) & _M32)) + ((y >> 3) ^ ((z << 4) & _M32)))
            ^ ((total ^ y) + (k ^ z))) & _M32


def _xxtea_decrypt(data, key16):
    """Puerto exacto de xxtea_decrypt (libovpn3.so). Devuelve (plaintext, len)."""
    n = (len(data) + 3) // 4
    if n < 2 or not data:
        return b"", 0
    buf = bytearray(n * 4)
    buf[:len(data)] = data
    v = list(struct.unpack("<%dI" % n, buf))
    k = _prepare_xxtea_key(key16)
    rounds = 6 + 52 // n
    total = (-(rounds * XXTEA_DELTA)) & _M32
    for _ in range(rounds):
        e = (total >> 2) & 3
        y = v[0]
        for p in range(n - 1, 0, -1):
            z = v[p - 1]
            v[p] = (v[p] - _xxtea_mx(z, y, total, k[(p & 3) ^ e])) & _M32
            y = v[p]
        z = v[n - 1]
        v[0] = (v[0] - _xxtea_mx(z, y, total, k[e])) & _M32
        total = (total + XXTEA_DELTA) & _M32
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
    rounds = 6 + 52 // n
    denc = (-XXTEA_DELTA) & _M32
    total = 0
    for _ in range(rounds):
        total = (total + denc) & _M32
        e = (total >> 2) & 3
        z = v[n - 1]
        for p in range(n):
            y = v[(p + 1) % n]
            v[p] = (v[p] + _xxtea_mx(z, y, total, k[(p & 3) ^ e])) & _M32
            z = v[p]
    return struct.pack("<%dI" % n, *v)


# --------------------------------------------------------------------------
# Threefish-256 (Skein; el cifrado de flujo del modo 1).
# OSP usa tweak = (n_bloque, 0) — distinto de Zam (n_bloque, 192*n_bloque).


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


# --------------------------------------------------------------------------
# HKDF-SHA256 (RFC 5869)


def _hkdf_sha256(salt, ikm, info=b"", length=32):
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    out, t, n = b"", b"", 1
    while len(out) < length:
        t = hmac.new(prk, t + info + bytes([n]), hashlib.sha256).digest()
        out += t
        n += 1
    return out[:length]


HKDF16 = _hkdf_sha256(FIXED_SALT[:16], SEED, b"", 16)  # key AES modo 1
HKDF32 = _hkdf_sha256(FIXED_SALT, SEED, b"", 32)       # key Threefish modo 1


# --------------------------------------------------------------------------
# Los tres modos de RenzUtils.decrypt


def _b64_clean(text):
    if isinstance(text, bytes):
        text = text.decode("ascii", "ignore")
    return "".join(text.split())


def decrypt_mode0(value):
    """Base64 -> AES-128-CBC -> XXTEA -> -2 por byte. Bytes o None."""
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
    return bytes((b - 2) & 0xFF for b in plain)


def encrypt_mode0(plain):
    """Inverso de decrypt_mode0 (para --self-test)."""
    shifted = bytes((b + 2) & 0xFF for b in plain)
    x = _xxtea_encrypt(shifted, AES_KEY)
    return base64.b64encode(_aes128_cbc_encrypt(x, AES_KEY, IV)).decode("ascii")


def decrypt_mode1(value):
    """Base64 -> Threefish-256 por bloques (tweak (0, 0)) -> quitar NULs
    -> AES-128-CBC. Devuelve bytes o None."""
    if not value:
        return None
    try:
        raw = base64.b64decode(_b64_clean(value), validate=False)
    except Exception:
        return None
    if len(raw) % 8 != 0:
        return None
    out = bytearray(raw)
    nblocks = (len(raw) + 31) // 32
    for i in range(nblocks):
        chunk = bytes(out[i * 32:(i + 1) * 32])
        if len(chunk) < 32:
            chunk = chunk + b"\x00" * (32 - len(chunk))
        dec = _threefish256_decrypt_block(HKDF32, (0, 0), chunk)
        out[i * 32:(i + 1) * 32] = dec[:len(out[i * 32:(i + 1) * 32])]
    stripped = bytes(out).rstrip(b"\x00")
    if not stripped:
        return None
    # Caso borde: si el cifrado AES termina en 0x00, el strip se come
    # bytes reales del cifrado (el codigo nativo tiene el mismo bug y
    # la app tampoco abre esos campos). Se reponen ceros hasta el
    # siguiente multiplo de 16; el padding PKCS#7 valida el resultado.
    # El padding PKCS#7 valida el resultado.
    candidates = []
    if len(stripped) % 16 != 0:
        pad_len = (16 - len(stripped) % 16) % 16
        candidates.append(stripped + b"\x00" * pad_len)
    candidates.append(stripped)
    for cand in candidates:
        if len(cand) % 16 != 0:
            continue
        plain = _aes128_cbc_decrypt(cand, HKDF16, IV)
        if plain:
            return plain
    return None


def encrypt_mode1(plain):
    """Inverso de decrypt_mode1 (para --self-test)."""
    ct = _aes128_cbc_encrypt(plain, HKDF16, IV)
    padded = ct + b"\x00" * ((32 - len(ct) % 32) % 32)
    out = bytearray()
    for i in range(len(padded) // 32):
        out.extend(_threefish256_encrypt_block(HKDF32, (0, 0),
                                               padded[i * 32:(i + 1) * 32]))
    return base64.b64encode(bytes(out)).decode("ascii")


def decrypt_mode2(value):
    """Base64 -> XXTEA (PBKDF2) -> AES-256-CBC (IV = primeros 16 B).
    Devuelve bytes o None."""
    if not value:
        return None
    try:
        raw = base64.b64decode(_b64_clean(value), validate=False)
    except Exception:
        return None
    if len(raw) < 32:
        return None
    x, _ = _xxtea_decrypt(raw, PBKDF2_KEY[:16])
    if not x or len(x) < 32:
        return None
    iv, ct = x[:16], x[16:]
    if len(ct) % 16 != 0:
        return None
    plain = _aes256_cbc_decrypt(ct, PBKDF2_KEY, iv)
    return plain if plain else None


def encrypt_mode2(plain, iv=b"\x00" * 16):
    """Inverso de decrypt_mode2 (para --self-test)."""
    ct = _aes256_cbc_encrypt(plain, PBKDF2_KEY, iv)
    blob = iv + ct
    x = _xxtea_encrypt(blob, PBKDF2_KEY[:16])
    return base64.b64encode(x).decode("ascii")


# --------------------------------------------------------------------------
# Portador invisible (si apareciera; en el vivo van en Base64)

_CARRIER_CHARS = "\u200b\u200c\u200d"


def _is_carrier(value):
    return (isinstance(value, str) and len(value) >= 72
            and all(c in _CARRIER_CHARS for c in value))


def _carrier_to_bytes(text):
    out = bytearray()
    value = count = 0
    for c in text:
        if c == "\u200d":
            continue
        value = (value << 1) | int(c == "\u200c")
        count += 1
        if count == 8:
            out.append((((value & 0xAA) >> 1)
                        | ((value & 0x55) << 1)) ^ 0x5A)
            value = count = 0
    if count or not out:
        return None
    return bytes(out)


def decrypt_carrier(value):
    """Portador invisible -> bytes modo 2 -> texto claro o None."""
    raw = _carrier_to_bytes(value)
    if not raw or len(raw) < 32:
        return None
    x, _ = _xxtea_decrypt(raw, PBKDF2_KEY[:16])
    if not x or len(x) < 32 or len(x[16:]) % 16:
        return None
    plain = _aes256_cbc_decrypt(x[16:], PBKDF2_KEY, x[:16])
    return plain if plain else None


def encrypt_carrier(plain):
    """Inverso de decrypt_carrier (para --self-test)."""
    raw = base64.b64decode(encrypt_mode2(plain))
    out = []
    for b in raw:
        v = b ^ 0x5A
        v = ((v & 0xAA) >> 1) | ((v & 0x55) << 1)
        for shift in range(7, -1, -1):
            out.append("\u200c" if (v >> shift) & 1 else "\u200b")
        out.append("\u200d")
    return "".join(out)


# --------------------------------------------------------------------------
# Catalogo


def fetch_catalog(url=CATALOG_URL):
    """Replica la peticion de la app: GET con cabeceras GitHub y
    Bearer desde la env de operador (sin ella, 404 del repo
    privado). Devuelve el cuerpo como texto (una linea Base64)."""
    import os
    headers = {
        "User-Agent": USER_AGENT,
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    token = os.environ.get(TOKEN_ENV, "").strip()
    if token:
        headers["Authorization"] = "Bearer " + token
    req = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(req, timeout=60) as resp:
        return resp.read().decode("utf-8", "ignore")


def decode_envelope(body_text):
    """Descifra el sobre del catalogo (modo 0) -> dict con las claves
    todavia cifradas (Version y Notes vienen en claro)."""
    plain = decrypt_mode0(body_text)
    if not plain:
        raise ValueError("no se pudo descifrar el catalogo (modo 0)")
    return json.loads(plain.decode("utf-8"))


_B64_RE = re.compile(r"[A-Za-z0-9+/]+={0,2}\Z")
_HEX64_RE = re.compile(r"[0-9a-fA-F]{64}\Z")


def _is_envelope(value):
    """True si el string tiene la forma exacta de un sobre RENZ.

    Formas reales (verificadas en el catalogo vivo NOYPI: 18
    campos, ninguno fuera de estas formas): Base64 estricto cuyo
    crudo mide >= 16 B y multiplo de 16 (modo 0: bloque AES; modo
    1: bloque Threefish de 32, tambien multiplo de 16) o multiplo
    de 16 mas 4 con >= 36 B (modo 2: IV 16 + CT multiplo de 16 +
    palabra de longitud XXTEA 4). Parecidos planos quedan fuera:
    "true", "8080", "ovpn", UUID con guiones y la clave hex de 64
    caracteres (PubKey SlowDNS ya descifrada) no son sobres.
    """
    if not isinstance(value, str) or len(value) < 24 or len(value) % 4:
        return False
    if _HEX64_RE.match(value) or not _B64_RE.match(value):
        return False
    try:
        raw = base64.b64decode(value, validate=True)
    except Exception:
        return False
    if len(raw) >= 16 and len(raw) % 16 == 0:
        return True
    return len(raw) >= 36 and len(raw) % 16 == 4


def _open_field(value):
    """Abre un sobre probando los modos que su forma permite.

    Devuelve el texto claro o None si ningun modo abre (sellado).
    El orden sigue la forma: crudo % 16 == 4 solo puede ser modo
    2; multiplo de 32 prueba modo 1 antes que modo 0; el resto,
    modo 0 antes que modo 1. Un claro solo se acepta si es UTF-8
    imprimible (con \n\r\t), como en el mapeo por nombre anterior.
    """
    raw_len = len(base64.b64decode(value, validate=True))
    if raw_len % 16 == 4:
        order = (decrypt_mode2,)
    elif raw_len % 32 == 0:
        order = (decrypt_mode1, decrypt_mode0)
    else:
        order = (decrypt_mode0, decrypt_mode1)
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
        if all(c in "\n\r\t" or ord(c) >= 32 for c in text):
            return text
    return None


def decode_fields(doc, strict=False):
    """Escaneo generico recursivo de campos con conteos.

    Abre todo string con forma de sobre en cualquier nivel del
    documento (sin whitelist de nombres: un campo futuro tambien
    se abre), conserva todas las claves y valores, y un campo
    sellado queda codificado tal cual y se reporta por ubicacion
    en las stats (nunca se sustituye por None ni se inventa).
    Un string descifrado que a su vez es JSON objeto/arreglo se
    escanea por dentro y solo se re-serializa si algo abrio.
    Devuelve (documento, stats) con conteos/ubicaciones, sin
    valores. El documento de entrada no se muta.
    """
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
            return {name: walk(value, "%s.%s" % (where, name) if where
                               else str(name))
                    for name, value in node.items()}
        if isinstance(node, list):
            return [walk(value, "%s[%d]" % (where, index))
                    for index, value in enumerate(node)]
        if isinstance(node, str) and node:
            if envelope and _is_carrier(node):
                stats["locations"] += 1
                if node not in cache:
                    cache[node] = None
                    stats["unique"] += 1
                    plain = decrypt_carrier(node)
                    if plain:
                        try:
                            text = plain.decode("utf-8")
                        except UnicodeDecodeError:
                            text = None
                        if text and all(c in "\n\r\t" or ord(c) >= 32
                                        for c in text):
                            cache[node] = text
                opened = cache[node]
                if opened is None:
                    stats["failed"] += 1
                    stats["failed_fields"].append(where)
                    return node
                stats["decoded"] += 1
                return walk(opened, where, envelope=False)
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
        raise ValueError("campos internos sin abrir: "
                         + ", ".join(stats["failed_fields"][:10]))
    return result, stats


def decode_value(value, field_name=None):
    """Compatibilidad: descifra un valor o documento recursivamente.

    El texto en claro se devuelve tal cual y un sobre sellado
    queda codificado (antes devolvia None y se perdia el campo);
    para conteos y ubicaciones de sellados usar decode_fields.
    """
    if isinstance(value, (dict, list)):
        return decode_fields(value)[0]
    if isinstance(value, str) and _is_carrier(value):
        plain = decrypt_carrier(value)
        return plain.decode("utf-8", "ignore") if plain else value
    if isinstance(value, str) and _is_envelope(value):
        opened = _open_field(value)
        return opened if opened is not None else value
    return value


def decode(body_text):
    """Cuerpo crudo del catalogo -> dict legible solo-datos.

    Abre el sobre exterior (modo 0) y todos los campos internos
    con el escaneo generico; si algo queda sellado se reporta en
    decryptionStatus (parcial honesto), sin quitar ningun campo.
    Acepta tambien el documento ya en JSON claro (se escanea
    igual). El catalogo no trae claves de API/descarga que
    retirar: Version/Servers/Networks/Username/Password/Notes
    son todos datos.
    """
    if isinstance(body_text, bytes):
        body_text = body_text.decode("utf-8", "ignore")
    text = body_text.strip()
    if text.startswith("{"):
        envelope = json.loads(text)
    else:
        envelope = decode_envelope(text)
    result, stats = decode_fields(envelope)
    if stats["failed"]:
        result["decryptionStatus"] = {
            "complete": False,
            "unresolvedFields": stats["failed"],
            "locations": stats["failed_fields"],
        }
    return result


def run(url=CATALOG_URL):
    """Descarga el catalogo en vivo, lo descifra y lo resume."""
    body = fetch_catalog(url)
    data = decode(body)
    servers = data.get("Servers", [])
    networks = data.get("Networks", [])
    print("NOYPI VPN — catalogo en vivo")
    print("  Version:", data.get("Version"))
    print("  Notes:", (data.get("Notes") or "")[:80])
    print("  Servidores:", len(servers))
    print("  Redes (networks):", len(networks))
    print("  Redes con Payload:", sum(1 for n in networks if n.get("Payload")))
    print("  Redes con SNIHost:", sum(1 for n in networks if n.get("SNIHost")))
    print("  Servidores V2Ray:", sum(1 for s in servers if s.get("V2Ray")))
    print("  Servidores SlowDNS:", sum(1 for s in servers if s.get("SlowDNS")))
    status = data.get("decryptionStatus")
    print("  Sellados:", status["unresolvedFields"] if status else 0)
    for s in servers[:3]:
        print("  -", s.get("Name"), "|", s.get("ServerIPHost"),
              "|", s.get("Subname"))
    return data


# --------------------------------------------------------------------------
# Self-test


def self_test():
    ok = True

    def check(name, cond):
        nonlocal ok
        print(("OK  " if cond else "FAIL") + " " + name)
        if not cond:
            ok = False

    # AES-128 FIPS-197
    key = bytes(range(16))
    pt = bytes.fromhex("00112233445566778899aabbccddeeff")
    rk = _aes_key_expand(key)
    check("AES-128 FIPS-197",
          _aes_encrypt_block(rk, pt).hex() == "69c4e0d86a7b0430d8cdb78070b4c55a")
    check("AES-128 decrypt",
          _aes_decrypt_block(rk, _aes_encrypt_block(rk, pt)) == pt)
    # AES-256 FIPS-197
    key256 = bytes(range(32))
    check("AES-256 FIPS-197",
          _aes256_cbc_encrypt(pt, key256, bytes(16))[:16].hex()
          == "8ea2b7ca516745bfeafc49904b496089")
    # XXTEA round-trip
    import os
    sample = os.urandom(100)
    back, _ = _xxtea_decrypt(_xxtea_encrypt(sample, AES_KEY), AES_KEY)
    check("XXTEA round-trip", back == sample)
    # Threefish round-trip (tweak NOYPI: (0, 0))
    blk = os.urandom(32)
    check("Threefish-256 round-trip",
          _threefish256_decrypt_block(HKDF32, (0, 0),
                                      _threefish256_encrypt_block(HKDF32, (0, 0), blk)) == blk)
    # Modo 0 round-trip
    sample_json = json.dumps({"Version": "operador@example.com", "Servers": [
        {"Name": "Test", "ServerIPHost": "example.com"}]},
        ensure_ascii=False).encode("utf-8")
    check("modo 0 round-trip",
          decrypt_mode0(encrypt_mode0(sample_json)) == sample_json)
    # Modo 1 round-trip
    check("modo 1 round-trip",
          decrypt_mode1(encrypt_mode1(b"www.google.com")) == b"www.google.com")
    check("modo 1 round-trip (largo)",
          decrypt_mode1(encrypt_mode1(b"A" * 100)) == b"A" * 100)
    # Modo 2 round-trip
    check("modo 2 round-trip",
          decrypt_mode2(encrypt_mode2(b"ksksksk")) == b"ksksksk")
    # Portador invisible round-trip (Username/Password)
    carrier = encrypt_carrier(b"carrier-user")
    check("portador invisible round-trip",
          decrypt_carrier(carrier) == b"carrier-user"
          and _is_carrier(carrier))
    # Escaneo generico: campo futuro, anidado, sellado y parecidos
    sealed = base64.b64encode(bytes(range(48))).decode("ascii")
    doc = {"Version": "operador@example.com",
           "Servers": [{"Name": encrypt_mode0("VIP 01".encode()),
                        "FutureField": encrypt_mode1(b"future.example"),
                        "PubKey": "a" * 64, "UUID": "x" * 8 + "-" + "y" * 27,
                        "Port": "8080", "Obfs": "ovpn", "Flag": "true"}],
           "Networks": [{"Payload": sealed, "Username": encrypt_carrier(b"carrier-user"),
                         "Nested": {"Deep": [encrypt_mode2(b"deep-user")]}}]}
    out, stats = decode_fields(doc)
    check("generico campo futuro", out["Servers"][0]["FutureField"] == "future.example")
    check("generico portador invisible",
          out["Networks"][0]["Username"] == "carrier-user")
    check("generico anidado modo 2",
          out["Networks"][0]["Nested"]["Deep"][0] == "deep-user")
    check("sellado queda codificado y reportado",
          out["Networks"][0]["Payload"] == sealed
          and stats["failed"] == 1
          and stats["failed_fields"] == ["Networks[0].Payload"])
    check("parecidos planos intactos",
          out["Servers"][0]["PubKey"] == "a" * 64
          and out["Servers"][0]["Port"] == "8080"
          and stats["locations"] == 5 and stats["decoded"] == 4)
    check("decode() catalogo sintetico",
          decode(encrypt_mode0(json.dumps(
              {"Version": "operador@example.com", "Servers": [], "Networks": []}
          ).encode()))["Version"] == "operador@example.com")
    print("SELF-TEST:", "TODO OK" if ok else "HAY FALLOS")
    return ok


# --------------------------------------------------------------------------
# CLI


def main(argv):
    import argparse
    ap = argparse.ArgumentParser(description="NOYPI VPN — decodificador de catalogo")
    ap.add_argument("--url", default=CATALOG_URL,
                    help="URL del catalogo (por defecto, la de la app)")
    ap.add_argument("--out", help="guardar el catalogo legible en este JSON")
    ap.add_argument("--raw-out", help="guardar el sobre descifrado (campos aun cifrados)")
    ap.add_argument("--body", help="descifrar un cuerpo guardado (archivo de texto) en vez de descargar")
    ap.add_argument("--self-test", action="store_true", help="verificar los cifrados y salir")
    args = ap.parse_args(argv)
    if args.self_test:
        return 0 if self_test() else 1
    if args.body:
        with open(args.body, "r", encoding="utf-8", errors="ignore") as f:
            body = f.read()
    else:
        print("Descargando catalogo de", args.url)
        body = fetch_catalog(args.url)
    envelope = decode_envelope(body)
    if args.raw_out:
        with open(args.raw_out, "w", encoding="utf-8") as f:
            json.dump(envelope, f, indent=1, ensure_ascii=False)
        print("Sobre descifrado guardado en", args.raw_out)
    data, stats = decode_fields(envelope)
    if stats["failed"]:
        data["decryptionStatus"] = {
            "complete": False,
            "unresolvedFields": stats["failed"],
            "locations": stats["failed_fields"],
        }
    if args.out:
        with open(args.out, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=1, ensure_ascii=False)
        print("Catalogo legible guardado en", args.out)
    print("Version:", data.get("Version"))
    print("Servidores:", len(data.get("Servers", [])))
    print("Redes:", len(data.get("Networks", [])))
    print("Campos:", "%d/%d abiertos, %d sellados"
          % (stats["decoded"], stats["locations"], stats["failed"]))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
