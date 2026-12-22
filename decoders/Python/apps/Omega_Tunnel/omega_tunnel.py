#!/usr/bin/env python3
"""Decodificador Omega Tunnel 1.0 para SP-DECODE (solo biblioteca estandar).

App: Omega Tunnel, paquete ``com.omega.tunnel``, versionName 1.0,
versionCode 1 (APKS: base + arm64_v8a + es + xhdpi). Familia NoobDev/JEZ
(``com.noobdev.vpn``), pero esta build NO usa la criptografia nativa
NoobCrypt de HANA/AR PRO para el catalogo: todo es Java.

Catalogo en vivo (VERIFIED_REAL 2026-12-22):
    GET https://raw.githubusercontent.com/uptechvpn/Omega-Tunnel/refs/heads/main/Omega%20Tunnel
    GET plano HttpURLConnection, sin cabeceras propias, sin autenticacion
    (es el DefUpdateURL del seed ``res/raw/noobdev.js``; el broker manda
    el User-Agent Dalvik y GitHub raw devuelve el mismo cuerpo).
    Cuerpo = una linea Base64 -> XXTEA (clave: primeros 16 bytes UTF-8
    de 33 veces U+3164) -> JSON UTF-8.
    Campos: nivel superior y servidores con AES/CFB/NoPadding (clave
    SHA-256 de una cadena de espacios con comilla y punto, IV fijo);
    tweaks con AES/CBC/PKCS7Padding (clave = MD5 hex ASCII de otra
    cadena de espacios con punto, IV fijo). ``Flag`` de tweak es el
    literal ``NOOB_DEV`` y no va cifrado.
    Version del catalogo 2.1.1, 3 servidores, 16 tweaks, 0 sellados
    (ver manifest.json para el conteo exacto de campos/hojas).
    El seed incluido (``res/raw/noobdev.js``) abre con el mismo XXTEA:
    version 1.0.1, 1 servidor, 1 tweak.

Archivos ``.opdr`` / ``.arewrssdfsd`` (sintetico exacto; falta muestra
real exportada):
    El manifest declara el intent-filter ``.*\\.opdr`` pero la
    exportacion de esta build escribe el sufijo ``.arewrssdfsd``
    (ExportActivity + listener de exportacion, literal en el dex) y el
    objeto cloud tambien se sube como ``seres://<20 chars>.arewrssdfsd``.
    Se registran AMBOS sufijos para el mismo contenedor:
    Contenido = Base64(nonce 12 B + AES-256-GCM(clave = 32 espacios,
    tag 16 B) de UTF-8("Omega Tunnel" + JSON_perfil)).
    La importacion (Main.M) descifra GCM, exige el prefijo
    "Omega Tunnel" (app_name) y valida ExpireDate, RootBlock, DeviceID,
    PSInstall y contrasena (MyPass va en claro dentro del sobre GCM;
    no hace falta ninguna credencial para descifrar el archivo).
    Los campos internos del perfil (Payload, SNIHost, ProxyHost,
    ProxyPort, DNSHost, UDP*, v2rayConfig, v2raySni, WireGuardConfig)
    van cifrados individualmente con el mismo AES-256-GCM cuando el
    TunnelType los usa; decode_omega los abre tambien (el tag GCM
    autentica: un valor en claro nunca abre por accidente).

Texto/cloud ``seres://`` (conectado via broker c35, patron MNR):
    La exportacion cloud sube el mismo contenedor a Firebase Storage
    (bucket ``omega-eb25a.firebasestorage.app``) como objeto
    ``seres://<20 chars [0-9a-z]>.arewrssdfsd`` y la importacion lo
    descarga con getDownloadUrl. El broker SP-DECODE resuelve la
    referencia por la REST publica de Firebase Storage (metadatos +
    token de descarga, host fijo firebasestorage.googleapis.com) y
    entrega los bytes al worker como formato ``opdr``. Sin muestra
    real de enlace todavia: la ruta se verifico contra el bucket real
    (objeto inexistente -> 404, reglas de lectura publicas) y con el
    contenedor sintetico exacto.

Textos estandar vmess/vless/ss/trojan/socks/wireguard/hysteria2/hy2/
tuic ya los cubre SP-DECODE; no se registran duplicados.

Uso:
    python omega_tunnel.py --url [-o catalogo.json]
    python omega_tunnel.py respuesta_guardada.bin [-o catalogo.json]
    python omega_tunnel.py --omega perfil.opdr
    python omega_tunnel.py --self-test

El JSON de salida contiene SOLO los datos descifrados del catalogo
(servidores y tweaks completos, con credenciales); se excluyen las
APIs de descarga (DefUpdateURL, updater, cardLink) y los IDs de
anuncios. Solo biblioteca estandar (Python 3.10+).

NOTA: este script contiene las claves de formato del decodificador y
la URL del endpoint de la app. NO contiene credenciales de servidores,
usuarios, contrasenas ni tokens de ningun usuario.
"""

from __future__ import annotations

import argparse
import base64
import binascii
import hashlib
import json
import os
import secrets
import struct
import sys
import urllib.request
from functools import lru_cache

__version__ = "1.0.0"

MAX_BYTES = 64 * 1024 * 1024

# Endpoint del catalogo (DefUpdateURL del seed; el JSON resultado no
# lo incluye). El ``updater`` del catalogo es el chequeo de version de
# la app, no el catalogo: no se usa aqui.
CATALOG_URL = (
    "https://raw.githubusercontent.com/uptechvpn/Omega-Tunnel"
    "/refs/heads/main/Omega%20Tunnel"
)

OMEGA_PREFIX = "Omega Tunnel"

# Claves de formato (derivadas del dex; ver ANALYSIS.md).
# XXTEA exterior: 33 veces U+3164 en UTF-8, truncado a 16 bytes.
XXTEA_KEY = ("\u3164" * 33).encode("utf-8")[:16]
# Campo f (top/servidores): AES/CFB/NoPadding, clave SHA-256 de
# 61 espacios + "'" + 12 espacios + "." + 8 espacios.
CFB_KEY = hashlib.sha256(
    (" " * 61 + "'" + " " * 12 + "." + " " * 8).encode("utf-8")
).digest()
CFB_IV = bytes([x & 0xFF for x in
                [78, 106, 44, -127, 83, -39, -76, -89,
                 -112, 63, 104, 92, -95, -17, 36, 121]])
# Campo g (tweaks): AES/CBC/PKCS7Padding, clave MD5 hex ASCII de
# 29 espacios + "." + 33 espacios.
CBC_KEY = hashlib.md5((" " * 29 + "." + " " * 33).encode("utf-8")).hexdigest().encode("ascii")
CBC_IV = bytes([x & 0xFF for x in
                [60, 127, 26, -99, 85, -29, -64, -78,
                 -114, 33, 109, 74, -105, -1, 19, 98]])
# Archivo/perfil (D30): AES-256-GCM, clave = primeros 32 bytes UTF-8
# de la cadena de espacios/asterisco/comilla/punto de la app, que son
# 32 espacios exactos.
GCM_KEY = b" " * 32

REDACTED_TOP_FIELDS = {
    "DefUpdateURL", "updater", "Banner_ID", "AppOpenAd",
    "Interstitial_ID", "RewardAd_ID", "RewardInter_ID", "cardLink",
}


class DecodeError(ValueError):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code


# ---------------------------------------------------------------- AES (pure python, stdlib only)

_SBOX = (
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b,
    0xfe, 0xd7, 0xab, 0x76, 0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0,
    0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0, 0xb7, 0xfd, 0x93, 0x26,
    0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2,
    0xeb, 0x27, 0xb2, 0x75, 0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0,
    0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84, 0x53, 0xd1, 0x00, 0xed,
    0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f,
    0x50, 0x3c, 0x9f, 0xa8, 0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5,
    0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2, 0xcd, 0x0c, 0x13, 0xec,
    0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14,
    0xde, 0x5e, 0x0b, 0xdb, 0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c,
    0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79, 0xe7, 0xc8, 0x37, 0x6d,
    0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f,
    0x4b, 0xbd, 0x8b, 0x8a, 0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e,
    0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e, 0xe1, 0xf8, 0x98, 0x11,
    0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f,
    0xb0, 0x54, 0xbb, 0x16,
)
_INV_SBOX = (
    0x52, 0x09, 0x6a, 0xd5, 0x30, 0x36, 0xa5, 0x38, 0xbf, 0x40, 0xa3, 0x9e,
    0x81, 0xf3, 0xd7, 0xfb, 0x7c, 0xe3, 0x39, 0x82, 0x9b, 0x2f, 0xff, 0x87,
    0x34, 0x8e, 0x43, 0x44, 0xc4, 0xde, 0xe9, 0xcb, 0x54, 0x7b, 0x94, 0x32,
    0xa6, 0xc2, 0x23, 0x3d, 0xee, 0x4c, 0x95, 0x0b, 0x42, 0xfa, 0xc3, 0x4e,
    0x08, 0x2e, 0xa1, 0x66, 0x28, 0xd9, 0x24, 0xb2, 0x76, 0x5b, 0xa2, 0x49,
    0x6d, 0x8b, 0xd1, 0x25, 0x72, 0xf8, 0xf6, 0x64, 0x86, 0x68, 0x98, 0x16,
    0xd4, 0xa4, 0x5c, 0xcc, 0x5d, 0x65, 0xb6, 0x92, 0x6c, 0x70, 0x48, 0x50,
    0xfd, 0xed, 0xb9, 0xda, 0x5e, 0x15, 0x46, 0x57, 0xa7, 0x8d, 0x9d, 0x84,
    0x90, 0xd8, 0xab, 0x00, 0x8c, 0xbc, 0xd3, 0x0a, 0xf7, 0xe4, 0x58, 0x05,
    0xb8, 0xb3, 0x45, 0x06, 0xd0, 0x2c, 0x1e, 0x8f, 0xca, 0x3f, 0x0f, 0x02,
    0xc1, 0xaf, 0xbd, 0x03, 0x01, 0x13, 0x8a, 0x6b, 0x3a, 0x91, 0x11, 0x41,
    0x4f, 0x67, 0xdc, 0xea, 0x97, 0xf2, 0xcf, 0xce, 0xf0, 0xb4, 0xe6, 0x73,
    0x96, 0xac, 0x74, 0x22, 0xe7, 0xad, 0x35, 0x85, 0xe2, 0xf9, 0x37, 0xe8,
    0x1c, 0x75, 0xdf, 0x6e, 0x47, 0xf1, 0x1a, 0x71, 0x1d, 0x29, 0xc5, 0x89,
    0x6f, 0xb7, 0x62, 0x0e, 0xaa, 0x18, 0xbe, 0x1b, 0xfc, 0x56, 0x3e, 0x4b,
    0xc6, 0xd2, 0x79, 0x20, 0x9a, 0xdb, 0xc0, 0xfe, 0x78, 0xcd, 0x5a, 0xf4,
    0x1f, 0xdd, 0xa8, 0x33, 0x88, 0x07, 0xc7, 0x31, 0xb1, 0x12, 0x10, 0x59,
    0x27, 0x80, 0xec, 0x5f, 0x60, 0x51, 0x7f, 0xa9, 0x19, 0xb5, 0x4a, 0x0d,
    0x2d, 0xe5, 0x7a, 0x9f, 0x93, 0xc9, 0x9c, 0xef, 0xa0, 0xe0, 0x3b, 0x4d,
    0xae, 0x2a, 0xf5, 0xb0, 0xc8, 0xeb, 0xbb, 0x3c, 0x83, 0x53, 0x99, 0x61,
    0x17, 0x2b, 0x04, 0x7e, 0xba, 0x77, 0xd6, 0x26, 0xe1, 0x69, 0x14, 0x63,
    0x55, 0x21, 0x0c, 0x7d,
)
_RCON = (0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36)


def _xtime(a):
    return ((a << 1) ^ 0x1b) & 0xff if a & 0x80 else (a << 1) & 0xff


def _mul(a, b):
    r = 0
    while b:
        if b & 1:
            r ^= a
        a = _xtime(a)
        b >>= 1
    return r


@lru_cache(maxsize=8)
def _key_expansion(key):
    nk = len(key) // 4
    nr = nk + 6
    w = [list(key[4 * i:4 * i + 4]) for i in range(nk)]
    for i in range(nk, 4 * (nr + 1)):
        t = list(w[i - 1])
        if i % nk == 0:
            t = [_SBOX[t[1]] ^ _RCON[i // nk - 1], _SBOX[t[2]],
                 _SBOX[t[3]], _SBOX[t[0]]]
        elif nk > 6 and i % nk == 4:
            t = [_SBOX[b] for b in t]
        w.append([w[i - nk][j] ^ t[j] for j in range(4)])
    return tuple(tuple(word) for word in w), nr


def _add_rk(s, w, rnd):
    for c in range(4):
        for r in range(4):
            s[4 * c + r] ^= w[4 * rnd + c][r]


def _sub(s, inv=False):
    box = _INV_SBOX if inv else _SBOX
    for i in range(16):
        s[i] = box[s[i]]


def _shift(s, inv=False):
    for r in range(1, 4):
        row = [s[4 * c + r] for c in range(4)]
        sh = (4 - r) if inv else r
        row = row[sh:] + row[:sh]
        for c in range(4):
            s[4 * c + r] = row[c]


def _mix(s, inv=False):
    for c in range(4):
        a = s[4 * c:4 * c + 4]
        if inv:
            s[4 * c + 0] = _mul(a[0], 14) ^ _mul(a[1], 11) ^ _mul(a[2], 13) ^ _mul(a[3], 9)
            s[4 * c + 1] = _mul(a[0], 9) ^ _mul(a[1], 14) ^ _mul(a[2], 11) ^ _mul(a[3], 13)
            s[4 * c + 2] = _mul(a[0], 13) ^ _mul(a[1], 9) ^ _mul(a[2], 14) ^ _mul(a[3], 11)
            s[4 * c + 3] = _mul(a[0], 11) ^ _mul(a[1], 13) ^ _mul(a[2], 9) ^ _mul(a[3], 14)
        else:
            s[4 * c + 0] = _mul(a[0], 2) ^ _mul(a[1], 3) ^ a[2] ^ a[3]
            s[4 * c + 1] = a[0] ^ _mul(a[1], 2) ^ _mul(a[2], 3) ^ a[3]
            s[4 * c + 2] = a[0] ^ a[1] ^ _mul(a[2], 2) ^ _mul(a[3], 3)
            s[4 * c + 3] = _mul(a[0], 3) ^ a[1] ^ a[2] ^ _mul(a[3], 2)


def _aes_encrypt_block(key, block):
    w, nr = _key_expansion(key)
    s = list(block)
    _add_rk(s, w, 0)
    for rnd in range(1, nr):
        _sub(s)
        _shift(s)
        _mix(s)
        _add_rk(s, w, rnd)
    _sub(s)
    _shift(s)
    _add_rk(s, w, nr)
    return bytes(s)


def _aes_decrypt_block(key, block):
    w, nr = _key_expansion(key)
    s = list(block)
    _add_rk(s, w, nr)
    for rnd in range(nr - 1, 0, -1):
        _sub(s, True)
        _shift(s, True)
        _add_rk(s, w, rnd)
        _mix(s, True)
    _sub(s, True)
    _shift(s, True)
    _add_rk(s, w, 0)
    return bytes(s)


def _pkcs7_pad(data):
    pad = 16 - (len(data) % 16)
    return data + bytes([pad]) * pad


def _pkcs7_unpad(data):
    if not data:
        raise ValueError("empty data")
    pad = data[-1]
    if pad < 1 or pad > 16 or data[-pad:] != bytes([pad]) * pad:
        raise ValueError("bad PKCS#7 padding")
    return data[:-pad]


def _aes_cbc_encrypt(key, iv, data):
    data = _pkcs7_pad(data)
    out = bytearray()
    prev = iv
    for i in range(0, len(data), 16):
        blk = bytes(a ^ b for a, b in zip(data[i:i + 16], prev))
        prev = _aes_encrypt_block(key, blk)
        out += prev
    return bytes(out)


def _aes_cbc_decrypt(key, iv, data):
    if len(data) % 16:
        raise ValueError("ciphertext length must be a multiple of 16")
    out = bytearray()
    prev = iv
    for i in range(0, len(data), 16):
        blk = data[i:i + 16]
        dec = _aes_decrypt_block(key, blk)
        out += bytes(a ^ b for a, b in zip(dec, prev))
        prev = blk
    return bytes(out)


# ---------------------------------------------------------------- GCM

def _gf128_mul(x, y):
    """Multiplicacion en GF(2^128) con el polinomio de GCM (x^128+x^7+x^2+x+1)."""
    z = 0
    v = y
    for i in range(128):
        if (x >> (127 - i)) & 1:
            z ^= v
        if v & 1:
            v = (v >> 1) ^ 0xE1000000000000000000000000000000
        else:
            v >>= 1
    return z


def _ghash(h, data):
    """GHASH sin AAD: bloques de datos y, al final, el bloque de
    longitudes [len(AAD)=0][len(C) en bits], tambien multiplicado por H."""
    y = 0
    for i in range(0, len(data), 16):
        blk = data[i:i + 16]
        blk = blk + b"\x00" * (16 - len(blk))
        y = _gf128_mul(y ^ int.from_bytes(blk, "big"), h)
    y = _gf128_mul(y ^ (len(data) * 8), h)
    return y


def _gcm_crypt(key, nonce, data, tag=None, encrypt=True):
    """AES-256-GCM (modo 0). Sin AAD (la app no usa AAD).

    Layout de la app: nonce = primeros 12 B, tag = ultimos 16 B.
    """
    if len(nonce) != 12:
        raise ValueError("GCM nonce must be 12 bytes")
    h = int.from_bytes(_aes_encrypt_block(key, b"\x00" * 16), "big")
    j0 = nonce + b"\x00\x00\x00\x01"
    # Contador CTR: J0+1, J0+2, ...
    out = bytearray()
    counter = int.from_bytes(j0, "big")
    for i in range(0, len(data), 16):
        counter += 1
        keystream = _aes_encrypt_block(key, counter.to_bytes(16, "big"))
        blk = data[i:i + 16]
        out += bytes(a ^ b for a, b in zip(blk, keystream))
    ct = bytes(out) if encrypt else data
    # Tag sobre el ciphertext (GHASH ya incluye el bloque de longitudes).
    s = _ghash(h, ct)
    tag_calc = (s ^ int.from_bytes(_aes_encrypt_block(key, j0), "big")).to_bytes(16, "big")
    if encrypt:
        return bytes(out), tag_calc
    if tag is None or tag != tag_calc:
        raise ValueError("GCM tag verification failed")
    return bytes(out)


# ---------------------------------------------------------------- XTS (con robo de texto)

# ---------------------------------------------------------------- XXTEA (cuerpo del catalogo)

_MASK = 0xFFFFFFFF


def _xxtea_mx(sum_, z, y, p, e, k):
    return ((((sum_ ^ z) + (k[(p & 3) ^ e] ^ y)) & _MASK) ^
            ((((y >> 5) ^ ((z << 2) & _MASK)) +
              ((z >> 3) ^ ((y << 4) & _MASK))) & _MASK)) & _MASK


def _xxtea_crypt(data, key, encrypt=True):
    """XXTEA de la app (palabras LE, ultima palabra = longitud real).

    La constante de suma del codigo es -1703701580; descifrar parte de
    rounds*constante y resta la constante en cada ronda.
    """
    if not data:
        return data
    nbytes = (len(data) + 3) // 4 * 4
    v = list(struct.unpack("<%dI" % (nbytes // 4), data.ljust(nbytes, b"\0")))
    k = list(struct.unpack("<4I", key[:16].ljust(16, b"\0")))
    n = len(v)
    if n < 2:
        raise DecodeError("FORMAT_ERROR", "XXTEA: cuerpo demasiado corto.")
    rounds = 52 // n + 6
    delta = (-1703701580) & _MASK
    if encrypt:
        # Inversa exacta del descifrado (solo para el self-test): las
        # rondas se deshacen en orden inverso (sumas -d, -2d, ... -Rd)
        # y dentro de cada ronda primero v[0] y luego p ascendente,
        # porque el descifrado usa z = v[p+1] ya descifrado.
        sum_ = 0
        for _ in range(rounds):
            sum_ = (sum_ + delta) & _MASK
            e = (sum_ >> 2) & 3
            plain = list(v)
            v[0] = (plain[0] + _xxtea_mx(sum_, plain[1], plain[n - 1], 0, e, k)) & _MASK
            for p in range(1, n):
                z = v[0] if p == n - 1 else plain[p + 1]
                v[p] = (plain[p] + _xxtea_mx(sum_, z, v[p - 1], p, e, k)) & _MASK
        return struct.pack("<%dI" % n, *v)
    sum_ = (rounds * delta) & _MASK
    z = v[0]
    while sum_ != 0:
        e = (sum_ >> 2) & 3
        for p in range(n - 1, 0, -1):
            z = v[p] = (v[p] - _xxtea_mx(sum_, z, v[p - 1], p, e, k)) & _MASK
        z = v[0] = (v[0] - _xxtea_mx(sum_, z, v[n - 1], 0, e, k)) & _MASK
        sum_ = (sum_ - delta) & _MASK
    raw = struct.pack("<%dI" % n, *v)
    length = v[-1]
    if 0 < length <= len(raw) - 4:
        return raw[:length]
    raise DecodeError("DECRYPT_ERROR", "XXTEA: longitud de texto invalida.")


def _xxtea_encrypt_body(plain):
    """Codifica un JSON como cuerpo de catalogo (solo self-test)."""
    data = plain.ljust((len(plain) + 3) // 4 * 4, b"\0") + struct.pack("<I", len(plain))
    return base64.b64encode(_xxtea_crypt(data, XXTEA_KEY, encrypt=True)).decode("ascii")


# ---------------------------------------------------------------- Campos f/g

def _b64decode(value):
    if isinstance(value, bytes):
        value = value.decode("ascii", "ignore")
    cleaned = "".join(value.split())
    return base64.b64decode(cleaned, validate=True)


def _looks_like_plaintext(text):
    if text == "":
        return True
    for ch in text:
        o = ord(ch)
        if o in (0x09, 0x0A, 0x0D):
            continue
        if o < 0x20 or o == 0x7F:
            return False
    return True


def _cfb_crypt(data, encrypt=True):
    out = bytearray()
    prev = CFB_IV
    for i in range(0, len(data), 16):
        chunk = data[i:i + 16]
        stream = _aes_encrypt_block(CFB_KEY, prev)
        mixed = bytes(a ^ b for a, b in zip(chunk, stream))
        out += mixed
        prev = mixed if encrypt else chunk
    return bytes(out)


def decrypt_field_f(value):
    """Campo f: Base64 -> AES/CFB/NoPadding -> UTF-8. '' queda ''."""
    if not value:
        return ""
    return _cfb_crypt(_b64decode(value), encrypt=False).decode("utf-8")


def encrypt_field_f(text):
    if not text:
        return ""
    return base64.b64encode(_cfb_crypt(text.encode("utf-8"), encrypt=True)).decode("ascii")


def decrypt_field_g(value):
    """Campo g: Base64 -> AES/CBC/PKCS7Padding -> UTF-8. '' queda ''."""
    if not value:
        return ""
    raw = _b64decode(value)
    if not raw or len(raw) % 16:
        raise DecodeError("FORMAT_ERROR", "Campo g: longitud no multiplo de 16.")
    return _pkcs7_unpad(_aes_cbc_decrypt(CBC_KEY, CBC_IV, raw)).decode("utf-8")


def encrypt_field_g(text):
    if not text:
        # La app representa el vacio de tweak como un bloque 0x10*16;
        # el vacio literal tambien se acepta al descifrar.
        return base64.b64encode(
            _aes_cbc_encrypt(CBC_KEY, CBC_IV, b"")).decode("ascii")
    return base64.b64encode(
        _aes_cbc_encrypt(CBC_KEY, CBC_IV, text.encode("utf-8"))).decode("ascii")


def _try_field(value, primary):
    """Descifra con el metodo de la seccion; si no abre, prueba el otro
    solo con validacion estricta (Base64, padding, UTF-8 legible).
    Devuelve (texto, metodo) o (None, None) si no es un sobre valido."""
    if not isinstance(value, str) or not value:
        return None, None
    methods = [primary, "g" if primary == "f" else "f"]
    for method in methods:
        try:
            text = decrypt_field_f(value) if method == "f" else decrypt_field_g(value)
        except Exception:
            continue
        if _looks_like_plaintext(text):
            # CFB no autentica: exigir que el valor sea Base64 canonico
            # del texto re-cifrado para no "abrir" texto plano por azar.
            if method == "f" and encrypt_field_f(text) != "".join(value.split()):
                continue
            if method == "g" and encrypt_field_g(text) != "".join(value.split()):
                continue
            return text, method
    return None, None


def _looks_like_envelope(value):
    """True si un string parece sobre cifrado sin abrir (sellado)."""
    if not isinstance(value, str) or len(value) < 8:
        return False
    try:
        raw = _b64decode(value)
    except Exception:
        return False
    return len(raw) >= 8 and base64.b64encode(raw).decode("ascii") == "".join(value.split())


# ---------------------------------------------------------------- Catalogo

def decrypt_catalog_body(data):
    """Cuerpo crudo (Base64 -> XXTEA) -> JSON dict sin descifrar campos."""
    if isinstance(data, bytes):
        text = data.decode("ascii", "ignore")
    else:
        text = data
    text = "".join(text.split())
    if len(text) > MAX_BYTES:
        raise DecodeError("SIZE_LIMIT", "El cuerpo supera el limite de tamano.")
    try:
        raw = base64.b64decode(text, validate=True)
    except (binascii.Error, ValueError):
        raise DecodeError("FORMAT_ERROR", "El cuerpo no es Base64 estandar.")
    plain = _xxtea_crypt(raw, XXTEA_KEY, encrypt=False)
    try:
        doc = json.loads(plain.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise DecodeError("JSON_ERROR", "El cuerpo descifrado no es JSON: %s" % exc)
    if not isinstance(doc, dict):
        raise DecodeError("JSON_ERROR", "El catalogo descifrado no es un objeto.")
    return doc


def decrypt_catalog_fields(doc):
    """Descifra todos los campos: top/servidores f, tweaks g.

    Devuelve (doc_descifrado, stats) con conteo de hojas, campos
    abiertos por metodo y sellados (sobres Base64 que no abren; el
    literal NOOB_DEV de Flag y el texto plano no cuentan sellados).
    """
    stats = {"servers": 0, "tweaks": 0, "leaves": 0, "nonempty": 0,
             "field_f": 0, "field_g": 0, "plain": 0, "sealed": 0}

    def dec_value(value, primary, literal_ok=False):
        stats["leaves"] += 1
        if isinstance(value, str) and value:
            stats["nonempty"] += 1
        if not isinstance(value, str) or not value:
            stats["plain"] += 1
            return value
        if literal_ok and value == "NOOB_DEV":
            stats["plain"] += 1
            return value
        text, method = _try_field(value, primary)
        if text is None:
            if _looks_like_envelope(value):
                stats["sealed"] += 1
            else:
                stats["plain"] += 1
            return value
        stats["field_" + method] += 1
        return text

    def dec_obj(obj, primary, key=None):
        if isinstance(obj, dict):
            return {k: dec_obj(v, primary, k) for k, v in obj.items()}
        if isinstance(obj, list):
            return [dec_obj(v, primary, key) for v in obj]
        return dec_value(obj, primary, literal_ok=(key == "Flag"))

    out = {}
    for key, value in doc.items():
        if key == "Tweaks":
            out[key] = dec_obj(value, "g")
        else:
            out[key] = dec_obj(value, "f")
    stats["servers"] = len(out.get("Servers") or [])
    stats["tweaks"] = len(out.get("Tweaks") or [])
    return out, stats


def decode_catalog(data):
    """Cuerpo crudo -> (catalogo descifrado completo, stats).

    Para el JSON que se entrega, usar catalog_output() encima.
    """
    return decrypt_catalog_fields(decrypt_catalog_body(data))


def catalog_output(doc):
    """Catalogo descifrado -> JSON de salida: SOLO datos descifrados
    (servidores y tweaks completos, con credenciales). Se excluyen
    las APIs de descarga (DefUpdateURL, updater, cardLink) y los IDs
    de anuncios, que no son datos del catalogo."""
    return {k: v for k, v in doc.items() if k not in REDACTED_TOP_FIELDS}


# ---------------------------------------------------------------- Archivo .opdr / .arewrssdfsd

def _gcm_seal(plain_bytes, nonce=None):
    nonce = nonce or secrets.token_bytes(12)
    ct, tag = _gcm_crypt(GCM_KEY, nonce, plain_bytes, encrypt=True)
    return base64.b64encode(nonce + ct + tag).decode("ascii")


def _gcm_open(value):
    raw = _b64decode(value)
    if len(raw) < 12 + 16:
        raise DecodeError("FORMAT_ERROR", "Sobre GCM demasiado corto.")
    return _gcm_crypt(GCM_KEY, raw[:12], raw[12:-16], tag=raw[-16:], encrypt=False)


def encode_omega(profile, nonce=None):
    """Codifica un perfil como la app (solo round-trips de prueba):
    Base64(nonce + AES-256-GCM("Omega Tunnel" + JSON))."""
    payload = (OMEGA_PREFIX + json.dumps(profile, ensure_ascii=False)).encode("utf-8")
    return _gcm_seal(payload, nonce=nonce)


def decode_omega(data):
    """Decodifica un .opdr/.arewrssdfsd (str o bytes) -> perfil dict
    con los campos internos GCM tambien descifrados."""
    if isinstance(data, bytes):
        text = data.decode("utf-8", "ignore")
    else:
        text = data
    text = "".join(text.split())
    if len(text) > MAX_BYTES:
        raise DecodeError("SIZE_LIMIT", "El archivo supera el limite de tamano.")
    try:
        plain = _gcm_open(text)
    except DecodeError:
        raise
    except Exception as exc:
        raise DecodeError("DECRYPT_ERROR", "GCM fallo: %s" % exc)
    try:
        text = plain.decode("utf-8")
    except UnicodeDecodeError:
        raise DecodeError("FORMAT_ERROR", "El archivo descifrado no es UTF-8.")
    if not text.startswith(OMEGA_PREFIX):
        raise DecodeError(
            "FORMAT_ERROR",
            "El archivo no pertenece a esta app (falta el prefijo %r)." % OMEGA_PREFIX)
    try:
        profile = json.loads(text[len(OMEGA_PREFIX):])
    except json.JSONDecodeError as exc:
        raise DecodeError("JSON_ERROR", "El perfil descifrado no es JSON: %s" % exc)
    if not isinstance(profile, dict):
        raise DecodeError("JSON_ERROR", "El perfil descifrado no es un objeto.")
    return decrypt_profile_fields(profile)


def decrypt_profile_fields(node):
    """Abre los campos internos GCM del perfil (Payload, SNIHost,
    ProxyHost/Port, DNSHost, UDP*, v2rayConfig/Sni, WireGuardConfig).
    El tag GCM autentica: el texto plano (MyPass, Server, mensajes)
    nunca abre y queda como esta."""
    if isinstance(node, dict):
        return {k: decrypt_profile_fields(v) for k, v in node.items()}
    if isinstance(node, list):
        return [decrypt_profile_fields(v) for v in node]
    if isinstance(node, str) and node:
        try:
            plain = _gcm_open(node)
        except Exception:
            return node
        try:
            text = plain.decode("utf-8")
        except UnicodeDecodeError:
            return node
        if _looks_like_plaintext(text):
            return text
    return node


# ---------------------------------------------------------------- Descarga (peticion exacta de la app)

def fetch_catalog(url=CATALOG_URL, timeout=25):
    req = urllib.request.Request(url, method="GET")
    req.add_header("User-Agent", "Dalvik/2.1.0")
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read()


def _read(path):
    with open(path, "rb") as fh:
        return fh.read(MAX_BYTES + 1)


def _write(path, data):
    if path:
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(data)
    else:
        sys.stdout.write(data)


def _self_test():
    # Catalogo sintetico completo: XXTEA + campos f/g.
    doc = {
        "Version": encrypt_field_f("9.9.9"),
        "Message": encrypt_field_f("hola"),
        "DefUpdateURL": encrypt_field_f("https://example.invalid/cat"),
        "updater": encrypt_field_f("https://example.invalid/upd"),
        "Banner_ID": encrypt_field_f("ca-app-pub-000"),
        "cardLink": encrypt_field_f("https://example.invalid/card"),
        "Servers": [{
            "Name": encrypt_field_f("Srv 1"), "Flag": encrypt_field_f("mx"),
            "ServerIPHost": encrypt_field_f("host.example.invalid"),
            "TCPPort": encrypt_field_f("22"),
            "Username": encrypt_field_f("user1"),
            "Password": encrypt_field_f("pass1"),
            "PrivateKey": "", "CloudFrontDNS": False, "Protocol": 0,
        }],
        "Tweaks": [{
            "Name": encrypt_field_g("Tweak 1"), "Flag": "NOOB_DEV",
            "Payload": encrypt_field_g("GET / HTTP/1.1[crlf][crlf]"),
            "Sni": encrypt_field_g(""), "ProxyPort": encrypt_field_g("80"),
            "Mode": 6,
        }],
    }
    body = _xxtea_encrypt_body(json.dumps(doc).encode("utf-8"))
    out, stats = decode_catalog(body)
    assert out["Version"] == "9.9.9" and out["Message"] == "hola"
    assert out["Servers"][0]["Username"] == "user1"
    assert out["Servers"][0]["Password"] == "pass1"
    assert out["Tweaks"][0]["Payload"].startswith("GET /")
    assert out["Tweaks"][0]["Sni"] == "" and out["Tweaks"][0]["Flag"] == "NOOB_DEV"
    assert stats["sealed"] == 0, stats
    result = catalog_output(out)
    for dropped in ("DefUpdateURL", "updater", "Banner_ID", "cardLink"):
        assert dropped not in result
    # Archivo sintetico exacto: sobre GCM + campos internos GCM.
    profile = {
        "PSInstall": False, "DeviceID": "", "RootBlock": False,
        "MobileData": False, "ExpireDate": 0, "isMsg": True,
        "CFGMessage": "mensaje", "isPassON": True, "MyPass": "clave1",
        "TunnelType": 1,
        "Payload": _gcm_seal(b"GET / HTTP/1.1[crlf]Host: x[crlf][crlf]"),
        "SNIHost": _gcm_seal(b"sni.example.invalid"),
        "ProxyHost": _gcm_seal(b"proxy.example.invalid"),
        "ProxyPort": _gcm_seal(b"8080"), "useCloudFront": False,
        "DNSHost": "", "v2rayConfig": "", "v2raySni": "",
        "isUri": False, "PreserveSNI": False, "TLS": False,
        "WireGuardConfig": "", "Server": "srv.example.invalid",
        "NoobDev": 1,
    }
    opened = decode_omega(encode_omega(profile))
    assert opened["Payload"].startswith("GET /")
    assert opened["SNIHost"] == "sni.example.invalid"
    assert opened["ProxyPort"] == "8080"
    assert opened["MyPass"] == "clave1" and opened["Server"] == "srv.example.invalid"
    # Manipulacion: el tag GCM debe rechazar.
    raw = bytearray(base64.b64decode(encode_omega(profile)))
    raw[-1] ^= 1
    try:
        decode_omega(base64.b64encode(bytes(raw)).decode("ascii"))
        raise AssertionError("tamper no detectado")
    except DecodeError:
        pass
    print("self-test OK", stats)


def main(argv=None):
    parser = argparse.ArgumentParser(description="Omega Tunnel 1.0 decoder (SP-DECODE)")
    parser.add_argument("input", nargs="?", help="cuerpo de catalogo guardado")
    parser.add_argument("--url", action="store_true", help="descargar el catalogo en vivo")
    parser.add_argument("--omega", metavar="FILE", help="decodificar un .opdr/.arewrssdfsd")
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("-o", "--output")
    args = parser.parse_args(argv)
    if args.self_test:
        _self_test()
        return 0
    if args.omega:
        result = decode_omega(_read(args.omega))
    elif args.url:
        doc, _stats = decode_catalog(fetch_catalog())
        result = catalog_output(doc)
    elif args.input:
        doc, _stats = decode_catalog(_read(args.input))
        result = catalog_output(doc)
    else:
        parser.error("se requiere input, --url, --omega o --self-test")
    _write(args.output, json.dumps(result, ensure_ascii=False, indent=2) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
