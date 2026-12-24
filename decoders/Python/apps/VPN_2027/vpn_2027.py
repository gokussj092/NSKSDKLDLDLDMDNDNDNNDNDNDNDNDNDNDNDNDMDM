#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""VPN - 2027 (com.free.supervpn.andr) 1.1.1/code 11.

Metodo extraido del APK (defpackage.uz1/k93/rk2/k5, jadx single-class):

La app no tiene lista de servidores: al conectar pide UNA config
Xray de sesion ("NewRoad") y la guarda como KEY_CONN_JSON.

  GET https://boot.fastun.us/v1/config/sz0e?uid=<uuid>&token=<t>
      [&country=<iso2 minusculas, SIM/red>]
  uid: UUID aleatorio persistido en SharedPreferences ("uuid",
       k5 caso 23); no es Android ID ni IMEI.
  token: Base64("<ts>:<nonceHex32>:<hmacHex>") donde
       hmac = HMAC-SHA256(clave uz1.b, "<ts>:<nonceHex32>"),
       ts = unix segundos, nonce = 16 bytes SecureRandom en hex.
  Cabecera Accept: application/json. Sin User-Agent propio.

Respuesta (k93): cuerpo binario (si viene en Base64, la app lo
decodifica primero). Ultimos 48 bytes = trailer A|B|C (16 c/u):
  C == MD5(A+B+A+B)          (verificacion de integridad)
  clave AES-128 = MD5(A+C),  IV = MD5(B+C)
  AES/CBC/NoPadding sobre el resto, padding PKCS manual
  (ultimo byte = n, se recortan n bytes).
Texto plano: JSON Xray completo {log, inbounds, outbounds,
routing}. decode_catalog() abre TODO eso y cuenta hojas,
inbounds, outbounds y reglas; no hay campos sellados aparte:
o el trailer verifica y el JSON abre completo, o falla con
codigo honesto (nunca parcial inventado).

El secreto HMAC de uz1.b NO va en este archivo: se lee de la
variable de entorno SPDECODE_VPN2027_HMAC_SECRET (fail-closed,
como Singapore Plus/ATR). Sin el, build_signed_url() y
fetch_catalog() fallan; decode_catalog() de un cuerpo ya
descargado no lo necesita (el trailer es autocontenido).

Parcial honesto de catalogo: es una config de sesion unica
(S0 http + S1 vless/reality en el vivo verificado), no un
catalogo de servidores elegibles; el puerto de S0 cambio entre
dos descargas con uid distinto (resto identico), asi que el
resultado es efimero por descarga. No presentarlo como lista
completa de servidores.

File/text/cloud: sin extension ni esquema propio en manifiesto
(solo fbconnect/https de librerias). Importa QR/clipboard con
esquemas genericos v2rayNG (vmess/vless/ss/socks/trojan/
wireguard/horizon, EConfigType); no se registra formato propio.
El SUrlBox/key_config_group_json_2 del DEX es codigo heredado
que solo se lee de cache y nunca se escribe en esta version.

Verificado 2026-12-24: vivo HTTP 200, 3264 B binarios, trailer
MD5 OK, JSON 74 hojas, 3 inbounds (socks/http/dns-in),
4 outbounds (DIRECT/REJECT/S0 http/S1 vless+reality),
6 reglas de routing, 0 sellados. Descarga previa guardada
(3264 B) abre igual y difiere solo en el puerto de S0.

Uso: python3 vpn_2027.py <archivo> [-o salida.json]
     SPDECODE_VPN2027_HMAC_SECRET=... python3 vpn_2027.py --fetch
"""
import argparse
import base64
import binascii
import hashlib
import hmac
import json
import os
import sys
import time
import urllib.parse
import urllib.request
import uuid

BASE_URL = "https://boot.fastun.us/v1/config/sz0e"
SECRET_ENV = "SPDECODE_VPN2027_HMAC_SECRET"
UID_ENV = "SPDECODE_VPN2027_UID"


class Vpn2027DecodeError(ValueError):
    def __init__(self, code, message):
        super().__init__(message)
        self.code = code


# --- AES-128-CBC decrypt, pure Python (stdlib only) ---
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


def _gf_pow(a, e):
    r = 1
    while e:
        if e & 1:
            r = _gf_mul(r, a)
        a = _gf_mul(a, a)
        e >>= 1
    return r


def _build_sboxes():
    sbox = []
    for i in range(256):
        inv = 0 if i == 0 else _gf_pow(i, 254)
        s = inv
        for shift in (1, 2, 3, 4):
            s ^= ((inv << shift) | (inv >> (8 - shift))) & 0xFF
        sbox.append((s ^ 0x63) & 0xFF)
    inv_sbox = [0] * 256
    for i, v in enumerate(sbox):
        inv_sbox[v] = i
    return sbox, inv_sbox


_SBOX, _INV_SBOX = _build_sboxes()
_RCON = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36]
_MUL = {c: [_gf_mul(i, c) for i in range(256)] for c in (9, 11, 13, 14)}


def _expand_key128(key):
    # AES-128: Nk=4, Nr=10, 44 words.
    words = [list(key[i:i + 4]) for i in range(0, 16, 4)]
    for i in range(4, 44):
        temp = list(words[i - 1])
        if i % 4 == 0:
            temp = [_SBOX[temp[1]] ^ _RCON[i // 4 - 1], _SBOX[temp[2]],
                    _SBOX[temp[3]], _SBOX[temp[0]]]
        words.append([words[i - 4][j] ^ temp[j] for j in range(4)])
    return words


def _decrypt_block128(words, block):
    state = list(block)

    def add_round_key(rnd):
        for c in range(4):
            w = words[rnd * 4 + c]
            for r in range(4):
                state[r + 4 * c] ^= w[r]

    def inv_shift_rows():
        old = list(state)
        for r in range(4):
            for c in range(4):
                state[r + 4 * c] = old[r + 4 * ((c - r) % 4)]

    def inv_sub_bytes():
        for i in range(16):
            state[i] = _INV_SBOX[state[i]]

    def inv_mix_columns():
        for c in range(4):
            i = 4 * c
            a = state[i:i + 4]
            state[i] = _MUL[14][a[0]] ^ _MUL[11][a[1]] ^ _MUL[13][a[2]] ^ _MUL[9][a[3]]
            state[i + 1] = _MUL[9][a[0]] ^ _MUL[14][a[1]] ^ _MUL[11][a[2]] ^ _MUL[13][a[3]]
            state[i + 2] = _MUL[13][a[0]] ^ _MUL[9][a[1]] ^ _MUL[14][a[2]] ^ _MUL[11][a[3]]
            state[i + 3] = _MUL[11][a[0]] ^ _MUL[13][a[1]] ^ _MUL[9][a[2]] ^ _MUL[14][a[3]]

    add_round_key(10)
    for rnd in range(9, 0, -1):
        inv_shift_rows()
        inv_sub_bytes()
        add_round_key(rnd)
        inv_mix_columns()
    inv_shift_rows()
    inv_sub_bytes()
    add_round_key(0)
    return bytes(state)


def _aes128_cbc_decrypt(key, iv, data):
    if not data or len(data) % 16:
        raise Vpn2027DecodeError("DECODE_FAILED", "ciphertext not block aligned")
    try:
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    except ImportError:
        pass
    else:
        decryptor = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
        return decryptor.update(data) + decryptor.finalize()
    words = _expand_key128(key)
    out = bytearray()
    prev = iv
    for off in range(0, len(data), 16):
        block = data[off:off + 16]
        plain = _decrypt_block128(words, block)
        out.extend(p ^ q for p, q in zip(plain, prev))
        prev = block
    return bytes(out)


def _leaves(value):
    if isinstance(value, dict):
        return sum(_leaves(v) for v in value.values())
    if isinstance(value, list):
        return sum(_leaves(v) for v in value)
    return 1


def decode_catalog(raw):
    """Abre el cuerpo vivo completo. Devuelve (doc, stats)."""
    if isinstance(raw, str):
        raw = raw.encode()
    data = bytes(raw).strip()
    # La app intenta Base64 primero y si falla usa el binario tal cual.
    try:
        decoded = base64.b64decode(data, validate=True)
        if len(decoded) >= 64:
            data = decoded
    except (ValueError, binascii.Error):
        pass
    if len(data) < 64:
        raise Vpn2027DecodeError("DECODE_FAILED", "body shorter than 64 bytes")
    body, trailer = data[:-48], data[-48:]
    a, b, c = trailer[:16], trailer[16:32], trailer[32:48]
    if hashlib.md5(a + b + a + b).digest() != c:
        raise Vpn2027DecodeError("TRAILER_MISMATCH", "MD5(A+B+A+B) != trailer C")
    key = hashlib.md5(a + c).digest()
    iv = hashlib.md5(b + c).digest()
    plain = _aes128_cbc_decrypt(key, iv, body)
    pad = plain[-1]
    if pad < 1 or pad > 16 or plain[-pad:] != bytes([pad]) * pad:
        raise Vpn2027DecodeError("DECODE_FAILED", "bad manual PKCS padding")
    try:
        doc = json.loads(plain[:-pad].decode("utf-8"))
    except (ValueError, UnicodeDecodeError) as exc:
        raise Vpn2027DecodeError("DECODE_FAILED", "plaintext not JSON") from exc
    if not isinstance(doc, dict) or not isinstance(doc.get("outbounds"), list):
        raise Vpn2027DecodeError("DECODE_FAILED", "JSON without outbounds list")
    outbounds = doc.get("outbounds") or []
    real = [o for o in outbounds if isinstance(o, dict)
            and o.get("protocol") not in ("freedom", "blackhole")]
    stats = {
        "leaves": _leaves(doc),
        "inbounds": len(doc.get("inbounds") or []),
        "outbounds": len(outbounds),
        "servers": len(real),
        "routingRules": len((doc.get("routing") or {}).get("rules") or []),
        "sealed": 0,
    }
    out = dict(doc)
    out["decryptionStatus"] = {"complete": True, "sealedFields": 0,
                               "sessionConfig": True}
    return out, stats


def decode(raw):
    doc, _stats = decode_catalog(raw)
    return doc


def build_signed_url(secret=None, uid=None, country=None, ts=None, nonce_hex=None):
    """URL firmada igual que k93. Secreto solo desde env si no se pasa."""
    if secret is None:
        secret = os.environ.get(SECRET_ENV, "")
    if not secret:
        raise Vpn2027DecodeError(
            "SECRET_NOT_CONFIGURED",
            f"falta {SECRET_ENV} (fail-closed, secreto no va en el repo)")
    if uid is None:
        uid = os.environ.get(UID_ENV) or str(uuid.uuid4())
    if ts is None:
        ts = int(time.time())
    if nonce_hex is None:
        nonce_hex = os.urandom(16).hex()
    message = f"{ts}:{nonce_hex}"
    signature = hmac.new(secret.encode(), message.encode(),
                         hashlib.sha256).hexdigest()
    token = base64.b64encode(f"{message}:{signature}".encode()).decode()
    params = {"uid": uid, "token": token}
    if country:
        params["country"] = country.lower()
    return BASE_URL + "?" + urllib.parse.urlencode(params)


def fetch_catalog(secret=None, uid=None, country=None, timeout=30):
    url = build_signed_url(secret=secret, uid=uid, country=country)
    request = urllib.request.Request(
        url, headers={"Accept": "application/json",
                      "User-Agent": "Dalvik/2.1.0 (Linux; U; Android 14)"})
    with urllib.request.urlopen(request, timeout=timeout) as response:
        body = response.read()
    return decode_catalog(body)


def main(argv=None):
    parser = argparse.ArgumentParser()
    parser.add_argument("file", nargs="?")
    parser.add_argument("-o", "--output")
    parser.add_argument("--fetch", action="store_true",
                        help="descarga viva firmada (secreto desde env)")
    parser.add_argument("--country", help="ISO2 opcional, como la SIM")
    args = parser.parse_args(argv)
    if args.fetch:
        doc, _stats = fetch_catalog(country=args.country)
    elif args.file:
        with open(args.file, "rb") as handle:
            doc = decode(handle.read())
    else:
        parser.error("se requiere archivo o --fetch")
    text = json.dumps(doc, ensure_ascii=False, indent=2)
    if args.output:
        with open(args.output, "w", encoding="utf-8") as handle:
            handle.write(text + "\n")
    else:
        print(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
