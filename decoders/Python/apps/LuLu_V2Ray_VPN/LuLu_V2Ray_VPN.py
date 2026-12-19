#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
LU LU V2RAY VPN — decodificador de catalogo para SP-DECODE.
===========================================================
App:        com.luluv2ray.app 1.0.12 (build 12), familia alinaj
            (com.alinaj.topvpn.*). App NUEVA en SP-DECODE: sin
            tarjeta, supplied, icono, decoder ni ruta
            .luluv2ray / luluv2raytweak:// en CAT 157 (0d63c09c,
            200 apps / 344 formatos / 125 supplied / 147 texto);
            grep en CUENTA_SIN_DESPLEGAR.md sin coincidencias.
Catalogo:   la app (defpackage.gr0, HttpURLConnection GET sin UA
            propio) pide
            https://luluv2rayvpn.xyz/api/app?json=f3442758f88396d1ac9b
            (UpdateUrl.resolve) y guarda el cuerpo en
            files/Servers_v3.js. Verificado en vivo 2026-12-19:
            200 dos veces (UA Dalvik por defecto y con
            X-App-Pkg/X-App-Ver), 247.900 B, mismo SHA-256
            16d04a92c27525f03cc976fd3d79d666e86720412fde895384dc98fd4f8f9bec,
            Version 1.134, 53 Servers / 72 Networks /
            0 SSLNetworks, escaneo generico 261/261 campos
            abiertos, 0 sellados. El asset incluido
            res/raw/servers.js es el mismo sobre (Version 1.190,
            22/59, 177/177, 0 sellados) y tambien abre completo.
            Play Integrity: la app trae el SDK y gr0 intenta
            mandar X-Integrity-Token + X-App-Sig/X-App-Pkg/
            X-App-Ver/X-Install-Id, pero PlayIntegrity.isEnabled()
            es false (CLOUD_PROJECT_NUMBER 0) y el servidor
            responde 200 completo sin cabeceras de integridad:
            el catalogo NO esta gateado ni es solo local. Pedro
            no tiene que descargar ni enviar el catalogo por el
            canal para esta app.
            El JSON de resultado es solo datos: se retiran los
            IDs de anuncios (banner_ad/interstitial_ad/
            rewarded_ad/rewarded_int_ad/app_open_ad) y las APIs
            update_api/auth_api/notice_api (regla del dueno);
            todo lo demas se conserva tal cual.

Esquema (Utils.Parser + SecureSig + BAES + TeaBase64, strings
LSParanoid deofuscados):
  Cuerpo: "S1." + Base64(firma RSA-2048 SHA256withRSA sobre el
      payload) + "." + payload. SecureSig.unwrap exige
      REQUIRE_SIGNATURE y verifica con la clave publica del APK;
      este modulo verifica igual (PKCS#1 v1.5) y rechaza si no
      cuadra.
  Payload: BAES.encrypt(CFG_PASS, JSON) codificado genCode:
      cada byte del Base64(NO_WRAP) del blob se escribe como dos
      caracteres del alfabeto "ABCDEFGHIJKLMNOP" (hex con A-P).
      Blob = "RBG1" + IV 12 B + AES-256-GCM(JSON).
      Clave = SHA-256(SALT + genUser() + hex_mayusculas(password))
      con SALT = "NGsalt_7ced6f1089c034641c0a",
      genUser() = Base64.DEFAULT("@technore24") con el salto de
      linea final de Android ("QHRlY2hub3JlMjQ=\n") y
      CFG_PASS = "NG_g1_2c90c4385322b8c97bc3e76b".
  Campos internos: TeaBase64 = XXTEA estandar (delta
      0x9E3779B9, ultima palabra = longitud) con clave
      "ng#7b3f9fb1e09a" (rellenada a 16 B con NULs), Base64
      estandar. Escaneo generico recursivo sin whitelist: abre
      todo string con forma de sobre (Base64 estricto que
      decodifica a multiplo de 4 bytes >= 8) cuyo descifrado sea
      UTF-8 imprimible y re-cifre byte-identico; un candidato
      que no abre queda codificado y se reporta en
      decryptionStatus (parcial honesto), salvo strings solo-hex
      (p. ej. el nonce "_n" o una PublicKey ya descifrada) y
      palabras planas de 8 caracteres con forma Base64
      (promo.icon="telegram"), que son datos planos.

Archivo/texto propios (ver LuLu_V2Ray_VPN_archivos.py):
  .luluv2ray (intent-filter .*\\.luluv2ray +
      application/luluv2ray): contenido
      "RBV2UX1:" + BAES(clave de exportacion, JSON) o
      "RBV2UX1P:" + BAES(clave + "|" + password del usuario,
      JSON) (UserExport.build/open, fmt 2, app "rbv2").
      Tambien abre el sobre de catalogo S1. (actualizacion
      offline Servers_v3.js, sufijo generico no registrado) y
      JSON en claro.
  luluv2raytweak://<Base64url de JSON en claro>: enlace de
      texto que la app comparte/importa por pegado en
      CustomSetupActivity (proto/name/payload/sni/...).
  Sin ruta cloud de configs que conectar: sin esquema cloud,
  Firebase solo mensajeria/analitica y login auth_api de cuenta
  (no es nube de configs); solo GET de catalogo, archivo
  .luluv2ray y pegado luluv2raytweak://.

Solo stdlib. Uso:
  python3 LuLu_V2Ray_VPN.py [--url URL] [--out JSON]
  python3 LuLu_V2Ray_VPN.py --body cuerpo.txt
  python3 LuLu_V2Ray_VPN.py --self-test
"""
import base64
import hashlib
import json
import os
import re
import sys
import urllib.request

CATALOG_URL = "https://luluv2rayvpn.xyz/api/app?json=f3442758f88396d1ac9b"
# User-Agent por defecto de HttpURLConnection en Android (la app no
# fija ninguno; el cuerpo es identico sin cabeceras).
USER_AGENT = ("Dalvik/2.1.0 (Linux; U; Android 14; Redmi 14C "
              "Build/UP1A.231005.007)")

CFG_PASS = "NG_g1_2c90c4385322b8c97bc3e76b"
EXPORT_KEY = "RB_UX1_ff1af92ef68cf00e4ee0b88f4bf56e82_rbv2"
_BAES_SALT = "NGsalt_7ced6f1089c034641c0a"
# BAES.genUser(): Base64.DEFAULT de "@technore24" (con '\n' final).
_BAES_USER = "QHRlY2hub3JlMjQ=\n"
_FIELD_KEY = b"ng#7b3f9fb1e09a"

# SecureSig.PUB (X.509 SubjectPublicKeyInfo, RSA-2048, e=65537).
_RSA_N = int(
    "bbb8e78d93c2ab7c6c4ba07fed58122aabfc121ea2fd83552f48cfa43d509f9d"
    "83482efda7b1e84c30e6d27b12b3fea81d6668ade8cbb845a1ce1a6a2e493120"
    "059b0db152c7350f84aac9d0dd56e2febff973ca557ec05fc81c716f7808d4d9"
    "440ec83d0ffa9a273aa21f9454207f8c495669becd71e98c11ae61abfcb25bc0"
    "67d3047c96d2a8fbcaeca75f0c2cc8efc21819e5392a3d74483fc2bdc41e80a4"
    "bbd6d1d18fa921e919c93d763d4ed7706d1279108a3858d56f8bed063dfbca90"
    "15d6a27d1bdbce4592f2affa6e8b7ece28764cc75f216ce96e2ea73985eee99c"
    "28abc9198befeb87e226c5af1919b7bc68a5900e95976a9c5a5720c110760407", 16)
_RSA_E = 65537

# IDs de anuncios / APIs de descarga: nunca en el JSON resultado.
_DROP_KEYS = frozenset({
    "banner_ad", "interstitial_ad", "rewarded_ad", "rewarded_int_ad",
    "app_open_ad", "update_api", "auth_api", "notice_api",
})


class DecodeError(ValueError):
    def __init__(self, code, message):
        super().__init__(message)
        self.code = code


# --------------------------------------------------------------------------
# AES-256 (FIPS-197, implementacion pura en stdlib, clave cacheada)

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
    # Claves de ronda como listas planas de 16 B en orden de estado.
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
            out[4 * c] = _mul(a[0], 2) ^ _mul(a[1], 3) ^ a[2] ^ a[3]
            out[4 * c + 1] = a[0] ^ _mul(a[1], 2) ^ _mul(a[2], 3) ^ a[3]
            out[4 * c + 2] = a[0] ^ a[1] ^ _mul(a[2], 2) ^ _mul(a[3], 3)
            out[4 * c + 3] = _mul(a[0], 3) ^ a[1] ^ a[2] ^ _mul(a[3], 2)
        s = [b ^ k for b, k in zip(out, rks[rnd])]
    s = [_SBOX[b] for b in s]
    s = [s[0], s[5], s[10], s[15], s[4], s[9], s[14], s[3],
         s[8], s[13], s[2], s[7], s[12], s[1], s[6], s[11]]
    return bytes(b ^ k for b, k in zip(s, rks[nr]))


# --------------------------------------------------------------------------
# AES-256-GCM (NIST SP 800-38D, sin AAD como en BAES)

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
    if _gcm_tag(key, nonce, ciphertext) != tag:
        raise DecodeError("AUTH_FAILED", "etiqueta GCM no valida")
    return _gcm_crypt(key, nonce, ciphertext)


def _aes_gcm_encrypt(key, nonce, plaintext):
    ciphertext = _gcm_crypt(key, nonce, plaintext)
    return ciphertext + _gcm_tag(key, nonce, ciphertext)


# --------------------------------------------------------------------------
# BAES: genCode/genString (hex A-P) + RBG1 + AES-256-GCM

_ALPHA = "ABCDEFGHIJKLMNOP"


def _baes_key(password):
    material = _BAES_SALT + _BAES_USER + password.encode("utf-8").hex().upper()
    return hashlib.sha256(material.encode("utf-8")).digest()


def baes_encrypt(password, plaintext, nonce=None):
    """Inverso exacto de BAES.encrypt (para --self-test/fixtures)."""
    if isinstance(plaintext, str):
        plaintext = plaintext.encode("utf-8")
    nonce = nonce if nonce is not None else os.urandom(12)
    blob = b"RBG1" + nonce + _aes_gcm_encrypt(
        _baes_key(password), nonce, plaintext)
    b64 = base64.b64encode(blob)
    return "".join(_ALPHA[b >> 4] + _ALPHA[b & 15] for b in b64)


def baes_decrypt(password, payload):
    """BAES.decrypt: payload genCode -> texto claro (bytes)."""
    text = "".join(payload.split())
    if len(text) % 2 or any(c not in _ALPHA for c in text):
        raise DecodeError("FORMAT_ERROR", "payload BAES no es hex A-P")
    raw = bytes((_ALPHA.index(text[i]) << 4) | _ALPHA.index(text[i + 1])
                for i in range(0, len(text), 2))
    try:
        blob = base64.b64decode(raw, validate=True)
    except Exception as exc:
        raise DecodeError("FORMAT_ERROR", "payload BAES no es Base64") from exc
    if len(blob) < 4 + 12 + 16 or blob[:4] != b"RBG1":
        raise DecodeError("FORMAT_ERROR", "blob BAES sin magia RBG1")
    return _aes_gcm_decrypt(_baes_key(password), blob[4:16],
                            blob[16:-16], blob[-16:])


# --------------------------------------------------------------------------
# SecureSig: "S1." + Base64(firma) + "." + payload

def verify_signed(body_text):
    """SecureSig.unwrap: verifica RSA SHA256withRSA y devuelve payload."""
    text = "".join(body_text.split())
    if not text.startswith("S1."):
        raise DecodeError("FORMAT_ERROR", "cuerpo sin prefijo S1.")
    rest = text[3:]
    dot = rest.find(".")
    if dot < 0:
        raise DecodeError("FORMAT_ERROR", "cuerpo S1. sin separador")
    sig_b64, payload = rest[:dot], rest[dot + 1:]
    try:
        signature = base64.b64decode(sig_b64, validate=True)
    except Exception as exc:
        raise DecodeError("FORMAT_ERROR", "firma S1. no es Base64") from exc
    if len(signature) != 256:
        raise DecodeError("FORMAT_ERROR", "firma S1. no es RSA-2048")
    block = pow(int.from_bytes(signature, "big"), _RSA_E, _RSA_N) \
        .to_bytes(256, "big")
    digest = hashlib.sha256(payload.encode("utf-8")).digest()
    # DigestInfo SHA-256 + relleno PKCS#1 v1.5.
    tail = bytes.fromhex("3031300d060960864801650304020105000420") + digest
    expected = b"\x00\x01" + b"\xff" * (256 - len(tail) - 3) + b"\x00" + tail
    if block != expected:
        raise DecodeError("AUTH_FAILED", "firma S1. no verifica")
    return payload


# --------------------------------------------------------------------------
# TeaBase64: XXTEA estandar de campos internos

_DELTA = 0x9E3779B9
_M32 = 0xFFFFFFFF


def _xxtea_mx(sum_, y, z, p, e, k):
    return ((((z >> 5) ^ (y << 2)) + ((y >> 3) ^ (z << 4)))
            ^ ((sum_ ^ y) + (k[(p & 3) ^ e] ^ z))) & _M32


def _to_ints(data, pad):
    n = (len(data) + 3) // 4
    v = [0] * (n + 1 if pad else n)
    for i, x in enumerate(data):
        v[i // 4] |= x << ((i % 4) * 8)
    if pad:
        v[n] = len(data)
    return v


def _to_bytes(v, trim):
    n = len(v) * 4
    if trim:
        m = v[-1]
        if m < n - 7 or m > n - 4:
            return None
        n = m
    return bytes((v[i // 4] >> ((i % 4) * 8)) & 0xFF for i in range(n))


def _field_key_ints():
    return _to_ints(_FIELD_KEY.ljust(16, b"\0")[:16], False)


def xxtea_decrypt(data):
    if not data:
        return data
    v = _to_ints(data, False)
    k = _field_key_ints()
    n = len(v) - 1
    if n >= 1:
        y = v[0]
        rounds = 6 + 52 // (n + 1)
        sum_ = (rounds * _DELTA) & _M32
        while sum_:
            e = (sum_ >> 2) & 3
            for p in range(n, 0, -1):
                z = v[p - 1]
                v[p] = (v[p] - _xxtea_mx(sum_, y, z, p, e, k)) & _M32
                y = v[p]
            z = v[n]
            v[0] = (v[0] - _xxtea_mx(sum_, y, z, 0, e, k)) & _M32
            y = v[0]
            sum_ = (sum_ - _DELTA) & _M32
    return _to_bytes(v, True)


def xxtea_encrypt(data):
    if not data:
        return data
    v = _to_ints(data, True)
    k = _field_key_ints()
    n = len(v) - 1
    rounds = 6 + 52 // (n + 1)
    sum_ = 0
    z = v[n]
    for _ in range(rounds):
        sum_ = (sum_ + _DELTA) & _M32
        e = (sum_ >> 2) & 3
        for p in range(n):
            y = v[p + 1]
            v[p] = (v[p] + _xxtea_mx(sum_, y, z, p, e, k)) & _M32
            z = v[p]
        y = v[0]
        v[n] = (v[n] + _xxtea_mx(sum_, y, z, n, e, k)) & _M32
        z = v[n]
    return _to_bytes(v, False)


def encrypt_field(plaintext):
    """TeaBase64.encryptToBase64String (para --self-test/fixtures)."""
    if isinstance(plaintext, str):
        plaintext = plaintext.encode("utf-8")
    return base64.b64encode(xxtea_encrypt(plaintext)).decode("ascii")


_B64_RE = re.compile(r"[A-Za-z0-9+/]+={0,2}\Z")
_HEX_RE = re.compile(r"[0-9a-fA-F]+\Z")


def _open_field(value):
    """Abre un sobre XXTEA; devuelve texto claro o None (sellado).

    Solo se acepta si el claro es UTF-8 imprimible (con \\n\\r\\t)
    y re-cifra byte-identico al valor de entrada.
    """
    try:
        raw = base64.b64decode(value, validate=True)
    except Exception:
        return None
    plain = xxtea_decrypt(raw)
    if plain is None:
        return None
    try:
        text = plain.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if not all(c in "\n\r\t" or ord(c) >= 32 for c in text):
        return None
    if encrypt_field(plain) != value:
        return None
    return text


def _is_candidate(value):
    # Un sobre XXTEA real decodifica a multiplo de 4 bytes (>= 8):
    # una palabra plana de 8 caracteres con forma Base64 (p. ej.
    # promo.icon="telegram", Bootstraps[].name="facebook") decodifica
    # a 6 bytes y nunca puede ser un sobre; es dato plano, no sellado.
    if not (isinstance(value, str) and len(value) >= 12
            and len(value) % 4 == 0 and _B64_RE.match(value)):
        return False
    try:
        raw = base64.b64decode(value, validate=True)
    except Exception:
        return False
    return len(raw) >= 8 and len(raw) % 4 == 0


def decode_fields(doc, strict=False):
    """Escaneo generico recursivo de campos con conteos.

    Abre todo string con forma de sobre XXTEA en cualquier nivel
    (sin whitelist: un campo futuro tambien se abre), conserva
    todas las claves salvo _DROP_KEYS (anuncios/APIs), y un
    candidato que no abre queda codificado tal cual y se reporta
    por ubicacion (nunca se sustituye por None ni se inventa).
    Los strings solo-hex que no abren son datos planos (nonce
    "_n", PublicKey), no sellados. Un string descifrado que a su
    vez es JSON objeto/arreglo se escanea por dentro y solo se
    re-serializa si algo abrio. No muta la entrada.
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
                    for name, value in node.items()
                    if name not in _DROP_KEYS}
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

    result = walk(doc, "")
    if strict and stats["failed"]:
        raise DecodeError("DECODE_FAILED",
                          "campos internos sin abrir: "
                          + ", ".join(stats["failed_fields"][:10]))
    return result, stats


# --------------------------------------------------------------------------
# Catalogo

def fetch_catalog(url=CATALOG_URL):
    """Replica la peticion de la app: GET simple, sin cabeceras de
    integridad (PlayIntegrity.isEnabled() es false en el build 12 y
    el servidor responde completo sin ellas)."""
    req = urllib.request.Request(url, headers={
        "User-Agent": USER_AGENT,
        "Accept": "*/*",
    })
    with urllib.request.urlopen(req, timeout=60) as resp:
        return resp.read().decode("utf-8", "ignore")


def decode_envelope(body_text):
    """Sobre S1. firmado -> dict con los campos aun cifrados."""
    payload = verify_signed(body_text)
    plain = baes_decrypt(CFG_PASS, payload)
    return json.loads(plain.decode("utf-8"))


def decode(body_text):
    """Cuerpo crudo del catalogo -> dict legible solo-datos.

    Verifica la firma S1., abre el sobre BAES y todos los campos
    internos con el escaneo generico; si algo queda sellado se
    reporta en decryptionStatus (parcial honesto). Acepta tambien
    el documento ya en JSON claro (se escanea igual). Se retiran
    solo los IDs de anuncios y las APIs update/auth/notice.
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
    body = fetch_catalog(url)
    data = decode(body)
    servers = data.get("Servers", [])
    networks = data.get("Networks", [])
    print("LU LU V2RAY VPN — catalogo en vivo")
    print("  Version:", data.get("Version"))
    print("  Servidores:", len(servers))
    print("  Redes (networks):", len(networks))
    print("  SSLNetworks:", len(data.get("SSLNetworks", [])))
    status = data.get("decryptionStatus")
    print("  Sellados:", status["unresolvedFields"] if status else 0)
    for s in servers[:3]:
        print("  -", s.get("Name"), "|", s.get("ServerIPHost"))
    return data


# --------------------------------------------------------------------------
# Self-test (sintetico, sin valores reales del catalogo)

def self_test():
    ok = True

    def check(name, cond):
        nonlocal ok
        print(("OK  " if cond else "FAIL") + " " + name)
        if not cond:
            ok = False

    # AES-256 FIPS-197
    check("AES-256 FIPS-197",
          _aes_encrypt_block(bytes(range(32)),
                             bytes.fromhex("00112233445566778899aabbccddeeff")
                             ).hex() == "8ea2b7ca516745bfeafc49904b496089")
    # BAES round-trip (catalogo y exportacion con password)
    payload = baes_encrypt(CFG_PASS, b'{"Version":"1.134"}',
                           nonce=bytes(12))
    check("BAES round-trip",
          baes_decrypt(CFG_PASS, payload) == b'{"Version":"1.134"}')
    check("BAES alfabeto A-P", all(c in _ALPHA for c in payload))
    try:
        baes_decrypt("clave-mala", payload)
        check("BAES clave mala rechazada", False)
    except DecodeError as exc:
        check("BAES clave mala rechazada", exc.code == "AUTH_FAILED")
    # XXTEA round-trip + campo
    sample = os.urandom(100)
    check("XXTEA round-trip", xxtea_decrypt(xxtea_encrypt(sample)) == sample)
    check("campo XXTEA round-trip",
          _open_field(encrypt_field("host.example")) == "host.example")
    # Escaneo generico: abre, conserva plano hex, retira anuncios/API
    doc = {"Version": "1.134", "_n": "9909f232404ef979",
           "banner_ad": "ca-app-pub-0000000000000000/0000000000",
           "update_api": "https://example.invalid/api",
           "Servers": [{"Name": "UDP 1",
                        "ServerIPHost": encrypt_field("host.example"),
                        "PublicKey": "a" * 64, "UDPPort": "110"}],
           "Networks": [{"Payload": encrypt_field("GET / HTTP/1.1"),
                         "ProxySettings": {"Squid": encrypt_field("[Default]"),
                                           "Port": "80"}}],
           "Username": encrypt_field("lulu-user"),
           "Password": encrypt_field("lulu-pass")}
    out, stats = decode_fields(doc)
    check("generico abre host",
          out["Servers"][0]["ServerIPHost"] == "host.example")
    check("generico abre anidado",
          out["Networks"][0]["ProxySettings"]["Squid"] == "[Default]")
    check("generico conserva hex plano",
          out["_n"] == "9909f232404ef979"
          and out["Servers"][0]["PublicKey"] == "a" * 64)
    check("generico retira anuncios/API",
          "banner_ad" not in out and "update_api" not in out)
    check("generico conteos", stats["decoded"] == 5 and stats["failed"] == 0)
    out3, stats3 = decode_fields({"promo": {"icon": "telegram"},
                                  "Bootstraps": [{"name": "facebook"}]})
    check("palabra plana 8 no es sellado",
          out3["promo"]["icon"] == "telegram"
          and stats3["failed"] == 0 and stats3["locations"] == 0)
    # Sellado reportado, nada se quita
    sealed = base64.b64encode(bytes(range(48))).decode("ascii")
    out2, stats2 = decode_fields({"Networks": [{"Payload": sealed}]})
    check("sellado conservado y reportado",
          out2["Networks"][0]["Payload"] == sealed
          and stats2["failed"] == 1
          and stats2["failed_fields"] == ["Networks[0].Payload"])
    # Firma S1. mala rechazada
    try:
        verify_signed("S1." + base64.b64encode(bytes(256)).decode()
                      + "." + payload)
        check("firma S1. mala rechazada", False)
    except DecodeError:
        check("firma S1. mala rechazada", True)
    print("SELF-TEST:", "TODO OK" if ok else "HAY FALLOS")
    return ok


def main(argv):
    import argparse
    ap = argparse.ArgumentParser(
        description="LU LU V2RAY VPN — catalogo en vivo (S1. + BAES + XXTEA)")
    ap.add_argument("--url", default=CATALOG_URL)
    ap.add_argument("--body", help="descifrar un cuerpo guardado en vez de descargar")
    ap.add_argument("--out", help="guardar el JSON descifrado")
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args(argv)
    if args.self_test:
        return 0 if self_test() else 1
    if args.body:
        with open(args.body, "r", encoding="utf-8", errors="ignore") as f:
            data = decode(f.read())
        print("LU LU V2RAY VPN — cuerpo guardado")
        print("  Version:", data.get("Version"))
        print("  Servidores:", len(data.get("Servers", [])))
        print("  Redes (networks):", len(data.get("Networks", [])))
        status = data.get("decryptionStatus")
        print("  Sellados:", status["unresolvedFields"] if status else 0)
    else:
        data = run(args.url)
    if args.out:
        with open(args.out, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=1, ensure_ascii=False)
        print("  Guardado en", args.out)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
