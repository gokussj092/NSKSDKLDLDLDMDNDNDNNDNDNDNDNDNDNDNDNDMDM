#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""MegaTunnel 1.17.1 (xyz.tekidoer.mega.tunnel, code 17): codec.

Catalogo vivo (G2.updater, XW.m, AbstractC2562yx.a):
  Base64(nonce12 || AES-256-GCM(key, nonce, sin AAD) || tag16) -> JSON
  {version, reset, message, display_msg, banner_id, app_open_id,
   interst_id, reward_id, Servers[], Tweaks[]}.
  key = G2.confpass UTF-8 rellenada con ceros a 32 B.
Campos internos (MainActivity.W4, PW.a/b): Base64 + XOR repetido con
  PW.DEFAULT_KEY (6 B). Escaneo generico recursivo sin whitelist:
  toda hoja string que sea Base64 canonico de >=8 caracteres y cuyo
  XOR abra a texto imprimible se abre; una hoja con esa forma que no
  abre queda codificada y se reporta en decryptionStatus (nunca se
  descarta ni se trunca). Puertos/flags/nombres/textos en claro no
  tienen esa forma y quedan intactos.
Archivo .mega / texto mega-tun:// (C0965cf export, C2232tn import,
  Y7.a/b): "mega-tun://" + Base64(nonce12 || AES-256-GCM(Y7 key) ||
  tag16) -> JSON de perfil; los campos xSaved* (salvo
  xSavedProxyPort) van en doble Base64 (Z7.a/b) y se abren en claro.
Resultado solo datos: fuera IDs de anuncios (banner_id, app_open_id,
  interst_id, reward_id) del catalogo; todo lo demas se conserva.
Solo stdlib (AES-256-GCM en Python puro).
"""
from __future__ import annotations

import base64
import binascii
import json
import re

MAX_BYTES = 8 * 1024 * 1024
MAX_DEPTH = 64
MAX_NODES = 1_000_000

CATALOG_URL = ("https://raw.githubusercontent.com/SpkHexX/HexX/"
               "refs/heads/main/MegaTunnel.js")
# Material fijo del APK (constantes de build, no credenciales de cuenta).
_CATALOG_KEY = b">, java const v1".ljust(32, b"\0")      # G2.confpass
_FIELD_KEY = b"Abtcji"                                     # PW.DEFAULT_KEY
_FILE_KEY = b"Your-32-Char-Ultra-Secret-Key-!!"            # Y7.SECRET_KEY
_AD_ID_KEYS = frozenset(("banner_id", "app_open_id",
                         "interst_id", "reward_id"))
TEXT_PREFIX = "mega-tun://"


class DecodeError(ValueError):
    def __init__(self, code, message=None):
        super().__init__(message or code)
        self.code = code


def render(doc) -> str:
    return json.dumps(doc, ensure_ascii=False, indent=2)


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


def _gcm_tag(key, nonce, ciphertext, aad=b""):
    h = int.from_bytes(_aes_encrypt_block(key, bytes(16)), "big")
    lengths = (len(aad) * 8).to_bytes(8, "big") + \
        (len(ciphertext) * 8).to_bytes(8, "big")
    padded = aad + bytes(-len(aad) % 16) + ciphertext + \
        bytes(-len(ciphertext) % 16)
    s = _ghash(h, padded + lengths)
    return bytes(a ^ b for a, b in zip(
        _aes_encrypt_block(key, nonce + (1).to_bytes(4, "big")),
        s.to_bytes(16, "big")))


def _aes_gcm_decrypt(key, nonce, ciphertext, tag, aad=b""):
    if _gcm_tag(key, nonce, ciphertext, aad) != tag:
        raise DecodeError("AUTH_FAILED", "etiqueta GCM no valida")
    return _gcm_crypt(key, nonce, ciphertext)


def _aes_gcm_encrypt(key, nonce, plaintext, aad=b""):
    ciphertext = _gcm_crypt(key, nonce, plaintext)
    return ciphertext + _gcm_tag(key, nonce, ciphertext, aad)

# --------------------------------------------------------------------------
# Utilidades JSON / Base64

def _bounded(data) -> bytes:
    if isinstance(data, str):
        data = data.encode("utf-8")
    if not isinstance(data, (bytes, bytearray)):
        raise DecodeError("FORMAT_ERROR", "Se esperaba texto o bytes.")
    if len(data) > MAX_BYTES:
        raise DecodeError("SIZE_LIMIT", "La entrada supera el limite.")
    return bytes(data)


def _b64_strict(text: str) -> bytes:
    compact = re.sub(r"[ \t\r\n]", "", text.strip())
    if not compact or len(compact) % 4 == 1:
        raise DecodeError("FORMAT_ERROR", "Base64 invalido.")
    if not re.fullmatch(r"[A-Za-z0-9+/]+={0,2}", compact):
        raise DecodeError("FORMAT_ERROR", "Base64 invalido.")
    try:
        return base64.b64decode(
            compact + "=" * (-len(compact) % 4), validate=True)
    except (ValueError, binascii.Error) as exc:
        raise DecodeError("FORMAT_ERROR", "Base64 invalido.") from exc


def _unique(pairs):
    out = {}
    for key, value in pairs:
        if key in out:
            raise DecodeError("FORMAT_ERROR", "Clave JSON duplicada.")
        out[key] = value
    return out


def _nonfinite(_value):
    raise DecodeError("FORMAT_ERROR", "Numero JSON no finito.")


def _validate(doc, depth=0, counter=None):
    if counter is None:
        counter = [0]
    counter[0] += 1
    if counter[0] > MAX_NODES or depth > MAX_DEPTH:
        raise DecodeError("SIZE_LIMIT", "Documento demasiado grande.")
    if isinstance(doc, dict):
        for value in doc.values():
            _validate(value, depth + 1, counter)
    elif isinstance(doc, list):
        for value in doc:
            _validate(value, depth + 1, counter)
    elif not isinstance(doc, (str, int, float, bool, type(None))):
        raise DecodeError("FORMAT_ERROR", "Valor JSON no admitido.")
    return doc


def _json_bytes(raw: bytes):
    try:
        doc = json.loads(raw.decode("utf-8"),
                         object_pairs_hook=_unique,
                         parse_constant=_nonfinite)
    except (UnicodeError, ValueError) as exc:
        if isinstance(exc, DecodeError):
            raise
        raise DecodeError("FORMAT_ERROR", "JSON invalido.") from exc
    return _validate(doc)


def _gcm_open(key: bytes, blob: bytes) -> bytes:
    if len(blob) < 12 + 16 + 1:
        raise DecodeError("FORMAT_ERROR", "Sobre AES-GCM invalido.")
    return _aes_gcm_decrypt(key, blob[:12], blob[12:-16], blob[-16:])


def _gcm_seal(key: bytes, nonce: bytes, plaintext: bytes) -> bytes:
    return nonce + _aes_gcm_encrypt(key, nonce, plaintext)


# --------------------------------------------------------------------------
# Campos internos del catalogo: Base64 + XOR (PW.a/b), escaneo generico

def _unhide(value):
    """Texto en claro si value tiene forma de campo oculto, o None."""
    if not isinstance(value, str) or len(value) < 8 or len(value) % 4:
        return None
    if not re.fullmatch(r"[A-Za-z0-9+/]+={0,2}", value):
        return None
    try:
        raw = base64.b64decode(value, validate=True)
    except (ValueError, binascii.Error):
        return None
    if base64.b64encode(raw).decode("ascii") != value:
        return None
    plain = bytes(b ^ _FIELD_KEY[i % len(_FIELD_KEY)]
                  for i, b in enumerate(raw))
    try:
        text = plain.decode("utf-8")
    except UnicodeError:
        return None
    if not text or not all(c.isprintable() or c in "\n\r\t" for c in text):
        return None
    return text


def _looks_hidden(value) -> bool:
    return (isinstance(value, str) and len(value) >= 8
            and len(value) % 4 == 0
            and bool(re.fullmatch(r"[A-Za-z0-9+/]+={0,2}", value)))


def hide_field(text: str) -> str:
    raw = bytes(b ^ _FIELD_KEY[i % len(_FIELD_KEY)]
                for i, b in enumerate(text.encode("utf-8")))
    return base64.b64encode(raw).decode("ascii")


def decode_fields(doc):
    """Abre todo campo oculto (recursivo, sin whitelist).

    Devuelve (doc, stats). Un campo con forma de oculto que no abre
    queda codificado y se cuenta en decryptionStatus.
    """
    stats = {"locations": 0, "decoded": 0, "failed": 0, "failed_fields": []}

    def walk(node, path):
        if isinstance(node, dict):
            return {k: walk(v, f"{path}.{k}" if path else k)
                    for k, v in node.items()}
        if isinstance(node, list):
            return [walk(v, f"{path}[{i}]") for i, v in enumerate(node)]
        if isinstance(node, str) and _looks_hidden(node):
            stats["locations"] += 1
            opened = _unhide(node)
            if opened is None:
                stats["failed"] += 1
                stats["failed_fields"].append(path)
                return node
            stats["decoded"] += 1
            return opened
        return node

    out = walk(doc, "")
    if stats["failed"] and isinstance(out, dict):
        out["decryptionStatus"] = {
            "complete": False,
            "unresolvedFields": stats["failed"],
            "locations": stats["failed_fields"],
        }
    return out, stats


# --------------------------------------------------------------------------
# Catalogo

def decrypt_catalog(data) -> str:
    raw = _b64_strict(_bounded(data).decode("utf-8-sig"))
    return _gcm_open(_CATALOG_KEY, raw).decode("utf-8")


def decode_catalog(data) -> dict:
    doc = _json_bytes(decrypt_catalog(data).encode("utf-8"))
    if not isinstance(doc, dict):
        raise DecodeError("FORMAT_ERROR", "Catalogo MegaTunnel invalido.")
    if not isinstance(doc.get("version"), str) or not doc["version"]:
        raise DecodeError("FORMAT_ERROR", "Version de catalogo invalida.")
    for section in ("Servers", "Tweaks"):
        if not isinstance(doc.get(section), list):
            raise DecodeError("FORMAT_ERROR",
                              f"Seccion {section} invalida.")
    if not doc["Servers"] and not doc["Tweaks"]:
        raise DecodeError("FORMAT_ERROR", "Catalogo MegaTunnel vacio.")
    # Resultado solo datos: fuera IDs de anuncios.
    doc = {k: v for k, v in doc.items() if k not in _AD_ID_KEYS}
    out, _stats = decode_fields(doc)
    return out


def decode(data) -> dict:
    return decode_catalog(data)


def encrypt_catalog(doc, nonce: bytes) -> str:
    """Inverso de decode_catalog (vectores sinteticos de prueba)."""
    plain = json.dumps(doc, ensure_ascii=False).encode("utf-8")
    return base64.b64encode(_gcm_seal(_CATALOG_KEY, nonce, plain)).decode()


# --------------------------------------------------------------------------
# Archivo .mega / texto mega-tun://

def _double_b64_open(value):
    if not isinstance(value, str) or not value:
        return value
    try:
        inner = base64.b64decode(value, validate=True).decode("utf-8")
        return base64.b64decode(inner, validate=True).decode("utf-8")
    except (ValueError, UnicodeError, binascii.Error):
        return None


def decode_profile(doc) -> dict:
    if not isinstance(doc, dict):
        raise DecodeError("FORMAT_ERROR", "Perfil MegaTunnel invalido.")
    out = dict(doc)
    failed = []
    for key, value in doc.items():
        if key.startswith("xSaved") and key != "xSavedProxyPort":
            opened = _double_b64_open(value)
            if opened is None:
                if value:
                    failed.append(key)
            else:
                out[key] = opened
    if failed:
        out["decryptionStatus"] = {
            "complete": False,
            "unresolvedFields": len(failed),
            "locations": failed,
        }
    return out


def decode_file(data) -> dict:
    text = _bounded(data).decode("utf-8-sig").strip()
    if text.lower().startswith(TEXT_PREFIX):
        text = text[len(TEXT_PREFIX):]
    raw = _b64_strict(text)
    doc = _json_bytes(_gcm_open(_FILE_KEY, raw))
    return decode_profile(doc)


def decode_text(value: str) -> dict:
    if not isinstance(value, str) or not value.strip().lower().startswith(
            TEXT_PREFIX):
        raise DecodeError("FORMAT_ERROR", "Se esperaba mega-tun://...")
    return decode_file(value.strip())


def encrypt_profile(doc, nonce: bytes) -> str:
    """Inverso de decode_file (vectores sinteticos de prueba)."""
    plain = json.dumps(doc, ensure_ascii=False).encode("utf-8")
    return TEXT_PREFIX + base64.b64encode(
        _gcm_seal(_FILE_KEY, nonce, plain)).decode()


def double_b64(text: str) -> str:
    return base64.b64encode(
        base64.b64encode(text.encode("utf-8"))).decode("ascii")
