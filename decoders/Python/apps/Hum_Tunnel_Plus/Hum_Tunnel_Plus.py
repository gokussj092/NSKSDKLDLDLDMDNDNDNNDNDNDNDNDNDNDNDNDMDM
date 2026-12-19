#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Hum Tunnel Plus — decodificador del catalogo para SP-DECODE.

App: Hum Tunnel Plus, com.humtunnel.plus, 2.0 (versionCode 11).
APK unico (sin splits), solo arm64-v8a. Metodo verificado en el APK
(jadx) y probado EN VIVO 2026-12-19.

Catalogo vivo
-------------
GET https://raw.githubusercontent.com/aujazkosh123/VPN-config/main/H111.json
Cabeceras exactas de la app (thread/checkUpdate.java, OkHttp):
    User-Agent: HumTunnelPlus
    Accept: application/json, text/plain, */*
    Authorization: token <GITHUB_TOKEN dentro de la app>
El repo es privado: sin el token responde HTTP 404. El token NO va en
este script ni en git: se lee del entorno
SPDECODE_HUMTUNNELPLUS_GITHUB_TOKEN (ZIP privado para Pedro, como
Cloud Custom/NOYPI/UT Loop Lite). Sin Play Integrity/AppCheck en la
ruta del catalogo (la libreria integrity esta en el APK pero el codigo
de la app no la usa; la descarga viva responde completa solo con el
token). Pedro NO necesita enviar el catalogo desde el telefono.

Formato (utils/FileUtils.readConfigJson / showJson)
---------------------------------------------------
- "AAK3:" + Base64(iv12 || AES-256-GCM(gzip(JSON)) + tag16)
  clave = SHA-256(Base64(K) XOR 90), K en utils/Aak3.java.
- "AAK2:" + Base64(iv16 || AES-256-CBC/PKCS5(JSON))
  clave = SHA-256(secreto en utils/Aak2.java).
- Legado: Base64(XXTEA(texto desplazado, clave "4669",
  DELTA 772515655)) — FileUtils.showJson/_De (desplaza -4669 dos
  veces sobre los caracteres UTF-16).
- JSON en claro tambien se acepta.
Los campos internos (ServerIP, Username, Password, ProxyHost,
ovpnCertificate, UDPConfig, SquidProxy, ...) vienen sellados con
AAK2:/AAK3: y se abren con escaneo generico recursivo (sin whitelist).
Del resultado se quitan solo las APIs/URLs de descarga y el codigo de
editor (config_url, account_api, cloud_*/upload_*_api, AppConfPass) y
el aviso Message; no hay IDs de anuncios en el documento.

Archivo/texto/nube
------------------
- Archivo: la app exporta "<FileName>.json" (contenido AAK3:) a
  HGen/ e importa cualquier archivo (*/*) con el mismo lector.
  ".json" es generico: sin sufijo registrable (extensions=[]);
  ".ak" es solo el nombre del asset incluido (ak.ak en
  assets/mtkConfig.zip), no una extension de exportacion.
- Texto: pegar desde portapapeles (mPaste) acepta el mismo
  AAK3:/AAK2:/legado/JSON. Prefijos registrables: AAK3:, AAK2:.
  Sin esquema URI propio en el manifest.
- Nube: no. Los campos cloud_*/upload_*_api del catalogo vienen
  vacios y no hay codigo que los use (solo se guardan).

Incluido en el APK: assets/mtkConfig.zip -> ak.ak, Version 1.0,
2 servidores / 1 red HTTP / 0 SSL.
Vivo verificado 2026-12-19: Version 1.69, 19 servidores /
57 redes HTTP + 21 SSL. Falta muestra real exportada (.json AAK3:)
y texto AAK3: real pegado; verificado con seed incluido, vivo y
round-trips sinteticos.

Solo stdlib (AES-256-GCM/CBC y XXTEA puros incluidos). Uso:
  SPDECODE_HUMTUNNELPLUS_GITHUB_TOKEN=... python3 Hum_Tunnel_Plus.py --url [-o salida.json] [--summary]
  python3 Hum_Tunnel_Plus.py --file config.json [-o salida.json]
  python3 Hum_Tunnel_Plus.py --text 'AAK3:...'
  python3 Hum_Tunnel_Plus.py --asset
  python3 Hum_Tunnel_Plus.py --self-test
"""
import argparse
import base64
import gzip
import hashlib
import json
import os
import re
import sys
import urllib.request

CATALOG_URL = "https://raw.githubusercontent.com/aujazkosh123/VPN-config/main/H111.json"
TOKEN_ENV = "SPDECODE_HUMTUNNELPLUS_GITHUB_TOKEN"
_AAK3_K_B64 = "Eg8XDg8UFB8WBRsbEQUMaQVoamhsBXsLIGJ5FjduGgIoYykRPm0cKmgNNA=="
_AAK2_SECRET = b"HUMTUNNEL_AAK_V2_2026_!7fQp#Zr9LmX4sKd"
_LEGACY_PASS = "4669"
_XXTEA_DELTA = 772515655
_DROP_KEYS = {"config_url", "account_api", "cloud_get_api", "cloud_post_api",
              "upload_get_api", "upload_post_api", "AppConfPass", "Message"}
# Seed incluido en el APK (assets/mtkConfig.zip -> ak.ak), Version 1.0.
_ASSET_AAK3 = (
    'AAK3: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')


class HumTunnelPlusError(ValueError):
    pass


# ---------------------------------------------------------------- AES
def _make_sbox():
    p = q = 1
    sbox = [0] * 256
    while True:
        p = p ^ ((p << 1) & 0xFF) ^ (0x1B if p & 0x80 else 0)
        q ^= q << 1
        q ^= q << 2
        q ^= q << 4
        q &= 0xFF
        if q & 0x80:
            q ^= 0x09
        q &= 0xFF
        x = q
        s = q
        for _ in range(4):
            x = ((x << 1) | (x >> 7)) & 0xFF
            s ^= x
        sbox[p] = (s ^ 0x63) & 0xFF
        if p == 1:
            break
    sbox[0] = 0x63
    return sbox


_SBOX = _make_sbox()
_INV_SBOX = [0] * 256
for _i, _v in enumerate(_SBOX):
    _INV_SBOX[_v] = _i
_RCON = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40]


def _aes256_round_keys(key: bytes):
    nk, nr = 8, 14
    w = [list(key[i * 4:(i + 1) * 4]) for i in range(nk)]
    for i in range(nk, 4 * (nr + 1)):
        temp = list(w[i - 1])
        if i % nk == 0:
            temp = [_SBOX[temp[1]] ^ _RCON[i // nk - 1],
                    _SBOX[temp[2]], _SBOX[temp[3]], _SBOX[temp[0]]]
        elif i % nk == 4:
            temp = [_SBOX[b] for b in temp]
        w.append([w[i - nk][j] ^ temp[j] for j in range(4)])
    return w, nr


def _xtime(a):
    return ((a << 1) ^ (0x1B if a & 0x80 else 0)) & 0xFF


def _gmul(a, b):
    r = 0
    while b:
        if b & 1:
            r ^= a
        a = _xtime(a)
        b >>= 1
    return r


def _aes_encrypt_block(round_keys, nr, block: bytes) -> bytes:
    s = [[block[r + 4 * c] for c in range(4)] for r in range(4)]

    def add_round(rnd):
        for c in range(4):
            for r in range(4):
                s[r][c] ^= round_keys[rnd * 4 + c][r]

    add_round(0)
    for rnd in range(1, nr + 1):
        for r in range(4):
            for c in range(4):
                s[r][c] = _SBOX[s[r][c]]
        for r in range(4):
            s[r] = s[r][r:] + s[r][:r]
        if rnd < nr:
            for c in range(4):
                a = [s[r][c] for r in range(4)]
                s[0][c] = _xtime(a[0]) ^ (_xtime(a[1]) ^ a[1]) ^ a[2] ^ a[3]
                s[1][c] = a[0] ^ _xtime(a[1]) ^ (_xtime(a[2]) ^ a[2]) ^ a[3]
                s[2][c] = a[0] ^ a[1] ^ _xtime(a[2]) ^ (_xtime(a[3]) ^ a[3])
                s[3][c] = (_xtime(a[0]) ^ a[0]) ^ a[1] ^ a[2] ^ _xtime(a[3])
        add_round(rnd)
    return bytes(s[r][c] for c in range(4) for r in range(4))


def _aes_decrypt_block(round_keys, nr, block: bytes) -> bytes:
    s = [[block[r + 4 * c] for c in range(4)] for r in range(4)]

    def add_round(rnd):
        for c in range(4):
            for r in range(4):
                s[r][c] ^= round_keys[rnd * 4 + c][r]

    add_round(nr)
    for rnd in range(nr - 1, -1, -1):
        for r in range(4):  # InvShiftRows
            s[r] = s[r][-r:] + s[r][:-r] if r else s[r]
        for r in range(4):
            for c in range(4):
                s[r][c] = _INV_SBOX[s[r][c]]
        add_round(rnd)
        if rnd > 0:  # InvMixColumns
            for c in range(4):
                a = [s[r][c] for r in range(4)]
                s[0][c] = _gmul(a[0], 14) ^ _gmul(a[1], 11) ^ _gmul(a[2], 13) ^ _gmul(a[3], 9)
                s[1][c] = _gmul(a[0], 9) ^ _gmul(a[1], 14) ^ _gmul(a[2], 11) ^ _gmul(a[3], 13)
                s[2][c] = _gmul(a[0], 13) ^ _gmul(a[1], 9) ^ _gmul(a[2], 14) ^ _gmul(a[3], 11)
                s[3][c] = _gmul(a[0], 11) ^ _gmul(a[1], 13) ^ _gmul(a[2], 9) ^ _gmul(a[3], 14)
    return bytes(s[r][c] for c in range(4) for r in range(4))


# ---------------------------------------------------------------- GCM
def _gf_mul(x: int, y: int) -> int:
    z = 0
    v = y
    for i in range(128):
        if (x >> (127 - i)) & 1:
            z ^= v
        v = (v >> 1) ^ (0xE1000000000000000000000000000000 if v & 1 else 0)
    return z


def _ghash(h: int, aad: bytes, cipher: bytes) -> int:
    def blocks(data):
        for i in range(0, len(data), 16):
            yield int.from_bytes(data[i:i + 16].ljust(16, b"\x00"), "big")

    y = 0
    for b in blocks(aad):
        y = _gf_mul(y ^ b, h)
    for b in blocks(cipher):
        y = _gf_mul(y ^ b, h)
    lens = (len(aad) * 8).to_bytes(8, "big") + (len(cipher) * 8).to_bytes(8, "big")
    return _gf_mul(y ^ int.from_bytes(lens, "big"), h)


def _gcm_crypt(key: bytes, nonce: bytes, data: bytes) -> bytes:
    round_keys, nr = _aes256_round_keys(key)
    counter = int.from_bytes(nonce + b"\x00\x00\x00\x01", "big")
    out = bytearray()
    for i in range(0, len(data), 16):
        counter = (counter & ~0xFFFFFFFF) | (((counter & 0xFFFFFFFF) + 1) & 0xFFFFFFFF)
        keystream = _aes_encrypt_block(round_keys, nr, counter.to_bytes(16, "big"))
        out.extend(a ^ b for a, b in zip(data[i:i + 16], keystream))
    return bytes(out)


def _gcm_tag(key: bytes, nonce: bytes, cipher: bytes) -> bytes:
    round_keys, nr = _aes256_round_keys(key)
    h = int.from_bytes(_aes_encrypt_block(round_keys, nr, b"\x00" * 16), "big")
    s = _ghash(h, b"", cipher)
    mask = int.from_bytes(_aes_encrypt_block(round_keys, nr, nonce + b"\x00\x00\x00\x01"), "big")
    return (s ^ mask).to_bytes(16, "big")


def _gcm_open(key: bytes, nonce: bytes, blob: bytes) -> bytes:
    if len(blob) < 16:
        raise HumTunnelPlusError("AAK3 blob too short")
    cipher, tag = blob[:-16], blob[-16:]
    if _gcm_tag(key, nonce, cipher) != tag:
        raise HumTunnelPlusError("AAK3 GCM tag invalid")
    return _gcm_crypt(key, nonce, cipher)


def _gcm_seal(key: bytes, nonce: bytes, plain: bytes) -> bytes:
    cipher = _gcm_crypt(key, nonce, plain)
    return cipher + _gcm_tag(key, nonce, cipher)


def _cbc_open(key: bytes, iv: bytes, blob: bytes) -> bytes:
    if not blob or len(blob) % 16:
        raise HumTunnelPlusError("AAK2 blob not multiple of 16")
    round_keys, nr = _aes256_round_keys(key)
    out = bytearray()
    prev = iv
    for i in range(0, len(blob), 16):
        block = blob[i:i + 16]
        plain = _aes_decrypt_block(round_keys, nr, block)
        out.extend(a ^ b for a, b in zip(plain, prev))
        prev = block
    pad = out[-1]
    if pad < 1 or pad > 16 or out[-pad:] != bytes([pad]) * pad:
        raise HumTunnelPlusError("AAK2 PKCS5 padding invalid")
    return bytes(out[:-pad])


def _cbc_seal(key: bytes, iv: bytes, plain: bytes) -> bytes:
    pad = 16 - (len(plain) % 16)
    plain = plain + bytes([pad]) * pad
    round_keys, nr = _aes256_round_keys(key)
    out = bytearray()
    prev = iv
    for i in range(0, len(plain), 16):
        block = bytes(a ^ b for a, b in zip(plain[i:i + 16], prev))
        prev = _aes_encrypt_block(round_keys, nr, block)
        out.extend(prev)
    return bytes(out)


# ---------------------------------------------------------------- XXTEA legado
def _xxtea_words(data: bytes, include_len: bool):
    n = (len(data) + 3) // 4
    words = [0] * (n + 1 if include_len else n)
    for i, b in enumerate(data):
        words[i >> 2] |= b << ((i & 3) << 3)
    if include_len:
        words[n] = len(data)
    return words


def _xxtea_bytes(words, check_len: bool):
    total = len(words) * 4
    if check_len:
        length = words[-1]
        if length < total - 7 or length > total - 4:
            return None
        total = length
    return bytes((words[i >> 2] >> ((i & 3) << 3)) & 0xFF for i in range(total))


def _xxtea_mx(total, y, z, p, e, key):
    return ((((z >> 5) ^ ((y << 2) & 0xFFFFFFFF)) + ((y >> 3) ^ ((z << 4) & 0xFFFFFFFF))) ^
            ((total ^ y) + (key[(p & 3) ^ e] ^ z))) & 0xFFFFFFFF


def _xxtea_decrypt(data: bytes, key_str: str):
    if not data:
        return data
    key = _xxtea_words(key_str.encode().ljust(16, b"\x00")[:16], False)
    v = _xxtea_words(data, False)
    n = len(v)
    if n < 2:
        return None
    rounds = 52 // n + 6
    total = (rounds * _XXTEA_DELTA) & 0xFFFFFFFF
    y = v[0]
    while total:
        e = (total >> 2) & 3
        for p in range(n - 1, 0, -1):
            z = v[p - 1]
            v[p] = (v[p] - _xxtea_mx(total, y, z, p, e, key)) & 0xFFFFFFFF
            y = v[p]
        z = v[n - 1]
        v[0] = (v[0] - _xxtea_mx(total, y, z, 0, e, key)) & 0xFFFFFFFF
        y = v[0]
        total = (total - _XXTEA_DELTA) & 0xFFFFFFFF
    return _xxtea_bytes(v, True)


def _xxtea_encrypt(data: bytes, key_str: str) -> bytes:
    if not data:
        return data
    key = _xxtea_words(key_str.encode().ljust(16, b"\x00")[:16], False)
    v = _xxtea_words(data, True)
    n = len(v)
    rounds = 52 // n + 6
    total = 0
    z = v[n - 1]
    for _ in range(rounds):
        total = (total + _XXTEA_DELTA) & 0xFFFFFFFF
        e = (total >> 2) & 3
        for p in range(n - 1):
            y = v[p + 1]
            v[p] = (v[p] + _xxtea_mx(total, y, z, p, e, key)) & 0xFFFFFFFF
            z = v[p]
        y = v[0]
        v[n - 1] = (v[n - 1] + _xxtea_mx(total, y, z, n - 1, e, key)) & 0xFFFFFFFF
        z = v[n - 1]
    return _xxtea_bytes(v, False)


# ---------------------------------------------------------------- AAK2/AAK3/legado
def _aak3_key() -> bytes:
    raw = base64.b64decode(_AAK3_K_B64)
    return hashlib.sha256(bytes(b ^ 90 for b in raw)).digest()


def _aak2_key() -> bytes:
    return hashlib.sha256(_AAK2_SECRET).digest()


def aak3_decode(text: str) -> str:
    s = text.strip()
    if s.startswith("AAK3:"):
        s = s[5:]
    raw = base64.b64decode(s, validate=False)
    if len(raw) <= 28:
        raise HumTunnelPlusError("AAK3 blob too short")
    plain = _gcm_open(_aak3_key(), raw[:12], raw[12:])
    return gzip.decompress(plain).decode("utf-8")


def aak3_encode(text: str, nonce: bytes = None) -> str:
    nonce = nonce or os.urandom(12)
    blob = _gcm_seal(_aak3_key(), nonce, gzip.compress(text.encode("utf-8")))
    return "AAK3:" + base64.b64encode(nonce + blob).decode()


def aak2_decode(text: str) -> str:
    s = text.strip()
    if s.startswith("AAK2:"):
        s = s[5:]
    raw = base64.b64decode(s, validate=False)
    if len(raw) <= 16:
        raise HumTunnelPlusError("AAK2 blob too short")
    return _cbc_open(_aak2_key(), raw[:16], raw[16:]).decode("utf-8")


def aak2_encode(text: str, iv: bytes = None) -> str:
    iv = iv or os.urandom(16)
    blob = _cbc_seal(_aak2_key(), iv, text.encode("utf-8"))
    return "AAK2:" + base64.b64encode(iv + blob).decode()


def legacy_decode(text: str) -> str:
    """FileUtils.showJson legado: XXTEA base64 + desplazamiento -4669 x2."""
    raw = base64.b64decode(text.strip(), validate=False)
    plain = _xxtea_decrypt(raw, _LEGACY_PASS)
    if plain is None:
        raise HumTunnelPlusError("legacy XXTEA length invalid")
    shifted = plain.decode("utf-8")
    step = int(_LEGACY_PASS)
    return "".join(chr((ord(c) - 2 * step) & 0xFFFF) for c in shifted)


def legacy_encode(text: str) -> str:
    step = int(_LEGACY_PASS)
    shifted = "".join(chr((ord(c) + 2 * step) & 0xFFFF) for c in text)
    return base64.b64encode(_xxtea_encrypt(shifted.encode("utf-8"), _LEGACY_PASS)).decode()


def decode_value(text):
    """Equivalente a FileUtils.showJson: AAK3, AAK2 o legado; '' si no abre."""
    if not isinstance(text, str):
        return ""
    s = text.strip()
    if not s:
        return ""
    try:
        if s.startswith("AAK3:"):
            return aak3_decode(s)
        if s.startswith("AAK2:"):
            return aak2_decode(s)
        return legacy_decode(s)
    except Exception:
        return ""


# ---------------------------------------------------------------- documento
_SEALED_RE = re.compile(r"^AAK[23]:")


def decode_fields(node, stats=None):
    """Escaneo generico recursivo: abre todo AAK2:/AAK3: anidado.

    Si el valor abierto es JSON (objeto/lista) se sigue escaneando dentro.
    Un sellado que no abre queda como esta y se cuenta en stats['sealed'].
    """
    if stats is None:
        stats = {"opened": 0, "sealed": 0, "leaves": 0}
    if isinstance(node, dict):
        return {k: decode_fields(v, stats) for k, v in node.items()}
    if isinstance(node, list):
        return [decode_fields(v, stats) for v in node]
    stats["leaves"] += 1
    if isinstance(node, str) and _SEALED_RE.match(node.strip()):
        opened = decode_value(node)
        if opened == "":
            stats["sealed"] += 1
            return node
        stats["opened"] += 1
        try:
            parsed = json.loads(opened)
        except ValueError:
            return opened
        if isinstance(parsed, (dict, list)):
            return decode_fields(parsed, stats)
        return opened
    return node


def clean_document(doc):
    """Solo datos: fuera APIs de descarga, codigo de editor y aviso."""
    if isinstance(doc, dict):
        return {k: v for k, v in doc.items() if k not in _DROP_KEYS}
    return doc


def decode_document_text(text: str):
    """Texto completo (catalogo/archivo/portapapeles) -> (doc limpio, stats)."""
    s = (text or "").strip()
    if not s:
        raise HumTunnelPlusError("empty document")
    if s.startswith("{"):
        doc = json.loads(s)
    elif s.startswith("AAK3:") or s.startswith("AAK2:"):
        doc = json.loads(decode_value(s))
    else:
        opened = decode_value(s)
        if not opened:
            raise HumTunnelPlusError("document does not open (AAK3/AAK2/legacy/plain JSON expected)")
        doc = json.loads(opened)
    stats = {"opened": 0, "sealed": 0, "leaves": 0}
    doc = decode_fields(doc, stats)
    return clean_document(doc), stats


def decode_blob_bytes(data: bytes):
    return decode_document_text(data.decode("utf-8", "replace"))


def decode_catalog(raw):
    """Alias para supplied_bridge: bytes/str -> (doc limpio, stats)."""
    if isinstance(raw, (bytes, bytearray)):
        return decode_blob_bytes(bytes(raw))
    return decode_document_text(raw)


def run(data: bytes) -> str:
    doc, stats = decode_blob_bytes(data)
    if stats["sealed"]:
        doc = dict(doc)
        doc["decryptionStatus"] = {"complete": False, "sealedFields": stats["sealed"]}
    return json.dumps(doc, ensure_ascii=False, indent=2)


def fetch_live(token: str = None) -> str:
    token = token or os.environ.get(TOKEN_ENV, "")
    if not token:
        raise HumTunnelPlusError(
            f"missing {TOKEN_ENV}: el repo del catalogo es privado y la app "
            "manda su token de GitHub; sin el responde HTTP 404")
    req = urllib.request.Request(CATALOG_URL, headers={
        "User-Agent": "HumTunnelPlus",
        "Accept": "application/json, text/plain, */*",
        "Authorization": "token " + token,
    })
    with urllib.request.urlopen(req, timeout=30) as resp:
        return resp.read().decode("utf-8")


def summarize(doc, stats):
    servers = doc.get("Servers") or []
    http = doc.get("HTTPNetworks") or []
    ssl = doc.get("SSLNetworks") or []
    return (f"Version {doc.get('Version')} | Servers {len(servers)} | "
            f"HTTPNetworks {len(http)} | SSLNetworks {len(ssl)} | "
            f"campos hoja {stats['leaves']} | abiertos anidados {stats['opened']} | "
            f"sellados {stats['sealed']}")


def _self_test():
    checks = []

    def check(name, ok):
        checks.append((name, bool(ok)))
        print(("OK  " if ok else "FAIL") + " " + name)

    sample = json.dumps({"Version": "9.9", "Servers": [{"Name": "x"}]})
    check("aak3 round-trip", aak3_decode(aak3_encode(sample)) == sample)
    check("aak2 round-trip", aak2_decode(aak2_encode(sample)) == sample)
    check("legacy round-trip", legacy_decode(legacy_encode(sample)) == sample)
    tampered = aak3_encode(sample)
    tampered = tampered[:-4] + ("AAAA" if not tampered.endswith("AAAA") else "BBBB")
    check("aak3 tamper rejected", decode_value(tampered) == "")
    nested = {"Version": "1.0", "config_url": aak3_encode("https://example.invalid/x"),
              "Servers": [{"ServerIP": aak2_encode("203.0.113.7"),
                           "Password": aak3_encode("s3cret")}],
              "HTTPNetworks": [], "SSLNetworks": []}
    doc, stats = decode_document_text(aak3_encode(json.dumps(nested)))
    check("nested opened + api dropped",
          doc["Servers"][0]["ServerIP"] == "203.0.113.7"
          and doc["Servers"][0]["Password"] == "s3cret"
          and "config_url" not in doc and stats["sealed"] == 0)
    if _ASSET_AAK3:
        doc, stats = decode_document_text(_ASSET_AAK3)
        check("bundled seed Version 1.0, 2/1/0, 0 sealed",
              doc.get("Version") == "1.0" and len(doc.get("Servers") or []) == 2
              and len(doc.get("HTTPNetworks") or []) == 1
              and len(doc.get("SSLNetworks") or []) == 0 and stats["sealed"] == 0)
        print("seed:", summarize(doc, stats))
    failed = [n for n, ok in checks if not ok]
    print(f"self-test: {len(checks) - len(failed)}/{len(checks)} OK")
    return 1 if failed else 0


def main(argv=None):
    ap = argparse.ArgumentParser(description="Hum Tunnel Plus catalog/file/text decoder")
    ap.add_argument("--url", action="store_true", help="descargar catalogo vivo (token por entorno)")
    ap.add_argument("--file", help="archivo exportado .json (AAK3:) o JSON")
    ap.add_argument("--text", help="texto AAK3:/AAK2:/legado/JSON")
    ap.add_argument("--asset", action="store_true", help="seed incluido en el APK (Version 1.0)")
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--summary", action="store_true")
    ap.add_argument("-o", "--output")
    args = ap.parse_args(argv)
    if args.self_test:
        return _self_test()
    if args.url:
        text = fetch_live()
    elif args.file:
        with open(args.file, "r", encoding="utf-8", errors="replace") as fh:
            text = fh.read()
    elif args.text:
        text = args.text
    elif args.asset:
        if not _ASSET_AAK3:
            raise HumTunnelPlusError("bundled seed not embedded")
        text = _ASSET_AAK3
    else:
        ap.print_help()
        return 2
    doc, stats = decode_document_text(text)
    if stats["sealed"]:
        doc = dict(doc)
        doc["decryptionStatus"] = {"complete": False, "sealedFields": stats["sealed"]}
    out = json.dumps(doc, ensure_ascii=False, indent=2)
    if args.output:
        with open(args.output, "w", encoding="utf-8") as fh:
            fh.write(out + "\n")
    else:
        print(out)
    if args.summary:
        print(summarize(doc, stats), file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
