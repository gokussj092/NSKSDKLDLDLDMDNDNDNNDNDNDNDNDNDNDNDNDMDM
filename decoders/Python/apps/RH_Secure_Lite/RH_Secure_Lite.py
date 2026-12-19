#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
RH SECURE LITE — decodificador del catalogo para SP-DECODE.

App: RH SECURE LITE, com.rhteam.rhsecurelite, 2.0.1 (versionCode 3).
Familia Sabrina (mismo catalogo rhtunnel.json y mismo sobre que
RH Tunnel Lite, paquete/token distintos). Metodo verificado en el
APK (jadx + StringFog) y probado EN VIVO 2026-12-19.

Catalogo vivo
-------------
GET https://api.github.com/repos/polashvpn/polashdevapi/contents/rhtunnel.json?ref=main
Cabeceras exactas de la app (thread/checkUpdate.java, OkHttp):
    Cache-Control: no-cache, Connection: keep-alive,
    Authorization: Bearer <token de la app>, User-Agent: SabrinaPro-App,
    Accept: application/vnd.github.v3.raw; cache-buster &t=<millis>.
Repo privado: anonimo HTTP 404. El token NO va en este script ni en
git: se lee del entorno SPDECODE_RHSECURELITE_GITHUB_TOKEN (ZIP
privado para Pedro, como Hum Tunnel Plus). Sin Play Integrity/
AppCheck en la app (solo Play app-update) ni en la ruta: la descarga
viva responde completa solo con el token. Pedro NO necesita enviar
el catalogo desde el telefono por el canal.

Formato (utils/c_01.readFromAsset + utils/util.decrypt x2)
----------------------------------------------------------
- Blob sabconfig.hs / rhtunnel.json: caracteres CJK de 12 bits
  (valor + 19968) -> AES-256-CBC/PKCS7, clave SHA-256("rhtunnellite"),
  IV cero, aplicado DOS veces; el texto resultante lleva el prefijo
  "Telegram@noob_xman" antes del JSON.
- Campos internos sellados Base64(XXTEA, clave "rhtunnellite",
  DELTA 772515655) abiertos con escaneo generico recursivo +
  re-cifrado de control (sin whitelist, hasta 3 rondas).
- JSON en claro tambien se acepta.
Del resultado se quitan solo las APIs de descarga y el codigo de
editor (config_url, cloud_get_api, cloud_post_api, account_api,
upload_get_api, upload_post_api, AppConfPass).

Archivo/texto/nube
------------------
- Archivo: importacion GET_CONTENT */* del mismo blob .hs
  (assets/sabconfig.hs; c_01.save guarda "<nombre>.hs"). La ruta
  .hs ya existe en SP-DECODE (RH Tunnel Lite/JK por discriminador,
  mismo formato/clave): sin sufijo nuevo, formatos sin cambio por
  esta app. Falta muestra .hs real exportada; verificado con seed
  incluido y cuerpo vivo como archivo.
- Texto: dialogo de pegado (clip_dialog) del mismo blob y enlaces
  de la familia SabDev:// (servidor) / shanS:// (red) =
  XXTEA-Base64(JSON), ya registrados por RH Tunnel Lite (misma
  clave): sin prefijo nuevo, texto sin cambio por esta app.
  Falta enlace/texto real de esta app.
- Nube: no hay compartir por codigo; cloud_get_api/config_url
  apuntan al mismo rhtunnel.json y upload_*/account_api se leen
  pero no se usan en esta build.

Solo stdlib (AES-256 y XXTEA puros incluidos). Uso:
  SPDECODE_RHSECURELITE_GITHUB_TOKEN=... python3 RH_Secure_Lite.py --url
  python3 RH_Secure_Lite.py --file sabconfig.hs [-o salida.json]
  python3 RH_Secure_Lite.py --text 'SabDev://...'
  python3 RH_Secure_Lite.py --self-test
"""
import argparse
import base64
import hashlib
import json
import os
import re
import struct
import sys
import time
import urllib.request

CATALOG_URL = "https://api.github.com/repos/polashvpn/polashdevapi/contents/rhtunnel.json?ref=main"
TOKEN_ENV = "SPDECODE_RHSECURELITE_GITHUB_TOKEN"
_KEY_TEXT = "rhtunnellite"
_XXTEA_KEY = _KEY_TEXT.encode()
_PREFIX = "Telegram@noob_xman"
_DROP_KEYS = {"config_url", "cloud_get_api", "cloud_post_api",
              "account_api", "upload_get_api", "upload_post_api",
              "AppConfPass"}


class RhSecureLiteError(ValueError):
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
        for r in range(4):
            s[r] = s[r][-r:] + s[r][:-r] if r else s[r]
        for r in range(4):
            for c in range(4):
                s[r][c] = _INV_SBOX[s[r][c]]
        add_round(rnd)
        if rnd > 0:
            for c in range(4):
                a = [s[r][c] for r in range(4)]
                s[0][c] = _gmul(a[0], 14) ^ _gmul(a[1], 11) ^ _gmul(a[2], 13) ^ _gmul(a[3], 9)
                s[1][c] = _gmul(a[0], 9) ^ _gmul(a[1], 14) ^ _gmul(a[2], 11) ^ _gmul(a[3], 13)
                s[2][c] = _gmul(a[0], 13) ^ _gmul(a[1], 9) ^ _gmul(a[2], 14) ^ _gmul(a[3], 11)
                s[3][c] = _gmul(a[0], 11) ^ _gmul(a[1], 13) ^ _gmul(a[2], 9) ^ _gmul(a[3], 14)
    return bytes(s[r][c] for c in range(4) for r in range(4))


def _aes_cbc_decrypt(key: bytes, data: bytes) -> bytes:
    if not data or len(data) % 16:
        raise RhSecureLiteError("ciphertext not a multiple of 16")
    round_keys, nr = _aes256_round_keys(key)
    out = bytearray()
    prev = b"\x00" * 16
    for i in range(0, len(data), 16):
        block = data[i:i + 16]
        plain = _aes_decrypt_block(round_keys, nr, block)
        out.extend(a ^ b for a, b in zip(plain, prev))
        prev = block
    pad = out[-1]
    if pad < 1 or pad > 16 or out[-pad:] != bytes([pad]) * pad:
        raise RhSecureLiteError("bad PKCS7 padding")
    return bytes(out[:-pad])


def _aes_cbc_encrypt(key: bytes, data: bytes) -> bytes:
    pad = 16 - (len(data) % 16)
    data = data + bytes([pad]) * pad
    round_keys, nr = _aes256_round_keys(key)
    out = bytearray()
    prev = b"\x00" * 16
    for i in range(0, len(data), 16):
        block = bytes(a ^ b for a, b in zip(data[i:i + 16], prev))
        prev = _aes_encrypt_block(round_keys, nr, block)
        out.extend(prev)
    return bytes(out)


# ---------------------------------------------------------------- XXTEA
_XXTEA_DELTA = 772515655


def _mx(total, y, z, p, e, k):
    return ((((z >> 5) ^ ((y << 2) & 0xFFFFFFFF))
             + ((y >> 3) ^ ((z << 4) & 0xFFFFFFFF))) & 0xFFFFFFFF) ^ \
           (((total ^ y) + (k[(p & 3) ^ e] ^ z)) & 0xFFFFFFFF)


def _xxtea_words(key: bytes):
    return list(struct.unpack("<4I", key.ljust(16, b"\x00")[:16]))


def xxtea_decrypt(data: bytes, key: bytes = _XXTEA_KEY):
    if not data or len(data) % 4:
        return None
    v = list(struct.unpack("<%dI" % (len(data) // 4), data))
    if len(v) < 2:
        return None
    k = _xxtea_words(key)
    n = len(v)
    total = ((6 + 52 // n) * _XXTEA_DELTA) & 0xFFFFFFFF
    y = v[0]
    while total:
        e = (total >> 2) & 3
        for p in range(n - 1, 0, -1):
            z = v[p - 1]
            v[p] = (v[p] - _mx(total, y, z, p, e, k)) & 0xFFFFFFFF
            y = v[p]
        z = v[n - 1]
        v[0] = (v[0] - _mx(total, y, z, 0, e, k)) & 0xFFFFFFFF
        y = v[0]
        total = (total - _XXTEA_DELTA) & 0xFFFFFFFF
    out = struct.pack("<%dI" % n, *v)
    length = v[-1]
    if length < len(out) - 7 or length > len(out) - 4:
        return None
    return out[:length]


def xxtea_encrypt(data: bytes, key: bytes = _XXTEA_KEY) -> bytes:
    if not data:
        return b""
    words = (len(data) + 3) // 4
    v = list(struct.unpack("<%dI" % words,
                           data.ljust(words * 4, b"\x00"))) + [len(data)]
    k = _xxtea_words(key)
    n = len(v)
    rounds = 6 + 52 // n
    total = 0
    z = v[n - 1]
    for _ in range(rounds):
        total = (total + _XXTEA_DELTA) & 0xFFFFFFFF
        e = (total >> 2) & 3
        for p in range(n - 1):
            y = v[p + 1]
            v[p] = (v[p] + _mx(total, y, z, p, e, k)) & 0xFFFFFFFF
            z = v[p]
        y = v[0]
        v[n - 1] = (v[n - 1] + _mx(total, y, z, n - 1, e, k)) & 0xFFFFFFFF
        z = v[n - 1]
    return struct.pack("<%dI" % n, *v)


# ---------------------------------------------------------------- sobre
def _chinese_to_bytes(text: str) -> bytes:
    text = "".join(text.split())
    if not text:
        return b""
    length = (((len(text) * 12) // 8) // 16) * 16
    if length == 0:
        length = 16
    out = bytearray()
    acc = 0
    bits = 0
    for ch in text:
        acc = (acc << 12) | ((ord(ch) - 19968) & 4095)
        bits += 12
        while bits >= 8 and len(out) < length:
            out.append((acc >> (bits - 8)) & 255)
            bits -= 8
    return bytes(out)


def _bytes_to_chinese(data: bytes) -> str:
    out = []
    acc = 0
    bits = 0
    for b in data:
        acc = (acc << 8) | b
        bits += 8
        while bits >= 12:
            out.append(chr(((acc >> (bits - 12)) & 4095) + 19968))
            bits -= 12
    if bits > 0:
        out.append(chr(((acc << (12 - bits)) & 4095) + 19968))
    return "".join(out)


def _aes_key() -> bytes:
    return hashlib.sha256(_KEY_TEXT.encode()).digest()


def _util_decrypt(text: str) -> str:
    plain = _aes_cbc_decrypt(_aes_key(), _chinese_to_bytes(text))
    return plain.decode("utf-8")


def _util_encrypt(text: str) -> str:
    return _bytes_to_chinese(_aes_cbc_encrypt(_aes_key(), text.encode("utf-8")))


def sab_decrypt(text: str) -> str:
    """Doble util.decrypt; quita el prefijo Telegram@noob_xman."""
    out = _util_decrypt(_util_decrypt(text.strip()))
    return out[len(_PREFIX):] if out.startswith(_PREFIX) else out


def sab_encrypt(text: str) -> str:
    return _util_encrypt(_util_encrypt(_PREFIX + text))


def c01_decrypt(text: str):
    if not text:
        return ""
    plain = xxtea_decrypt(base64.b64decode(text))
    return plain.decode("utf-8") if plain is not None else None


def c01_encrypt(text: str) -> str:
    return base64.b64encode(xxtea_encrypt(text.encode("utf-8"))).decode()


# ---------------------------------------------------------------- campos
_B64_RE = re.compile(r"^[A-Za-z0-9+/]+={0,2}$")


def _open_value(value: str):
    """XXTEA-Base64 con re-cifrado de control; None si no abre."""
    cur = value
    opened = False
    for _ in range(3):
        text = cur.strip()
        if len(text) < 12 or len(text) % 4 or not _B64_RE.match(text):
            break
        try:
            raw = base64.b64decode(text, validate=True)
        except Exception:
            break
        if len(raw) < 8 or len(raw) % 4:
            break
        plain = xxtea_decrypt(raw)
        if plain is None or xxtea_encrypt(plain) != raw:
            break
        try:
            nxt = plain.decode("utf-8")
        except Exception:
            break
        if nxt == cur:
            break
        cur = nxt
        opened = True
    return cur if opened else None


def decode_fields(node, stats=None):
    if stats is None:
        stats = {"opened": 0, "sealed": 0}
    if isinstance(node, dict):
        return {k: decode_fields(v, stats) for k, v in node.items()
                if k not in _DROP_KEYS}
    if isinstance(node, list):
        return [decode_fields(v, stats) for v in node]
    if isinstance(node, str) and node:
        opened = _open_value(node)
        if opened is not None:
            stats["opened"] += 1
            # El resultado puede ser JSON anidado o otro sobre.
            stripped = opened.strip()
            if stripped[:1] in "{[":
                try:
                    return decode_fields(json.loads(stripped), stats)
                except Exception:
                    pass
            return opened
    return node


def _leaf_count(node) -> int:
    if isinstance(node, dict):
        return sum(_leaf_count(v) for v in node.values())
    if isinstance(node, list):
        return sum(_leaf_count(v) for v in node)
    return 1


def clean_document(doc):
    stats = {"opened": 0, "sealed": 0}
    out = decode_fields(doc, stats)
    stats["leaves"] = _leaf_count(out)
    return out, stats


def decode_document_text(text: str):
    text = text.strip().lstrip("\ufeff")
    if text.startswith(("SabDev://", "shanS://")):
        plain = c01_decrypt(text.split("://", 1)[1].strip())
        if plain is None:
            raise RhSecureLiteError("link XXTEA no abre")
        return clean_document(json.loads(plain))
    if text.startswith(_PREFIX):
        text = text[len(_PREFIX):]
    if not text.startswith("{"):
        text = sab_decrypt(text)
    return clean_document(json.loads(text))


def decode_blob_bytes(data: bytes):
    return decode_document_text(data.decode("utf-8-sig"))


def decode_catalog(raw):
    if isinstance(raw, (bytes, bytearray)):
        return decode_blob_bytes(bytes(raw))
    return decode_document_text(str(raw))


def decode_text(text: str):
    return decode_document_text(text)


def run(data: bytes) -> str:
    doc, stats = decode_blob_bytes(data)
    if stats["sealed"] and isinstance(doc, dict):
        doc = dict(doc)
        doc["decryptionStatus"] = {"complete": False,
                                   "sealedFields": stats["sealed"]}
    return json.dumps(doc, ensure_ascii=False)


def fetch_live() -> str:
    token = os.environ.get(TOKEN_ENV, "")
    if not token:
        raise RhSecureLiteError("falta " + TOKEN_ENV)
    sep = "&" if "?" in CATALOG_URL else "?"
    url = CATALOG_URL + sep + "t=" + str(int(time.time() * 1000))
    req = urllib.request.Request(url, headers={
        "Cache-Control": "no-cache",
        "Connection": "keep-alive",
        "Authorization": "Bearer " + token,
        "User-Agent": "SabrinaPro-App",
        "Accept": "application/vnd.github.v3.raw",
    })
    with urllib.request.urlopen(req, timeout=60) as resp:
        return resp.read().decode("utf-8")


def summarize(doc, stats) -> str:
    servers = doc.get("Servers") or []
    networks = doc.get("HTTPNetworks") or []
    return ("RH SECURE LITE catalogo Version %s: %d servidores / "
            "%d redes, %d campos XXTEA abiertos, %d campos hoja, "
            "%d sellados" % (doc.get("Version"), len(servers),
                             len(networks), stats["opened"],
                             stats["leaves"], stats["sealed"]))


def _self_test() -> int:
    checks = []

    def check(name, cond):
        checks.append(bool(cond))
        print(("OK  " if cond else "FAIL") + " " + name)

    doc = {"Version": "9.9", "config_url": c01_encrypt("https://example.invalid/x"),
           "Servers": [{"Name": "S1", "ServerIP": c01_encrypt("1.2.3.4"),
                        "Username": c01_encrypt("user")}],
           "HTTPNetworks": [{"Name": "N1", "SSLSNI": c01_encrypt("www.google.com")}]}
    blob = sab_encrypt(json.dumps(doc))
    out, stats = decode_document_text(blob)
    check("blob .hs doble AES abre", out["Servers"][0]["ServerIP"] == "1.2.3.4")
    check("sin APIs de descarga", "config_url" not in out)
    check("campos abiertos >=3, 0 sellados",
          stats["opened"] >= 3 and stats["sealed"] == 0)
    out2, _ = decode_document_text(json.dumps(doc))
    check("JSON en claro abre", out2["HTTPNetworks"][0]["SSLSNI"] == "www.google.com")
    link = "SabDev://" + c01_encrypt(json.dumps({"ServerIP": "5.6.7.8"}))
    out3, _ = decode_document_text(link)
    check("enlace SabDev:// abre", out3["ServerIP"] == "5.6.7.8")
    link2 = "shanS://" + c01_encrypt(json.dumps({"SSLSNI": "example.com"}))
    out4, _ = decode_document_text(link2)
    check("enlace shanS:// abre", out4["SSLSNI"] == "example.com")
    check("run() JSON valido", json.loads(run(blob.encode()))["Version"] == "9.9")
    print("self-test %d/%d" % (sum(checks), len(checks)))
    return 0 if all(checks) else 1


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="RH SECURE LITE decoder")
    ap.add_argument("--url", action="store_true")
    ap.add_argument("--file")
    ap.add_argument("--text")
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("-o", "--out")
    args = ap.parse_args(argv)
    if args.self_test:
        return _self_test()
    if args.url:
        doc, stats = decode_document_text(fetch_live())
    elif args.file:
        doc, stats = decode_blob_bytes(open(args.file, "rb").read())
    elif args.text:
        doc, stats = decode_document_text(args.text)
    else:
        ap.print_help()
        return 2
    if stats["sealed"] and isinstance(doc, dict):
        doc = dict(doc)
        doc["decryptionStatus"] = {"complete": False,
                                   "sealedFields": stats["sealed"]}
    text = json.dumps(doc, ensure_ascii=False, indent=2)
    if args.out:
        open(args.out, "w", encoding="utf-8").write(text + "\n")
    else:
        print(text)
    print(summarize(doc, stats), file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
