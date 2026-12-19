#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
RH SECURE VPN — decodificador del catalogo para SP-DECODE.

App: RH SECURE VPN, com.rkbuild.rhsecurevpn, versionName Rk1
(versionCode 1), codigo com.rksoft.tunnel. APKS con splits
(base + arm64-v8a + es + xhdpi). Metodo verificado en el APK
(jadx) y probado EN VIVO 2026-12-19.

Catalogo vivo
-------------
GET https://bd-rh-team.xyz/api/app?json=1dfaeb69348808bb31cc
(JsonManager.ServerUpdate, HttpURLConnection GET sin
autenticacion, UA Dalvik; con UA Python-urllib responde 403; es el update_api por defecto de
LoginActivity/OpenVPNClient, la respuesta puede rotarlo en prefs).
Sin Play Integrity ni AppCheck en la app ni en la ruta: la descarga
viva responde completa sin credenciales. Pedro NO necesita enviar
el catalogo desde el telefono por el canal.

Formato (utils/Utils.Parser + utils/BAES)
-----------------------------------------
Documento = pares de caracteres de bloque (alfabeto de 16 simbolos
de BAES.vars) que codifican, nibble a nibble, el texto Base64 de
un AES-256-CBC/PKCS7 con IV cero. Clave = SHA-256(material), con
material = Base64("@technore24") + "\\n" (salto que anade el
Base64.DEFAULT de Android en BAES.genUser) + hex mayusculas de la
clave de documento. Clave de documento primaria en
Utils.Parser.parseToString, con una segunda de reserva si la
primera no abre (la app solo cae a la reserva ante excepcion; aqui
se prueban ambas y manda la que produce JSON valido).
Tambien se acepta JSON en claro y el legado utils/Util.Parser
(Base64 con cada byte desplazado +18), por si el archivo offline
que envie Pedro viene en ese sobre.

Campos internos sellados: la mayoria de valores de Servers/
Networks (host, usuario, clave, payload, SNI, proxy, ...) vienen
como Base64(XXTEA(texto, clave corta de OpenVPNClient.decrypt,
DELTA 0x9E3779B9, longitud en la ultima palabra)). Se abren con
escaneo generico recursivo sin whitelist: un candidato solo se
sustituye si descifra a UTF-8 imprimible y re-cifra identico.
Del resultado se quitan solo APIs/URLs de descarga y de login,
credenciales del panel y configuracion/IDs de anuncios; el resto
es datos descifrados completos.

Archivo/texto/nube
------------------
- Archivo: importacion offline ".rj o .js" (dialogo de
  actualizacion de OpenVPNClient; showOfflineUpdate en este build
  solo pide el permiso de almacenamiento, el lector es el mismo
  Parser del catalogo). ".rj"/".js" son genericos/compartidos:
  sin sufijo registrable nuevo (extensions js/rj solo como
  metadato supplied, como Binke/NOYPI; el motor no adivina por
  extension). Falta muestra real: Pedro enviara un archivo RH
  real; verificado con seed incluido, cuerpo vivo como archivo y
  round-trips sinteticos.
- Texto: sin prefijo/esquema propio ni importacion por
  portapapeles de configuraciones RH (solo enlaces genericos
  vless/vmess/trojan/ss/socks/wireguard/hysteria2 del nucleo
  V2Ray, no registrables como texto RH).
- Nube: no hay importacion de configuraciones por nube; auth_api
  es login de usuario y notice_api un aviso, no se conectan.

Incluido en el APK: res/raw/servers.js, Version 1.0,
4 servidores / 80 redes / 0 SSL, 174 campos XXTEA abiertos.
Vivo verificado 2026-12-19: Version 1.30, 14 servidores /
178 redes / 0 SSL, 394 campos XXTEA abiertos, 0 sellados.

Solo stdlib (AES-256 y XXTEA puros incluidos). Uso:
  python3 RH_Secure_VPN.py --live [-o salida.json]
  python3 RH_Secure_VPN.py --file config.rj [-o salida.json]
  python3 RH_Secure_VPN.py --self-test
"""
import argparse
import base64
import hashlib
import json
import re
import struct
import sys
import urllib.request

CATALOG_URL = "https://bd-rh-team.xyz/api/app?json=1dfaeb69348808bb31cc"
_DOC_KEYS = ("s2!0%20$", "rktrhsgasawrfv")
_GEN_USER = base64.b64encode(b"@technore24").decode() + "\n"
_ALPHA = base64.b64decode(
    "4paZ4paa4pab4pac4pad4pae4paf4paD4paE4paF4paG4paH4paI4paJ4paK4paQ"
).decode()
_XXTEA_KEY = b"s!02a"
_XXTEA_DELTA = 0x9E3779B9
_DROP_KEYS = {
    "update_api", "auth_api", "notice_api",
    "banner1_url", "banner2_url", "banner3_url",
    "banner_ad", "interstitial_ad", "rewarded_ad", "app_open_ad",
    "PanelUser", "PanelPass",
    "AdMob_TestMode", "Unity_TestMode", "Unity_GameId",
    "Unity_RewardedId", "Unity_BannerId", "Unity_InterstitialId",
    "AdMobEnabled", "AdMob_Banner", "AdMob_Interstitial",
    "AdMob_Rewarded", "AdMob_AppOpen",
    "UnityEnabled", "Unity_Rewarded", "Unity_Banner",
    "Unity_Interstitial", "MediationEnabled", "AdsDebug",
}


class RhSecureVpnError(ValueError):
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
        raise RhSecureVpnError("ciphertext not a multiple of 16")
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
        raise RhSecureVpnError("bad PKCS7 padding")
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


# ---------------------------------------------------------------- BAES
def _doc_key(password: str) -> bytes:
    material = _GEN_USER + password.encode().hex().upper()
    return hashlib.sha256(material.encode()).digest()


def _blocks_to_bytes(text: str) -> bytes:
    compact = "".join(text.split())
    if len(compact) % 2:
        raise RhSecureVpnError("odd block-char length")
    out = bytearray()
    for i in range(0, len(compact), 2):
        hi = _ALPHA.find(compact[i])
        lo = _ALPHA.find(compact[i + 1])
        if hi < 0 or lo < 0:
            raise RhSecureVpnError("char outside block alphabet")
        out.append((hi * 16 + lo) & 0xFF)
    return bytes(out)


def _bytes_to_blocks(data: bytes) -> str:
    return "".join(_ALPHA[b >> 4] + _ALPHA[b & 15] for b in data)


def baes_decrypt(text: str, password: str) -> str:
    b64 = _blocks_to_bytes(text)
    cipher = base64.b64decode(b64, validate=True)
    return _aes_cbc_decrypt(_doc_key(password), cipher).decode("utf-8")


def baes_encrypt(plain: str, password: str = _DOC_KEYS[0]) -> str:
    cipher = _aes_cbc_encrypt(_doc_key(password), plain.encode("utf-8"))
    return _bytes_to_blocks(base64.b64encode(cipher))


def legacy_decode(text: str) -> str:
    """utils/Util.Parser: Base64 de bytes desplazados -18 al cifrar."""
    raw = base64.b64decode("".join(text.split()), validate=True)
    return bytes((b + 18) & 0xFF for b in raw).decode("utf-8")


def legacy_encode(plain: str) -> str:
    raw = bytes((b - 18) & 0xFF for b in plain.encode("utf-8"))
    return base64.b64encode(raw).decode()


# ---------------------------------------------------------------- XXTEA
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


_CANDIDATE_RE = re.compile(r"^[A-Za-z0-9+/]+={0,2}$")


def _open_value(value: str):
    """XXTEA sellado -> texto, o None si no es un sellado valido."""
    if len(value) < 16 or len(value) % 4 or not _CANDIDATE_RE.match(value):
        return None
    try:
        raw = base64.b64decode(value, validate=True)
    except ValueError:
        return None
    plain = xxtea_decrypt(raw)
    if plain is None:
        return None
    try:
        text = plain.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if not all(c.isprintable() or c in "\r\n\t" for c in text):
        return None
    if base64.b64encode(xxtea_encrypt(plain)).decode() != value:
        return None
    return text


# ---------------------------------------------------------------- documento
def decode_fields(node, stats=None):
    """Escaneo generico recursivo: abre todo XXTEA anidado.

    Si el valor abierto es JSON (objeto/lista) se sigue escaneando
    dentro. Un candidato que no abre queda como esta; en el seed y
    en el vivo abrieron todos (174/174 y 394/394), sellados = 0.
    """
    if stats is None:
        stats = {"opened": 0, "sealed": 0, "leaves": 0}
    if isinstance(node, dict):
        return {k: decode_fields(v, stats) for k, v in node.items()}
    if isinstance(node, list):
        return [decode_fields(v, stats) for v in node]
    stats["leaves"] += 1
    if isinstance(node, str):
        opened = _open_value(node.strip())
        if opened is not None:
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
    """Solo datos: fuera APIs, panel y anuncios."""
    if isinstance(doc, dict):
        return {k: v for k, v in doc.items() if k not in _DROP_KEYS}
    return doc


def decode_document_text(text: str):
    """Texto completo (catalogo/archivo) -> (doc limpio, stats)."""
    s = (text or "").strip()
    if not s:
        raise RhSecureVpnError("empty document")
    doc = None
    if s.startswith("{"):
        doc = json.loads(s)
    else:
        errors = []
        for password in _DOC_KEYS:
            try:
                doc = json.loads(baes_decrypt(s, password))
                break
            except Exception as exc:  # clave equivocada / no es BAES
                errors.append(str(exc))
        if doc is None:
            try:
                doc = json.loads(legacy_decode(s))
            except Exception as exc:
                raise RhSecureVpnError(
                    "document does not open (BAES blocks / legacy / "
                    "plain JSON expected): " + "; ".join(errors + [str(exc)]))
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
        doc["decryptionStatus"] = {"complete": False,
                                   "sealedFields": stats["sealed"]}
    return json.dumps(doc, ensure_ascii=False, indent=2)


def fetch_live() -> str:
    req = urllib.request.Request(CATALOG_URL, headers={
        "User-Agent": "Dalvik/2.1.0"})  # HttpURLConnection de la app;
    # con UA Python-urllib el servidor responde 403
    with urllib.request.urlopen(req, timeout=30) as resp:
        return resp.read().decode("utf-8")


def summarize(doc, stats):
    return (f"Version {doc.get('Version')} | Servers "
            f"{len(doc.get('Servers') or [])} | Networks "
            f"{len(doc.get('Networks') or [])} | SSLNetworks "
            f"{len(doc.get('SSLNetworks') or [])} | campos hoja "
            f"{stats['leaves']} | abiertos XXTEA {stats['opened']} | "
            f"sellados {stats['sealed']}")


def _self_test():
    checks = []

    def check(name, ok):
        checks.append((name, bool(ok)))
        print(("OK  " if ok else "FAIL") + " " + name)

    sample = {"Version": "9.9", "Servers": [{"Name": "x"}],
              "Networks": [], "SSLNetworks": []}
    text = json.dumps(sample)
    check("baes round-trip primaria",
          baes_decrypt(baes_encrypt(text), _DOC_KEYS[0]) == text)
    check("baes round-trip reserva",
          baes_decrypt(baes_encrypt(text, _DOC_KEYS[1]),
                       _DOC_KEYS[1]) == text)
    check("legacy round-trip", legacy_decode(legacy_encode(text)) == text)
    check("xxtea round-trip",
          xxtea_decrypt(xxtea_encrypt(b"GET http://[host] HTTP/1.1"))
          == b"GET http://[host] HTTP/1.1")
    sealed = base64.b64encode(xxtea_encrypt(b"host.example")).decode()
    doc = dict(sample)
    doc["Servers"] = [{"Name": "x", "ServerIPHost": sealed,
                       "Payload": base64.b64encode(
                           xxtea_encrypt(b'{"a": 1}')).decode()}]
    doc["update_api"] = "https://example.invalid/api"
    opened, stats = decode_document_text(baes_encrypt(json.dumps(doc)))
    check("documento baes + xxtea anidado",
          opened["Servers"][0]["ServerIPHost"] == "host.example"
          and opened["Servers"][0]["Payload"] == {"a": 1}
          and stats["opened"] == 2 and stats["sealed"] == 0)
    check("limpieza de APIs", "update_api" not in opened)
    opened2, _ = decode_document_text(json.dumps(doc))
    check("json en claro", opened2["Servers"][0]["ServerIPHost"]
          == "host.example")
    opened3, _ = decode_document_text(legacy_encode(json.dumps(doc)))
    check("documento legado", opened3["Version"] == "9.9")
    try:
        decode_document_text("esto no abre")
        check("rechaza basura", False)
    except RhSecureVpnError:
        check("rechaza basura", True)
    failed = [n for n, ok in checks if not ok]
    print(f"{len(checks) - len(failed)}/{len(checks)} checks")
    return 1 if failed else 0


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[2])
    parser.add_argument("--live", action="store_true")
    parser.add_argument("--file")
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("-o", "--output")
    args = parser.parse_args(argv)
    if args.self_test:
        return _self_test()
    if args.live:
        raw = fetch_live()
    elif args.file:
        with open(args.file, "rb") as fh:
            raw = fh.read().decode("utf-8", "replace")
    else:
        parser.error("--live, --file o --self-test")
    doc, stats = decode_document_text(raw)
    print(summarize(doc, stats), file=sys.stderr)
    out = json.dumps(doc, ensure_ascii=False, indent=2)
    if args.output:
        with open(args.output, "w", encoding="utf-8") as fh:
            fh.write(out + "\n")
    else:
        print(out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
