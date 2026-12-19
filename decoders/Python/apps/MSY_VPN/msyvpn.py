#!/usr/bin/env python3
"""MSY VPN TUNNEL 11.4.7 (build 157) — decodificador para SP-DECODE.

Paquete (manifest): com.stunnel.dev — clases de app: com.msyvpn.lite.*
versionName 11.4.7, versionCode 157, minSdk 32, targetSdk 36.
App pura Java/Kotlin: un solo classes.dex, SIN librerias nativas (.so: 0
en base.apk y en los dos splits).

Metodo (reconstruido de com/msyvpn/lite/Security + ServerList + Configs
+ TunnelConfig$Companion, verificado en vivo):

  * Catalogo: GET http://servers.jk5.fun/servers.json
    (HttpURLConnection, timeouts de conexion y lectura de 6.000 ms,
    setUseCaches(false), sin headers propios; exige HTTP 200).
    Fallback de la app: socket TCP directo a cada IP de servidor
    conocido, primer puerto TCP de la lista (o 80):
      GET /servers.json HTTP/1.1\\r\\nHost: servers.jk5.fun\\r\\n
      Connection: close\\r\\n\\r\\n   (exige "HTTP/1.1 200" o "HTTP/1.0 200")
    La respuesta es un blob AES-GCM (ver decrypt_blob) -> JSON.
    SIN auth: el catalogo es publico. La API de cuenta
    (https://ws.jk5.fun, R$string.api_base, /v1/acc/*, /v1/cfg, /v1/msg)
    SI exige cuenta de dispositivo (Bearer <uid>.<secret>, secreto
    generado al registrarse y guardado en AndroidKeyStore); no se usa
    para el catalogo y no se puede probar sin un dispositivo registrado.
  * Blob: nonce de 12 B + AES-GCM(ciphertext + tag de 16 B).
    Clave: SHA-256("MSY_VPN_SECURITY_SALT_2026_@JuanitoProSniff")[:16]
    (Security.decryptBlob). Mismo blob para el asset res/raw/servers.bin
    (catalogo empaquetado, v57/11.4.0) y para los "blob" Base64 de la
    comunidad (/v1/cfg, Community.parse).
  * Esquema del catalogo (ServerList.parse, claves ofuscadas con
    fallback en claro): v_k7 (version) / version, a_v3 / app_version,
    a_vn / app_version_name, a_ur / app_url, a_mg / app_msg,
    s_nd / servers: [{x_i/id, x_n/name, x_c/country, x_h/host,
    x_a/ip, x_tp/tcp, x_up/udp, x_dn/dns, x_cd/cdn}],
    c_mx / configs: [{z_*...}] (ver parse_tunnel_config).
  * Configs (TunnelConfig): la app NO define esquema URI propio ni
    asocia extensiones de archivo (el manifest solo tiene
    MAIN/LAUNCHER). Importar/exportar es JSON por portapapeles
    (Configs.parseImport/export): {"configs": [...]} o un solo objeto.
    parse acepta claves ofuscadas z_* y en claro; export escribe en
    claro (toJson, indent 2, barras sin escapar).

Verificacion en vivo (2026-12-18, build 157):
  GET http://servers.jk5.fun/servers.json -> HTTP 200 dos veces,
  3.736 B, application/octet-stream -> catalogo v97, app 157/11.4.7,
  2 servidores, 19 configuraciones, 191 campos hoja, 0 sellados.
  El asset res/raw/servers.bin (3.208 B) tambien descifra: v77,
  app 156/11.4.6, 1 servidor, 16 configuraciones.
  Novedades 11.4.7 frente a 11.4.1: transporte nuevo "udpx" (indice
  16, presente en el catalogo vivo; el decoder anterior lo descartaba
  y servia 18/19 configs) y campos fdns z_fi (bool) / z_rr (int,
  default 25, rango 1..3600). Salt y endpoint sin rotar.
  Escaneo generico recursivo: todo blob Base64 anidado que abra con la
  clave de la app se descifra; el que no abra queda codificado y se
  reporta en decryptionStatus. Ninguna clave desconocida se descarta:
  las claves futuras de catalogo/servidor/config pasan tal cual.
  Python puro, solo biblioteca estandar (AES-128-GCM propio, como
  S_Tunnel.py; antes exigia pycryptodome pese al manifest).

Uso:
  python3 msyvpn.py --download [--out catalog.enc]
  python3 msyvpn.py --decrypt <blob> [--out catalog.json]
  python3 msyvpn.py --parse-config <config.json> [--out out.json]
  python3 msyvpn.py --community-blob <base64>   (blob de /v1/cfg)
  python3 msyvpn.py --self-test
"""

import base64
import hashlib
import json
import re
import socket
import struct
import sys
import urllib.request
from pathlib import Path


# ---------------------------------------------------------------- constantes
SALT = "MSY_VPN_SECURITY_SALT_2026_@JuanitoProSniff"
CATALOG_URLS = ["http://servers.jk5.fun/servers.json"]
CATALOG_HOST = "servers.jk5.fun"
ACCOUNT_API_BASE = "https://ws.jk5.fun"  # solo documentado; exige cuenta
TIMEOUT = 6  # segundos, como la app (6000 ms)

TRANSPORTS = [
    "tcp", "payload", "proxy", "ssl", "ssl_payload", "hcr", "ssl_hcr",
    "udp", "dns", "ws", "ssl_ws", "icmp", "udpc", "fdns", "picmp",
    "ssl_turbo", "udpx",
]
TRANSPORT_ALIAS = {"tls": "ssl", "bhttp": "hcr", "ssl_bhttp": "ssl_hcr"}

_KEY = hashlib.sha256(SALT.encode("utf-8")).digest()[:16]


# ------------------------------------------------------------------ cripto
# AES-GCM en Python puro (mismo nucleo verificado de S_Tunnel.py,
# vector NIST); sin dependencias fuera de la biblioteca estandar.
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
    nk = len(key) // 4
    nr = nk + 6
    w = list(struct.unpack(">%dI" % nk, key))
    for i in range(nk, 4 * (nr + 1)):
        temp = w[i - 1]
        if i % nk == 0:
            rot = ((temp << 8) | (temp >> 24)) & 0xffffffff
            sub = (_SBOX[(rot >> 24) & 0xff] << 24) | (_SBOX[(rot >> 16) & 0xff] << 16) \
                | (_SBOX[(rot >> 8) & 0xff] << 8) | _SBOX[rot & 0xff]
            temp = sub ^ (_RCON[i // nk - 1] << 24)
        elif nk > 6 and i % nk == 4:
            temp = (_SBOX[(temp >> 24) & 0xff] << 24) | (_SBOX[(temp >> 16) & 0xff] << 16) \
                | (_SBOX[(temp >> 8) & 0xff] << 8) | _SBOX[temp & 0xff]
        w.append(w[i - nk] ^ temp)
    return w, nr


def _aes_encrypt_block(key_words, nr, block):
    s = list(struct.unpack(">4I", block))
    rk = key_words
    for i in range(4):
        s[i] ^= rk[i]
    for rnd in range(1, nr):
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
        s[i] ^= rk[4 * nr + i]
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
    """AES-GCM decrypt (pure stdlib). nonce: 12 bytes; tag: 16 bytes."""
    if len(nonce) != 12:
        raise ValueError("nonce must be 12 bytes")
    kw, nr = _aes_key_expand(key)
    h = int.from_bytes(_aes_encrypt_block(kw, nr, b"\x00" * 16), "big")
    j0 = nonce + b"\x00\x00\x00\x01"
    pt = bytearray()
    counter = 1
    for i in range(0, len(ciphertext), 16):
        chunk = ciphertext[i:i + 16]
        ctr = nonce + struct.pack(">I", counter + 1)
        ks = _aes_encrypt_block(kw, nr, ctr)
        pt += bytes(a ^ b for a, b in zip(chunk, ks))
        counter += 1

    def pad16(d):
        return d + b"\x00" * ((-len(d)) % 16)
    s = _ghash(h, pad16(aad) + pad16(ciphertext)
               + struct.pack(">QQ", len(aad) * 8, len(ciphertext) * 8))
    ej0 = _aes_encrypt_block(kw, nr, j0)
    calc_tag = (s ^ int.from_bytes(ej0, "big")).to_bytes(16, "big")
    if calc_tag != tag:
        raise ValueError("GCM tag mismatch")
    return bytes(pt)


def _aes_gcm_encrypt(key, nonce, plaintext, aad=b""):
    """AES-GCM encrypt (pure stdlib). Returns (ciphertext, tag)."""
    kw, nr = _aes_key_expand(key)
    h = int.from_bytes(_aes_encrypt_block(kw, nr, b"\x00" * 16), "big")
    j0 = nonce + b"\x00\x00\x00\x01"
    ct = bytearray()
    counter = 1
    for i in range(0, len(plaintext), 16):
        chunk = plaintext[i:i + 16]
        ctr = nonce + struct.pack(">I", counter + 1)
        ks = _aes_encrypt_block(kw, nr, ctr)
        ct += bytes(a ^ b for a, b in zip(chunk, ks))
        counter += 1

    def pad16(d):
        return d + b"\x00" * ((-len(d)) % 16)
    s = _ghash(h, pad16(aad) + pad16(bytes(ct))
               + struct.pack(">QQ", len(aad) * 8, len(ct) * 8))
    ej0 = _aes_encrypt_block(kw, nr, j0)
    tag = (s ^ int.from_bytes(ej0, "big")).to_bytes(16, "big")
    return bytes(ct), tag


def decrypt_blob(data: bytes) -> str:
    """Security.decryptBlob: nonce(12) || AES-GCM(ct+tag16), clave SHA-256(sal)[:16]."""
    if len(data) < 12 + 16:
        raise ValueError("blob demasiado corto (%d B)" % len(data))
    nonce, rest = data[:12], data[12:]
    return _aes_gcm_decrypt(_KEY, nonce, rest[:-16], rest[-16:]).decode("utf-8")


def encrypt_blob(text: str, nonce: bytes = None) -> bytes:
    """Inversa de decrypt_blob (solo para --self-test / fixtures)."""
    import os

    nonce = nonce if nonce is not None else os.urandom(12)
    ct, tag = _aes_gcm_encrypt(_KEY, nonce, text.encode("utf-8"))
    return nonce + ct + tag


def looks_like_json(data: bytes) -> bool:
    """Security.looksLikeJson: el texto descifrado debe parecer JSON."""
    return data.lstrip()[:1] in (b"{", b"[")


def decrypt_raw_data(data: bytes) -> str:
    """Security.decryptRawData: decryptBlob + exige JSON, si no 'Datos corruptos'."""
    text = decrypt_blob(data)
    if not looks_like_json(text.encode("utf-8")):
        raise ValueError("Datos corruptos")
    return text


def decrypt_community_blob(b64: str) -> dict:
    """Community.parse: blob Base64 -> decryptBlob -> JSON de TunnelConfig."""
    return json.loads(decrypt_blob(base64.b64decode(b64)))


# ------------------------------------------------------------------ red
def download_catalog_bytes(url: str, timeout: int = TIMEOUT) -> bytes:
    """ServerList.download: GET sin headers propios, timeout 6 s, exige 200."""
    req = urllib.request.Request(url, method="GET")
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        if resp.status != 200:
            raise IOError("HTTP %d en %s" % (resp.status, url))
        return resp.read()


def download_direct(ip: str, port: int, host: str,
                    timeout: int = TIMEOUT) -> str:
    """ServerList.downloadDirect: socket TCP crudo, GET /servers.json."""
    req = ("GET /servers.json HTTP/1.1\r\nHost: %s\r\n"
           "Connection: close\r\n\r\n" % host).encode("ascii")
    with socket.create_connection((ip, port), timeout=timeout) as sock:
        sock.settimeout(timeout)
        sock.sendall(req)
        chunks = []
        while True:
            try:
                b = sock.recv(65536)
            except socket.timeout:
                break
            if not b:
                break
            chunks.append(b)
    raw = b"".join(chunks)
    head_end = raw.find(b"\r\n\r\n")
    if head_end < 0:
        raise IOError("Respuesta HTTP inválida")
    head = raw[:head_end].decode("ascii", "replace")
    if not (head.startswith("HTTP/1.1 200") or head.startswith("HTTP/1.0 200")):
        raise IOError("HTTP no-200: %s" % head.splitlines()[0] if head else "?")
    return decrypt_raw_data(raw[head_end + 4:])


def fetch_catalog() -> str:
    """ServerList.refresh: URLs, y si fallan, descarga directa por IP."""
    errors = []
    for url in CATALOG_URLS:
        try:
            return decrypt_raw_data(download_catalog_bytes(url))
        except Exception as e:  # noqa: BLE001 - probar la siguiente via
            errors.append("%s: %s" % (url, e))
    # Fallback: el asset empaquetado trae las IPs conocidas; sin el, no hay IPs.
    bundled = Path(__file__).with_name("servers.bin")
    if bundled.exists():
        try:
            cat = parse_catalog(json.loads(decrypt_raw_data(bundled.read_bytes())))
            for srv in cat["servers"]:
                for port in (srv["tcp"][:1] or [80]):
                    try:
                        return download_direct(srv["ip"], port, CATALOG_HOST)
                    except Exception as e:  # noqa: BLE001
                        errors.append("%s:%s: %s" % (srv["ip"], port, e))
        except Exception as e:  # noqa: BLE001
            errors.append("bundled: %s" % e)
    raise IOError("no se pudo descargar el catálogo: " + "; ".join(errors))


# ------------------------------------------------- escaneo generico
_B64_RE = re.compile(r"^[A-Za-z0-9+/]+={0,2}$")


def _scan_value(value, path, stats):
    """Abre blobs Base64 anidados (misma clave) sin whitelist de nombres.

    Un string Base64 estricto de >=40 caracteres cuyo cuerpo decodificado
    (>=29 B = nonce+tag+1) abre como JSON se sustituye por el JSON abierto
    (y se escanea por dentro). Si tiene esa forma y no abre, queda
    codificado y se reporta sellado. Parecidos en claro (hosts, SNI,
    payloads con espacios, ids cortos, URLs) nunca se marcan sellados.
    """
    if isinstance(value, dict):
        return {k: _scan_value(v, path + [k], stats) for k, v in value.items()}
    if isinstance(value, list):
        return [_scan_value(v, path + [i], stats) for i, v in enumerate(value)]
    if isinstance(value, str) and len(value) >= 40 and len(value) % 4 == 0 \
            and _B64_RE.match(value):
        try:
            raw = base64.b64decode(value, validate=True)
        except Exception:
            return value
        if len(raw) < 29:
            return value
        stats["locations"] += 1
        try:
            opened = json.loads(decrypt_blob(raw))
        except Exception:
            stats["failed"] += 1
            stats["failed_fields"].append(
                ".".join(str(p) for p in path))
            return value
        stats["decoded"] += 1
        return _scan_value(opened, path, stats)
    return value


def scan_generic(doc):
    """(doc escaneado, decryptionStatus) sin descartar nada."""
    stats = {"locations": 0, "decoded": 0, "failed": 0, "failed_fields": []}
    out = _scan_value(doc, [], stats)
    status = {"complete": stats["failed"] == 0,
              "locations": stats["locations"],
              "unique": stats["locations"],
              "decoded": stats["decoded"],
              "failed": stats["failed"],
              "failed_fields": stats["failed_fields"]}
    return out, status


def _preserve(parsed, raw, known):
    """Claves desconocidas/futuras pasan tal cual (nada se descarta)."""
    if isinstance(raw, dict):
        for k, v in raw.items():
            if k not in known and k not in parsed:
                parsed[k] = v
    return parsed


# ------------------------------------------------------------- catalogo
def _pick(obj: dict, *keys, default=None):
    for k in keys:
        if k in obj and obj[k] is not None:
            return obj[k]
    return default


def parse_server(obj: dict):
    """ServerList.parse: un servidor de s_nd (o 'servers')."""
    host = (_pick(obj, "x_h", "host", default="") or "").strip()
    ip = (_pick(obj, "x_a", "ip", default="") or "").strip()
    sid = (_pick(obj, "x_i", "id", default="") or "").strip()
    if not (sid or host or ip):
        return None
    return _preserve({
        "id": sid,
        "name": (_pick(obj, "x_n", "name", default="") or "").strip(),
        "country": (_pick(obj, "x_c", "country", default="") or "").strip(),
        "host": host,
        "ip": ip,
        "tcp": [int(p) for p in (_pick(obj, "x_tp", "tcp", default=[]) or [])],
        "udp": [int(p) for p in (_pick(obj, "x_up", "udp", default=[]) or [])],
        "dns": ((_pick(obj, "x_dn", "dns", default="") or "").strip()).lower(),
        "cdn": ((_pick(obj, "x_cd", "cdn", default="") or "").strip()).lower(),
    }, obj, {"x_i", "id", "x_n", "name", "x_c", "country", "x_h", "host",
             "x_a", "ip", "x_tp", "tcp", "x_up", "udp", "x_dn", "dns",
             "x_cd", "cdn"})


def parse_catalog(obj: dict) -> dict:
    """ServerList.parse + Configs.parseArray. NO incluye las APIs de descarga.

    Escaneo generico previo (blobs anidados abiertos o reportados en
    decryptionStatus) y nada se descarta: una entrada que la app no
    aceptaria (transporte futuro, sin id) pasa tal cual, y las claves
    desconocidas de catalogo/servidor/config se conservan.
    """
    obj, status = scan_generic(obj)
    servers = []
    for entry in (_pick(obj, "s_nd", "servers", default=[]) or []):
        srv = parse_server(entry) if isinstance(entry, dict) else None
        servers.append(srv if srv is not None else entry)
    configs = []
    for entry in (_pick(obj, "c_mx", "configs", default=[]) or []):
        cfg = parse_tunnel_config(entry) if isinstance(entry, dict) else None
        configs.append(cfg if cfg is not None else entry)
    out = {
        "catalog_version": _pick(obj, "v_k7", "version", default=0),
        "app_version": _pick(obj, "a_v3", "app_version", default=0),
        "app_version_name": _pick(obj, "a_vn", "app_version_name", default=""),
        "app_url": _pick(obj, "a_ur", "app_url", default=""),
        "app_msg": _pick(obj, "a_mg", "app_msg", default=""),
        "servers": servers,
        "configs": configs,
        "decryptionStatus": status,
    }
    return _preserve(out, obj, {"v_k7", "version", "a_v3", "app_version",
                                "a_vn", "app_version_name", "a_ur", "app_url",
                                "a_mg", "app_msg", "s_nd", "servers",
                                "c_mx", "configs"})


# -------------------------------------------------------------- configs
def transport_of(value, payload=""):
    """Transport.of: nombre o id numerico -> indice 0..15 (o -1)."""
    if isinstance(value, (int, float)):
        return int(value)
    s = str(value or "").strip()
    if s == "tls":
        return 4 if payload else 3
    if s in TRANSPORT_ALIAS:
        s = TRANSPORT_ALIAS[s]
    return TRANSPORTS.index(s) if s in TRANSPORTS else -1


def _hostport_ok(value: str) -> bool:
    """HostPort.parse: host:puerto o [IPv6]:puerto (puerto 1..65535)."""
    if not value:
        return False
    m = re.match(r"^(?:\[([0-9a-fA-F:]+)\]|([^:\[\]]+)):(\d+)$", value.strip())
    if not m:
        return False
    return 1 <= int(m.group(3)) <= 65535


def _connections_default(transport: int) -> int:
    """Transport.connections(t, 0): 1 para UDP/DNS/ping/HCR/fdns, 4 resto."""
    if transport in (7, 8, 11, 12, 13, 14) or transport in (5, 6):
        return 1
    return 4


def parse_dns(obj: dict):
    """TunnelConfig$Companion.dnsOptions: z_dn{...} o claves dns_* en claro."""
    z = obj.get("z_dn") if isinstance(obj.get("z_dn"), dict) else None
    if z is not None:
        return {
            "mode": "direct" if z.get("d_dr") else "recursive",
            "domain": (z.get("d_dm") or "").strip(),
            "record": (z.get("d_rc") or "").strip().lower(),
            "window": int(z.get("d_wn") or 0),
            "resolver": (z.get("d_rs") or "").strip().lower(),
            "edns": int(z.get("d_ed") or 0),
        }
    return {
        "mode": (obj.get("dns_mode") or "").strip().lower(),
        "domain": (obj.get("dns_domain") or "").strip(),
        "record": (obj.get("dns_record") or "").strip().lower(),
        "window": int(obj.get("dns_window") or 0),
        "resolver": (obj.get("dns_resolver") or "").strip().lower(),
        "edns": int(obj.get("dns_edns") or 0),
    }


def parse_udpc(obj: dict, transport: int):
    """TunnelConfig$Companion.{udpc,udp,turbo}Options: claves u_*."""
    if transport == 12:  # udpc
        return {
            "down": int(obj.get("u_dn") if obj.get("u_dn") is not None else 100),
            "up": int(obj.get("u_up") if obj.get("u_up") is not None else 100),
            "range": (obj.get("u_pr") or "").strip(),
            "sockets": int(obj.get("u_hs") or 0),
            "fast_open": bool(obj.get("u_fo")),
            "sequential": bool(obj.get("u_sp")),
        }
    if transport in (7, 12, 16) and obj.get("u_sp"):  # udp/udpc/udpx con salto
        return {"down": 0, "up": 0, "range": (obj.get("u_pr") or "").strip(),
                "sockets": 0, "fast_open": False, "sequential": True}
    if transport == 15 and obj.get("u_fo"):  # ssl_turbo
        return {"down": 0, "up": 0, "range": "", "sockets": 0,
                "fast_open": True, "sequential": False}
    if transport in (7, 8, 16) and obj.get("u_sp"):
        return {"down": 0, "up": 0, "range": (obj.get("u_pr") or "").strip(),
                "sockets": 0, "fast_open": False, "sequential": True}
    return {"down": 0, "up": 0, "range": "", "sockets": 0,
            "fast_open": False, "sequential": False}


def parse_tunnel_config(obj: dict):
    """TunnelConfig$Companion.parse: claves z_* o en claro. None si invalida."""
    if not isinstance(obj, dict):
        return None
    cid = (_pick(obj, "z_i", "id", default="") or "").strip()
    payload = (_pick(obj, "z_b", "payload", default="") or "")
    transport = transport_of(_pick(obj, "z_t", "transport", default=""), payload)
    if not cid or transport < 0 or transport >= len(TRANSPORTS):
        return None
    remote = (_pick(obj, "z_r", "remote", default="") or "").strip()
    # Transport.isValid(t, payload, remote)
    if transport in (1, 4) and not payload.strip():
        return None
    if transport == 2 and not remote:
        return None
    if remote and not _hostport_ok(remote):
        return None
    port = int(_pick(obj, "z_p", "port", default=0) or 0)
    if transport in (5, 6) and port == 0:  # HCR: 8080 por defecto
        port = 8080
    cx = _pick(obj, "z_cx", "connections", default=None)
    connections = int(cx) if cx is not None else _connections_default(transport)
    if not (1 <= connections <= 8):
        connections = _connections_default(transport)
    slots = int(_pick(obj, "z_sl", "slots", default=0) or 0)
    if transport not in (5, 6):
        slots = 0
    elif not (1 <= slots <= 8):
        slots = 4
    chunk = int(_pick(obj, "z_ck", "chunk", default=0) or 0)
    if not (transport in (5, 6) and 256 <= chunk < 16385):
        chunk = 0
    icmp_window = int(_pick(obj, "z_iw", "icmp_window", default=0) or 0)
    if not (transport in (11, 14) and 2 <= icmp_window < 257):
        icmp_window = 0
    fdns_mode = int(_pick(obj, "z_fm", default=0) or 0)
    fdns_mode = 1 if (transport == 13 and fdns_mode == 1) else 0
    fdns_credits = int(_pick(obj, "z_fk", default=0) or 0)
    if not (transport == 13 and 4 <= fdns_credits < 257):
        fdns_credits = 0
    # 11.4.7: z_fi (bool, solo fdns) y z_rr (int, default 25, 1..3600).
    fdns_fi = bool(obj.get("z_fi")) if transport == 13 else False
    _rr = obj.get("z_rr")
    fdns_rr = int(_rr) if (transport == 13 and isinstance(_rr, (int, float))
                           and not isinstance(_rr, bool)
                           and 0 < _rr <= 3600) else (25 if transport == 13 else 0)
    sni = (_pick(obj, "z_w", "sni", default="") or "").strip()
    if transport not in (3, 4, 6, 10, 15):  # solo TLS lleva SNI
        sni = ""
    recommended = _pick(obj, "z_rc", "recommended", default=None)
    if isinstance(recommended, list):
        recommended = sorted({str(c).strip().upper() for c in recommended
                              if len(str(c).strip()) == 2})
    elif recommended is True:
        recommended = []
    else:
        recommended = []
    return _preserve({
        "id": cid,
        "name": (_pick(obj, "z_n", "name", default="") or "").strip(),
        "group": (_pick(obj, "z_gp", "group", default="") or "").strip(),
        "server": (_pick(obj, "z_s", "server", default="") or "").strip(),
        "transport": TRANSPORTS[transport],
        "port": port,
        "remote": remote,
        "sni": sni,
        "payload": payload,
        "wait": bool(_pick(obj, "z_wt", "wait", default=False)),
        "connections": connections,
        "slots": slots,
        "note": (_pick(obj, "z_nt", "note", default="") or "").strip(),
        "chunk": chunk,
        "icmp_window": icmp_window,
        "dns": parse_dns(obj),
        "ws_path": (_pick(obj, "z_wp", "ws_path", default="") or "").strip(),
        "ws_host": (_pick(obj, "z_wh", "ws_host", default="") or "").strip(),
        "recommended": recommended,
        "fdns_mode": fdns_mode,
        "fdns_credits": fdns_credits,
        "fdns_fi": fdns_fi,
        "fdns_rr": fdns_rr,
        "udpc": parse_udpc(obj, transport),
    }, obj, {"z_i", "id", "z_n", "name", "z_gp", "group", "z_s", "server",
             "z_t", "transport", "z_p", "port", "z_r", "remote", "z_w",
             "sni", "z_b", "payload", "z_wt", "wait", "z_cx", "connections",
             "z_sl", "slots", "z_nt", "note", "z_ck", "chunk", "z_dn",
             "dns_mode", "dns_domain", "dns_record", "dns_window",
             "dns_resolver", "dns_edns", "z_wp", "ws_path", "z_wh",
             "ws_host", "z_rc", "recommended", "z_iw", "icmp_window",
             "z_fm", "z_fk", "z_fi", "z_rr", "u_dn", "u_up", "u_pr",
             "u_hs", "u_fo", "u_sp"})


def export_config(cfg: dict) -> dict:
    """TunnelConfig.toJson: formato de exportacion (claves en claro)."""
    out = {
        "id": cfg["id"], "name": cfg["name"], "group": cfg["group"],
        "server": cfg["server"], "transport": cfg["transport"],
        "port": cfg["port"], "remote": cfg["remote"], "sni": cfg["sni"],
        "payload": cfg["payload"], "wait": cfg["wait"],
        "connections": cfg["connections"], "slots": cfg["slots"],
        "note": cfg["note"],
    }
    t = transport_of(cfg["transport"], cfg["payload"])
    if t in (5, 6) and cfg["chunk"]:
        out["chunk"] = cfg["chunk"]
    if t == 8:  # dns
        d = cfg["dns"]
        out.update({"dns_mode": d["mode"], "dns_domain": d["domain"],
                    "dns_record": d["record"], "dns_window": d["window"],
                    "dns_resolver": d["resolver"], "dns_edns": d["edns"]})
    if t in (9, 10):  # ws
        out.update({"ws_path": cfg["ws_path"], "ws_host": cfg["ws_host"]})
    if t in (11, 14) and cfg["icmp_window"]:
        out["icmp_window"] = cfg["icmp_window"]
    if t == 13:
        if cfg["fdns_mode"]:
            out["z_fm"] = cfg["fdns_mode"]
        if cfg["fdns_credits"]:
            out["z_fk"] = cfg["fdns_credits"]
        if cfg.get("fdns_fi"):
            out["z_fi"] = True
        out["z_rr"] = cfg.get("fdns_rr") or 25
    u = cfg["udpc"]
    if t == 12:
        out.update({"u_dn": u["down"], "u_up": u["up"]})
        if u["range"]:
            out["u_pr"] = u["range"]
        if u["sockets"]:
            out["u_hs"] = u["sockets"]
        if u["fast_open"]:
            out["u_fo"] = True
    if t == 15 and u["fast_open"]:
        out["u_fo"] = True
    if t in (7, 8, 12, 16) and u["sequential"]:
        out["u_sp"] = True
    if t in (7, 16) and u["sequential"]:
        out["u_pr"] = u["range"]
    return out


def parse_import(text: str):
    """Configs.parseImport: {"configs": [...]} o un solo objeto de config."""
    obj = json.loads(text)
    if isinstance(obj, dict) and "configs" in obj:
        arr = obj.get("configs") or []
        return [c for c in (parse_tunnel_config(x) for x in arr) if c is not None]
    cfg = parse_tunnel_config(obj)
    return [cfg] if cfg is not None else []


# ------------------------------------------------------------------ CLI
def self_test() -> int:
    """Round-trip SINTETICO (sin red): blob, catalogo, config, community."""
    # 1. blob: cifrar y descifrar
    sample = json.dumps({"v_k7": 97, "a_v3": 157, "a_vn": "11.4.7",
                         "s_nd": [], "c_mx": []}, ensure_ascii=False)
    assert decrypt_blob(encrypt_blob(sample, nonce=b"\x00" * 12)) == sample
    assert decrypt_raw_data(encrypt_blob(sample, nonce=b"\x01" * 12)) == sample
    try:
        decrypt_blob(b"demasiado corto")
        raise AssertionError("blob corto deberia fallar")
    except ValueError:
        pass
    # 2. catalogo: parse de la estructura viva (sintetica, sin credenciales)
    cat = parse_catalog({
        "v_k7": 97, "a_v3": 157, "a_vn": "11.4.7",
        "a_ur": "https://play.google.com/store/apps/details?id=com.msyvpn.lite",
        "a_mg": "msg",
        "s_nd": [{"x_i": "mia", "x_n": "Miami", "x_c": "US",
                  "x_h": "mia.jk5.fun", "x_a": "203.0.113.1",
                  "x_tp": [80, 443], "x_up": [80, 443],
                  "x_dn": "n.jk5.fun", "x_cd": "usws.jk5.fun"}],
        "c_mx": [{"z_i": "t1", "z_n": "Prueba", "z_t": "ssl_ws",
                  "z_p": 443, "z_r": "203.0.113.1:443",
                  "z_w": "usws.jk5.fun", "z_cx": 8}]})
    assert cat["catalog_version"] == 97 and len(cat["servers"]) == 1
    assert len(cat["configs"]) == 1
    assert cat["configs"][0]["transport"] == "ssl_ws"
    assert cat["servers"][0]["host"] == "mia.jk5.fun"
    # 3. config: export -> import -> export identico
    cfg = cat["configs"][0]
    assert parse_import(json.dumps({"configs": [export_config(cfg)]}))[0] == cfg
    single = parse_import(json.dumps(export_config(cfg)))
    assert len(single) == 1 and single[0] == cfg
    # 3b. udpx (11.4.7) no se descarta; z_fi/z_rr fdns; clave futura pasa;
    # blob anidado abre y el sellado se reporta.
    nested = base64.b64encode(encrypt_blob(
        json.dumps({"inner": 1}), nonce=b"\x03" * 12)).decode()
    sealed = base64.b64encode(b"\x04" * 64).decode()
    cat2 = parse_catalog({"v_k7": 97, "future_top": {"x": 1},
        "s_nd": [], "c_mx": [
            {"z_i": "u1", "z_t": "udpx", "z_p": 443, "u_sp": True,
             "u_pr": "1000-2000", "future_key": nested},
            {"z_i": "f1", "z_t": "fdns", "z_fi": True, "z_rr": 60,
             "blob": sealed},
            {"z_i": "x1", "z_t": "future_transport", "z_p": 1}]})
    assert [c.get("transport", c.get("z_t")) for c in cat2["configs"]] == \
        ["udpx", "fdns", "future_transport"]
    assert cat2["configs"][0]["future_key"] == {"inner": 1}
    assert cat2["configs"][0]["udpc"]["sequential"] is True
    assert cat2["configs"][1]["fdns_fi"] is True
    assert cat2["configs"][1]["fdns_rr"] == 60
    assert cat2["future_top"] == {"x": 1}
    assert cat2["decryptionStatus"]["complete"] is False
    assert cat2["decryptionStatus"]["failed"] == 1
    assert cat2["decryptionStatus"]["decoded"] == 1
    # 4. community blob: Base64 -> decrypt -> config
    blob = base64.b64encode(encrypt_blob(
        json.dumps(export_config(cfg)), nonce=b"\x02" * 12)).decode()
    assert decrypt_community_blob(blob)["id"] == "t1"
    print("OK self-test: blob AES-GCM, catalogo v97 sintetico, "
          "config export/import, community blob")
    return 0


def main(argv=None) -> int:
    import argparse

    ap = argparse.ArgumentParser(description="Decodificador MSY VPN TUNNEL")
    ap.add_argument("--download", action="store_true",
                    help="descargar el catalogo en vivo y mostrarlo")
    ap.add_argument("--out", help="archivo de salida")
    ap.add_argument("--decrypt", metavar="BLOB",
                    help="descifrar servers.bin / servers.json cifrado")
    ap.add_argument("--parse-config", metavar="JSON",
                    help="parsear export de configs (portapapeles)")
    ap.add_argument("--community-blob", metavar="B64",
                    help="descifrar un blob de comunidad (Base64)")
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args(argv)

    if args.self_test:
        return self_test()
    if args.download:
        text = fetch_catalog()
        cat = parse_catalog(json.loads(text))
        out = json.dumps(cat, ensure_ascii=False, indent=2)
        if args.out:
            Path(args.out).write_text(out, encoding="utf-8")
            print("catalogo v%d: %d servidores, %d configs -> %s"
                  % (cat["catalog_version"], len(cat["servers"]),
                     len(cat["configs"]), args.out))
        else:
            print(out)
        return 0
    if args.decrypt:
        data = Path(args.decrypt).read_bytes()
        text = decrypt_raw_data(data)
        cat = parse_catalog(json.loads(text))
        out = json.dumps(cat, ensure_ascii=False, indent=2)
        if args.out:
            Path(args.out).write_text(out, encoding="utf-8")
        else:
            print(out)
        print("blob %d B -> catalogo v%d: %d servidores, %d configs"
              % (len(data), cat["catalog_version"], len(cat["servers"]),
                 len(cat["configs"])), file=sys.stderr)
        return 0
    if args.parse_config:
        cfgs = parse_import(Path(args.parse_config).read_text(encoding="utf-8"))
        out = json.dumps(cfgs, ensure_ascii=False, indent=2)
        if args.out:
            Path(args.out).write_text(out, encoding="utf-8")
        else:
            print(out)
        return 0
    if args.community_blob:
        print(json.dumps(decrypt_community_blob(args.community_blob),
                         ensure_ascii=False, indent=2))
        return 0
    ap.print_help()
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
