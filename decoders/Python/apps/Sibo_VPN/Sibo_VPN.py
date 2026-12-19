#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
SiboVPN — decodificador de catalogo/archivo/texto/nube para SP-DECODE.

App: SiboVPN, com.sibovpn.kestrel_vpn, 2.0.7 (versionCode 5009).
Flutter (Dart 3.14.2, libapp.so) + Kotlin AppSecurityGuard.
Metodo verificado en el APK y EN VIVO 2026-12-19. Sin Play
Integrity/AppCheck en ninguna ruta: la prueba es HMAC propio
(x-sibo-proof) con material embebido en la app; Pedro NO necesita
descargar/enviar el catalogo desde el telefono por el canal.

Catalogo vivo
-------------
GET http://102.210.146.77:3000/api/app/bootstrap con cabeceras
Content-Type application/json, x-device-id, x-sibo-sec: 2,
x-sibo-ts (ms), x-sibo-nonce (16 bytes hex), x-sibo-cert
(SHA-256 del certificado de firma, hex minusculas) y x-sibo-proof =
HMAC-SHA256(master, "SIBOVPN_PROOF_V2|GET|/api/app/bootstrap|"
"<deviceId>|<ts>|<nonce>|<cert>") hex, master =
SHA-256(derivado32 || "SIBOVPN::TRANSPORT::V2").
Respuesta sealed=true con sealedEnvelope "SIBO_ENV2::" +
base64url(salt32 || nonce16 || tag32 || ct): root =
HMAC(master, salt || "|CTX|" || "<deviceId>|<nonce>|<cert>"),
enc = HMAC(root, "ENC\x01"), mac = HMAC(root, "MAC\x02"),
tag = HMAC(mac, "SIBOVPN_ENV2_AEAD" || salt || nonce || ctx || ct),
flujo HMAC(enc, nonce || uint32BE(i)); plano JSON {v,t,p,d} con
d = {configs, publicServers, publicPayloads} (gzip solo si magic).
Vivo 2026-12-19: configVersion 47, 8 publicServers + 8
publicPayloads + 0 configs, 408 campos hoja en d, 0 sellados.

Archivo/texto (.sv, SIBOVPN_SV3::/SV2::/SV1::)
----------------------------------------------
Exporta "<nombre>.sv" con el texto sellado; importar por selector
(sin intent-filter de archivo en el manifest) o portapapeles.
Plano JSON {app,v,locked,createdAt,name,protocol,transport,
shareUri,rawJsonConfig,server,_pad} (gzip en SV1/SV2 si magic).
- SV3 (nativo AppSecurityGuard.sealSv3/openSv3): base64url(
  salt24 || iv12 || AES-256-GCM(ct+tag16)), clave =
  HMAC(derivadoNativo32, "SIBOVPN_SV3_CERT_BOUND_GCM" || certSha
  || salt), AAD = "SIBOVPN_SV3_CERT_BOUND_GCM" || salt.
- SV2: base64url(salt32 || nonce16 || tag32 || ct), master2 =
  SHA-256(derivado2_32 || "SIBOVPN_SV2_LOCKED_AEAD"), enc =
  PBKDF2-HMAC-SHA256(master2, salt, 10000, 32),
  tag = HMAC(master2, "SIBOVPN_SV2_LOCKED_AEAD" || salt || nonce
  || ct), flujo HMAC(enc, nonce || uint32BE(i)).
- SV1: base64url(nonce16 || tag32 || ct), clave54 embebida,
  tag = HMAC(clave54 || "::MAC", "SIBOVPN_SV1" || nonce || ct),
  flujo HMAC(clave54, nonce || uint32BE(i)), plano gzip(JSON).
Falta muestra real .sv/texto SV1/SV2/SV3; verificado sintetico
ida y vuelta de las tres versiones.
SIBO_KS1:: es la boveda local AndroidKeyStore del telefono y
SIBO_DV1:: la boveda local Dart: se reconocen, no se abren
(clave del dispositivo, parcial honesto). SIBO_ENV2:: suelto
necesita el contexto device|nonce|cert de su peticion.

Nube
----
sibovpn://cloud/SVCLD-<32hex> (tambien SVCLD-<32hex> suelto):
POST /api/cloud-configs/import {link} con las mismas cabeceras de
prueba; responde sealedEnvelope ENV2 con el mismo contexto.
Enlace de UN SOLO canje, 30 min: nunca se quema en pruebas; sin
muestra real verificada. Exportar nube: POST /api/cloud-configs.

Solo stdlib (AES-256-GCM puro incluido). Uso:
  python3 Sibo_VPN.py --live [-o salida.json]
  python3 Sibo_VPN.py --file config.sv
  python3 Sibo_VPN.py --text 'SIBOVPN_SV3::...'
  python3 Sibo_VPN.py --self-test
"""
import argparse
import base64
import gzip
import hashlib
import hmac
import json
import os
import re
import struct
import sys
import time
import urllib.request

BASE_URL = "http://102.210.146.77:3000"
BOOTSTRAP_PATH = "/api/app/bootstrap"
CLOUD_IMPORT_PATH = "/api/cloud-configs/import"
CERT_SHA256 = "bc3b59bca117205c5fde8ad2c538ee320e423a1439b00e0f5bd61b249f885dc6"
DEVICE_ENV = "SPDECODE_SIBOVPN_DEVICE_ID"

class SiboVpnError(ValueError):
    pass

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


def _gcm_tag(key: bytes, nonce: bytes, cipher: bytes, aad: bytes = b"") -> bytes:
    round_keys, nr = _aes256_round_keys(key)
    h = int.from_bytes(_aes_encrypt_block(round_keys, nr, b"\x00" * 16), "big")
    s = _ghash(h, aad, cipher)
    mask = int.from_bytes(_aes_encrypt_block(round_keys, nr, nonce + b"\x00\x00\x00\x01"), "big")
    return (s ^ mask).to_bytes(16, "big")


def _gcm_open(key: bytes, nonce: bytes, blob: bytes, aad: bytes = b"") -> bytes:
    if len(blob) < 16:
        raise SiboVpnError("GCM blob too short")
    cipher, tag = blob[:-16], blob[-16:]
    if _gcm_tag(key, nonce, cipher, aad) != tag:
        raise SiboVpnError("GCM tag invalid")
    return _gcm_crypt(key, nonce, cipher)


def _gcm_seal(key: bytes, nonce: bytes, plain: bytes, aad: bytes = b"") -> bytes:
    cipher = _gcm_crypt(key, nonce, plain)
    return cipher + _gcm_tag(key, nonce, cipher, aad)




# --- material embebido (solo en este script operativo) ---
_SHARDS_TRANSPORT = (
    [0x9a,0x3f,0xd4,0x62,0x18,0xe7,0x5c,0xb1,0x49,0xc3,0x76,0x0e,0xfa,0x85,0x2d,0x6b],
    [0x4c,0xe1,0x27,0x9b,0x65,0x10,0x8f,0x3a,0xd8,0x52,0xa4,0x71,0x09,0xce,0xb3,0x46],
    [0x73,0x1d,0x88,0x4f,0xc2,0x96,0x3b,0xe5,0x12,0x6a,0xdf,0x24,0x81,0x57,0x0c,0xae],
)
_SHARDS_SV2 = (
    [0xc4,0x91,0xa8,0xe2,0x5d,0x3b,0x7f,0x16,0x8c,0x4e,0xb7,0x29,0xd3,0x61,0x0a,0xf5],
    [0x37,0x6a,0x51,0x19,0xa2,0xc4,0x80,0xe9,0x73,0xb1,0x48,0xd6,0x2c,0x9e,0xf5,0x0a],
    [0x5a,0x1f,0xe4,0x78,0x93,0x2e,0xc1,0x6b,0x0d,0xa7,0x34,0x89,0xf2,0x45,0xbc,0x11],
)
_SHARDS_NATIVE = (
    [178,71,233,19,140,85,218,33,110,240,57,164,11,125,198,88],
    [62,145,28,213,66,175,96,135,203,36,232,81,159,22,115,173],
    [97,216,47,148,14,123,195,74,133,25,242,108,55,174,80,185],
)
_SV1_KEY_XORED = [0x09,0x33,0x38,0x35,0x0c,0x0a,0x14,0x60,0x60,0x09,0x0c,0x6b,0x60,0x60,0x1f,0x22,0x39,0x36,0x2f,0x29,0x33,0x2c,0x3f,0x19,0x35,0x34,0x3c,0x33,0x3d,0x11,0x3f,0x23,0x79,0x00,0x1b,0x77,0x68,0x6a,0x68,0x6c,0x77,0x02,0x08,0x1b,0x03,0x77,0x63,0x3c,0x6e,0x39,0x68,0x38,0x62,0x3f]

def _derive32(shards, mul, add, cmul, cadd, second_shift, second_xor):
    a_list, b_list, c_list = shards
    out = bytearray(32)
    for i in range(16):
        a, b, c = a_list[i], b_list[15 - i], c_list[(mul * i + add) & 15]
        v = a ^ b
        v = ((v << 3) | (v >> 5)) & 0xFF
        out[i] = v ^ c ^ ((cmul * i + cadd) & 0xFF)
        out[i + 16] = ((a + c) & 0xFF) ^ ((b << second_shift) & 0xFF) ^ second_xor
    return bytes(out)

def _master_transport() -> bytes:
    derived = _derive32(_SHARDS_TRANSPORT, 5, 7, 29, 0x63, 2, 0x9E)
    return hashlib.sha256(derived + b"SIBOVPN::TRANSPORT::V2").digest()

def _master_sv2() -> bytes:
    derived = _derive32(_SHARDS_SV2, 7, 3, 31, 0x5D, 1, 0xA7)
    return hashlib.sha256(derived + b"SIBOVPN_SV2_LOCKED_AEAD").digest()

def _derived_native() -> bytes:
    return _derive32(_SHARDS_NATIVE, 7, 5, 23, 75, 1, 179)

def _sv1_key() -> bytes:
    return bytes(b ^ 0x5A for b in _SV1_KEY_XORED)

def _hmac(key: bytes, data: bytes) -> bytes:
    return hmac.new(key, data, hashlib.sha256).digest()

def _stream(enc_key: bytes, nonce: bytes, data: bytes) -> bytes:
    out = bytearray()
    for i in range((len(data) + 31) // 32):
        ks = _hmac(enc_key, nonce + struct.pack(">I", i))
        out.extend(a ^ b for a, b in zip(data[i * 32:(i + 1) * 32], ks))
    return bytes(out)

def _b64url_decode(text: str) -> bytes:
    text = re.sub(r"\s+", "", text.strip())
    text += "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode(text)

def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode().rstrip("=")

def _maybe_gunzip(data: bytes) -> bytes:
    if data[:2] == b"\x1f\x8b":
        return gzip.decompress(data)
    return data

# --- sobre ENV2 (catalogo vivo y nube) ---
def env2_open(envelope: str, device_id: str, nonce: str, cert: str = CERT_SHA256):
    text = envelope.strip()
    if not text.startswith("SIBO_ENV2::"):
        raise SiboVpnError("not a SIBO_ENV2 envelope")
    raw = _b64url_decode(text[len("SIBO_ENV2::"):])
    if len(raw) < 82:
        raise SiboVpnError("SIBO_ENV2 envelope too short")
    salt, env_nonce, tag, ct = raw[:32], raw[32:48], raw[48:80], raw[80:]
    ctx = f"{device_id}|{nonce}|{cert}".encode()
    root = _hmac(_master_transport(), salt + b"|CTX|" + ctx)
    enc_key = _hmac(root, b"ENC\x01")
    mac_key = _hmac(root, b"MAC\x02")
    calc = _hmac(mac_key, b"SIBOVPN_ENV2_AEAD" + salt + env_nonce + ctx + ct)
    if not hmac.compare_digest(calc, tag):
        raise SiboVpnError("SIBO_ENV2 tag invalid (context mismatch)")
    plain = _maybe_gunzip(_stream(enc_key, env_nonce, ct))
    return json.loads(plain.decode("utf-8"))

def env2_seal(document, device_id: str, nonce: str, cert: str = CERT_SHA256,
              salt: bytes = None, env_nonce: bytes = None) -> str:
    salt = salt or os.urandom(32)
    env_nonce = env_nonce or os.urandom(16)
    ctx = f"{device_id}|{nonce}|{cert}".encode()
    root = _hmac(_master_transport(), salt + b"|CTX|" + ctx)
    enc_key = _hmac(root, b"ENC\x01")
    mac_key = _hmac(root, b"MAC\x02")
    plain = json.dumps(document, ensure_ascii=False, separators=(",", ":")).encode()
    ct = _stream(enc_key, env_nonce, plain)
    tag = _hmac(mac_key, b"SIBOVPN_ENV2_AEAD" + salt + env_nonce + ctx + ct)
    return "SIBO_ENV2::" + _b64url_encode(salt + env_nonce + tag + ct)

# --- prueba de peticion ---
def proof_headers(method: str, path: str, device_id: str,
                  nonce: str = None, ts_ms: int = None) -> dict:
    nonce = nonce or os.urandom(16).hex()
    ts = str(ts_ms if ts_ms is not None else int(time.time() * 1000))
    msg = f"SIBOVPN_PROOF_V2|{method.upper()}|{path}|{device_id}|{ts}|{nonce}|{CERT_SHA256}"
    proof = hmac.new(_master_transport(), msg.encode(), hashlib.sha256).hexdigest()
    return {
        "Content-Type": "application/json",
        "x-device-id": device_id,
        "x-sibo-sec": "2",
        "x-sibo-ts": ts,
        "x-sibo-nonce": nonce,
        "x-sibo-cert": CERT_SHA256,
        "x-sibo-proof": proof,
    }

def _device_id() -> str:
    return os.environ.get(DEVICE_ENV) or "SIBO-SPDECODE-0001"

def fetch_bootstrap(device_id: str = None):
    device_id = device_id or _device_id()
    headers = proof_headers("GET", BOOTSTRAP_PATH, device_id)
    req = urllib.request.Request(BASE_URL + BOOTSTRAP_PATH, headers=headers)
    with urllib.request.urlopen(req, timeout=30) as resp:
        body = json.loads(resp.read().decode("utf-8"))
    return body, device_id, headers["x-sibo-nonce"]

def fetch_live(device_id: str = None) -> str:
    body, device_id, nonce = fetch_bootstrap(device_id)
    doc, stats = decode_catalog(body, device_id, nonce)
    return json.dumps(doc, ensure_ascii=False, indent=2)

def import_cloud_link(link: str, device_id: str = None):
    """Canjea un enlace nube de UN SOLO uso. No llamar en pruebas."""
    device_id = device_id or _device_id()
    headers = proof_headers("POST", CLOUD_IMPORT_PATH, device_id)
    payload = json.dumps({"link": link.strip()}).encode()
    req = urllib.request.Request(BASE_URL + CLOUD_IMPORT_PATH, data=payload,
                                 headers=headers, method="POST")
    with urllib.request.urlopen(req, timeout=30) as resp:
        body = json.loads(resp.read().decode("utf-8"))
    return decode_catalog(body, device_id, headers["x-sibo-nonce"])

# --- catalogo ---
def _leaf_count(node) -> int:
    if isinstance(node, dict):
        return sum(_leaf_count(v) for v in node.values())
    if isinstance(node, list):
        return sum(_leaf_count(v) for v in node)
    return 1

_SEALED_RE = re.compile(r"(SIBOVPN_SV[123]::|SIBO_(ENV2|KS1|DV1)::)")

def _sealed_count(node) -> int:
    if isinstance(node, dict):
        return sum(_sealed_count(v) for v in node.values())
    if isinstance(node, list):
        return sum(_sealed_count(v) for v in node)
    if isinstance(node, str) and _SEALED_RE.search(node):
        return 1
    return 0

def decode_catalog(raw, device_id: str = None, nonce: str = None):
    """raw: dict bootstrap/import o bytes/str JSON. Devuelve (doc, stats)."""
    if isinstance(raw, (bytes, bytearray)):
        raw = json.loads(bytes(raw).decode("utf-8"))
    elif isinstance(raw, str):
        raw = json.loads(raw)
    if not isinstance(raw, dict):
        raise SiboVpnError("catalog document is not an object")
    if raw.get("sealed") and raw.get("sealedEnvelope"):
        if not device_id or not nonce:
            raise SiboVpnError(
                "sealedEnvelope ENV2 needs the request context "
                "(device_id + nonce); use fetch_live/import_cloud_link")
        opened = env2_open(raw["sealedEnvelope"], device_id, nonce)
        data = opened.get("d", opened)
    elif "d" in raw and isinstance(raw["d"], dict):
        data = raw["d"]
    else:
        data = {k: raw.get(k, []) for k in ("configs", "publicServers", "publicPayloads")}
    doc = {
        "configs": data.get("configs", []),
        "publicServers": data.get("publicServers", []),
        "publicPayloads": data.get("publicPayloads", []),
    }
    if raw.get("configVersion") is not None:
        doc["configVersion"] = raw["configVersion"]
    stats = {
        "servers": len(doc["publicServers"]),
        "payloads": len(doc["publicPayloads"]),
        "configs": len(doc["configs"]),
        "fields": _leaf_count(doc),
        "sealed": _sealed_count(doc),
    }
    return doc, stats

def run(data: bytes) -> str:
    doc, _stats = decode_catalog(data)
    return json.dumps(doc, ensure_ascii=False, indent=2)

# --- archivo/texto SV1/SV2/SV3 ---
def sv3_open(text: str):
    raw = _b64url_decode(text.strip()[len("SIBOVPN_SV3::"):])
    if len(raw) < 54:
        raise SiboVpnError("corrupted SiboVPN SV3 file")
    salt, iv, blob = raw[:24], raw[24:36], raw[36:]
    aad = b"SIBOVPN_SV3_CERT_BOUND_GCM"
    key = _hmac(_derived_native(), aad + CERT_SHA256.encode() + salt)
    plain = _gcm_open(key, iv, blob, aad + salt)
    return json.loads(_maybe_gunzip(plain).decode("utf-8"))

def sv3_seal(document, salt: bytes = None, iv: bytes = None) -> str:
    salt = salt or os.urandom(24)
    iv = iv or os.urandom(12)
    aad = b"SIBOVPN_SV3_CERT_BOUND_GCM"
    key = _hmac(_derived_native(), aad + CERT_SHA256.encode() + salt)
    plain = json.dumps(document, ensure_ascii=False, separators=(",", ":")).encode()
    return "SIBOVPN_SV3::" + _b64url_encode(salt + iv + _gcm_seal(key, iv, plain, aad + salt))

def sv2_open(text: str):
    raw = _b64url_decode(text.strip()[len("SIBOVPN_SV2::"):])
    if len(raw) < 82:
        raise SiboVpnError("corrupted SiboVPN SV2 file")
    salt, nonce, tag, ct = raw[:32], raw[32:48], raw[48:80], raw[80:]
    master = _master_sv2()
    calc = _hmac(master, b"SIBOVPN_SV2_LOCKED_AEAD" + salt + nonce + ct)
    if not hmac.compare_digest(calc, tag):
        raise SiboVpnError("SIBOVPN_SV2 tag invalid")
    enc_key = hashlib.pbkdf2_hmac("sha256", master, salt, 10000, 32)
    plain = _maybe_gunzip(_stream(enc_key, nonce, ct))
    return json.loads(plain.decode("utf-8"))

def sv2_seal(document, salt: bytes = None, nonce: bytes = None) -> str:
    salt = salt or os.urandom(32)
    nonce = nonce or os.urandom(16)
    master = _master_sv2()
    enc_key = hashlib.pbkdf2_hmac("sha256", master, salt, 10000, 32)
    plain = gzip.compress(json.dumps(document, ensure_ascii=False,
                                     separators=(",", ":")).encode())
    ct = _stream(enc_key, nonce, plain)
    tag = _hmac(master, b"SIBOVPN_SV2_LOCKED_AEAD" + salt + nonce + ct)
    return "SIBOVPN_SV2::" + _b64url_encode(salt + nonce + tag + ct)

def sv1_open(text: str):
    raw = _b64url_decode(text.strip()[len("SIBOVPN_SV1::"):])
    if len(raw) < 50:
        raise SiboVpnError("corrupted SiboVPN SV1 file")
    nonce, tag, ct = raw[:16], raw[16:48], raw[48:]
    key = _sv1_key()
    calc = _hmac(key + b"::MAC", b"SIBOVPN_SV1" + nonce + ct)
    if not hmac.compare_digest(calc, tag):
        raise SiboVpnError("SIBOVPN_SV1 tag invalid")
    plain = _maybe_gunzip(_stream(key, nonce, ct))
    return json.loads(plain.decode("utf-8"))

def sv1_seal(document, nonce: bytes = None) -> str:
    nonce = nonce or os.urandom(16)
    key = _sv1_key()
    plain = gzip.compress(json.dumps(document, ensure_ascii=False,
                                     separators=(",", ":")).encode())
    ct = _stream(key, nonce, plain)
    tag = _hmac(key + b"::MAC", b"SIBOVPN_SV1" + nonce + ct)
    return "SIBOVPN_SV1::" + _b64url_encode(nonce + tag + ct)

def decode_document_text(text: str):
    """Devuelve (doc, stats) para texto SV1/SV2/SV3 o JSON en claro."""
    stripped = text.strip()
    if stripped.startswith("SIBOVPN_SV3::"):
        doc = sv3_open(stripped)
    elif stripped.startswith("SIBOVPN_SV2::"):
        doc = sv2_open(stripped)
    elif stripped.startswith("SIBOVPN_SV1::"):
        doc = sv1_open(stripped)
    elif stripped.startswith("SIBO_KS1::"):
        raise SiboVpnError("SIBO_KS1 local vault: AndroidKeyStore device key, cannot open offline")
    elif stripped.startswith("SIBO_DV1::"):
        raise SiboVpnError("SIBO_DV1 local vault: device-local envelope, cannot open offline")
    elif stripped.startswith("SIBO_ENV2::"):
        raise SiboVpnError("SIBO_ENV2 needs its request context (device|nonce|cert)")
    elif stripped.startswith("{"):
        doc = json.loads(stripped)
    else:
        raise SiboVpnError("unsupported SiboVPN text")
    stats = {"fields": _leaf_count(doc), "sealed": _sealed_count(doc)}
    return doc, stats

def decode_blob_bytes(data: bytes):
    return decode_document_text(data.decode("utf-8", "strict"))

def summarize(doc, stats) -> str:
    return (f"servers={stats.get('servers', '-')} payloads={stats.get('payloads', '-')} "
            f"configs={stats.get('configs', '-')} fields={stats.get('fields')} "
            f"sealed={stats.get('sealed')}")

def _self_test() -> int:
    sample = {"app": "SiboVPN", "v": 3, "locked": True, "name": "test",
              "protocol": "vless", "shareUri": "vless://uuid@example.com:443#test",
              "server": {"host": "example.com", "port": 443}}
    checks = []
    for label, seal, opener in (("SV3", sv3_seal, sv3_open),
                                ("SV2", sv2_seal, sv2_open),
                                ("SV1", sv1_seal, sv1_open)):
        sealed = seal(sample, salt=b"\x01" * 32, nonce=b"\x02" * 16) \
            if label == "SV2" else \
            seal(sample, salt=b"\x01" * 24, iv=b"\x02" * 12) if label == "SV3" else \
            seal(sample, nonce=b"\x02" * 16)
        doc, stats = decode_document_text(sealed)
        checks.append((label, doc == sample and stats["sealed"] == 0))
    envelope = env2_seal({"v": 2, "d": {"configs": [], "publicServers": [{"id": "x"}],
                                        "publicPayloads": []}},
                         "SIBO-TEST-0001", "00" * 16, salt=b"\x03" * 32,
                         env_nonce=b"\x04" * 16)
    opened = env2_open(envelope, "SIBO-TEST-0001", "00" * 16)
    checks.append(("ENV2", opened["d"]["publicServers"][0]["id"] == "x"))
    headers = proof_headers("GET", BOOTSTRAP_PATH, "SIBO-TEST-0001",
                            nonce="00" * 16, ts_ms=1797687969688)
    checks.append(("PROOF", len(headers["x-sibo-proof"]) == 64))
    for label, ok in checks:
        print(label, "OK" if ok else "FAIL")
    return 0 if all(ok for _label, ok in checks) else 1

def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="SiboVPN decoder (SP-DECODE)")
    parser.add_argument("--live", action="store_true", help="fetch live catalog")
    parser.add_argument("--file", help=".sv file to decode")
    parser.add_argument("--text", help="SV1/SV2/SV3 text to decode")
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("-o", "--output")
    args = parser.parse_args(argv)
    if args.self_test:
        return _self_test()
    if args.live:
        result = fetch_live()
    elif args.file:
        doc, stats = decode_blob_bytes(open(args.file, "rb").read())
        print(summarize(doc, stats), file=sys.stderr)
        result = json.dumps(doc, ensure_ascii=False, indent=2)
    elif args.text:
        doc, stats = decode_document_text(args.text)
        print(summarize(doc, stats), file=sys.stderr)
        result = json.dumps(doc, ensure_ascii=False, indent=2)
    else:
        parser.error("one of --live/--file/--text/--self-test is required")
    if args.output:
        open(args.output, "w", encoding="utf-8").write(result + "\n")
    else:
        print(result)
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
