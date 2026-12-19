#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
SL Tunnel - decodificador de catalogo para SP-DECODE.
=====================================================
App:        online.zarray.sltunnel 10.0.0 (versionCode 10),
            hermana de Sentinel Tunnel (online.zarray.
            sentineltunnel) del mismo operador, app distinta.
            App NUEVA en SP-DECODE: sin tarjeta, supplied,
            icono ni decoder en CAT 147 (82ed393e,
            188 apps / 334 formatos / 112 supplied / 124 texto).
Catalogo:   la app (VpsConfigProvider) pide GET firmado a
            https://api.zarray.online:2096/api/v3/configs/{tipo}
            para 8 tipos: version, ssh, ssl, ssl_ovpn, openvpn,
            hy2, xray, dnstt. Firma: X-Api-Key = hex(API_KEY),
            X-Timestamp, X-Nonce (UUID), X-Signature =
            HMAC-SHA256(clave=hex(HMAC_SECRET),
            "apiKey|timestamp|nonce"), User-Agent
            SentinelTunnel/1.0. El codigo puede mandar
            X-Firebase-AppCheck, pero fetchDecryptedConfig pasa
            siempre token null y no hay SDK de App Check /
            Play Integrity en uso: el servidor responde 200
            completo solo con la firma. No es solo-local y
            Pedro no tiene que descargar ni enviar el catalogo
            por el canal para esta app.
            Verificado en vivo 2026-12-18: 8/8 tipos HTTP 200,
            version 5.7 (updated 2026-01-15), 130 entradas /
            357 servidores anidados, 4382/4382 campos hoja
            abiertos, 0 sellados.
Sobre:      {"data": Base64, "iv": Base64, "v": 1} ->
            AES-256-GCM (clave fija del APK, tag 128 b) ->
            JSON en claro. Dentro no hay campos cifrados:
            escaneo generico recursivo de cada hoja (parsea
            los dict-como-texto de proxy/sni, abre sobres
            anidados {data,iv} si aparecieran y reporta
            sellados en decryptionStatus).
            Las entradas openvpn/ssl_ovpn traen
            ovpnConfig="client.ovpn": la plantilla real es el
            asset assets/client.ovpn.enc (SLOV v1, ver
            SL_Tunnel_archivos.py), descifrada e incluida
            como ovpnProfileTemplate para que la config sea
            usable completa.
Resultado:  solo datos; no hay IDs de anuncios ni APIs de
            descarga en el catalogo (verificado: sin
            ca-app-pub ni URLs de descarga; la unica URL es
            un payload). Las claves de firma/descifrado viven
            solo en este decoder y en el broker supplied.
Archivo/texto: sin sufijo propio registrable (no exporta ni
            importa archivos; configs custom en JSON interno)
            y sin esquema de texto propio: pega enlaces
            estandar vless:// vmess:// trojan:// ss://, ya
            registrados genericamente. Ver
            SL_Tunnel_archivos.py (SLOV + JSON + enlaces).
Nube:       sin ruta cloud de configs que conectar
            (Firebase/OneSignal solo mensajeria).
Solo stdlib. Uso:
  python3 SL_Tunnel.py [--out JSON]   (descarga firmada en vivo)
  python3 SL_Tunnel.py --self-test
"""
import ast
import base64
import hashlib
import hmac
import json
import os
import sys
import time
import urllib.request
import uuid
import zlib

CATALOG_BASE = "https://api.zarray.online:2096/api/v3/configs/"
TYPES = ("version", "ssh", "ssl", "ssl_ovpn", "openvpn", "hy2",
         "xray", "dnstt")
USER_AGENT = "SentinelTunnel/1.0"

# Material fijo del APK (VpsConfigProvider, byte[] en el DEX).
_API_KEY = bytes([x & 255 for x in (
    -4, 4, 91, 58, 50, 92, 30, 79, 16, 2, 24, 112, 91, -2, -21, -34,
    -64, -81, -98, -25, -35, -70, -70, -127, -34, -95, 37, -91, -16,
    -25, 42, -74)])
_HMAC_SECRET = bytes([x & 255 for x in (
    92, -55, 58, 55, 93, -119, -54, 36, 17, 68, 57, -110, 2, -55,
    -31, -3, -99, 22, 80, -23, 84, -109, 105, -126, -27, -82, 112,
    -120, -24, -127, -59, 100)])
_AES_KEY = bytes([x & 255 for x in (
    -49, -33, 85, 44, -110, -121, -38, 52, 40, -82, -106, 20, -122,
    123, 103, -102, -81, 4, 62, -20, 120, 81, -39, -26, 8, 1, -47,
    53, 75, 7, 106, 9)])

# Plantilla OpenVPN incluida (assets/client.ovpn.enc descifrado,
# zlib+Base64; 8339 B, SHA-256
# 508e83a6ed7afc939afbdc1640fd56c6826ecdb7eb4874942e5903035f250a74).
_OVPN_TEMPLATE_B64 = (
    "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"
)
OVPN_PROFILE_TEMPLATE = zlib.decompress(
    base64.b64decode(_OVPN_TEMPLATE_B64)).decode("utf-8")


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
# Sobre del catalogo + escaneo generico recursivo

def signed_headers(timestamp=None, nonce=None):
    """Cabeceras firmadas exactas de VpsConfigProvider."""
    ts = str(int(time.time())) if timestamp is None else str(timestamp)
    nonce = str(uuid.uuid4()) if nonce is None else str(nonce)
    api_key = _API_KEY.hex()
    signature = hmac.new(
        _HMAC_SECRET.hex().encode("utf-8"),
        ("%s|%s|%s" % (api_key, ts, nonce)).encode("utf-8"),
        hashlib.sha256).hexdigest()
    return {"X-Api-Key": api_key, "X-Timestamp": ts, "X-Nonce": nonce,
            "X-Signature": signature, "User-Agent": USER_AGENT}


def encrypt_envelope(doc, iv=None):
    """Inverso exacto del sobre (fixtures sinteticos)."""
    iv = iv if iv is not None else os.urandom(12)
    plain = json.dumps(doc, ensure_ascii=False,
                       separators=(",", ":")).encode("utf-8")
    ct = _aes_gcm_encrypt(_AES_KEY, iv, plain)
    return json.dumps({"data": base64.b64encode(ct).decode(),
                       "iv": base64.b64encode(iv).decode(),
                       "v": 1}).encode()


def _decrypt_envelope(env):
    try:
        ct = base64.b64decode(env["data"], validate=True)
        iv = base64.b64decode(env["iv"], validate=True)
    except Exception as exc:
        raise DecodeError("FORMAT_ERROR", "sobre sin Base64 valido") from exc
    if len(ct) < 17 or len(iv) != 12:
        raise DecodeError("FORMAT_ERROR", "sobre truncado")
    plain = _aes_gcm_decrypt(_AES_KEY, iv, ct[:-16], ct[-16:])
    return json.loads(plain.decode("utf-8"))


def _scan(value, path, sealed):
    """Escaneo generico recursivo sin whitelist de campos."""
    if isinstance(value, dict):
        if set(value) >= {"data", "iv"} and isinstance(
                value.get("data"), str) and isinstance(
                value.get("iv"), str) and len(value) <= 3:
            try:
                return _scan(_decrypt_envelope(value), path, sealed)
            except Exception:
                sealed.append(path or "$")
                return value
        return {k: _scan(v, "%s.%s" % (path, k) if path else k, sealed)
                for k, v in value.items()}
    if isinstance(value, list):
        return [_scan(v, "%s[%d]" % (path, i), sealed)
                for i, v in enumerate(value)]
    if isinstance(value, str) and value.startswith("{") \
            and value.endswith("}"):
        # proxy/sni vienen como dict-como-texto Python en el JSON.
        try:
            parsed = ast.literal_eval(value)
        except Exception:
            return value
        if isinstance(parsed, dict):
            return _scan(parsed, path, sealed)
    return value


def decode(raw):
    """Un sobre de un tipo -> documento en claro (solo datos)."""
    if isinstance(raw, (bytes, bytearray)):
        raw = bytes(raw).decode("utf-8-sig")
    if isinstance(raw, str):
        raw = json.loads(raw)
    if not isinstance(raw, dict) or "data" not in raw:
        raise DecodeError("FORMAT_ERROR", "no es un sobre SL Tunnel")
    doc = _decrypt_envelope(raw)
    sealed = []
    doc = _scan(doc, "", sealed)
    if isinstance(doc, dict) and any(
            isinstance(v, dict) and v.get("ovpnConfig")
            for v in doc.values()):
        doc = dict(doc)
        doc["ovpnProfileTemplate"] = OVPN_PROFILE_TEMPLATE
    if sealed:
        doc = dict(doc) if isinstance(doc, dict) else {"value": doc}
        doc["decryptionStatus"] = {"complete": False,
                                   "sealedFields": len(sealed),
                                   "locations": sealed}
    return doc


def fetch_live():
    """Descarga firmada de los 8 tipos (CLI; el broker hace lo mismo)."""
    catalogs = {}
    for typ in TYPES:
        req = urllib.request.Request(CATALOG_BASE + typ,
                                     headers=signed_headers())
        with urllib.request.urlopen(req, timeout=25) as resp:
            catalogs[typ] = decode(resp.read())
    return {"provider": "sl-tunnel", "complete": True,
            "catalogs": catalogs}


def _self_test():
    checks = 0
    doc = {"ssh_test_01": {"country": "Testland", "id": "ssh_test_01",
                           "name": "Test SSH", "operator": "TEST",
                           "payload": "GET / HTTP/1.1[crlf]",
                           "proxy": "{'host': 'proxy.example', 'port': 8880}",
                           "servers": [{"id": "s1", "name": "S1",
                                        "host": "host.example",
                                        "port": 22,
                                        "username": "u", "password": "p"}],
                           "compression": "False"}}
    out = decode(encrypt_envelope(doc, iv=bytes(12)))
    assert out["ssh_test_01"]["proxy"] == {"host": "proxy.example",
                                           "port": 8880}
    assert out["ssh_test_01"]["servers"][0]["password"] == "p"
    assert "decryptionStatus" not in out
    checks += 3
    ovpn = {"ovpn_test_01": {"id": "ovpn_test_01",
                             "ovpnConfig": "client.ovpn", "servers": []}}
    out = decode(encrypt_envelope(ovpn, iv=bytes(12)))
    assert out["ovpnProfileTemplate"].startswith("client\n")
    assert "<cert>" in out["ovpnProfileTemplate"]
    checks += 2
    nested = {"x": json.loads(encrypt_envelope({"inner": "ok"},
                                               iv=bytes(12)))}
    out = decode(encrypt_envelope(nested, iv=bytes(12)))
    assert out["x"] == {"inner": "ok"}
    checks += 1
    sealed_doc = {"x": {"data": base64.b64encode(bytes(48)).decode(),
                        "iv": base64.b64encode(bytes(12)).decode(),
                        "v": 1}}
    out = decode(encrypt_envelope(sealed_doc, iv=bytes(12)))
    assert out["decryptionStatus"]["complete"] is False
    assert out["decryptionStatus"]["locations"] == ["x"]
    checks += 2
    headers = signed_headers(timestamp=1700000000, nonce="test-nonce")
    expect = hmac.new(_HMAC_SECRET.hex().encode(),
                      (_API_KEY.hex() + "|1700000000|test-nonce").encode(),
                      hashlib.sha256).hexdigest()
    assert headers["X-Signature"] == expect
    assert headers["X-Api-Key"] == _API_KEY.hex()
    checks += 2
    try:
        decode(b"{}")
        raise AssertionError("debio fallar")
    except DecodeError:
        checks += 1
    print("SL_Tunnel self-test OK (%d checks)" % checks)
    return 0


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if "--self-test" in argv:
        return _self_test()
    result = fetch_live()
    text = json.dumps(result, ensure_ascii=False, indent=2)
    if "--out" in argv:
        with open(argv[argv.index("--out") + 1], "w",
                  encoding="utf-8") as fh:
            fh.write(text + "\n")
    else:
        print(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
