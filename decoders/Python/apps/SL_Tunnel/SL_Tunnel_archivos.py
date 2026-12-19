#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
SL Tunnel - archivo/texto para SP-DECODE.
=========================================
La app (online.zarray.sltunnel 10.0.0) NO exporta ni importa
archivos de config: no hay sufijo propio, intent-filter de
archivo ni SAF de import/export; las configs custom viven en
JSON interno (custom_*_configs.json en filesDir). Por eso no
se registra formato de archivo ni prefijo de texto nuevo.

Lo que si abre este modulo (verificado sintetico + asset real):
  - Perfil OpenVPN SLOV v1: "SLOV" + 0x01 + IV 12 B +
    AES-256-GCM(texto .ovpn, AAD = cabecera 5 B, clave =
    r XOR s del APK, defpackage.xi2). Es el formato del asset
    assets/client.ovpn.enc y del perfil resuelto interno
    (resolved_ovpn/profile_*.bin); sufijo generico .enc/.bin
    NO registrable.
  - JSON en claro (config custom / catalogo ya descifrado),
    con escaneo generico del decoder de catalogo.
  - Enlaces de texto estandar que la app pega/importa
    (XrayUriParser / XrayConfigRepository): vless://,
    vmess://, trojan://, ss://. Ya registrados genericamente
    en SP-DECODE; sin esquema propio (sltunnel:// no existe)
    y sin ruta cloud de configs que conectar.
Solo stdlib. Uso: --self-test, o archivo por stdin/argumento.
"""
import base64
import json
import os
import sys
import urllib.parse

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from SL_Tunnel import DecodeError, _aes_gcm_decrypt, _aes_gcm_encrypt, _scan

_SLOV_MAGIC = b"SLOV"
_SLOV_R = bytes([x & 255 for x in (
    123, 81, -71, 76, 7, 43, 53, 52, 112, 35, -8, -97, -11, 47, 4,
    -118, 32, -19, -65, 21, 3, 123, 126, -110, 96, -5, -12, -18,
    125, -11, 25, 65)])
_SLOV_S = bytes([x & 255 for x in (
    109, -44, 115, 18, 54, -93, -73, 81, -110, 31, 48, 45, -59, 56,
    -111, -63, -12, -122, -22, -53, 91, 22, -110, 89, -91, -52, -18,
    58, -52, -69, -20, -14)])
_SLOV_KEY = bytes(a ^ b for a, b in zip(_SLOV_R, _SLOV_S))


def encode_slov(profile_text, iv=None):
    """Inverso exacto de xi2.f (fixtures sinteticos)."""
    iv = iv if iv is not None else os.urandom(12)
    header = _SLOV_MAGIC + bytes([1])
    ct = _aes_gcm_encrypt(_SLOV_KEY, iv,
                          profile_text.encode("utf-8"), aad=header)
    return header + iv + ct


def decode_slov(data):
    if len(data) < 5 + 12 + 16 or data[:4] != _SLOV_MAGIC:
        raise DecodeError("FORMAT_ERROR", "sin magia SLOV")
    if data[4] != 1:
        raise DecodeError("UNSUPPORTED_VERSION",
                          "version SLOV no soportada")
    plain = _aes_gcm_decrypt(_SLOV_KEY, data[5:17],
                             data[17:-16], data[-16:], aad=data[:5])
    return plain.decode("utf-8")


def decode(data):
    """SLOV binario o JSON en claro -> documento solo-datos."""
    if isinstance(data, str):
        data = data.encode("utf-8")
    data = bytes(data)
    if data[:4] == _SLOV_MAGIC:
        return {"ovpnProfile": decode_slov(data)}
    text = data.decode("utf-8-sig").strip()
    if text.startswith(("vless://", "vmess://", "trojan://", "ss://")):
        return decode_text(text)
    doc = json.loads(text)
    sealed = []
    doc = _scan(doc, "", sealed)
    if sealed and isinstance(doc, dict):
        doc = dict(doc)
        doc["decryptionStatus"] = {"complete": False,
                                   "sealedFields": len(sealed),
                                   "locations": sealed}
    return doc


def decode_text(link):
    """Enlace estandar vless/vmess/trojan/ss -> campos en claro."""
    link = link.strip()
    scheme, _, rest = link.partition("://")
    scheme = scheme.lower()
    if scheme == "vmess":
        padded = rest + "=" * (-len(rest) % 4)
        doc = json.loads(base64.b64decode(padded).decode("utf-8"))
        return {"protocol": "vmess", "config": doc}
    if scheme not in ("vless", "trojan", "ss"):
        raise DecodeError("FORMAT_ERROR", "esquema no soportado")
    main, _, fragment = rest.partition("#")
    userinfo, _, hostport = main.rpartition("@")
    hostport, _, query = hostport.partition("?")
    if scheme == "ss" and "@" not in main:
        # Forma clasica ss://Base64(metodo:password@host:puerto)
        padded = main + "=" * (-len(main) % 4)
        decoded = base64.b64decode(padded).decode("utf-8")
        userinfo, _, hostport = decoded.rpartition("@")
    host, _, port = hostport.rpartition(":")
    result = {"protocol": scheme,
              "host": urllib.parse.unquote(host.strip("[]")),
              "port": int(port) if port.isdigit() else port,
              "name": urllib.parse.unquote(fragment)}
    if scheme == "vless":
        result["uuid"] = urllib.parse.unquote(userinfo)
    elif scheme == "trojan":
        result["password"] = urllib.parse.unquote(userinfo)
    else:
        cred = userinfo
        try:
            padded = cred + "=" * (-len(cred) % 4)
            cred = base64.b64decode(padded).decode("utf-8")
        except Exception:
            pass
        method, _, password = cred.partition(":")
        result["method"] = method
        result["password"] = password
    if query:
        result["params"] = dict(urllib.parse.parse_qsl(query))
    return result


def _self_test():
    checks = 0
    profile = "client\ndev tun\nproto tcp-client\nremote host.example 443\n"
    blob = encode_slov(profile, iv=bytes(12))
    assert blob[:5] == b"SLOV\x01"
    assert decode_slov(blob) == profile
    assert decode(blob) == {"ovpnProfile": profile}
    checks += 3
    try:
        decode_slov(blob[:-1] + bytes([blob[-1] ^ 1]))
        raise AssertionError("debio fallar")
    except DecodeError:
        checks += 1
    doc = {"name": "custom", "proxy": "{'host': 'p.example', 'port': 1}"}
    assert decode(json.dumps(doc))["proxy"] == {"host": "p.example",
                                                "port": 1}
    checks += 1
    vless = decode_text(
        "vless://11111111-2222-3333-4444-555555555555@host.example:443"
        "?security=tls&sni=cdn.example#Test")
    assert vless["uuid"].startswith("11111111")
    assert vless["host"] == "host.example" and vless["port"] == 443
    assert vless["params"]["sni"] == "cdn.example"
    checks += 3
    vmess_doc = {"v": "2", "ps": "Test", "add": "host.example",
                 "port": "443", "id": "11111111-2222-3333-4444-555555555555"}
    vmess = decode_text("vmess://" + base64.b64encode(
        json.dumps(vmess_doc).encode()).decode())
    assert vmess["config"]["add"] == "host.example"
    checks += 1
    trojan = decode_text("trojan://secret@host.example:443#Test")
    assert trojan["password"] == "secret"
    ss = decode_text("ss://" + base64.b64encode(
        b"aes-256-gcm:secret").decode() + "@host.example:8388#Test")
    assert ss["method"] == "aes-256-gcm" and ss["password"] == "secret"
    checks += 2
    print("SL_Tunnel_archivos self-test OK (%d checks)" % checks)
    return 0


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if "--self-test" in argv:
        return _self_test()
    data = open(argv[0], "rb").read() if argv else sys.stdin.buffer.read()
    print(json.dumps(decode(data), ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
