#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
AMBER CUSTOM (com.ambercustom) - Decodificador de archivos .rr.

Decodifica los archivos de configuracion propios de AMBER CUSTOM
(version 1.2.7, code 14): archivos .rr exportados/importados por la app.

La app no tiene catalogo en vivo ni esquema de enlace propio: solo
importa archivos .rr (intent-filter content/file, pathPattern .*\\.rr)
y enlaces estandar vless:// / vmess:// / trojan:// / ss://, que ya
decodifica SP-DECODE por sus vias habituales. No hay endpoint remoto
de servidores en el APK (sin cliente HTTP, sin URLs en codigo ni en
assets; verificado en el descompilado jadx).

Metodo (extraido del APK 1.2.7, io/rustray/app/RustSshBridge.java
decryptRr/encryptRr + O0/A.java):
  Layout: "RR01" || nonce[12] || ciphertext+tag (AES-GCM, tag 16 B)
  AAD = b"RR01-RUSTRAY-CONFIG-V1"
  Clave AES-256 fija de la app = SHA-256(AAD || mezclado):
    - arr[32] empieza en 106 en cada posicion.
    - Por cada byte b de la cadena ASCII
      "K9GTbjpPXZ0z60POq/SZ3cdCJly2sutmdDcxS4eJcAo=":
        i4 = i % 32; i5 = (i % 7) + 1
        i6 = (arr[i4] + b) & 0xFF
        arr[i4] = (rotl8(i6, i5)) ^ ((i * 158) & 0xFF)
    - 4 rondas de difusion:
        arr[i] = ((rotl8(arr[(i+31)%32], 3) + arr[i]) & 0xFF)
                 ^ ((arr[(i+1)%32] * 61) & 0xFF) ^ ((ronda * 91) & 0xFF)
    - clave = SHA-256(AAD || bytes(arr))
  El contenido descifrado es JSON UTF-8 con la forma:
    {"v":1, "lockServer":bool, "lockPayload":bool,
     "expiryEpochMs":int, "notesHtml":str, "profile":{...}}
  El perfil trae todos los campos en claro (servidor, puerto,
  credencial/UUID, SNI, host, path, network, sshUsername, payload...).

Uso:
    python3 amber_custom.py <archivo.rr> [-o salida.json] [--link]

Sin -o, imprime el JSON descifrado en stdout. El resumen va a stderr.
Requiere: cryptography (AES-256-GCM). Python >= 3.10.
"""

import argparse
import json
import sys
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

MAGIC = b"RR01"
AAD = b"RR01-RUSTRAY-CONFIG-V1"
SEED = b"K9GTbjpPXZ0z60POq/SZ3cdCJly2sutmdDcxS4eJcAo="
NONCE_LEN = 12
TAG_LEN = 16
MIN_LEN = 4 + NONCE_LEN + TAG_LEN

# Campos del perfil que identifican el servidor / la cuenta.
PROFILE_FIELDS = [
    "id", "name", "protocol", "server", "port", "credential", "flow",
    "vmessSecurity", "alterId", "security", "sni", "fingerprint", "alpn",
    "publicKey", "shortId", "spiderX", "network", "path", "host",
    "serviceName", "sshUsername", "sshTransport", "sshPayload", "sshXPass",
    "sshProxy", "sshUdpgwPort", "sshPoolSize", "sshEnhanced",
    "v2rayCustomPayload", "plaintext", "rrBlobBase64", "rrLockServer",
    "rrLockPayload", "rrExpiryEpochMs", "rrNotesHtml", "xraySlipstream",
    "slipstreamDomain", "slipstreamResolver", "slipstreamAuthoritative",
    "slipstreamCongestion", "slipstreamKeepAlive",
]


class DecodeError(ValueError):
    pass


def _rotl8(value, bits):
    return ((value << bits) | (value >> (8 - bits))) & 0xFF


def derive_key():
    """Clave AES-256 fija de la app (O0/A.java::a())."""
    import hashlib

    arr = [106] * 32
    for i, byte in enumerate(SEED):
        i4 = i % 32
        i5 = (i % 7) + 1
        i6 = (arr[i4] + byte) & 0xFF
        arr[i4] = _rotl8(i6, i5) ^ ((i * 158) & 0xFF)
    for ronda in range(4):
        for i in range(32):
            prev = arr[(i + 31) % 32] & 0xFF
            nxt = arr[(i + 1) % 32]
            arr[i] = (
                (((_rotl8(prev, 3) + arr[i]) & 0xFF) ^ ((nxt * 61) & 0xFF))
                ^ ((ronda * 91) & 0xFF)
            )
    return hashlib.sha256(AAD + bytes(arr)).digest()


def decrypt_rr(blob):
    """Descifra un archivo .rr completo y devuelve el JSON (dict)."""
    if len(blob) < MIN_LEN:
        raise DecodeError("Archivo .rr demasiado corto: %d bytes" % len(blob))
    if blob[:4] != MAGIC:
        raise DecodeError("Magic invalido: se esperaba RR01, llego %r" % blob[:4])
    nonce = blob[4:4 + NONCE_LEN]
    ciphertext = blob[4 + NONCE_LEN:]
    try:
        plain = AESGCM(derive_key()).decrypt(nonce, ciphertext, AAD)
    except Exception as exc:
        raise DecodeError("AES-GCM fallo (archivo corrupto o manipulado)") from exc
    try:
        data = json.loads(plain.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise DecodeError("El contenido descifrado no es JSON UTF-8") from exc
    if not isinstance(data, dict) or "profile" not in data:
        raise DecodeError("JSON descifrado sin 'profile'")
    return data


def encrypt_rr(data):
    """Cifra un dict (o str JSON) al formato .rr (para pruebas round-trip)."""
    import os

    if not isinstance(data, str):
        data = json.dumps(data, ensure_ascii=False, separators=(",", ":"))
    nonce = os.urandom(NONCE_LEN)
    ciphertext = AESGCM(derive_key()).encrypt(nonce, data.encode("utf-8"), AAD)
    return MAGIC + nonce + ciphertext


def decrypt_file(path):
    return decrypt_rr(Path(path).read_bytes())


def build_vless_link(profile):
    """Construye el enlace vless:// equivalente (solo si protocol=vless)."""
    if profile.get("protocol") != "vless":
        return None
    from urllib.parse import quote, urlencode

    params = {}
    if profile.get("security"):
        params["security"] = profile["security"]
    if profile.get("network"):
        params["type"] = profile["network"]
    if profile.get("path"):
        params["path"] = profile["path"]
    if profile.get("host"):
        params["host"] = profile["host"]
    if profile.get("sni"):
        params["sni"] = profile["sni"]
    if profile.get("fingerprint"):
        params["fp"] = profile["fingerprint"]
    if profile.get("alpn"):
        params["alpn"] = profile["alpn"]
    if profile.get("flow"):
        params["flow"] = profile["flow"]
    query = urlencode(params, quote_via=quote)
    name = quote(profile.get("name") or "amber-custom", safe="")
    return "vless://%s@%s:%s?%s#%s" % (
        quote(str(profile.get("credential", "")), safe=""),
        profile.get("server", ""),
        profile.get("port", 0),
        query,
        name,
    )


def summarize(data):
    profile = data.get("profile", {})
    lines = [
        "perfil: %s" % (profile.get("name") or "(sin nombre)"),
        "protocolo: %s" % profile.get("protocol"),
        "servidor: %s:%s" % (profile.get("server"), profile.get("port")),
        "credencial: %s" % (profile.get("credential") or "(vacia)"),
        "network: %s  path: %s  host: %s" % (
            profile.get("network"), profile.get("path"), profile.get("host")),
        "sni: %s  security: %s" % (profile.get("sni"), profile.get("security")),
        "sshUsername: %s  sshTransport: %s" % (
            profile.get("sshUsername"), profile.get("sshTransport")),
        "lockServer=%s lockPayload=%s expiryEpochMs=%s" % (
            data.get("lockServer"), data.get("lockPayload"),
            data.get("expiryEpochMs")),
    ]
    return "\n".join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Decodifica archivos .rr de AMBER CUSTOM (com.ambercustom).")
    parser.add_argument("archivo", help="Archivo .rr a decodificar")
    parser.add_argument("-o", "--output", help="Archivo JSON de salida")
    parser.add_argument("--link", action="store_true",
                        help="Imprime tambien el enlace vless:// equivalente")
    args = parser.parse_args(argv)

    try:
        data = decrypt_file(args.archivo)
    except (OSError, DecodeError) as exc:
        print("ERROR: %s" % exc, file=sys.stderr)
        return 1

    text = json.dumps(data, ensure_ascii=False, indent=2)
    if args.output:
        Path(args.output).write_text(text + "\n", encoding="utf-8")
    else:
        print(text)
    print(summarize(data), file=sys.stderr)
    if args.link:
        link = build_vless_link(data.get("profile", {}))
        if link:
            print(link, file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
