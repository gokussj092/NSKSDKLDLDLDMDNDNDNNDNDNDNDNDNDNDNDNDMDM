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

Generaciones (build nueva 1.2.7, O0/F.java + O0/p0.java + O0/I.java):
  RR01: clave fija de la app (abajo).
  RR02: "RR02" || salt[16] || nonce[12] || ciphertext+tag;
        clave = PBKDF2-HMAC-SHA256(password UTF-8, salt, 150000, 32);
        AAD = b"RR02-AMBER-CONFIG-V2". Requiere la contrasena del
        exportador (la app exige >= 8 caracteres al exportar).
  RR03: "RR03" || fileId[16] || nonce[12] || ciphertext+tag;
        AAD = b"RR03" || fileId. La clave AES-256 por archivo vive en
        el servidor de claves de la app: POST /api/rr-key con ECDH
        efimero P-256 + firma ECDSA de una clave de dispositivo
        recien generada; la respuesta trae la clave envuelta con
        HKDF-SHA256(salt="amber-rrkey-v1-salt", info="amber-rrkey-v1-key")
        y AES-GCM con AAD=fileIdHex. El servidor entrega la clave sin
        aprovisionamiento (verificado con la muestra real).

Uso:
    python3 amber_custom.py <archivo.rr> [-o salida.json] [--link]
    python3 amber_custom.py <archivo.rr> --password CLAVE   (solo RR02)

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
MAGIC_RR02 = b"RR02"
AAD_RR02 = b"RR02-AMBER-CONFIG-V2"
MAGIC_RR03 = b"RR03"
PBKDF2_ITERATIONS = 150000
KEY_SERVER = "https://api.amberss.site"
HKDF_SALT = b"amber-rrkey-v1-salt"
HKDF_INFO = b"amber-rrkey-v1-key"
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


class PasswordRequired(DecodeError):
    pass


def _parse_plain(plain):
    try:
        data = json.loads(plain.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise DecodeError("El contenido descifrado no es JSON UTF-8") from exc
    if not isinstance(data, dict) or "profile" not in data:
        raise DecodeError("JSON descifrado sin 'profile'")
    return data


def _decrypt_rr01(blob):
    nonce = blob[4:4 + NONCE_LEN]
    ciphertext = blob[4 + NONCE_LEN:]
    try:
        plain = AESGCM(derive_key()).decrypt(nonce, ciphertext, AAD)
    except Exception as exc:
        raise DecodeError("AES-GCM fallo (archivo corrupto o manipulado)") from exc
    return _parse_plain(plain)


def _decrypt_rr02(blob, password):
    if not password:
        raise PasswordRequired("Archivo RR02: se requiere la contrasena")
    import hashlib

    salt = blob[4:20]
    nonce = blob[20:32]
    ciphertext = blob[32:]
    key = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt, PBKDF2_ITERATIONS, 32)
    try:
        plain = AESGCM(key).decrypt(nonce, ciphertext, AAD_RR02)
    except Exception as exc:
        raise DecodeError("Contrasena incorrecta o archivo manipulado") from exc
    return _parse_plain(plain)


def _fetch_rr03_key(file_id):
    """Pide la clave por archivo al servidor de claves (protocolo O0/p0.q)."""
    import base64
    import hashlib
    import hmac as hmac_mod
    import time
    import urllib.request

    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    file_id_hex = file_id.hex()
    ephemeral = ec.generate_private_key(ec.SECP256R1())
    device = ec.generate_private_key(ec.SECP256R1())

    def spki_b64(key):
        der = key.public_key().public_bytes(
            serialization.Encoding.DER,
            serialization.PublicFormat.SubjectPublicKeyInfo)
        return base64.b64encode(der).decode()

    epk = spki_b64(ephemeral)
    epk_hash = base64.urlsafe_b64encode(
        hashlib.sha256(epk.encode()).digest()).decode().rstrip("=")
    ts = int(time.time() * 1000)
    message = ("rrkey|%s|%d|%s" % (file_id_hex, ts, epk_hash)).encode()
    sig = device.sign(message, ec.ECDSA(hashes.SHA256()))
    payload = json.dumps({
        "fileId": file_id_hex,
        "epk": epk,
        "pub": spki_b64(device),
        "sig": base64.b64encode(sig).decode(),
        "ts": ts,
    }).encode()
    # requests first: the key server sits behind Cloudflare, which
    # rejects the plain urllib TLS/UA fingerprint (403 error 1010).
    try:
        import requests

        response = requests.post(
            KEY_SERVER + "/api/rr-key", data=payload, timeout=20,
            headers={"Content-Type": "application/json"})
        reply = response.json()
        if response.status_code >= 300:
            raise DecodeError(
                "Servidor de claves: %s" % reply.get("error", response.status_code))
    except ImportError:
        request = urllib.request.Request(
            KEY_SERVER + "/api/rr-key", data=payload,
            headers={"Content-Type": "application/json"}, method="POST")
        try:
            with urllib.request.urlopen(request, timeout=20) as resp:
                reply = json.loads(resp.read().decode("utf-8"))
        except Exception as exc:
            raise DecodeError("Servidor de claves no disponible") from exc
    except DecodeError:
        raise
    except Exception as exc:
        raise DecodeError("Servidor de claves no disponible") from exc
    try:
        server_pub = serialization.load_der_public_key(
            base64.b64decode(reply["spk"]))
        shared = ephemeral.exchange(ec.ECDH(), server_pub)
        prk = hmac_mod.new(HKDF_SALT, shared, hashlib.sha256).digest()
        wrap_key = hmac_mod.new(
            prk, HKDF_INFO + b"\x01", hashlib.sha256).digest()
        key = AESGCM(wrap_key).decrypt(
            base64.b64decode(reply["iv"]),
            base64.b64decode(reply["ct"]),
            file_id_hex.encode())
    except Exception as exc:
        raise DecodeError("Respuesta invalida del servidor de claves") from exc
    if len(key) != 32:
        raise DecodeError("Respuesta invalida del servidor de claves")
    return key


def _decrypt_rr03(blob):
    file_id = blob[4:20]
    nonce = blob[20:32]
    ciphertext = blob[32:]
    key = _fetch_rr03_key(file_id)
    try:
        plain = AESGCM(key).decrypt(nonce, ciphertext, MAGIC_RR03 + file_id)
    except Exception as exc:
        raise DecodeError("AES-GCM fallo (archivo corrupto o manipulado)") from exc
    return _parse_plain(plain)


def decrypt_rr(blob, password=None):
    """Descifra un archivo .rr (RR01/RR02/RR03) y devuelve el JSON."""
    if len(blob) < MIN_LEN:
        raise DecodeError("Archivo .rr demasiado corto: %d bytes" % len(blob))
    magic = blob[:4]
    if magic == MAGIC:
        return _decrypt_rr01(blob)
    if magic == MAGIC_RR02:
        if len(blob) < 32 + TAG_LEN:
            raise DecodeError("Archivo .rr demasiado corto: %d bytes" % len(blob))
        return _decrypt_rr02(blob, password)
    if magic == MAGIC_RR03:
        if len(blob) < 32 + TAG_LEN:
            raise DecodeError("Archivo .rr demasiado corto: %d bytes" % len(blob))
        return _decrypt_rr03(blob)
    raise DecodeError("Magic invalido: se esperaba RR01/RR02/RR03, llego %r" % magic)


def encrypt_rr(data):
    """Cifra un dict (o str JSON) al formato .rr (para pruebas round-trip)."""
    import os

    if not isinstance(data, str):
        data = json.dumps(data, ensure_ascii=False, separators=(",", ":"))
    nonce = os.urandom(NONCE_LEN)
    ciphertext = AESGCM(derive_key()).encrypt(nonce, data.encode("utf-8"), AAD)
    return MAGIC + nonce + ciphertext


def decrypt_file(path, password=None):
    return decrypt_rr(Path(path).read_bytes(), password=password)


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
    parser.add_argument("--password", help="Contrasena del exportador (RR02)")
    parser.add_argument("--link", action="store_true",
                        help="Imprime tambien el enlace vless:// equivalente")
    args = parser.parse_args(argv)

    try:
        data = decrypt_file(args.archivo, password=args.password)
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
