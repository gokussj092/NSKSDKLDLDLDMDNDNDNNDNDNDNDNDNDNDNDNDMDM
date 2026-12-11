#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
HERODNSTT / HeroDNSTT (com.mahboub.herodnsttt) - Decodificador de
archivos de configuracion .hdt y enlaces herodnstt-secure://.

Formatos que acepta la app (APK 7.95.5-design-rc, versionCode 362,
extraidos de classes5.dex: com.mahboub.herodnsttt.utils.ConfigEnvelope
y ConfigText):

  1. JSON plano: el texto (tras quitar BOM/espacios y los prefijos
     "herodnstt://" o "herodnstt-profile://") empieza por "{".
  2. HERO1: (legado): "HERO1:" + base64(AES-128-ECB/PKCS5Padding del
     JSON UTF-8), clave fija de la app: los primeros 16 bytes de
     "HeroDNSTT-config-key". Se descifra sin contrasena.
  3. herodnstt-secure:// (sobre .hdt, v2): base64 de un JSON
     {"v": 2, "salt": base64(16 B), "iv": base64(12 B),
      "data": base64(ciphertext+tag)}.
     Clave: PBKDF2-HmacSHA1(contrasena, salt, 150000 iteraciones,
     256 bits). Cifrado: AES-256-GCM, tag de 128 bits,
     AAD = b"herodnstt-secure://" (ASCII). La contrasena (8-128
     caracteres) la elige el usuario al exportar: la app la pide con
     un dialogo ("Protect backup" / "Unlock backup"); NO hay clave
     fija ni valor por defecto. Sin esa contrasena el archivo NO se
     puede abrir: GCM rechaza cualquier otra contrasena.

El JSON descifrado es la configuracion del perfil: campos tipicos
(title, server, username, password, nameserver, publickey,
sshHostFingerprint, udpgw, segments, xrayAddr, xrayPort, xrayUuid,
xrayProto, flag, isCustom, protocol, magicdns, magicws, payload,
heroBundle, heroPanel, settingsOnly, privatePolicy). Un perfil
privado ("privatePolicy") oculta los datos del servidor en la UI;
el JSON descifrado sigue trayendolos.

Uso:
    python3 herodnstt.py <archivo|.hdt|texto> [-p CONTRASENA] [-o salida.json]
    python3 herodnstt.py --encrypt <config.json> -p CONTRASENA [-o salida.hdt]

Sin -o, imprime el JSON descifrado en stdout. El resumen va a stderr.
Requiere: cryptography.
"""

import argparse
import base64
import getpass
import json
import os
import re
import sys

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

MAX_BYTES = 262144
SCHEME = "herodnstt-secure://"
AAD = SCHEME.encode("ascii")
PBKDF2_ITERATIONS = 150000
LEGACY_KEY = b"HeroDNSTT-config-key"[:16]  # AES-128-ECB, clave fija de la app


def b64decode(text):
    """Base64 estandar (igual que trilead Base64.decode en la app)."""
    return base64.b64decode("".join(text.split()))


def b64encode(raw):
    return base64.b64encode(raw).decode("ascii")


def normalize(text):
    """ConfigText.normalize: trim, quita BOM y prefijos de enlace."""
    if text is None:
        raise ValueError("Empty configuration")
    if len(text.encode("utf-8")) > MAX_BYTES:
        raise ValueError("Configuration exceeds 256 KB")
    body = text.strip()
    while body.startswith("\ufeff"):
        body = body[1:]
    for prefix in ("herodnstt-profile://", "herodnstt://"):
        if body.startswith(prefix):
            body = body[len(prefix):].strip()
            break
    if not body:
        raise ValueError("Empty configuration")
    return body


def derive_key(password, salt):
    """ConfigEnvelope.key: PBKDF2-HmacSHA1, 150000 iters, 256 bits."""
    if isinstance(password, str):
        password = password.encode("utf-8")
    if not 8 <= len(password) <= 128:
        raise ValueError("Use 8-128 characters for the password")
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA1(),
        length=32,
        salt=salt,
        iterations=PBKDF2_ITERATIONS,
    )
    return kdf.derive(password)


def decrypt_envelope(text, password):
    """ConfigEnvelope.decrypt: sobre herodnstt-secure://, devuelve el JSON."""
    if password is None:
        raise ValueError(
            "This file is password-protected (herodnstt-secure:// v2). "
            "The password was chosen by whoever exported it; the app "
            "asks for it with an 'Unlock backup' dialog and there is no "
            "fixed or default password. Pass it with -p/--password."
        )
    if len(text.encode("utf-8")) > MAX_BYTES:
        raise ValueError("Invalid encrypted backup")
    if not text.startswith(SCHEME):
        raise ValueError("Not a herodnstt-secure:// envelope")
    envelope = json.loads(b64decode(text[len(SCHEME):]).decode("utf-8"))
    if str(envelope.get("v")) != "2":
        raise ValueError("Unsupported backup version: %r" % (envelope.get("v"),))
    salt = b64decode(envelope["salt"])
    iv = b64decode(envelope["iv"])
    data = b64decode(envelope["data"])
    if len(salt) != 16:
        raise ValueError("Invalid encrypted backup (salt must be 16 bytes)")
    if len(iv) != 12:
        raise ValueError("Invalid encrypted backup (iv must be 12 bytes)")
    if len(data) < 16:
        raise ValueError("Invalid encrypted backup (data too short)")
    key = derive_key(password, salt)
    plain = AESGCM(key).decrypt(iv, data, AAD)
    return plain.decode("utf-8")


def encrypt_envelope(plain_text, password):
    """ConfigEnvelope.encrypt: construye un sobre herodnstt-secure:// v2."""
    if isinstance(plain_text, str):
        plain = plain_text.encode("utf-8")
    else:
        plain = plain_text
    if len(plain) > MAX_BYTES:
        raise ValueError("Configuration exceeds 256 KB")
    salt = os.urandom(16)
    iv = os.urandom(12)
    key = derive_key(password, salt)
    data = AESGCM(key).encrypt(iv, plain, AAD)
    envelope = {
        "v": 2,
        "salt": b64encode(salt),
        "iv": b64encode(iv),
        "data": b64encode(data),
    }
    return SCHEME + b64encode(json.dumps(envelope).encode("utf-8"))


def decrypt_legacy(text):
    """ConfigText.decode: HERO1: + base64(AES-128-ECB/PKCS5Padding(JSON))."""
    payload = re.sub(r"\s+", "", text[len("HERO1:"):])
    raw = b64decode(payload)
    cipher = Cipher(algorithms.AES(LEGACY_KEY), modes.ECB())
    padded = cipher.decryptor().update(raw) + cipher.decryptor().finalize()
    pad = padded[-1]
    if not 1 <= pad <= 16 or padded[-pad:] != bytes([pad]) * pad:
        raise ValueError("Legacy HERO1 file is damaged or uses an unsupported key")
    return padded[:-pad].decode("utf-8")


def decode_text(text, password=None):
    """Detecta el formato y devuelve el JSON de configuracion descifrado."""
    body = normalize(text)
    if body.startswith("{"):
        return json.loads(body)
    if body.startswith("HERO1:"):
        try:
            return json.loads(decrypt_legacy(body))
        except Exception as exc:
            raise ValueError(
                "Legacy HERO1 file is damaged or uses an unsupported key; "
                "export JSON from its original app (%s)" % exc
            )
    if body.startswith(SCHEME):
        return json.loads(decrypt_envelope(body, password))
    raise ValueError(
        "Unrecognized HERODNSTT configuration (expected JSON, HERO1: or "
        "herodnstt-secure://)"
    )


def main():
    parser = argparse.ArgumentParser(
        description="Decodifica un archivo .hdt o enlace de HERODNSTT."
    )
    parser.add_argument("archivo", help="Archivo .hdt, JSON o texto herodnstt-secure://")
    parser.add_argument("-p", "--password", help="Contrasena del sobre (8-128 caracteres)")
    parser.add_argument("--ask-password", action="store_true",
                        help="Pedir la contrasena por teclado (no queda en el historial)")
    parser.add_argument("-o", "--output", help="Archivo JSON de salida")
    parser.add_argument("--encrypt", action="store_true",
                        help="Cifrar en vez de descifrar (para pruebas sinteticas)")
    args = parser.parse_args()

    password = args.password
    if args.ask_password and password is None:
        password = getpass.getpass("Password: ")

    try:
        with open(args.archivo, "r", encoding="utf-8", errors="replace") as fh:
            text = fh.read()
    except OSError:
        text = args.archivo  # se paso el texto directamente

    try:
        if args.encrypt:
            if password is None:
                print("Error: --encrypt necesita -p/--password", file=sys.stderr)
                return 1
            with open(args.archivo, "r", encoding="utf-8") as fh:
                plain = fh.read()
            out = encrypt_envelope(plain, password)
            if args.output:
                with open(args.output, "w", encoding="utf-8") as fh:
                    fh.write(out)
            else:
                sys.stdout.write(out + "\n")
            print("HERODNSTT: sobre cifrado (%d bytes)" % len(out), file=sys.stderr)
            return 0

        data = decode_text(text, password)
    except Exception as exc:
        print("Error descifrando el archivo: %s" % exc, file=sys.stderr)
        return 1

    out = json.dumps(data, ensure_ascii=False, indent=2)
    if args.output:
        with open(args.output, "w", encoding="utf-8") as fh:
            fh.write(out)
    else:
        sys.stdout.write(out + "\n")

    if isinstance(data, dict):
        keys = sorted(data.keys())
        print(
            "HERODNSTT: JSON descifrado, %d claves: %s"
            % (len(keys), ", ".join(keys)),
            file=sys.stderr,
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())
