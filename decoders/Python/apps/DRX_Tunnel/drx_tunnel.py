#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
DRX TUNNEL (com.drxtunnel.app) - Decodificador de archivos .drx y texto DRX.

Decodifica los perfiles exportados por DRX TUNNEL (version 1.1, code 2).
La app no tiene catalogo en vivo: los perfiles los importa el usuario
(Option 1 / Standard mode: Servers + Networks) y no hay endpoint remoto
de servidores en el APK (verificado en el descompilado jadx; las unicas
URLs son servicios publicos de IP/speedtest/DNS).

Formatos (extraidos del APK 1.1, com/drxtunnel/app/utils/
Option1ProfileTransfer.java, AppBoundTransferCrypto.java y
PairedTransferCrypto.java; el importador esta en
activities/OpenVPNClient.java lambda$importOption1Profile$0):

  DRX4:<base64>   Con passphrase (actual). Base64 estandar de:
                    header[33] = 0x04 || iterations int32 BE ||
                                 salt[16] || iv[12]
                    || ciphertext+tag AES-256-GCM (tag 16 B)
                  clave = PBKDF2-HMAC-SHA256(passphrase, salt,
                          iterations, 32); iterations de fabrica
                          600000, aceptadas 100000..5000000.
                  AAD = header[33]. Plaintext = gzip(JSON UTF-8).
  DRX2:<base64>   Con passphrase (anterior). salt[16] || iv[12] ||
                  ciphertext+tag AES-256-GCM, sin AAD;
                  clave = PBKDF2-HMAC-SHA1(passphrase, salt, 200000, 32).
                  Plaintext = gzip(JSON UTF-8).
  SKYVPN1:<b64>   Legado, identico a DRX2 (la app lo acepta al importar).
  DRX1:<base64>   Sellado a la instalacion: AES-256-GCM con clave
                  generada en el AndroidKeyStore de ESA instalacion
                  (alias drx_transfer_aes_v1, no exportable).
                  Layout: 0x01 || iv[12] || ct+tag, AAD =
                  "com.drxtunnel.transfer.file.v1". Sin esa clave no
                  se puede abrir: se reporta sellado, nunca se inventa.
  DRX3:<base64>   Para un solo telefono: clave AES aleatoria envuelta
                  con RSA-2048 OAEP a la clave publica del telefono
                  receptor (drx://pair/v1/...); la privada vive en su
                  AndroidKeyStore. Sellado honesto igual que DRX1.
  JSON plano      El importador tambien acepta el JSON sin cifrar
                  ({"Format":"drx-option1-profile",...} o backup
                  {"Format":"drx-option1-backup","Profiles":[...]}).

El JSON descifrado se devuelve COMPLETO, todos los campos tal cual
(ProfileName, Servers[], Networks[] y cualquier campo extra), sin
quitar ninguno. La passphrase la elige quien exporta (la app exige
>= 8 caracteres al exportar); sin ella un DRX2/DRX4/SKYVPN1 no abre.

Uso:
    python3 drx_tunnel.py <archivo.drx> [--password CLAVE] [-o salida.json]
    python3 drx_tunnel.py --text "DRX4:..." [--password CLAVE]

Sin -o, imprime el JSON en stdout. El resumen va a stderr.
Requiere: cryptography (AES-256-GCM). Python >= 3.10.

Creditos: SP-DECODE, @GhostDeve, https://t.me/+N4CnTYwQQ-w0MjNh,
@Gh0stDeveloper.
"""

import argparse
import base64
import gzip
import hashlib
import json
import struct
import sys

MAX_CHARS = 16_777_216
MAX_PLAINTEXT = 10_485_760
PASSPHRASE_PREFIXES = ("DRX4:", "DRX2:", "SKYVPN1:")
SEALED_PREFIXES = ("DRX1:", "DRX3:")


class DecodeError(Exception):
    """Archivo/texto DRX invalido o no soportado."""


class PasswordRequired(DecodeError):
    """DRX2/DRX4/SKYVPN1 sin passphrase del exportador."""


class AuthFailed(DecodeError):
    """Passphrase incorrecta o datos danados (tag GCM no verifica)."""


def _b64decode(text: str) -> bytes:
    try:
        return base64.b64decode("".join(text.split()), validate=False)
    except (ValueError, base64.binascii.Error) as exc:
        raise DecodeError("Base64 invalido en el sobre DRX.") from exc


def _aes_gcm_decrypt(key: bytes, iv: bytes, ct_and_tag: bytes,
                     aad: bytes | None) -> bytes:
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    except ImportError as exc:  # pragma: no cover
        raise DecodeError("Falta el paquete 'cryptography' (AES-256-GCM).") from exc
    from cryptography.exceptions import InvalidTag
    try:
        return AESGCM(key).decrypt(iv, ct_and_tag, aad)
    except InvalidTag as exc:
        raise AuthFailed(
            "Passphrase incorrecta o transferencia DRX danada.") from exc


def _gunzip(data: bytes) -> bytes:
    try:
        out = gzip.decompress(data)
    except (OSError, EOFError) as exc:
        raise DecodeError("El plaintext DRX no es gzip valido.") from exc
    if len(out) > MAX_PLAINTEXT:
        raise DecodeError("El plaintext DRX supera el tamano permitido.")
    return out


def _plaintext_result(raw: bytes, envelope: str) -> dict:
    text = raw.decode("utf-8", errors="strict")
    try:
        parsed = json.loads(text)
    except ValueError:
        return {"envelope": envelope, "decryptionStatus": "complete",
                "plaintext": text}
    if isinstance(parsed, dict):
        # JSON completo, sin quitar ningun campo.
        return parsed
    return {"envelope": envelope, "decryptionStatus": "complete",
            "profile": parsed}


def sealed_result(prefix: str, payload_b64: str) -> dict:
    """DRX1/DRX3: sellado honesto, con metadatos del sobre y 0 campos."""
    raw = _b64decode(payload_b64)
    if prefix == "DRX1:":
        reason = ("AES-256-GCM con clave no exportable del AndroidKeyStore "
                  "de la instalacion que exporto (alias "
                  "drx_transfer_aes_v1); solo esa instalacion lo abre.")
        status = "sealed_app_bound"
    else:
        reason = ("Clave AES envuelta con RSA-2048 OAEP a la clave publica "
                  "del telefono receptor; la privada vive en su "
                  "AndroidKeyStore y no sale de ahi.")
        status = "sealed_paired_device"
    return {
        "envelope": prefix.rstrip(":"),
        "decryptionStatus": status,
        "sealed": True,
        "sealedReason": reason,
        "envelopeBytes": len(raw),
        "fieldsDecrypted": 0,
    }


def decrypt_drx(text: str, password: str | None = None) -> dict:
    """Decodifica un .drx / texto DRX completo. Devuelve el JSON entero."""
    if not isinstance(text, str):
        raise DecodeError("Entrada DRX invalida.")
    value = text.strip()
    if not value or len(value) > MAX_CHARS:
        raise DecodeError("Entrada DRX vacia o demasiado grande.")
    for prefix in SEALED_PREFIXES:
        if value.startswith(prefix):
            return sealed_result(prefix, value[len(prefix):])
    if value.startswith("DRX4:"):
        if not password:
            raise PasswordRequired(
                "Este DRX4 pide la passphrase de quien lo exporto.")
        raw = _b64decode(value[5:])
        if len(raw) <= 33 + 16 or raw[0] != 4:
            raise DecodeError("Sobre DRX4 incompleto o de una version nueva.")
        iterations = struct.unpack(">I", raw[1:5])[0]
        if not 100_000 <= iterations <= 5_000_000:
            raise DecodeError("Sobre DRX4 danado (iteraciones fuera de rango).")
        salt, iv = raw[5:21], raw[21:33]
        key = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"),
                                   salt, iterations, 32)
        plain = _aes_gcm_decrypt(key, iv, raw[33:], raw[:33])
        return _plaintext_result(_gunzip(plain), "DRX4")
    for prefix in ("DRX2:", "SKYVPN1:"):
        if value.startswith(prefix):
            if not password:
                raise PasswordRequired(
                    "Este %s pide la passphrase de quien lo exporto."
                    % prefix.rstrip(":"))
            raw = _b64decode(value[len(prefix):])
            if len(raw) <= 28 + 16:
                raise DecodeError("Sobre %s incompleto." % prefix)
            salt, iv = raw[:16], raw[16:28]
            key = hashlib.pbkdf2_hmac("sha1", password.encode("utf-8"),
                                       salt, 200_000, 32)
            plain = _aes_gcm_decrypt(key, iv, raw[28:], None)
            return _plaintext_result(_gunzip(plain), prefix.rstrip(":"))
    # JSON plano (el importador de la app tambien lo acepta).
    try:
        parsed = json.loads(value)
    except ValueError as exc:
        raise DecodeError(
            "No es un archivo DRX reconocido (DRX1/2/3/4, SKYVPN1 o JSON)."
        ) from exc
    if isinstance(parsed, dict) and ("Servers" in parsed
                                     or "Profiles" in parsed
                                     or str(parsed.get("Format", ""))
                                     .startswith(("drx-", "skyvpn-"))):
        return parsed
    raise DecodeError("JSON sin forma de perfil DRX (Servers/Networks).")


def decode_text(text: str, password: str | None = None) -> str:
    """Contrato de texto: solo esquemas inequívocos DRX*/SKYVPN1."""
    value = (text or "").strip()
    if not value.startswith(PASSPHRASE_PREFIXES + SEALED_PREFIXES):
        raise DecodeError("Texto DRX no reconocido.")
    result = decrypt_drx(value, password)
    return json.dumps(result, ensure_ascii=False, indent=2)


def count_fields(obj) -> int:
    if isinstance(obj, dict):
        return sum(1 + count_fields(v) for v in obj.values())
    if isinstance(obj, list):
        return sum(count_fields(v) for v in obj)
    return 0


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        description="Decodificador DRX TUNNEL .drx / texto DRX "
                    "(SP-DECODE, @GhostDeve, @Gh0stDeveloper)")
    parser.add_argument("file", nargs="?", help="archivo .drx")
    parser.add_argument("--text", help="texto DRX4:/DRX2:/SKYVPN1:/DRX1:/DRX3:")
    parser.add_argument("--password", help="passphrase del exportador")
    parser.add_argument("-o", "--output", help="escribir JSON a este archivo")
    args = parser.parse_args(argv)
    if bool(args.file) == bool(args.text):
        parser.error("pasa un archivo .drx o --text, no ambos")
    try:
        if args.text:
            result = decrypt_drx(args.text, args.password)
        else:
            with open(args.file, "r", encoding="utf-8", errors="strict") as fh:
                result = decrypt_drx(fh.read(), args.password)
    except PasswordRequired as exc:
        print("PASSWORD_REQUIRED: %s" % exc, file=sys.stderr)
        return 3
    except AuthFailed as exc:
        print("AUTH_FAILED: %s" % exc, file=sys.stderr)
        return 3
    except (DecodeError, OSError, UnicodeError) as exc:
        print("Error: %s" % exc, file=sys.stderr)
        return 1
    out = json.dumps(result, ensure_ascii=False, indent=2)
    if args.output:
        with open(args.output, "w", encoding="utf-8") as fh:
            fh.write(out + "\n")
    else:
        print(out)
    sealed = result.get("sealed") if isinstance(result, dict) else False
    print("DRX TUNNEL: %s, %d campos%s" % (
        result.get("envelope", result.get("Format", "perfil"))
        if isinstance(result, dict) else "perfil",
        count_fields(result),
        ", SELLADO (0 descifrados)" if sealed else ", 0 sellados"),
        file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
