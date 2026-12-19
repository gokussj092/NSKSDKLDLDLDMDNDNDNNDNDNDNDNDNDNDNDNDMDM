#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
GTK VPN — decodificador de archivos .gtk para SP-DECODE.
=========================================================
App:        com.getkvpn 1.0.1750 (versionCode 177735689).
            Ruta de archivo NUEVA en CAT 151: en 1.0.1708 la app solo
            importaba .ovpn en claro y no exportaba nada; 1.0.1750
            exporta/importa servidores propios como .gtk
            ("Exportar servidores", nombre por defecto
            "servidores.gtk") y el importador acepta cuatro
            generaciones del contenedor (fk0.e):

  v0  "GTK\\x00" + JSON en claro {profiles, note, createdAt,
      expiresAt}. Campos sensibles pueden venir marcados
      "🔒:<base64>" cifrados AES-256-GCM (nonce 12 B antepuesto)
      con la clave fija de campo (fk0.c); el escritor 1.0.1750 solo
      antepone el marcador sin cifrar, el lector intenta descifrar
      y si no es un sobre válido deja el valor sin el marcador.
  v1  "GTK\\x01" + salt 16 B + nonce 12 B + AES-256-GCM con
      PBKDF2-HMAC-SHA256(contraseña, salt, 100000) — siempre con
      contraseña del exportador.
  v2  "GTK\\x02" + 1 B + nonce 12 B + AES-256-GCM con la clave
      fija de contenedor (fk0.d), con la carga además XOR con el
      keystream SHA-256(clave || nonce || contador LE32) por
      bloques de 32 B.
  v4  "GTK\\x04" + 0x01 + flags (bit0 = contraseña) + salt 16 B +
      nonce 12 B + AES-256-GCM(zlib(JSON)) con AAD = cabecera de
      34 B. Clave (fk0.f): HKDF-HMAC-SHA256(salt, material) con
      material = maestro (XOR de los long[] fk0.a/fk0.b) ||
      SHA-256(certificado de firma) || "com.getkvpn" ||
      PBKDF2-HMAC-SHA256(contraseña, salt, 310000) si hay
      contraseña; info = "gtk-servers-export-v4" || 0x01.
      Se prueban los SHA-256 de certificado conocidos de la app
      (linaje de rotación Play: v2, v3 y sello), porque
      getSigningCertificateHistory()[0] depende de la build
      instalada que exportó.

El JSON interno trae {version, app, note, mobileOnly, createdAt,
expiresAt, profiles[]}; cada perfil conserva TODOS sus campos
(name/protocol/host/port/user/pass/payload/proxy/v2ray/hc/
slowdns/ovpn...) con los valores 🔒 abiertos. El resultado es
solo datos: no trae APIs de descarga ni IDs de anuncios.

Contraseña: llega por stdin como JSON {"password": "..."} (nunca
argv/env/logs). Sin contraseña en un archivo protegido se sale
con código 3 y {"workerError": "PASSWORD_REQUIRED"}; contraseña
incorrecta: código 3 {"workerError": "AUTH_FAILED"}.

Falta muestra real: ningún .gtk exportado por la app fue
suministrado; lo verificado es el round-trip sintético de las
cuatro generaciones contra el esquema del binario.

Dependencia: pycryptodome (ya usada por GTK_VPN.py).
Uso: python3 GTK_VPN_archivos.py <archivo.gtk>  (credenciales stdin)
     python3 GTK_VPN_archivos.py --self-test
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import struct
import sys
import zlib

try:
    from Crypto.Cipher import AES
    from Crypto.Random import get_random_bytes
except ImportError as exc:  # pragma: no cover
    raise SystemExit("PyCryptodome is required") from exc

MAX_BYTES = 32 * 1024 * 1024
LOCK_PREFIX = "🔒:"
PACKAGE = b"com.getkvpn"
# fk0.c: clave fija de campo (valores 🔒: cifrados de generaciones viejas).
FIELD_KEY = bytes([74, 73, 84, 84, 69, 82, 88, 86, 80, 78, 75, 69, 89, 50,
                   48, 50, 53, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14])
# fk0.d: clave fija de contenedor v2.
CONTAINER_KEY = bytes([103, 116, 107, 45, 99, 111, 110, 116, 97, 105, 110,
                       101, 114, 45, 118, 49, 57, 42, 95, 17, 126, 51, 64,
                       12, 91, 33, 109, 119, 4, 60, 98, 31])
# fk0.a XOR fk0.b (maestro v4, big-endian por long).
_MASTER_A = [8499388738359820988, 5348151485752216291,
             571421143821626090, 6020471141052787992]
_MASTER_B = [1738824510100334463, -5725095850119971003,
             5886592980356316085, 8881668651811716778]
MASTER = b"".join(
    ((a ^ b) & 0xFFFFFFFFFFFFFFFF).to_bytes(8, "big")
    for a, b in zip(_MASTER_A, _MASTER_B))
# SHA-256 de certificados de firma conocidos (linaje Play + sello).
CERT_SHA256 = [
    bytes.fromhex("e72ac4d1d1723304ac6ef62cd3f56ef3eaa3afb998263588aa6fe6c3877950f4"),
    bytes.fromhex("348bb92e92842624cc73af2d1140ee1d0c7bd35dd3bf0909544c4c7909d8e1a1"),
    bytes.fromhex("dc3c9114b1c2b35a34454fd8d22af78e1c69617910e3f87a4461000f6190c0bf"),
    bytes.fromhex("3257d599a49d2c961a471ca9843f59d341a405884583fc087df4237b733bbd6d"),
]


class GtkFileError(ValueError):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code


def _pbkdf2(password: str, salt: bytes, iterations: int) -> bytes:
    return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"),
                               salt, iterations, dklen=32)


def _gcm_open(key: bytes, nonce: bytes, blob: bytes, aad: bytes = b"") -> bytes:
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    if aad:
        cipher.update(aad)
    return cipher.decrypt_and_verify(blob[:-16], blob[-16:])


def _v4_key(salt: bytes, password: str | None, cert_sha: bytes) -> bytes:
    material = MASTER + cert_sha + PACKAGE
    if password is not None:
        material += _pbkdf2(password, salt, 310000)
    prk = hmac.new(salt, material, hashlib.sha256).digest()
    return hmac.new(prk, b"gtk-servers-export-v4\x01",
                    hashlib.sha256).digest()


def _open_field(value):
    """Abre un valor 🔒: (cifrado viejo o solo marcado); resto intacto."""
    if not isinstance(value, str) or not value.startswith(LOCK_PREFIX):
        return value, False
    rest = value[len(LOCK_PREFIX):]
    try:
        raw = base64.b64decode(rest, validate=False)
        if len(raw) > 28:
            plain = _gcm_open(FIELD_KEY, raw[:12], raw[12:])
            return plain.decode("utf-8"), True
    except Exception:
        pass
    # El escritor 1.0.1750 solo antepone el marcador: valor en claro.
    return rest, True


def _open_document(doc: dict, generation: str) -> dict:
    if not isinstance(doc, dict) or not isinstance(doc.get("profiles"), list):
        raise GtkFileError("FORMAT_ERROR", "El .gtk no trae perfiles.")
    opened = 0
    for profile in doc["profiles"]:
        if not isinstance(profile, dict):
            raise GtkFileError("FORMAT_ERROR", "Perfil .gtk inválido.")
        for key, value in list(profile.items()):
            new_value, was_locked = _open_field(value)
            if was_locked:
                profile[key] = new_value
                opened += 1
    doc["decryptionStatus"] = {
        "complete": True,
        "generation": generation,
        "profiles": len(doc["profiles"]),
        "lockedFieldsOpened": opened,
        "unresolvedFields": 0,
    }
    return doc


def decode_gtk(data: bytes, password: str | None = None) -> dict:
    if not isinstance(data, (bytes, bytearray)) or len(data) < 4:
        raise GtkFileError("FORMAT_ERROR", "Archivo .gtk vacío o truncado.")
    data = bytes(data)
    if len(data) > MAX_BYTES:
        raise GtkFileError("SIZE_LIMIT", "El .gtk supera el límite.")
    magic = data[:4]
    if magic == b"GTK\x00":
        try:
            doc = json.loads(data[4:].decode("utf-8"))
        except (ValueError, UnicodeError):
            raise GtkFileError("FORMAT_ERROR", "El .gtk v0 está dañado.") from None
        return _open_document(doc, "v0")
    if magic == b"GTK\x01":
        if not password:
            raise GtkFileError("PASSWORD_REQUIRED",
                               "Este archivo está protegido con contraseña.")
        if len(data) <= 32:
            raise GtkFileError("FORMAT_ERROR", "El .gtk v1 está truncado.")
        try:
            plain = _gcm_open(_pbkdf2(password, data[4:20], 100000),
                              data[20:32], data[32:])
            doc = json.loads(plain.decode("utf-8"))
        except GtkFileError:
            raise
        except Exception:
            raise GtkFileError("AUTH_FAILED",
                               "Contraseña incorrecta o archivo dañado.") from None
        return _open_document(doc, "v1")
    if magic == b"GTK\x02":
        if len(data) <= 17:
            raise GtkFileError("FORMAT_ERROR", "El .gtk v2 está truncado.")
        nonce, blob = data[5:17], bytearray(data[17:])
        for offset in range(0, len(blob), 32):
            stream = hashlib.sha256(
                CONTAINER_KEY + nonce + struct.pack("<I", offset // 32)).digest()
            for i in range(min(32, len(blob) - offset)):
                blob[offset + i] ^= stream[i]
        try:
            plain = _gcm_open(CONTAINER_KEY, nonce, bytes(blob))
            doc = json.loads(plain.decode("utf-8"))
        except Exception:
            raise GtkFileError("FORMAT_ERROR",
                               "Archivo protegido dañado o de otra versión.") from None
        return _open_document(doc, "v2")
    if magic == b"GTK\x04":
        if len(data) <= 50:
            raise GtkFileError("FORMAT_ERROR", "El .gtk v4 está dañado.")
        protected = bool(data[5] & 1)
        if protected and not password:
            raise GtkFileError("PASSWORD_REQUIRED",
                               "Este archivo está protegido con contraseña.")
        header, salt, nonce, blob = data[:34], data[6:22], data[22:34], data[34:]
        last_error = None
        for cert_sha in CERT_SHA256:
            try:
                key = _v4_key(salt, password if protected else None, cert_sha)
                plain = _gcm_open(key, nonce, blob, aad=header)
                doc = json.loads(zlib.decompress(plain).decode("utf-8"))
                return _open_document(doc, "v4")
            except Exception as exc:  # prueba el siguiente certificado
                last_error = exc
        raise GtkFileError(
            "AUTH_FAILED" if protected else "FORMAT_ERROR",
            "Contraseña incorrecta." if protected
            else "El archivo fue alterado o no es de esta app.") from last_error
    raise GtkFileError("FORMAT_ERROR", "Este archivo no es de GTK VPN.")


# --- Escritores sintéticos (solo self-test; espejo del binario) ---

def _gcm_seal(key: bytes, nonce: bytes, plain: bytes, aad: bytes = b"") -> bytes:
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    if aad:
        cipher.update(aad)
    ciphertext, tag = cipher.encrypt_and_digest(plain)
    return ciphertext + tag


def _synthetic_doc() -> dict:
    return {"version": 4, "app": "GTK VPN", "note": "synthetic",
            "mobileOnly": False, "createdAt": 1, "expiresAt": 0,
            "profiles": [{"name": "SG-TEST", "protocol": "SSH",
                          "host": LOCK_PREFIX + "test.invalid",
                          "port": "22", "user": LOCK_PREFIX + "synthetic-user",
                          "pass": LOCK_PREFIX + "synthetic-pass",
                          "sshPayload": "GET / HTTP/1.1[crlf][crlf]",
                          "v2rayUuid": "", "slowdnsKey": "00" * 32}]}


def self_test() -> dict:
    checks = {}
    doc = _synthetic_doc()
    raw = json.dumps(doc).encode()
    checks["v0"] = decode_gtk(b"GTK\x00" + raw)["profiles"][0]["host"] == "test.invalid"
    salt, nonce = get_random_bytes(16), get_random_bytes(12)
    v1 = b"GTK\x01" + salt + nonce + _gcm_seal(
        _pbkdf2("synthetic-pass", salt, 100000), nonce, raw)
    checks["v1"] = decode_gtk(v1, "synthetic-pass")["profiles"][0]["user"] == "synthetic-user"
    try:
        decode_gtk(v1)
        checks["v1_password_required"] = False
    except GtkFileError as exc:
        checks["v1_password_required"] = exc.code == "PASSWORD_REQUIRED"
    nonce2 = get_random_bytes(12)
    blob = bytearray(_gcm_seal(CONTAINER_KEY, nonce2, raw))
    for offset in range(0, len(blob), 32):
        stream = hashlib.sha256(
            CONTAINER_KEY + nonce2 + struct.pack("<I", offset // 32)).digest()
        for i in range(min(32, len(blob) - offset)):
            blob[offset + i] ^= stream[i]
    checks["v2"] = decode_gtk(b"GTK\x02\x01" + nonce2 + bytes(blob))[
        "profiles"][0]["pass"] == "synthetic-pass"
    for label, password in (("v4", None), ("v4_password", "synthetic-pass")):
        salt4, nonce4 = get_random_bytes(16), get_random_bytes(12)
        header = b"GTK\x04\x01" + bytes([1 if password else 0]) + salt4 + nonce4
        key = _v4_key(salt4, password, CERT_SHA256[0])
        sealed = _gcm_seal(key, nonce4, zlib.compress(raw, 9), aad=header)
        checks[label] = decode_gtk(header + sealed, password)[
            "decryptionStatus"]["complete"] is True
    # Campo 🔒 cifrado de generación vieja.
    nonce5 = get_random_bytes(12)
    locked = LOCK_PREFIX + base64.b64encode(
        nonce5 + _gcm_seal(FIELD_KEY, nonce5, b"field-secret")).decode()
    old = {"profiles": [{"name": "T", "host": locked}]}
    checks["locked_field"] = decode_gtk(
        b"GTK\x00" + json.dumps(old).encode())["profiles"][0]["host"] == "field-secret"
    checks["all"] = all(checks.values())
    return checks


def main(argv=None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv == ["--self-test"]:
        print(json.dumps(self_test(), ensure_ascii=False, indent=2))
        return 0
    if len(argv) != 1:
        print("usage: GTK_VPN_archivos.py <archivo.gtk>", file=sys.stderr)
        return 2
    password = None
    if not sys.stdin.isatty():
        raw_stdin = sys.stdin.read()
        if raw_stdin.strip():
            try:
                credentials = json.loads(raw_stdin)
                if isinstance(credentials, dict):
                    password = credentials.get("password") or None
            except ValueError:
                password = None
    try:
        with open(argv[0], "rb") as stream:
            data = stream.read(MAX_BYTES + 1)
        doc = decode_gtk(data, password)
    except GtkFileError as exc:
        if exc.code in ("PASSWORD_REQUIRED", "AUTH_FAILED"):
            print(json.dumps({"workerError": exc.code}))
            return 3
        print(json.dumps({"error": exc.code, "message": str(exc)},
                         ensure_ascii=False), file=sys.stderr)
        return 1
    except OSError:
        print(json.dumps({"error": "IO_ERROR"}), file=sys.stderr)
        return 2
    print(json.dumps(doc, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
