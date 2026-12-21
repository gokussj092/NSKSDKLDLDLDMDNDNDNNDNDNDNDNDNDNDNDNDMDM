#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Ayaz Private VPN (com.aistudio.ayazvpn.k7m2xp) 1.0.1026/code 1026.

Decodifica el contenedor propio .ayaz / .bagrani (la app tambien ofrece
exportar con extension .vpn, mismo contenedor; ese sufijo generico no se
registra en SP-DECODE). Metodo extraido de
com.example.data.AyazCryptoContainer (classes5.dex):

  magic "AYAZ_CFG_V1\\x00" (12) || version u8 (=1) || flags u8
  || expiresAtEpochMs i64 BE || headerLen i32 BE || headerJson
  || iv (12) || AES-256-GCM ciphertext+tag(16)

  flags: 1 = credenciales bloqueadas, 2 = device lock, 4 = expira.
  headerJson claro: name, operatorTag, isLocked, hasDeviceLock,
  expiresAtEpochMs, creatorNote, createdAtEpochMs, salt (Base64, 16 B).
  Clave: PBKDF2-HMAC-SHA256(passphrase, salt, 65536, 32) con
  passphrase = "AYAZ-BAGRANI-PRIVATE-VPN-AES256-GCM-V1-PK::" + deviceId.
  El export de esta version deriva SIEMPRE con deviceId vacio: el device
  lock y la expiracion son chequeos del cliente (lockedDeviceId /
  expiresAtEpochMs dentro del payload, hora NTP), no cripto. Por eso el
  payload abre completo sin credenciales tambien en archivos bloqueados,
  con device lock o expirados. AAD = headerJson exacto.
  Payload: JSON del perfil (35 campos en 1.0.1026); se devuelve tal cual,
  incluidos campos futuros desconocidos.

Sin ruta de texto propia (solo vless:// trojan:// ss:// estandar, ya
cubiertos por SP-DECODE), sin nube y sin catalogo vivo: la app trabaja
con perfiles manuales/importados guardados localmente.

Uso: python3 ayaz_private_vpn.py <archivo.ayaz> [-o salida.json]
Requiere: cryptography (AES-256-GCM).
"""
import argparse
import base64
import hashlib
import json
import os
import struct
import sys

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag

MAGIC = b"AYAZ_CFG_V1\x00"
VERSION = 1
ROOT_SECRET = "AYAZ-BAGRANI-PRIVATE-VPN-AES256-GCM-V1-PK"
PBKDF2_ITERATIONS = 65536
KEY_LEN = 32
SALT_LEN = 16
IV_LEN = 12
TAG_LEN = 16
HEADER_FIXED = len(MAGIC) + 2 + 8 + 4  # magic+version+flags+expiry+len


class AyazDecodeError(ValueError):
    code = "DECODE_FAILED"


def _derive_key(salt: bytes, device_id: str = "") -> bytes:
    passphrase = (ROOT_SECRET + "::" + (device_id or "").strip().upper())
    return hashlib.pbkdf2_hmac(
        "sha256", passphrase.encode("utf-8"), salt,
        PBKDF2_ITERATIONS, KEY_LEN)


def parse_container(raw: bytes):
    """Valida la geometria y devuelve (flags, expiry, header, header_obj,
    iv, ciphertext). No descifra."""
    if not isinstance(raw, (bytes, bytearray)):
        raise AyazDecodeError("container must be bytes")
    raw = bytes(raw)
    if len(raw) < HEADER_FIXED + IV_LEN + TAG_LEN + 2:
        raise AyazDecodeError("container too short")
    if raw[:len(MAGIC)] != MAGIC:
        raise AyazDecodeError("bad magic")
    version, flags = raw[len(MAGIC)], raw[len(MAGIC) + 1]
    if version != VERSION:
        raise AyazDecodeError(f"unsupported container version {version}")
    expiry, header_len = struct.unpack_from(
        ">qI", raw, len(MAGIC) + 2)
    start = HEADER_FIXED
    end = start + header_len
    if header_len <= 0 or end + IV_LEN + TAG_LEN > len(raw):
        raise AyazDecodeError("bad header length")
    header = raw[start:end]
    try:
        header_obj = json.loads(header.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise AyazDecodeError("bad public header JSON") from exc
    if not isinstance(header_obj, dict):
        raise AyazDecodeError("public header is not an object")
    iv = raw[end:end + IV_LEN]
    ciphertext = raw[end + IV_LEN:]
    return flags, expiry, header, header_obj, iv, ciphertext


def decode(raw: bytes, hwid: str | None = None) -> dict:
    """Descifra el contenedor y devuelve el JSON del perfil completo.

    hwid solo se prueba como material alternativo (builds hipoteticas que
    derivaran con deviceId); el export 1.0.1026 usa siempre "".
    """
    _flags, _expiry, header, header_obj, iv, ciphertext = \
        parse_container(raw)
    try:
        salt = base64.b64decode(header_obj["salt"], validate=True)
    except Exception as exc:
        raise AyazDecodeError("bad salt in public header") from exc
    if len(salt) != SALT_LEN:
        raise AyazDecodeError("bad salt length")
    candidates = [""]
    if hwid and hwid.strip():
        candidates.append(hwid)
    last = None
    for device_id in candidates:
        try:
            plain = AESGCM(_derive_key(salt, device_id)).decrypt(
                iv, ciphertext, header)
            break
        except InvalidTag as exc:
            last = exc
    else:
        raise AyazDecodeError("AES-GCM authentication failed") from last
    try:
        profile = json.loads(plain.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise AyazDecodeError("payload is not JSON") from exc
    if not isinstance(profile, dict):
        raise AyazDecodeError("payload is not an object")
    return profile


def encode_container(profile: dict, *, salt: bytes | None = None,
                     iv: bytes | None = None,
                     created_at_epoch_ms: int = 0) -> bytes:
    """Replica el export de la app (para pruebas sinteticas)."""
    salt = salt if salt is not None else os.urandom(SALT_LEN)
    iv = iv if iv is not None else os.urandom(IV_LEN)
    locked = bool(profile.get("isLocked"))
    device_lock = str(profile.get("lockedDeviceId") or "").strip().upper()
    expiry = int(profile.get("expiresAtEpochMs") or 0)
    flags = (1 if locked else 0) | (2 if device_lock else 0) | \
        (4 if expiry > 0 else 0)
    header_obj = {
        "name": profile.get("name", ""),
        "operatorTag": profile.get("operatorTag", "ALL"),
        "isLocked": locked,
        "hasDeviceLock": bool(device_lock),
        "expiresAtEpochMs": expiry,
        "creatorNote": profile.get("creatorNote", ""),
        "createdAtEpochMs": int(
            profile.get("createdAtEpochMs") or created_at_epoch_ms),
        "salt": base64.b64encode(salt).decode("ascii"),
    }
    header = json.dumps(
        header_obj, ensure_ascii=False, separators=(",", ":")
    ).encode("utf-8")
    payload = json.dumps(
        profile, ensure_ascii=False, separators=(",", ":")
    ).encode("utf-8")
    ciphertext = AESGCM(_derive_key(salt, "")).encrypt(iv, payload, header)
    return (MAGIC + bytes([VERSION, flags])
            + struct.pack(">qI", expiry, len(header))
            + header + iv + ciphertext)


def leaf_stats(document) -> tuple[int, int]:
    """(campos hoja, sellados). El payload abre entero: sellados = 0."""
    if isinstance(document, dict):
        total = sum(leaf_stats(v)[0] for v in document.values())
        return total, 0
    if isinstance(document, list):
        return sum(leaf_stats(v)[0] for v in document), 0
    return 1, 0


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("file")
    parser.add_argument("-o", "--output")
    args = parser.parse_args(argv)
    with open(args.file, "rb") as fh:
        profile = decode(fh.read())
    text = json.dumps(profile, ensure_ascii=False, indent=2)
    if args.output:
        with open(args.output, "w", encoding="utf-8") as fh:
            fh.write(text + "\n")
    else:
        print(text)
    leaves, sealed = leaf_stats(profile)
    print(f"fields={leaves} sealed={sealed}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
