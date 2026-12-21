#!/usr/bin/env python3
"""SilkRoad VPN 5.0.0/code 1930 (com.silkroadvpn.pro) — DTunnel-framework live catalog decoder (CAT 164).

Live catalog: gRPC TLS grpc.dtunnel.com.br:443,
com.app.config.ConfigService/getConfigsV2, request {user_id}, metadata
client-version: 5.0.0. The broker (downloadDtunnelVpn in
cloud/web/lib/server-vpn-provider.mjs) performs the call with the user_id
read ONLY from the SPDECODE_SILKROAD_VPN_REQUEST_ID server env (private ZIP, never git/chat) and
passes the response field ``data`` here. ``data`` is the DTunnel
AES-256-GCM envelope (key material travels inline in the response):
outer = Base64(data); int32 BE N | N bytes Base64 material,
key = SHA-256(material); rest Base64 -> nonce[0:12]|tag[12:28]|ct[28:]
-> JSON list of profiles. Result JSON is decrypted data only: the
url_check_user check-user API is stripped by server_catalog_decoder.
Verified live 2026-12-20: 30 profiles, 5 categories, 1152 leaf fields (1122 after stripping url_check_user), 0 sealed.
No registrable file extension and no public text scheme of its own:
dt://dtunnel:// stay registered to Dark Tunnel (not duplicated); the
clipboard import is sealed to the receiving device (no real sample).
No Play Integrity/session/Keystore.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import re
import struct
from typing import Any

GRPC_HOST = "grpc.dtunnel.com.br:443"
CLIENT_VERSION = "5.0.0"


class DecodeError(ValueError):
    pass


def _base64(text: str) -> bytes:
    compact = re.sub(r"[ \t\r\n]", "", text)
    try:
        return base64.b64decode(compact + "=" * (-len(compact) % 4), validate=True)
    except (ValueError, binascii.Error) as exc:
        raise DecodeError("Invalid Base64.") from exc


def _aes_gcm_decrypt(key: bytes, nonce: bytes, ct_and_tag: bytes) -> bytes:
    from Crypto.Cipher import AES

    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    try:
        return cipher.decrypt_and_verify(ct_and_tag[:-16], ct_and_tag[-16:])
    except ValueError as exc:
        raise DecodeError("Invalid GCM tag.") from exc


def aesgcm_decode_text(data: bytes | str) -> str:
    text = data.decode("utf-8-sig") if isinstance(data, bytes) else data
    outer = _base64(text.strip())
    if len(outer) < 4:
        raise DecodeError("Response without length header.")
    (n,) = struct.unpack(">I", outer[:4])
    if 4 + n > len(outer):
        raise DecodeError("Truncated key material.")
    material = base64.b64decode(outer[4:4 + n])
    key = hashlib.sha256(material).digest()
    blob = base64.b64decode(outer[4 + n:])
    if len(blob) < 28:
        raise DecodeError("Cipher body too short.")
    return _aes_gcm_decrypt(key, blob[:12], blob[28:] + blob[12:28]).decode("utf-8")


def decode_catalog(data: bytes | str) -> list[dict[str, Any]]:
    doc = json.loads(aesgcm_decode_text(data))
    if not isinstance(doc, list) or not all(isinstance(x, dict) for x in doc):
        raise DecodeError("Catalog must be a JSON list of profiles.")
    return doc


def appconfig_decode_text(data: bytes | str) -> str:
    """AppConfig envelope: salt + password (PBKDF2-HMAC-SHA1, 64 iters,
    256 bits) + IV + AES-CBC. Verified against the live app_config."""
    from Crypto.Cipher import AES
    from Crypto.Hash import SHA1
    from Crypto.Protocol.KDF import PBKDF2

    text = data.decode("utf-8-sig") if isinstance(data, bytes) else data
    outer = _base64(text.strip())
    (l1,) = struct.unpack(">I", outer[:4])
    salt = base64.b64decode(outer[4:4 + l1])
    (l2,) = struct.unpack(">I", outer[4 + l1:8 + l1])
    password = outer[8 + l1:8 + l1 + l2].decode("utf-8")
    off = 8 + l1 + l2
    key = PBKDF2(password.encode(), salt, dkLen=32, count=64, hmac_hash_module=SHA1)
    plain = AES.new(key, AES.MODE_CBC, iv=outer[off:off + 16]).decrypt(outer[off + 16:])
    pad = plain[-1]
    if pad < 1 or pad > 16 or plain[-pad:] != bytes([pad]) * pad:
        raise DecodeError("Invalid PKCS#7 padding in app_config.")
    return plain[:-pad].decode("utf-8")
