#!/usr/bin/env python3
"""CrissenHz Servers 8.8/code 88 (com.crissenhz.servers) — live catalog.

CAT 168 (2026-12-22, not deployed): the 98 sealed field values that
kept this card honest-partial since CAT 164 are now OPEN. The field
layer is plain Java in the app (com.gatesccnmaxromz.vpn.util.GenCompat,
control-flow flattened + string-obfuscated, no native code, no Play
Integrity, nothing device-bound), deobfuscated from the 8.8 APK:

  sealed = Base64url(crypt(Base64(AES-128-CBC/PKCS5, IV zero,
                            Caesar+7(plaintext)))))
  - server fields use the static GEN_SERVER_KEY, user fields the
    static GEN_USER_KEY (both 16 chars, recovered from <clinit>:
    byte arrays XORed with stringDecrypt(...) outputs);
  - Caesar shifts letters only (+7 sealing, -7 opening);
  - crypt() is a deterministic byte stream: xorshift32 (13/17/5)
    seeded with a static constant XORed with every deriveKey() byte
    (deriveKey: 9 bytes from a static seed table, state chained from
    167), keystream byte = state & 0xFF, key byte =
    deriveKey[(i + keystream) % 9]; opening is
    ((swapNibbles(in) - keystream) & 0xFF) ^ keyByte.
  - GEN_LEGACY_SERVER_KEY in the APK is a corrupted byte table whose
    UTF-8 decoding is not a valid AES key length, so the app's legacy
    attempt always fails and only the server key above ever opens a
    field; it is not reproduced here.

Verified live 2026-12-22 against the paired TeamHz sources (servers
Version 396, 42 servers; users Version 406, 1 user): 98/98 sealed
values open (ServerIP 38, SNI 22, Payload 9, DNS/SlowDNS, UDP, proxy,
V2Ray and the user credentials), 0 sealed, every value plausible
(IPs/hosts/SNI/payloads; a few legitimately empty). The card leaves
PARTIAL_CATALOG_IDS in the same tanda. TeamHz Plus keeps its own
partial entry for now (same paired catalog; applying this opener
there is a separate decision).

Honesty rule kept: any known connection field that still looks sealed
(Base64 shape, >= 32 chars) but does not open stays exactly as stored
and is reported in decryptionStatus (complete False, unresolvedFields,
locations capped at 100), so a future key rotation degrades to the
honest partial instead of fabricating data. No tokens, no cloud
route. The .sks file route and hexsecure:// text route stay
registered to their existing families and are not duplicated; no real
.sks/hexsecure sample yet.
"""
from __future__ import annotations

import base64
import json
import re

try:
    from decoders.Python.apps.TeamHz_Plus.server_catalog_decoder import (
        decode_catalog as _teamhz_decode_catalog,
    )
except ImportError:  # direct/local use beside the TeamHz_Plus folder
    import sys
    from pathlib import Path

    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "TeamHz_Plus"))
    from server_catalog_decoder import decode_catalog as _teamhz_decode_catalog  # type: ignore

# Static GenCompat keys recovered from the 8.8 APK <clinit>.
_GEN_SERVER_KEY = b"JotchuaZDevz105V"
_GEN_USER_KEY = b"najubustamanteb1"
_GEN_SHIFT = 7
_CRYPT_SEED = -1850982638
_DERIVE_SEED = (51, 127, 217, 69, 30, 105, 177, 48, 253)

# Connection fields the app seals (same lists the TeamHz decoder used
# to count them). Opening is attempted on any sealed-shaped string in
# the documents; only failures on these known fields count as sealed.
_SEALED_SERVER_FIELDS = (
    "ServerIP", "SNI", "Payload", "ServerUser", "ServerPass",
    "ProxyIP", "Nameserver", "Slowchave", "Slowdns",
    "udpserver", "udpbuffer", "v2rayJson",
)
_SEALED_USER_FIELDS = (
    "Username", "Password", "Obfs", "Auth", "ID", "Path",
)
_MAX_LOCATIONS = 100
_SEALED_SHAPE = re.compile(r"[A-Za-z0-9_+/=-]{32,}\Z")
_B64_SHAPE = re.compile(r"[A-Za-z0-9+/]+={0,2}\Z")


def _derive_key() -> bytes:
    """GenCompat.deriveKey(): 9-byte static key table, state from 167."""
    state = 167
    out = bytearray()
    for i, seed_byte in enumerate(_DERIVE_SEED):
        state = ((i * 17) + seed_byte) ^ state
        out.append((i * 13 + (seed_byte ^ state)) & 0xFF)
    return bytes(out)


def _xorshift32(value: int) -> int:
    value &= 0xFFFFFFFF
    value ^= (value << 13) & 0xFFFFFFFF
    value &= 0xFFFFFFFF
    value ^= value >> 17
    value ^= (value << 5) & 0xFFFFFFFF
    return value & 0xFFFFFFFF


def _crypt(data: bytes, decrypt: bool) -> bytes:
    """GenCompat.crypt(): deterministic xorshift byte stream."""
    key = _derive_key()
    state = _CRYPT_SEED & 0xFFFFFFFF
    for key_byte in key:
        state ^= key_byte
    out = bytearray()
    for i, in_byte in enumerate(data):
        state = _xorshift32(state)
        stream = state & 0xFF
        key_byte = key[(i + stream) % len(key)]
        if decrypt:
            swapped = ((in_byte << 4) | (in_byte >> 4)) & 0xFF
            out.append(((swapped - stream) & 0xFF) ^ key_byte)
        else:
            mixed = ((key_byte ^ in_byte) + stream) & 0xFF
            out.append(((mixed << 4) | (mixed >> 4)) & 0xFF)
    return bytes(out)


def _caesar(text: str, shift: int) -> str:
    """GenCompat Caesar: letters only; opening uses shift 26 - 7."""
    out = []
    for char in text:
        if "A" <= char <= "Z":
            out.append(chr((ord(char) + shift - 65) % 26 + 65))
        elif "a" <= char <= "z":
            out.append(chr((ord(char) + shift - 97) % 26 + 97))
        else:
            out.append(char)
    return "".join(out)


def _open_field(value: str, key: bytes) -> str:
    """One sealed field -> plaintext. Raises ValueError if it cannot open."""
    from Crypto.Cipher import AES
    from Crypto.Util.Padding import unpad

    try:
        raw = base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
        payload = _crypt(raw, True).decode("utf-8").strip()
    except (ValueError, UnicodeError):
        raise ValueError("field stream does not open") from None
    if not payload or not _B64_SHAPE.fullmatch(payload):
        raise ValueError("field payload is not Base64")
    try:
        cipher = AES.new(key, AES.MODE_CBC, iv=b"\0" * 16)
        plain = unpad(cipher.decrypt(base64.b64decode(payload)), 16)
        text = plain.decode("utf-8")
    except (ValueError, UnicodeError):
        raise ValueError("field AES layer does not open") from None
    text = _caesar(text, 26 - _GEN_SHIFT).strip()
    if any(ord(char) < 32 and char not in "\t\r\n" for char in text):
        raise ValueError("field plaintext is not printable")
    return text


def _seal_field(value: str, key: bytes) -> str:
    """Inverse of _open_field; synthetic vectors for tests only."""
    from Crypto.Cipher import AES
    from Crypto.Util.Padding import pad

    cipher = AES.new(key, AES.MODE_CBC, iv=b"\0" * 16)
    payload = base64.b64encode(
        cipher.encrypt(pad(_caesar(value, _GEN_SHIFT).encode("utf-8"), 16))
    )
    return base64.urlsafe_b64encode(_crypt(payload, False)).decode("ascii")


def _open_document(doc, key: bytes, known_fields, prefix: str,
                   sealed: list) -> None:
    """Open every sealed-shaped string in place; record known failures."""
    if isinstance(doc, dict):
        for field, value in list(doc.items()):
            if isinstance(value, str) and _SEALED_SHAPE.fullmatch(value):
                try:
                    doc[field] = _open_field(value, key)
                except ValueError:
                    if field in known_fields:
                        sealed.append("%s.%s" % (prefix, field))
            else:
                _open_document(value, key, known_fields,
                               "%s.%s" % (prefix, field), sealed)
    elif isinstance(doc, list):
        for index, value in enumerate(doc):
            _open_document(value, key, known_fields,
                           "%s[%d]" % (prefix, index), sealed)


def decode_catalog(data: bytes) -> dict:
    result = _teamhz_decode_catalog(data)
    result["provider"] = "crissenhz-servers"
    catalogs = result.get("catalogs") or {}
    sealed: list = []
    _open_document(catalogs.get("servers") or {}, _GEN_SERVER_KEY,
                   _SEALED_SERVER_FIELDS, "servers", sealed)
    _open_document(catalogs.get("users") or {}, _GEN_USER_KEY,
                   _SEALED_USER_FIELDS, "users", sealed)
    if sealed:
        result["decryptionStatus"] = {
            "complete": False,
            "unresolvedFields": len(sealed),
            "locations": sealed[:_MAX_LOCATIONS],
        }
    else:
        result.pop("decryptionStatus", None)
    return result


def run(data: bytes) -> str:
    result = decode_catalog(data)
    servers = result["catalogs"]["servers"]
    if not isinstance(servers.get("Version"), (str, int)) or not str(servers.get("Version")):
        raise ValueError("CrissenHz Servers catalog has no Version")
    if not isinstance(servers.get("Servers"), list) or not servers["Servers"]:
        raise ValueError("CrissenHz Servers catalog produced no servers")
    return json.dumps(result, ensure_ascii=False, indent=2) + "\n"
