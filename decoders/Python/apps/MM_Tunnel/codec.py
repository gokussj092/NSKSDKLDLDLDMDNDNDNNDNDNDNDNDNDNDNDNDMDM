"""MM Tunnel builds 45/47/58: source-confirmed Argon2id/AES-GCM envelopes.

No Android/SO, user password, network, clock or device identity is needed.
Only authentic inner fields are returned; malformed protected fields fail closed.
"""
from __future__ import annotations

import base64
import binascii
import json
import math
import re

from argon2.low_level import Type, hash_secret_raw
from Crypto.Cipher import AES

MAX_BYTES = 8 * 1024 * 1024
MAX_FIELDS = 8192
FILE_SECRET = b"iOi/hqT/TocUv0UbDImfWPGR1mfSdzzX"
FIELD_SECRET = b"NewDecryptLibPassword"
FIELD_SECRET_NEW = b"DONJLazEv8JDnaBQuS/qqbH37sfIdRT2"
TOP_FIELDS = frozenset({
    "DefOVPNUser", "DefOVPNPass", "HysteriaUser", "HysteriaOBFS", "DefaultOVPNCert",
})
SERVER_FIELDS = frozenset({
    "ServerIPHost", "OVPNUser", "OVPNPass", "UDP_obfs", "UDP_user", "CustomCertificate",
    "SlowDNSHost", "SlowDNSKey", "V2rayUUID", "H2pass", "TrojanPass", "V2rayPath",
})
NETWORK_FIELDS = frozenset({
    "Payload", "CustomProxy", "SNI", "V2rayConfig", "BugDNS", "V2rayAddress",
    "V2rayHost", "V2raySNI",
})
PROTECTED_FIELDS = TOP_FIELDS | SERVER_FIELDS | NETWORK_FIELDS


class DecodeError(ValueError):
    pass


def input_text(data: bytes) -> str:
    if not isinstance(data, bytes) or not data or len(data) > MAX_BYTES:
        raise DecodeError("INVALID_INPUT")
    try:
        text = data.decode("utf-8-sig").strip()
    except UnicodeError as exc:
        raise DecodeError("INVALID_UTF8") from exc
    if not text:
        raise DecodeError("INVALID_INPUT")
    return text


def _pairs(items):
    result = {}
    for key, value in items:
        if key in result:
            raise DecodeError("DUPLICATE_JSON_KEY")
        result[key] = value
    return result


def _json(text):
    def invalid(_):
        raise DecodeError("INVALID_JSON")
    try:
        obj = json.loads(text, object_pairs_hook=_pairs, parse_constant=invalid)
        # Validate UTF-8, finite numbers and nesting, including escaped surrogates.
        render(obj).encode("utf-8")
        return obj
    except (ValueError, UnicodeError, RecursionError) as exc:
        raise DecodeError("INVALID_JSON") from exc


def render(obj) -> str:
    return json.dumps(obj, ensure_ascii=False, indent=2, allow_nan=False)


def _base64(text: str) -> bytes:
    # Go StdEncoding ignores CR/LF, but not arbitrary whitespace or URL-safe data.
    text = text.replace("\r", "").replace("\n", "")
    try:
        raw = base64.b64decode(text, validate=True)
    except (ValueError, binascii.Error) as exc:
        raise DecodeError("INVALID_BASE64") from exc
    if len(raw) < 44 or len(raw) > MAX_BYTES:
        raise DecodeError("INVALID_ENVELOPE")
    return raw


def _open_with_secret(text: str, secret: bytes, memory_cost: int = 16384) -> str:
    if not isinstance(text, str) or len(text) > MAX_BYTES:
        raise DecodeError("INVALID_INPUT")
    raw = _base64(text)
    salt, nonce = raw[:16], raw[16:28]
    key = hash_secret_raw(secret, salt, time_cost=3, memory_cost=memory_cost,
                          parallelism=1, hash_len=32, type=Type.ID, version=19)
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    cipher.update(salt)
    try:
        return cipher.decrypt_and_verify(raw[28:-16], raw[-16:]).decode("utf-8")
    except (ValueError, UnicodeError) as exc:
        raise DecodeError("AUTHENTICATION_FAILED") from exc


def open_envelope(text: str, *, exported: bool = False) -> str:
    if not isinstance(text, str) or len(text) > MAX_BYTES:
        raise DecodeError("INVALID_INPUT")
    if exported:
        # Encrypt inserts one random ASCII letter at byte index 3 AFTER Base64.
        if len(text) < 4 or text[3] not in "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ":
            raise DecodeError("INVALID_EXPORT_MARKER")
        text = text[:3] + text[4:]
        # Build 58: same FILE_SECRET, Argon2id memory 16384 -> 1024 KiB.
        combos = ((FILE_SECRET, 1024), (FILE_SECRET, 16384))
    else:
        # Build 58 field/asset key FIELD_SECRET_NEW at m=1024; old fallback.
        combos = ((FIELD_SECRET_NEW, 1024), (FIELD_SECRET, 16384))
    last = None
    for secret, memory_cost in combos:
        try:
            return _open_with_secret(text, secret, memory_cost)
        except DecodeError as exc:
            last = exc
    raise last


def _envelope_shaped(value, field=None) -> bool:
    # Plaintext is permitted by Hometab.Companion.a, but only values without
    # envelope shape stay plaintext. A shaped Base64 value anywhere in the
    # document is an EO field envelope and must open; see decode_fields.
    if not isinstance(value, str):
        return False
    normalized = value.replace("\r", "").replace("\n", "")
    if len(normalized) < 60 or len(normalized) % 4:
        return False
    if field == "SlowDNSKey" and re.fullmatch(r"[0-9a-fA-F]{64}", normalized):
        return False
    if field == "V2rayUUID" and len(normalized) <= 76:
        return False
    return bool(re.fullmatch(r"[A-Za-z0-9+/]*={0,2}", normalized))


def decode_fields(obj, *, profile=False):
    """Decrypt every field envelope in the document, preserving all keys.

    The profile (.mmt) route merges top, server and network fields into one
    record, so restricting decryption to NETWORK_FIELDS left server/top
    values encrypted. Instead, every envelope-shaped string anywhere in the
    structure (TOP_FIELDS | SERVER_FIELDS | NETWORK_FIELDS and any other
    field, nested or not) is opened. No key is dropped, added or reordered.
    A shaped value that does not authenticate fails closed with its field
    path (never its value): no encrypted field is left in the result
    silently, and no partial document is returned.
    """
    # Cache is private to this document. No decoded credentials survive a request.
    cache = {}
    nodes = 0

    def validate(value, depth=0):
        nonlocal nodes
        nodes += 1
        if depth > 48 or nodes > 200000:
            raise DecodeError("JSON_LIMIT")
        if isinstance(value, dict):
            for v in value.values():
                validate(v, depth + 1)
        elif isinstance(value, list):
            for v in value:
                validate(v, depth + 1)
        if isinstance(value, float) and not math.isfinite(value):
            raise DecodeError("INVALID_JSON")

    def open_cached(value, path):
        normalized = value.replace("\r", "").replace("\n", "")
        if normalized not in cache:
            if len(cache) >= MAX_FIELDS:
                raise DecodeError("FIELD_LIMIT")
            try:
                cache[normalized] = open_envelope(value)
            except DecodeError as exc:
                raise DecodeError(f"FIELD_DECRYPT_FAILED:{path}") from exc
        return cache[normalized]

    def walk(value, path, field=None):
        if isinstance(value, dict):
            return {key: walk(item, f"{path}/{key}", key) for key, item in value.items()}
        if isinstance(value, list):
            return [walk(item, f"{path}[{index}]", field) for index, item in enumerate(value)]
        if _envelope_shaped(value, field):
            clear = open_cached(value, path)
            # A decrypted value may itself be a nested envelope; open it too.
            # Decrypted plaintext that merely looks like Base64 (for example a
            # certificate body) does not authenticate and is kept as clear.
            for _ in range(4):
                if not _envelope_shaped(clear):
                    break
                try:
                    clear = open_cached(clear, path)
                except DecodeError:
                    break
            return clear
        return value

    validate(obj)
    result = walk(obj, "")
    # Final audit: no envelope-shaped value from the source document may
    # remain. walk() either opened it or raised, so this only guards
    # against future edits weakening that contract.
    def audit(source, decoded, path, field=None):
        if isinstance(source, dict):
            if list(source) != list(decoded):
                raise DecodeError(f"FIELD_AUDIT_FAILED:{path}")
            for key in source:
                audit(source[key], decoded[key], f"{path}/{key}", key)
        elif isinstance(source, list):
            if len(source) != len(decoded):
                raise DecodeError(f"FIELD_AUDIT_FAILED:{path}")
            for index, item in enumerate(source):
                audit(item, decoded[index], f"{path}[{index}]", field)
        elif _envelope_shaped(source, field) and decoded == source:
            raise DecodeError(f"FIELD_AUDIT_FAILED:{path}")

    audit(obj, result, "")
    return result


def _open_document(text: str) -> str:
    # Exported .mmt: Encrypt (FILE_SECRET) plus the marker letter. The app
    # import path also accepts EO/DO (FIELD_SECRET) without a marker, and
    # catalog-shaped documents use either secret without a marker. Try every
    # authenticated combination; the GCM tag decides, never a guess.
    attempts = (
        lambda: open_envelope(text, exported=True),
        lambda: open_envelope(text),
        lambda: _open_with_secret(text, FILE_SECRET, 1024),
        lambda: _open_with_secret(text, FILE_SECRET, 16384),
        lambda: _open_with_secret(text[:3] + text[4:], FIELD_SECRET_NEW, 1024)
        if len(text) > 3 else (_ for _ in ()).throw(DecodeError("INVALID_INPUT")),
        lambda: _open_with_secret(text[:3] + text[4:], FIELD_SECRET, 16384)
        if len(text) > 3 else (_ for _ in ()).throw(DecodeError("INVALID_INPUT")),
    )
    last_error = None
    for attempt in attempts:
        try:
            return attempt()
        except DecodeError as exc:
            last_error = exc
    raise last_error


def decode_file(data: bytes):
    text = input_text(data)
    if text.startswith("{"):
        obj = _json(text)
    else:
        # ConfigFileParser first calls parseConfig (Encrypt) then DO (EO).
        obj = _json(_open_document(text))
    if (not isinstance(obj, dict) or not isinstance(obj.get("Name"), str)
            or not isinstance(obj.get("TunnelType"), str)):
        raise DecodeError("INVALID_MM_PROFILE")
    return decode_fields(obj, profile=True)


def decode_catalog(data: bytes):
    text = input_text(data)
    if text.startswith("{"):
        obj = _json(text)
    else:
        # Bundled catalog uses EO/DO; the fixed updater uses Encrypt/decrypt.
        obj = _json(_open_document(text))
    if (not isinstance(obj, dict) or not isinstance(obj.get("Version"), str)
            or not all(isinstance(obj.get(k), list) for k in ("Servers", "Networks"))
            or not all(isinstance(v, dict) for k in ("Servers", "Networks") for v in obj[k])):
        raise DecodeError("INVALID_MM_CATALOG")
    return decode_fields(obj)
