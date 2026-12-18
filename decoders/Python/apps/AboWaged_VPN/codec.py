"""AboWaged VPN 1.0 (com.modev.vpn, versionCode 1) formats.

Offline only. Custom catalog XXTEA, catalog/server CBC (J), exported-profile
CBC, profile-field CFB128 (F), and the separate UDP picker's decimal UTF-16
strings. Passwords in MyPass are application locks, never input to these
ciphers.

Revalidated 2026-12-18 against CAT 143: the supplied APKS carries a
base.apk byte-identical to the integrated build (repetition, no new card,
no count change), and the live catalog (Version 4.8.7, 12 Servers /
254 Tweaks) still opens completely. Field decoding is a generic recursive
scan with no whitelist: every envelope-shaped string anywhere in the
document is tried (catalog: J/CBC-shaped only, which is the catalog field
cipher in the APK; profile: J first, then F), nested JSON strings are
scanned inside, and nothing is dropped except download APIs / ad IDs
(DefUpdateURL, updater, cardLink and the five ad-unit fields), which never
belong in a result. An envelope that does not open stays encoded and is
reported in decryptionStatus (partial honest), never as false success.
Plain Base64-looking values that are not envelope-shaped (e.g. the Tweaks
Flag "noob") are data and stay untouched.
"""
from __future__ import annotations

import base64
import hashlib
import json
import math
import re
import struct

from Crypto.Cipher import AES
from Crypto.Util.Padding import unpad

MAX_BYTES = 8 * 1024 * 1024
MAX_DEPTH = 64
MASK = 0xffffffff
CATALOG_DELTA = (-1703701580) & MASK
# Literal string, NOT the Java expression it resembles. Dalvik truncates to 16.
CATALOG_KEY = b"new String(new byte[]{72,101,120,88,86,80,78,80,97,115,115})"[:16]
FIELD_IV = bytes.fromhex("0123456789abcdef1032547698badcfe")
# Shared format constants from libwg-pro.so, not caller/device credentials.
J_KEY = hashlib.sha256(
    b"AESCBCcrptor;Java/com/jztunnel_vpn_libandroid.so_:crypto_NativeCrypto/"
    b"Fdecrypt/(Ljava/lang/String;Ljava/lang/Strin"
).digest()
F_KEY = hashlib.sha256(
    b"(Ljava/lang/String;Ljava/lang/String)https://;t.me/noobdev24"
).digest()

# Download APIs / ad IDs: never in the result JSON (owner rule).
DROP_KEYS = frozenset({
    "DefUpdateURL", "updater", "cardLink", "Banner_ID", "AppOpenAd",
    "Interstitial_ID", "RewardAd_ID", "RewardInter_ID",
})

_B64_RE = re.compile(r"[A-Za-z0-9+/]+={0,2}\Z")
_DECIMAL_RE = re.compile(r"[+-]?[0-9]{1,11}(,[+-]?[0-9]{1,11})+,?\Z")


class DecodeError(ValueError):
    """Sanitized errors, without plaintext, ciphertext or credential values."""


def _base64(value: str) -> bytes:
    try:
        compact = re.sub(r"[ \t\r\n]", "", value).encode("ascii")
        if not compact or len(compact) > MAX_BYTES or len(compact) % 4:
            raise ValueError
        return base64.b64decode(compact, validate=True)
    except (ValueError, UnicodeError) as exc:
        raise DecodeError("Base64 inválido.") from exc


def _input(data: bytes) -> str:
    if not isinstance(data, bytes) or not data or len(data) > MAX_BYTES:
        raise DecodeError("Entrada vacía o superior a 8 MiB.")
    try:
        return data.decode("utf-8-sig").strip()
    except UnicodeError as exc:
        raise DecodeError("Entrada UTF-8 inválida.") from exc


def _unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise DecodeError("Claves JSON duplicadas.")
        result[key] = value
    return result


def _constant(_value):
    raise DecodeError("Número JSON no finito.")


def _validate(value):
    pending, count = [(value, 0)], 0
    while pending:
        item, depth = pending.pop()
        count += 1
        if depth > MAX_DEPTH or count > 1_000_000:
            raise DecodeError("Complejidad JSON superior al límite.")
        if isinstance(item, dict):
            pending.extend((v, depth + 1) for v in item.values())
            pending.extend((k, depth + 1) for k in item)
        elif isinstance(item, list):
            pending.extend((v, depth + 1) for v in item)
        elif isinstance(item, float) and not math.isfinite(item):
            raise DecodeError("Número JSON fuera de rango.")
        elif isinstance(item, str):
            item.encode("utf-8")
    return value


def _json(data):
    try:
        return _validate(json.loads(data, object_pairs_hook=_unique, parse_constant=_constant))
    except (ValueError, UnicodeError, RecursionError) as exc:
        raise DecodeError("JSON inválido.") from exc


def decrypt_catalog_bytes(data: bytes) -> bytes:
    """Original Dalvik variant: LE words, custom delta, last-word length."""
    raw = _base64(_input(data))
    if len(raw) < 8 or len(raw) % 4:
        raise DecodeError("Bloques XXTEA inválidos.")
    values = list(struct.unpack(f"<{len(raw) // 4}I", raw))
    key = struct.unpack("<4I", CATALOG_KEY)
    rounds = 6 + 52 // len(values)
    total, y = (rounds * CATALOG_DELTA) & MASK, values[0]

    def mx(y, z, position, e):
        return ((((z >> 5) ^ (y << 2)) + ((y >> 3) ^ (z << 4))) ^
                ((total ^ y) + (key[(position & 3) ^ e] ^ z))) & MASK

    for _ in range(rounds):
        e = (total >> 2) & 3
        for position in range(len(values) - 1, 0, -1):
            values[position] = (values[position] - mx(y, values[position - 1], position, e)) & MASK
            y = values[position]
        values[0] = (values[0] - mx(y, values[-1], 0, e)) & MASK
        y = values[0]
        total = (total - CATALOG_DELTA) & MASK
    size = values[-1]
    if not len(raw) - 7 <= size <= len(raw) - 4:
        raise DecodeError("Longitud XXTEA inválida.")
    return struct.pack(f"<{len(values)}I", *values)[:size]


def _aes(value: str, key: bytes, *, cfb=False, iv=FIELD_IV) -> str:
    if value == "":
        return ""
    try:
        raw = _base64(value)
        if cfb:
            plain = AES.new(key, AES.MODE_CFB, iv=iv, segment_size=128).decrypt(raw)
        else:
            if not raw or len(raw) % 16:
                raise ValueError
            plain = unpad(AES.new(key, AES.MODE_CBC, iv=iv).decrypt(raw), 16)
        return plain.decode("utf-8")
    except (ValueError, UnicodeError) as exc:
        raise DecodeError("Contenido cifrado incompatible.") from exc


def decrypt_j(value: str) -> str:
    return _aes(value, J_KEY)


def decrypt_f(value: str) -> str:
    return _aes(value, F_KEY, cfb=True)


def _fields(obj, names, method):
    """Legacy helper kept for the UDP schema fields and old tests."""
    result = dict(obj)
    for key in names:
        if key not in obj or obj[key] is None:
            continue
        if not isinstance(obj[key], str):
            raise DecodeError("Campo cifrado de tipo incompatible.")
        result[key] = method(obj[key])
    return result


def _printable(text: str) -> bool:
    return all(c.isprintable() or c in "\n\r\t" for c in text)


def _envelope_raw(value):
    """Decoded bytes if value is canonical Base64, else None."""
    if not isinstance(value, str) or len(value) < 4 or len(value) % 4:
        return None
    if not _B64_RE.match(value):
        return None
    try:
        raw = base64.b64decode(value, validate=True)
    except ValueError:
        return None
    if base64.b64encode(raw).decode("ascii") != value:
        return None
    return raw


def _open_envelope(value, methods):
    """(is_envelope, plaintext_or_None) for one string.

    J is CBC: only CBC-shaped values (decoded length >= 16, multiple of
    16) count as envelopes, and PKCS#7 padding authenticates the attempt.
    F is CFB128 with no MAC: any canonical Base64 value is an envelope
    candidate and UTF-8 + printable is the check the app itself relies on.
    """
    raw = _envelope_raw(value)
    if raw is None:
        return False, None
    cbc_shaped = len(raw) >= 16 and len(raw) % 16 == 0
    if "J" in methods and cbc_shaped:
        try:
            text = decrypt_j(value)
            if _printable(text):
                return True, text
        except DecodeError:
            pass
    if "F" in methods:
        try:
            text = decrypt_f(value)
            if _printable(text):
                return True, text
        except DecodeError:
            pass
        return True, None
    return cbc_shaped, None


def scan_fields(document, methods):
    """Generic recursive scan: open every field envelope, no whitelist.

    Every key is preserved except DROP_KEYS (download APIs / ad IDs).
    A decrypted (or plain) string that is itself a JSON object/array
    string is scanned inside and re-serialized only if something inside
    opened, preserving its string type. Returns (document, stats) with
    counts/locations only, never credential values.
    """
    stats = {"locations": 0, "unique": 0, "decoded": 0, "failed": 0,
             "failed_fields": []}
    cache = {}

    def open_cached(value):
        if value not in cache:
            cache[value] = _open_envelope(value, methods)
            stats["unique"] += 1
        return cache[value]

    def walk(node, where, envelope=True):
        if isinstance(node, dict):
            return {name: walk(value, f"{where}.{name}" if where else str(name))
                    for name, value in node.items() if name not in DROP_KEYS}
        if isinstance(node, list):
            return [walk(value, f"{where}[{index}]")
                    for index, value in enumerate(node)]
        if isinstance(node, str) and node:
            if envelope:
                is_envelope, opened = open_cached(node)
                if is_envelope:
                    stats["locations"] += 1
                    if opened is None:
                        stats["failed_fields"].append(where)
                        return node
                    stats["decoded"] += 1
                    return walk(opened, where, envelope=False)
            stripped = node.strip()
            if stripped[:1] in ("{", "["):
                try:
                    inner = _json(stripped)
                except DecodeError:
                    return node
                if isinstance(inner, (dict, list)):
                    before = stats["decoded"]
                    scanned = walk(inner, where)
                    if stats["decoded"] != before:
                        return json.dumps(scanned, ensure_ascii=False,
                                          separators=(",", ":"),
                                          allow_nan=False)
            return node
        return node

    result = walk(document, "")
    stats["failed_fields"] = sorted(set(stats["failed_fields"]))
    stats["failed"] = len(stats["failed_fields"])
    return result, stats


def _with_status(document, stats):
    if stats["failed"] and isinstance(document, dict):
        document = dict(document)
        document["decryptionStatus"] = {
            "complete": False,
            "unresolvedFields": stats["failed"],
            "locations": stats["failed_fields"],
        }
    return document


def decode_catalog_with_stats(data: bytes):
    obj = _json(decrypt_catalog_bytes(data))
    if (not isinstance(obj, dict) or not isinstance(obj.get("Version"), str) or
            any(not isinstance(obj.get(k), list) for k in ("Servers", "Tweaks")) or
            not (obj["Servers"] or obj["Tweaks"])):
        raise DecodeError("Esquema de catálogo incompatible.")
    if any(not isinstance(item, dict) or not isinstance(item.get("Name"), str)
           for section in ("Servers", "Tweaks") for item in obj[section]):
        raise DecodeError("Registro de catálogo incompatible.")
    result, stats = scan_fields(obj, ("J",))
    return _validate(_with_status(result, stats)), stats


def decode_catalog(data: bytes) -> dict:
    return decode_catalog_with_stats(data)[0]


def _profile_key() -> bytes:
    seed = hashlib.sha256(b"C3sNbUKg92mKwhxQObxKpA==").digest()
    text = _aes("lQ+t8x63PO1wN4B7vFjgfA==", seed, iv=bytes(16))
    return hashlib.sha256(text.encode("utf-8")).digest()


def decode_file_with_stats(data: bytes):
    obj = _json(_aes(_input(data), _profile_key(), iv=bytes(16)))
    if (not isinstance(obj, dict) or "Servers" in obj or "Tweaks" in obj or
            type(obj.get("NoobDev")) is not int or type(obj.get("TunnelType")) is not int or
            not isinstance(obj.get("Payload"), str) or
            not isinstance(obj.get("isPassON"), bool) or not isinstance(obj.get("MyPass"), str)):
        raise DecodeError("Esquema de archivo .awg incompatible.")
    if "Server" in obj and obj["Server"] is not None and not isinstance(obj["Server"], str):
        raise DecodeError("Servidor exportado de tipo incompatible.")
    # Profile fields are F; the nested Server JSON string carries J fields.
    # The generic scan tries J (padding-authenticated) before F everywhere.
    result, stats = scan_fields(obj, ("J", "F"))
    return _validate(_with_status(result, stats)), stats


def decode_file(data: bytes) -> dict:
    return decode_file_with_stats(data)[0]


def _decimal_chars(text: str) -> str:
    if not isinstance(text, str) or len(text) > MAX_BYTES:
        raise DecodeError("Cadena UDP inválida.")
    try:
        parts = text.rstrip(",").split(",")  # Java String.split drops trailing empties.
        if any(not re.fullmatch(r"[+-]?[0-9]{1,11}", p) for p in parts):
            raise ValueError
        values = [int(p) for p in parts]
        if any(not -2147483648 <= v <= 2147483647 for v in values):
            raise ValueError
        return b"".join(struct.pack("<H", v & 65535) for v in values).decode("utf-16-le")
    except (ValueError, UnicodeError) as exc:
        raise DecodeError("Cadena decimal UTF-16 incompatible.") from exc


def decode_udp_with_stats(data: bytes):
    obj = _json(_input(data))
    if not isinstance(obj, list) or not obj or any(
            not isinstance(v, dict) or not isinstance(v.get("UDPserver"), str) or
            any(not isinstance(v.get(k), str) for k in ("obfs", "auth")) for v in obj):
        raise DecodeError("Esquema UDP incompatible.")
    stats = {"locations": 0, "unique": 0, "decoded": 0, "failed": 0,
             "failed_fields": []}

    def walk(node, where):
        if isinstance(node, dict):
            return {name: walk(value, f"{where}.{name}" if where else str(name))
                    for name, value in node.items() if name not in DROP_KEYS}
        if isinstance(node, list):
            return [walk(value, f"{where}[{index}]")
                    for index, value in enumerate(node)]
        if isinstance(node, str) and _DECIMAL_RE.match(node):
            stats["locations"] += 1
            stats["unique"] += 1
            opened = _decimal_chars(node)  # raises: never false success
            stats["decoded"] += 1
            return opened
        return node

    return _validate(walk(obj, "")), stats


def decode_udp(data: bytes) -> list:
    return decode_udp_with_stats(data)[0]


def render(value) -> str:
    try:
        text = json.dumps(_validate(value), ensure_ascii=False, indent=2, allow_nan=False)
        if len(text.encode("utf-8")) > MAX_BYTES:
            raise DecodeError("Salida superior a 8 MiB.")
        return text
    except (UnicodeError, RecursionError) as exc:
        raise DecodeError("JSON de salida inválido.") from exc
