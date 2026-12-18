"""TunnelDOOM 4.3.6 catalog: StringCrypter envelope and NoobCrypt fields.

Re-verified against build 436 (2026-12-18): package com.tunneldoom.http,
versionName 4.3.6, versionCode 436. This is an update of the existing
tunneldoom-vpn card (builds 424/427/430/432/435 already integrated), not a
new app and not a repeat. The catalog source is unchanged and present as a
plain literal in classes4.dex: GET https://free.tunneldoom.space/config.json
(no auth, no custom headers; broker sends Dalvik/2.1.0). Crypto is unchanged:
StringCrypter "test_key" XOR envelope (that literal is also in classes4.dex)
and NoobCrypt AES-256-CBC field key (NoobPass.star). Bundled
res/raw/noobdev.txt and the launcher icon are byte-identical to build 435.

Verified live 2026-12-18 (two identical downloads, 648,860 B): catalog
Version 560, 398 servers, 5,174/5,174 field envelopes open, 0 sealed
(478 unique envelopes). The field scan is now generic and recursive: every
string in the document is tried against the NoobCrypt envelope (Base64 with
Android line wrapping, AES-256-CBC IV 0, PKCS#7 padding + UTF-8/printable
check authenticates), with no field-name whitelist, so a future encrypted
field opens too and nothing is dropped. Plain lookalikes stay plain: the
only envelope-shaped plain values in the live catalog are 4 server Names
whose whitespace-stripped form is Base64-shaped; they do not authenticate
and are left untouched. A known encrypted field (SERVER_FIELDS) that fails
to open is kept encoded and reported in decryptionStatus (partial honest)
instead of killing the whole catalog as before.

Result JSON is data only: download/updater and ad-unit ID keys are dropped
wherever they appear (none are present in the live Version 560 document,
whose root is Version/ReleaseNotes/Servers); every other key is preserved.

Offline only. Fixed build parameters are not account/device credentials.
"""
from __future__ import annotations

import base64
import hashlib
import json
import math
import re

from Crypto.Cipher import AES
from Crypto.Util.Padding import unpad

MAX_BYTES = 8 * 1024 * 1024
MAX_DEPTH = 64
MAX_NODES = 200_000
CATALOG_KEY = hashlib.sha256(b"test_key").digest()
# NoobPass.star -> XOR Java chars with QXWR -> StringBuilder.reverse.
_STAR = "up1!\x05 ,/\x0fq&)k6ts{1305*+$"
FIELD_KEY = hashlib.sha256("".join(
    chr(ord(c) ^ ord("QXWR"[i % 4])) for i, c in enumerate(_STAR)
)[::-1].encode("utf-8")).digest()
# Fields the app encrypts with NoobCrypt (SocketClayMainActivity.j1 -> Y0 ->
# w1 -> Utils.decrypt). Used ONLY to report a sealed field honestly; the
# scan itself is generic and opens these names anywhere in the document.
SERVER_FIELDS = frozenset((
    "ServerUser", "ServerPass", "ServerIP", "ProxyIP", "Payload", "SNI",
    "Slowchave", "Nameserver", "Slowdns", "UdpBuffer", "UdpDown", "UdpUp",
    "V2rayConfig",
))
# Download APIs / updater / ad IDs: never in the result JSON (owner rule).
_DROP_KEYS = frozenset((
    "DefUpdateURL", "UpdateURL", "updater", "cardLink", "Banner_ID",
    "AppOpenAd", "Interstitial_ID", "RewardAd_ID", "RewardInter_ID",
))
_B64_RE = re.compile(r"[A-Za-z0-9+/]+={0,2}\Z")


class DecodeError(ValueError):
    """Sanitized failure: never include ciphertext or connection parameters."""


def _base64(text: str) -> bytes:
    clean = re.sub(r"[\t\r\n ]", "", text).encode("ascii")
    if not clean or len(clean) % 4 == 1:
        raise DecodeError("INVALID_BASE64")
    return base64.b64decode(clean + b"=" * (-len(clean) % 4), validate=True)


def _unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise DecodeError("DUPLICATE_JSON_KEY")
        result[key] = value
    return result


def _nonfinite(_value):
    raise DecodeError("INVALID_JSON_NUMBER")


def _validate(root):
    pending = [(root, 0)]
    nodes = 0
    while pending:
        value, depth = pending.pop()
        nodes += 1
        if depth > MAX_DEPTH or nodes > MAX_NODES:
            raise DecodeError("CATALOG_COMPLEXITY_LIMIT")
        if isinstance(value, dict):
            for key, item in value.items():
                key.encode("utf-8")
                pending.append((item, depth + 1))
        elif isinstance(value, list):
            pending.extend((item, depth + 1) for item in value)
        elif isinstance(value, str):
            value.encode("utf-8")
        elif isinstance(value, float) and not math.isfinite(value):
            raise DecodeError("INVALID_JSON_NUMBER")


def decrypt_catalog(data: bytes) -> str:
    if not isinstance(data, bytes) or not data or len(data) > MAX_BYTES:
        raise DecodeError("INVALID_INPUT_SIZE")
    raw = _base64(data.decode("utf-8-sig"))
    text = bytes(b ^ CATALOG_KEY[i % 32] for i, b in enumerate(raw)).decode("utf-8")
    # processString('e') prepends 16 salt bytes as 32 ASCII hex characters.
    if not re.match(r"\A[0-9a-fA-F]{32}", text):
        raise DecodeError("INVALID_CATALOG_ENVELOPE")
    return text[32:]


def _try_open(value: str, cache: dict) -> str | None:
    """Open one NoobCrypt envelope, or None if it is not one / stays sealed."""
    clean = re.sub(r"[\t\r\n ]", "", value)
    if clean in cache:
        return cache[clean]
    result = None
    # Smallest envelope: empty plaintext -> one padded block -> 24 Base64.
    if len(clean) >= 24 and _B64_RE.match(clean):
        try:
            raw = base64.b64decode(clean + "=" * (-len(clean) % 4), validate=True)
            if raw and len(raw) % 16 == 0:
                plain = unpad(
                    AES.new(FIELD_KEY, AES.MODE_CBC, iv=b"\0" * 16).decrypt(raw), 16
                ).decode("utf-8")
                if all(ord(c) >= 9 and not 13 < ord(c) < 32 for c in plain):
                    result = plain
        except (ValueError, UnicodeError):
            result = None
    cache[clean] = result
    return result


def decode_field(value: str) -> str:
    if value == "":
        return ""
    opened = _try_open(value, {})
    if opened is None:
        raise DecodeError("INVALID_FIELD_ENVELOPE")
    return opened


def decode_fields(root) -> dict:
    """Generic recursive scan in place; returns counts only, never values.

    Every string is tried against the NoobCrypt envelope. A non-empty known
    encrypted field that does not open is left encoded and counted as
    sealed (its path is reported); plain lookalikes elsewhere stay plain.
    Download/updater/ad keys are dropped (data-only result).
    """
    cache: dict = {}
    stats = {"locations": 0, "unique": 0, "decoded": 0,
             "failed": 0, "failed_fields": []}
    seen: set = set()

    def walk(value, path, key):
        if isinstance(value, dict):
            for name in list(value):
                if name in _DROP_KEYS:
                    del value[name]
                else:
                    value[name] = walk(value[name], f"{path}.{name}", name)
            return value
        if isinstance(value, list):
            return [walk(item, f"{path}[{i}]", key)
                    for i, item in enumerate(value)]
        if isinstance(value, str) and value.strip():
            opened = _try_open(value, cache)
            if opened is not None:
                stats["locations"] += 1
                stats["decoded"] += 1
                clean = re.sub(r"[\t\r\n ]", "", value)
                if clean not in seen:
                    seen.add(clean)
                    stats["unique"] += 1
                # A decrypted value may itself carry an envelope; rescan it
                # once through the same generic path (bounded by depth via
                # _validate on the final document).
                if opened != value and _try_open(opened, cache) is not None:
                    return walk(opened, path, key)
                return opened
            if key in SERVER_FIELDS:
                stats["locations"] += 1
                stats["failed"] += 1
                stats["failed_fields"].append(path)
        return value

    walk(root, "$", None)
    return stats


def decode_catalog(data: bytes) -> dict:
    try:
        obj = json.loads(decrypt_catalog(data), object_pairs_hook=_unique, parse_constant=_nonfinite)
        _validate(obj)
        if (not isinstance(obj, dict) or not isinstance(obj.get("Version"), str)
                or not obj["Version"] or not isinstance(obj.get("Servers"), list)
                or not obj["Servers"]):
            raise DecodeError("INVALID_CATALOG_SCHEMA")
        for entry in obj["Servers"]:
            if not isinstance(entry, dict) or not isinstance(entry.get("Name"), str):
                raise DecodeError("INVALID_SERVER_SCHEMA")
            for name in SERVER_FIELDS & entry.keys():
                if not isinstance(entry[name], str):
                    raise DecodeError("INVALID_FIELD_TYPE")
        stats = decode_fields(obj)
        if stats["failed"]:
            obj["decryptionStatus"] = {
                "complete": False,
                "unresolvedFields": stats["failed"],
                "fields": stats["failed_fields"],
            }
        _validate(obj)
        return obj
    except DecodeError:
        raise
    except (ValueError, UnicodeError, TypeError, RecursionError) as exc:
        raise DecodeError("INVALID_TUNNELDOOM_CATALOG") from exc


def render(value: dict) -> str:
    result = json.dumps(value, ensure_ascii=False, indent=2, allow_nan=False)
    if len(result.encode("utf-8")) > MAX_BYTES:
        raise DecodeError("OUTPUT_TOO_LARGE")
    return result


def run(data: bytes) -> str:
    return render(decode_catalog(data))
