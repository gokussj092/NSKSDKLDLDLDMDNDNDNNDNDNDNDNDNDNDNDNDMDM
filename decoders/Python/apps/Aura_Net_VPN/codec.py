#!/usr/bin/env python3
"""Aura Net VPN v1.11.06.4 (24): catálogo y perfiles, sin root ni APK.

Standalone Python 3.10+; pip install argon2-cffi pycryptodome.
Only download()/the explicit CLI remote path access the fixed official source.
"""
from __future__ import annotations

import argparse
import base64
import json
import math
import os
from pathlib import Path
import re
import sys
from urllib.request import HTTPRedirectHandler, Request, build_opener

from argon2.low_level import Type, hash_secret_raw
from Crypto.Cipher import AES

MAX_BYTES = 8 * 1024 * 1024
MAX_FIELDS = 8192
# Constants in the provided build's Go Encrypt/decrypt and EO/DO respectively.
EXPORT_SECRET = b"mcW2R5coCkQCDQWnM7iHIpSrs16ZeCaE"
FIELD_SECRET = b"0wwSloVh9DWgmXVNMBkwDRnjVJJgkAgo"
SOURCE = "https://strongteam.co/api/auranetv2/"
# CU() in this build POSTs the family hash; GET returns the site HTML.
SOURCE_BODY = b"hash=xsandokUpdatex"
USER_AGENT = "Go-http-client/1.1"


class DecodeError(ValueError):
    pass


class EnvelopeError(DecodeError):
    """No supported authenticated envelope was opened; legacy may be tried."""


def input_text(data: bytes) -> str:
    if not isinstance(data, bytes) or not data or len(data) > MAX_BYTES:
        raise DecodeError("INVALID_INPUT")
    try:
        value = data.decode("utf-8-sig").strip()
    except UnicodeError as exc:
        raise DecodeError("INVALID_UTF8") from exc
    if not value:
        raise DecodeError("INVALID_INPUT")
    return value


def render(obj) -> str:
    return json.dumps(obj, ensure_ascii=False, indent=2, allow_nan=False)


def _pairs(items):
    obj = {}
    for key, value in items:
        if key in obj:
            raise DecodeError("DUPLICATE_JSON_KEY")
        obj[key] = value
    return obj


def parse_document(text):
    def invalid(_):
        raise DecodeError("INVALID_JSON")
    try:
        obj = json.loads(text, object_pairs_hook=_pairs, parse_constant=invalid)
        if not isinstance(obj, dict):
            raise DecodeError("INVALID_DOCUMENT")
        # Reject nonfinite numbers, escaped lone surrogates and extreme nesting.
        render(obj).encode("utf-8")
        return obj
    except (ValueError, UnicodeError, RecursionError) as exc:
        raise DecodeError("INVALID_DOCUMENT") from exc


def open_envelope(text: str, *, exported=False) -> str:
    if not isinstance(text, str) or len(text) > MAX_BYTES:
        raise EnvelopeError("INVALID_ENVELOPE")
    if exported:
        # Go Encrypt inserts one ASCII letter at index 3 after Base64 encoding.
        if len(text) < 4 or text[3] not in "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ":
            raise EnvelopeError("INVALID_EXPORT_MARKER")
        text = text[:3] + text[4:]
    try:
        raw = base64.b64decode(text.replace("\r", "").replace("\n", ""), validate=True)
        if not 44 <= len(raw) <= MAX_BYTES:
            raise ValueError
        salt = raw[:16]
        key = hash_secret_raw(EXPORT_SECRET if exported else FIELD_SECRET, salt,
                              time_cost=3, memory_cost=8192, parallelism=1,
                              hash_len=32, type=Type.ID, version=19)
        cipher = AES.new(key, AES.MODE_GCM, nonce=raw[16:28])
        cipher.update(salt)
        clear = cipher.decrypt_and_verify(raw[28:-16], raw[-16:])
    except ValueError as exc:
        raise EnvelopeError("INVALID_AUTHENTICATED_ENVELOPE") from exc
    # Authenticated invalid UTF-8 is a document error, never a legacy fallback.
    try:
        return clear.decode("utf-8")
    except UnicodeError as exc:
        raise DecodeError("INVALID_DOCUMENT") from exc


def open_document(data: bytes):
    text = input_text(data)
    if text.startswith("{"):
        return parse_document(text)
    # The exported-file and remote wrappers use Encrypt; the asset uses EO.
    try:
        clear = open_envelope(text, exported=True)
    except EnvelopeError:
        clear = open_envelope(text)
    return parse_document(clear)


def _envelope_candidate(value):
    if not isinstance(value, str):
        return None
    packed = value.replace("\r", "").replace("\n", "")
    if len(packed) < 60 or len(packed) % 4:
        return None
    if not re.fullmatch(r"[A-Za-z0-9+/]*={0,2}", packed):
        return None
    try:
        if len(base64.b64decode(packed, validate=True)) < 44:
            return None
    except ValueError:
        return None
    return packed


def _open_field(packed):
    # Inner fields use EO/DO (FIELD, no marker); tolerate an exported
    # Encrypt envelope (marker letter at index 3) as a fallback.
    for exported in (False, True):
        try:
            clear = open_envelope(packed, exported=exported)
        except EnvelopeError:
            continue
        # Recurse if the whole cleartext is itself an envelope.
        nested = _envelope_candidate(clear.strip())
        if nested is not None and nested != packed:
            deeper = _open_field(nested)
            if deeper is not None:
                return deeper
        return clear
    return None


def decode_fields_with_stats(obj, workers=4):
    """Generic recursive scan: every string value in every key/section.

    No field-name whitelist and no length exclusion beyond the 60-char
    envelope floor. Returns (document, stats); sealed envelopes stay
    verbatim and are reported by location in stats["failed_fields"].
    """
    locations = {}

    def collect(value, path="", depth=0):
        if depth > 48:
            raise DecodeError("JSON_LIMIT")
        if isinstance(value, dict):
            for key, item in value.items():
                collect(item, f"{path}.{key}" if path else key, depth+1)
        elif isinstance(value, list):
            for index, item in enumerate(value):
                collect(item, f"{path}[{index}]", depth+1)
        elif isinstance(value, float) and not math.isfinite(value):
            raise DecodeError("INVALID_JSON")
        else:
            packed = _envelope_candidate(value)
            if packed is not None:
                locations.setdefault(packed, []).append(path)

    collect(obj)
    if len(locations) > MAX_FIELDS:
        raise DecodeError("FIELD_LIMIT")
    values = sorted(locations)
    if workers and workers > 1 and len(values) > 1:
        from concurrent.futures import ThreadPoolExecutor
        with ThreadPoolExecutor(max_workers=workers) as pool:
            opened = dict(zip(values, pool.map(_open_field, values)))
    else:
        opened = {value: _open_field(value) for value in values}
    failed = [value for value in values if opened[value] is None]
    failed_fields = sorted({loc for value in failed for loc in locations[value]})
    stats = {"unique": len(values),
             "locations": sum(len(v) for v in locations.values()),
             "decoded": sum(len(locations[v]) for v in values if opened[v] is not None),
             "failed": len(failed_fields), "failed_unique": len(failed),
             "failed_fields": failed_fields}

    def rebuild(value):
        if isinstance(value, dict):
            return {key: rebuild(item) for key, item in value.items()}
        if isinstance(value, list):
            return [rebuild(item) for item in value]
        packed = _envelope_candidate(value)
        if packed is not None and opened.get(packed) is not None:
            return opened[packed]
        return value

    return rebuild(obj), stats


def decode_fields(obj, workers=4, strict=True):
    document, stats = decode_fields_with_stats(obj, workers=workers)
    if strict and stats["failed"]:
        raise DecodeError("FIELD_DECRYPT_FAILED")
    return document


def profile_document(obj):
    if not all(isinstance(obj.get(key), str) for key in ("Name", "TunnelType")):
        raise DecodeError("INVALID_AURA_PROFILE")
    # Strict: a sealed inner field stops the file read (no legacy fallback
    # once the modern outer envelope authenticated).
    return decode_fields(obj, strict=True)


def decode_file(data: bytes):
    return profile_document(open_document(data))


def decode_catalog(data: bytes):
    obj = open_document(data)
    if (not isinstance(obj.get("Version"), str) or not obj["Version"] or
            not all(isinstance(obj.get(key), list) for key in ("Servers", "Networks")) or
            any(not isinstance(item, dict) for key in ("Servers", "Networks") for item in obj[key])):
        raise DecodeError("INVALID_AURA_CATALOG")
    document, stats = decode_fields_with_stats(obj)
    if stats["failed"]:
        # Honest partial: sealed fields stay verbatim, locations reported;
        # the worker maps decryptionStatus.complete=False to isPartial.
        document = dict(document)
        document["decryptionStatus"] = {
            "complete": False,
            "fieldEnvelopes": stats["locations"],
            "fieldsDecoded": stats["decoded"],
            "fieldsSealed": stats["failed"],
            "sealedFields": stats["failed_fields"],
        }
    return document


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        raise DecodeError("REMOTE_REDIRECT_REJECTED")


def download():
    request = Request(SOURCE, data=SOURCE_BODY, method="POST",
                      headers={"User-Agent": USER_AGENT, "Accept-Encoding": "identity",
                               "Content-Type": "application/x-www-form-urlencoded"})
    data = None
    for _attempt in range(2):
        try:
            with build_opener(_NoRedirect()).open(request, timeout=25) as response:
                if response.status != 200 or response.headers.get("Content-Encoding", "identity") != "identity":
                    raise DecodeError("INVALID_REMOTE_RESPONSE")
                data = response.read(MAX_BYTES+1)
            break
        except DecodeError:
            raise
        except Exception as exc:  # OSError / http.client.IncompleteRead (chunked close)
            if _attempt:
                raise DecodeError("REMOTE_UNAVAILABLE") from exc
    if not data or len(data) > MAX_BYTES:
        raise DecodeError("INVALID_REMOTE_SIZE")
    return data


def _encrypt_blob(clear: bytes, secret: bytes, salt: bytes, nonce: bytes) -> str:
    """Seal with the real method (synthetic tests / round-trips only)."""
    key = hash_secret_raw(secret, salt, time_cost=3, memory_cost=8192,
                          parallelism=1, hash_len=32, type=Type.ID, version=19)
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    cipher.update(salt)
    body, tag = cipher.encrypt_and_digest(clear)
    return base64.b64encode(salt + nonce + body + tag).decode()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sources = parser.add_mutually_exclusive_group()
    sources.add_argument("--input", type=Path, help="Catálogo local cifrado")
    sources.add_argument("--file", type=Path, help="Perfil .aura de Aura Net VPN")
    sources.add_argument("--stdin", action="store_true", help="Catálogo cifrado por stdin")
    parser.add_argument("--summary", action="store_true", help="Solo recuentos del catálogo")
    parser.add_argument("--output", type=Path, help="JSON completo, archivo 0600 sin sobrescritura")
    args = parser.parse_args()
    try:
        if args.file is not None and args.summary:
            raise DecodeError("SUMMARY_REQUIRES_CATALOG")
        remote = args.file is None and args.input is None and not args.stdin
        path = args.input if args.input is not None else args.file
        if path is not None:
            with path.open("rb") as stream:
                data = stream.read(MAX_BYTES+1)
        elif args.stdin:
            data = sys.stdin.buffer.read(MAX_BYTES+1)
        else:
            data = download()
        obj = decode_file(data) if args.file is not None else decode_catalog(data)
        if args.summary:
            status = obj.get("decryptionStatus") or {}
            obj = {"provider": "aura-net-vpn", "version": obj["Version"],
                   "servers": len(obj["Servers"]), "networks": len(obj["Networks"]),
                   "complete": status.get("complete", True),
                   "fieldsSealed": status.get("fieldsSealed", 0)}
        result = render(obj).encode("utf-8")
        output = args.output or (Path("aura_net_catalogo.json") if remote and not args.summary else None)
        if output:
            fd = os.open(output, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "wb") as stream:
                stream.write(result)
            print(f"Guardado: {output}")
        else:
            sys.stdout.buffer.write(result)
        return 0
    except (ValueError, OSError, RecursionError):
        print("No se pudo leer Aura Net completo o guardar el resultado; comprueba conexión, entrada y destino.", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
