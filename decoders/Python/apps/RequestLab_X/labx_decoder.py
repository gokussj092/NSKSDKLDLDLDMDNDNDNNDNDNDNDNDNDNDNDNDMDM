#!/usr/bin/env python3
"""SP-DECODE standalone decoder: RequestLab X (.labx / labx:// link).

Format (verified against 2 real samples, RequestLab X 14.84,
com.requestlab.x): Base64 URL-safe (NO_WRAP) of a custom stream cipher
over the UTF-8 JSON built by ExportItemActivity.buildItemJson().
Native routine: libx.so internal 0x63ee0.
  key   = a7 88 40 e9 2f 73 4b 36 fb            (9 bytes, embedded)
  seed  = 0x91ac3f12 XOR (xor of key bytes) = 0x91ac3f4e
  byte i: state = xorshift32(state)             (shifts 13/17/5)
          k = key[(i + (state & 0xff)) % 9]
          decrypt: p = ((swap_nibbles(c) - state) & 0xff) ^ k
No IV/nonce and NO MAC: the cipher is deterministic and unauthenticated,
so validity rests entirely on strict Base64 + UTF-8 + JSON + schema
checks below. Anything that does not pass raises DecodeError and no
partial output is produced (fail-closed).

Interface:
    run(data: bytes) -> str
        Complete decoded JSON (every field, original key order,
        ensure_ascii=False, indent=2). Raises DecodeError on any
        invalid input. Note: re-serialization normalizes JSONObject
        escapes (e.g. "\\/" -> "/"); no field or value is dropped
        or altered semantically.

Dependencies: Python standard library only.
"""
from __future__ import annotations

import base64
import binascii
import json
import re

__all__ = ["run", "DecodeError", "MAX_INPUT_BYTES"]


class DecodeError(ValueError):
    """Invalid .labx input. Message is generic: never carries input data."""


MAX_INPUT_BYTES = 8 * 1024 * 1024  # real samples are ~5 KiB
_KEY = bytes([0xA7, 0x88, 0x40, 0xE9, 0x2F, 0x73, 0x4B, 0x36, 0xFB])
_SEED = 0x91AC3F12
for _b in _KEY:
    _SEED ^= _b

# Fields buildItemJson() is known to emit (21 in both verified samples).
# Unknown future fields are preserved, not rejected; the known set is
# only used as a minimum-schema check because the format has no MAC.
_KNOWN_FIELDS = frozenset({
    "Name", "ServerIP", "ServerPort", "ServerUser", "ServerPass",
    "SlowBoost", "SlowBoostLines", "SlowTransport", "SlowUtls",
    "TunnelType", "bhttpUploadSlots", "bhttpDownloadSlots", "bhttpBatch",
    "Banner", "BannerFrame", "BannerInLog", "HomeFrame",
    "isLocked", "isHWIDLocked", "expiry", "CarrierLock",
})
_B64URL_RE = re.compile(rb"[A-Za-z0-9_-]+={0,2}")


def _decrypt(data: bytes) -> bytes:
    state = _SEED
    key = _KEY
    out = bytearray(len(data))
    for i, c in enumerate(data):
        state ^= (state << 13) & 0xFFFFFFFF
        state ^= state >> 17
        state ^= (state << 5) & 0xFFFFFFFF
        state &= 0xFFFFFFFF
        k = key[(i + (state & 0xFF)) % 9]
        swapped = ((c >> 4) | ((c << 4) & 0xFF)) & 0xFF
        out[i] = ((swapped - state) & 0xFF) ^ k
    return bytes(out)


def _unique_object(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise DecodeError("Archivo .labx inválido.")
        obj[key] = value
    return obj


def _reject_constant(_value):
    raise DecodeError("Archivo .labx inválido.")


def run(data: bytes) -> str:
    """Decode .labx file bytes (or labx:// link bytes) to complete JSON."""
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise DecodeError("Archivo .labx inválido.")
    raw_input = bytes(data)
    if not raw_input or len(raw_input) > MAX_INPUT_BYTES:
        raise DecodeError("Archivo .labx inválido.")

    # Accept the file content or the same content behind a URI prefix.
    text = b"".join(raw_input.split())  # drop all whitespace/newlines
    if b"://" in text:
        text = text.split(b"://", 1)[1]
    if not text or len(text) % 4 == 1 or _B64URL_RE.fullmatch(text) is None:
        raise DecodeError("Archivo .labx inválido.")
    try:
        cipher = base64.b64decode(
            text + b"=" * (-len(text) % 4), altchars=b"-_", validate=True
        )
    except (binascii.Error, ValueError):
        raise DecodeError("Archivo .labx inválido.") from None
    if not cipher:
        raise DecodeError("Archivo .labx inválido.")

    try:
        plain = _decrypt(cipher).decode("utf-8")  # strict
        obj = json.loads(
            plain,
            object_pairs_hook=_unique_object,
            parse_constant=_reject_constant,
        )
    except DecodeError:
        raise
    except (UnicodeDecodeError, ValueError, RecursionError):
        raise DecodeError("Archivo .labx inválido.") from None

    # Minimum schema (no MAC in format): a real profile object, not any
    # JSON that arbitrary Base64 might happen to decrypt into.
    if (
        not isinstance(obj, dict)
        or not isinstance(obj.get("Name"), str)
        or "TunnelType" not in obj
        or len(_KNOWN_FIELDS & obj.keys()) < 10
    ):
        raise DecodeError("Archivo .labx inválido.")

    return json.dumps(obj, ensure_ascii=False, indent=2)


if __name__ == "__main__":
    import sys
    from pathlib import Path

    if len(sys.argv) != 2:
        print("Uso: labx_decoder.py archivo.labx", file=sys.stderr)
        raise SystemExit(2)
    try:
        print(run(Path(sys.argv[1]).read_bytes()))
    except (OSError, DecodeError) as exc:
        print(str(exc), file=sys.stderr)
        raise SystemExit(1) from None
