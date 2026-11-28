#!/usr/bin/env python3
"""Custom v1.4 (xyz.arjienx.custom) -- proprietary text-link adapter.

Decodes one arjienx:// / custom:// / dnstt:// / slipstream:// link
(Base64url + XOR level digit + raw DEFLATE -> JSON v4) into the
SP-DECODE result document. Thin adapter over codec.py: no new crypto,
no network, no password flow (the .cst master key is static and the
links carry no password layer -- a password argument is accepted for
the shared text_bridge contract and ignored).

Contract (same as decoders/Python/apps/NPV_Tunnel/text_decoder.py):
  identify(text) -> canonical prefix or None (identification only).
  decode(text) -> decoded profile dict (raises DecodeError on bad input).
  decode_text(text, password=None) -> JSON string of the result document,
      or None for unrecognized input (errors are typed DecodeError).
  run(data, password=None) -> JSON string (bytes in, for the file route).
  main() -> CLI: decode one link given as argument or on stdin.
"""
from __future__ import annotations

import json
import re
import sys

if __package__:
    from .codec import (
        APP,
        PACKAGE,
        VERSION_CODE,
        VERSION_NAME,
        decode_link,
    )
else:
    from codec import (
        APP,
        PACKAGE,
        VERSION_CODE,
        VERSION_NAME,
        decode_link,
    )

PREFIXES = ("arjienx://", "custom://", "dnstt://", "slipstream://")
MAX_TEXT_CHARS = 2 * 1024 * 1024


class DecodeError(ValueError):
    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


def identify(text: str) -> str | None:
    """Return the canonical prefix, or None; identification is not decryption."""
    if not isinstance(text, str) or not 0 < len(text) <= MAX_TEXT_CHARS:
        return None
    value = text.strip()
    return next((p for p in PREFIXES if value.lower().startswith(p) and
                 value[len(p):].strip()), None)


def decode(text: str):
    """Decode one complete proprietary link -> profile dict.

    Preserves every JSON field of the app's own v4/legacy/generic form.
    Raises DecodeError("UNSUPPORTED_TEXT_FORMAT") for other schemes and
    DecodeError("INVALID_LINK") for a malformed proprietary payload.
    Xray schemes (vless/vmess/trojan/ss/...) are deliberately NOT decoded
    here: SP-DECODE generics already cover them.
    """
    prefix = identify(text)
    if prefix is None:
        raise DecodeError("UNSUPPORTED_TEXT_FORMAT")
    try:
        obj = decode_link(text.strip())
    except (ValueError, UnicodeError, RecursionError) as error:
        raise DecodeError("INVALID_LINK") from error
    if not isinstance(obj, dict):
        raise DecodeError("INVALID_LINK")
    return obj


def _document(profile: dict) -> dict:
    """Result document: app identification + decrypted profiles ONLY."""
    return {
        "app": APP,
        "package": PACKAGE,
        "versionName": VERSION_NAME,
        "versionCode": VERSION_CODE,
        "profiles": [profile],
        "errors": [],
    }


def decode_text(text: str, password: str | None = None) -> str | None:
    """Text-bridge entry point: one link -> JSON string, None if not ours.

    The password argument exists for the shared contract only: Custom
    links have no password layer, so it is ignored (never required,
    never an error). A malformed proprietary link raises DecodeError
    instead of returning None, so the caller can tell "ours but broken"
    from "not ours".
    """
    if identify(text) is None:
        return None
    return json.dumps(_document(decode(text)), ensure_ascii=False, indent=2)


def run(data: bytes, password: str | None = None) -> str:
    """Bytes in -> JSON string out (shared file/text twin entry point)."""
    if not isinstance(data, bytes) or len(data) > MAX_TEXT_CHARS * 4:
        raise DecodeError("INVALID_INPUT")
    try:
        text = data.decode("utf-8")
    except UnicodeError as error:
        raise DecodeError("INVALID_UTF8") from error
    out = decode_text(text, password=password)
    if out is None:
        raise DecodeError("UNSUPPORTED_TEXT_FORMAT")
    return out


def main() -> int:
    if len(sys.argv) > 1:
        value = sys.argv[1]
    else:
        value = sys.stdin.read()
    try:
        out = decode_text(value)
    except DecodeError as error:
        print(error.code, file=sys.stderr)
        return 1
    if out is None:
        print("UNSUPPORTED_TEXT_FORMAT", file=sys.stderr)
        return 1
    print(out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
