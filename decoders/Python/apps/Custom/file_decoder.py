#!/usr/bin/env python3
"""Engine entry point for Custom v1.4 .cst files and proprietary text.

Thin adapter over codec.py (no new crypto, no network). The engine runs
``[python, file_decoder.py, input.cst]``; the worker sends NO credentials
on stdin for this format (stdin is DEVNULL) because a .cst file needs no
password: the master key is static and embedded in the app, so any .cst
decrypts without a user password. There is deliberately NO password flow
here -- no PASSWORD_REQUIRED / AUTH_FAILED exit (exit 3 is never used).
Anything undecodable is exit 1 (the engine reports DECODE_FAILED).

A .cst file decrypts to the import text (typically one arjienx:// link;
the unconfirmed "ONE .CST FILE" multi-config export would hold several
links, one per line, and is parsed the same way). A plain-text file is
also accepted on import (o/wb.java f() falls back to text), so a .cst
file holding plain text, bare JSON, or several links decodes too.
Xray links (vless/vmess/trojan/ss/...) inside the text are identified
only: SP-DECODE generics already decode them, so they are skipped here
rather than duplicated.

``decode_text`` is the text_bridge entry point for ``arjienx://`` /
``custom://`` / ``dnstt://`` / ``slipstream://`` links (same contract,
password argument accepted and ignored -- the links have no password
layer). It delegates to text_decoder.decode_text so the file and text
routes share one implementation.
"""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

if __package__:
    from .codec import (
        APP,
        PACKAGE as APP_PACKAGE,
        VERSION_CODE,
        VERSION_NAME,
        classify_link,
        decode_link,
        decrypt_cst_bytes,
    )
    from .text_decoder import decode_text as _text_decode_text
else:
    from codec import (
        APP,
        PACKAGE as APP_PACKAGE,
        VERSION_CODE,
        VERSION_NAME,
        classify_link,
        decode_link,
        decrypt_cst_bytes,
    )
    from text_decoder import decode_text as _text_decode_text

MAX_BYTES = 4 * 1024 * 1024


def decode_text(value: str, password: str | None = None) -> str | None:
    """Decode one proprietary link -> JSON string.

    Returns None for any other undecodable input. Never raises a
    credential error: Custom links have no password layer.
    """
    return _text_decode_text(value, password=password)


def _decode_document(text: str) -> dict:
    """Import text (one or several links, or bare JSON) -> result document."""
    profiles, errors = [], []
    stripped = text.strip()
    if stripped.startswith(("{", "[")):
        try:
            obj = json.loads(stripped)
        except ValueError:
            obj = None
        if isinstance(obj, dict):
            profiles.append(obj)
        elif isinstance(obj, list):
            profiles.extend(p for p in obj if isinstance(p, dict))
    if not profiles:
        for token in re.findall(r"\S+://\S+", text):
            kind = classify_link(token)
            if kind != "proprietary":
                continue  # Xray/standard links: covered by SP-DECODE generics.
            try:
                profiles.append(decode_link(token))
            except (ValueError, UnicodeError, RecursionError) as error:
                errors.append("undecodable proprietary link %s: %s" %
                              (token[:40], error))
    return {
        "app": APP,
        "package": APP_PACKAGE,
        "versionName": VERSION_NAME,
        "versionCode": VERSION_CODE,
        "profiles": profiles,
        "errors": errors,
    }


def decode_file_bytes(data: bytes) -> dict | None:
    """Decode .cst bytes (or plain-text import bytes) -> result dict or None."""
    if not isinstance(data, (bytes, bytearray)) or not data:
        return None
    if len(data) > MAX_BYTES:
        return None
    try:
        text = decrypt_cst_bytes(bytes(data))
    except (ValueError, UnicodeError, RecursionError):
        return None
    doc = _decode_document(text)
    if not doc["profiles"] and not doc["errors"]:
        return None
    return doc


def main() -> int:
    if len(sys.argv) != 2:
        return 2
    try:
        data = Path(sys.argv[1]).read_bytes()
    except OSError:
        return 2
    result = decode_file_bytes(data)
    if result is None:
        return 1
    sys.stdout.write(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
