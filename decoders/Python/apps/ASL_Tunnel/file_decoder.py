#!/usr/bin/env python3
"""CLI adapter: decode an ASL TUNNEL .asl file (or CONFIG KEY text).

The engine runs ``python file_decoder.py <file>`` and, for this
protected format, passes credentials as JSON on stdin
(``{"password": "..."}``), never argv/env/logs. Output is exactly
one JSON document on stdout. A password-gated export without (or
with a wrong) password exits 3 with
``{"workerError": "PASSWORD_REQUIRED"|"AUTH_FAILED"}`` on stdout,
the engine's credential contract. Any other failure exits 1 with
nothing on stdout.

Method (see asltunnel.py): NoobCrypt mode 1 outer CBC with the
hex-decoded native key (the pre-2026-12-18 decoder used the ASCII
form of the key and would not open a real export), inner fields
mode 0 GCM, embedded Server fields catalog CFB, generic recursive
scan, sealed fields reported in decryptionStatus.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

if __package__:
    from .asltunnel import DecodeError, decode_file
else:
    from asltunnel import DecodeError, decode_file


def _stdin_password() -> str | None:
    if sys.stdin.isatty():
        return None
    raw = sys.stdin.read()
    if not raw.strip():
        return None
    try:
        credentials = json.loads(raw)
    except ValueError:
        return None
    if isinstance(credentials, dict):
        value = credentials.get("password")
        if isinstance(value, str) and value:
            return value
    return None


def main() -> int:
    if len(sys.argv) != 2:
        print("Usage: file_decoder.py <file.asl>", file=sys.stderr)
        return 2
    password = _stdin_password()
    try:
        result = decode_file(Path(sys.argv[1]).read_bytes(),
                             password=password)
    except DecodeError as exc:
        if exc.code in ("PASSWORD_REQUIRED", "AUTH_FAILED"):
            sys.stdout.write(json.dumps({"workerError": exc.code}))
            return 3
        print("Unable to decode .asl file: %s" % exc, file=sys.stderr)
        return 1
    except OSError as exc:
        print("Unable to decode .asl file: %s" % exc, file=sys.stderr)
        return 1
    print(json.dumps(result, ensure_ascii=False, indent=2,
                     allow_nan=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
