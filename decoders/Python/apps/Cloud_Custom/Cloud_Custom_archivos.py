#!/usr/bin/env python3
"""Cloud Custom 2.0.0 .cld file / cld. text adapter.

Engine contract: [python, Cloud_Custom_archivos.py, input.cld] with
credentials JSON on stdin ({"password": ...}); exit 3 with
{"workerError": code} for PASSWORD_REQUIRED / AUTH_FAILED.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from Cloud_Custom import DecodeError, decode  # noqa: E402


def run(raw: bytes, password: str | None = None) -> str:
    return json.dumps(decode(raw, password=password),
                      ensure_ascii=False, indent=2)


def main(argv=None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if len(argv) != 1:
        return 2
    raw_credentials = sys.stdin.buffer.read(8193)
    credentials = {}
    if raw_credentials.strip():
        try:
            credentials = json.loads(raw_credentials)
        except Exception:
            credentials = {}
    password = credentials.get("password") if isinstance(
        credentials, dict) else None
    try:
        print(run(Path(argv[0]).read_bytes(), password=password))
    except DecodeError as exc:
        print(json.dumps({"workerError": exc.code}))
        return 3 if exc.code in ("PASSWORD_REQUIRED", "AUTH_FAILED") else 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
