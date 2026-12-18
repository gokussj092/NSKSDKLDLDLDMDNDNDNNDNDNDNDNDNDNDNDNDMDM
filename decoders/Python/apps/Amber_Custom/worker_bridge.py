#!/usr/bin/env python3
"""Worker entry point for .rr files (AMBER CUSTOM).

Contract with cloud/workers/python/engine.py (protected "rr" route):
invoked as [python, worker_bridge.py, <input.rr>] with the credentials
JSON ({"password": ...}) piped on stdin when the caller supplied one.
RR02 files need the exporter password: exit 3 +
{"workerError": "PASSWORD_REQUIRED"} when none was supplied,
"AUTH_FAILED" on a wrong one. RR01 needs nothing; RR03 fetches its
per-file key from the app key server. Passwords never travel in argv,
env or logs.
"""
import json
import sys
from pathlib import Path

from amber_custom import DecodeError, PasswordRequired, decrypt_rr


def main() -> int:
    if len(sys.argv) != 2:
        print("Uso: worker_bridge.py archivo.rr", file=sys.stderr)
        return 2
    password = None
    raw = sys.stdin.read() if not sys.stdin.isatty() else ""
    if raw.strip():
        try:
            password = json.loads(raw).get("password") or None
        except (ValueError, AttributeError):
            password = None
    try:
        data = Path(sys.argv[1]).read_bytes()
    except OSError:
        print("Archivo .rr invalido.", file=sys.stderr)
        return 1
    if data[:4] == b"RR02" and not password:
        print(json.dumps({"workerError": "PASSWORD_REQUIRED"}))
        return 3
    try:
        result = decrypt_rr(data, password=password)
    except PasswordRequired:
        print(json.dumps({"workerError": "PASSWORD_REQUIRED"}))
        return 3
    except DecodeError:
        if data[:4] == b"RR02":
            print(json.dumps({"workerError": "AUTH_FAILED"}))
            return 3
        print("Archivo .rr invalido.", file=sys.stderr)
        return 1
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
