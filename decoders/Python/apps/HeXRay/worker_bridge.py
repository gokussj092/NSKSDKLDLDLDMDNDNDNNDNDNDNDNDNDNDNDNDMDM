#!/usr/bin/env python3
"""Worker entry point for .hexray files (HeXRay).

Contract with cloud/workers/python/engine.py (protected "hexray" route):
invoked as [python, worker_bridge.py, <input.hexray>] with the credentials
JSON ({"password": ...}) piped on stdin when the caller supplied one.
Exit 3 + {"workerError": "PASSWORD_REQUIRED"} when the file is
password-protected and none was supplied; AUTH_FAILED on a wrong one.
Passwords never travel in argv, env or logs.
"""
import json
import sys
from pathlib import Path

from hexray_decoder import DecodeError, run


def main() -> int:
    if len(sys.argv) != 2:
        print("Uso: worker_bridge.py archivo.hexray", file=sys.stderr)
        return 2
    password = ""
    raw = sys.stdin.read() if not sys.stdin.isatty() else ""
    if raw.strip():
        try:
            password = str(json.loads(raw).get("password") or "")
        except (ValueError, AttributeError):
            password = ""
    try:
        data = Path(sys.argv[1]).read_bytes()
    except OSError:
        print("Archivo .hexray inválido.", file=sys.stderr)
        return 1
    # Header flags byte (offset 8): bit0 = has_password.
    has_password = len(data) > 8 and bool(data[8] & 0x01)
    if has_password and not password:
        print(json.dumps({"workerError": "PASSWORD_REQUIRED"}))
        return 3
    try:
        print(run(data, password))
    except DecodeError:
        if has_password:
            print(json.dumps({"workerError": "AUTH_FAILED"}))
            return 3
        print("Archivo .hexray inválido.", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
