#!/usr/bin/env python3
"""Worker entry point for .onessh files (OneSSH 3.1.31).

Contract with cloud/workers/python/engine.py (protected "onessh"
route): invoked as [python, worker_bridge.py, <input.onessh>] with the
credentials JSON ({"password": ...}) piped on stdin when the caller
supplied one. Exit 3 + {"workerError": "PASSWORD_REQUIRED"} when the
config is password-protected and none was supplied; AUTH_FAILED on a
wrong one. Passwords never travel in argv, env or logs.
"""
import json
import sys
from pathlib import Path

from onessh_decoder import DecodeError, PasswordRequired, run


def main() -> int:
    if len(sys.argv) != 2:
        print("Uso: worker_bridge.py archivo.onessh", file=sys.stderr)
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
        print("Archivo .onessh inválido.", file=sys.stderr)
        return 1
    try:
        print(run(data, password or None))
    except PasswordRequired:
        print(json.dumps({"workerError": "PASSWORD_REQUIRED"}))
        return 3
    except DecodeError:
        # A supplied password that fails is an auth failure; without
        # one the file itself is invalid (passwordless locked configs
        # open with the embedded master key).
        if password:
            print(json.dumps({"workerError": "AUTH_FAILED"}))
            return 3
        print("Archivo .onessh inválido.", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
