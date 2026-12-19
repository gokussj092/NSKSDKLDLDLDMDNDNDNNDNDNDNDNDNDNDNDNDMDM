#!/usr/bin/env python3
"""Worker entry point for .sshtun files (SSH Tunnel 4.7).

Contract with cloud/workers/python/engine.py (protected "sshtun"
route): invoked as [python, worker_bridge.py, <input.sshtun>] with
the credentials JSON ({"password": ...}) piped on stdin when the
caller supplied one. Exit 3 + {"workerError": "PASSWORD_REQUIRED"}
when no passphrase was supplied (every .sshtun needs the exporter's
passphrase), AUTH_FAILED on a wrong one, UNSUPPORTED_VARIANT for a
device-bound SSHD file. Passphrases never travel in argv, env or logs.
"""
import json
import sys
from pathlib import Path

from sshtun_decoder import (DecodeError, PasswordRequired,
                            UnsupportedVariant, run)


def main() -> int:
    if len(sys.argv) != 2:
        print("Uso: worker_bridge.py archivo.sshtun", file=sys.stderr)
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
        print("Archivo .sshtun inválido.", file=sys.stderr)
        return 1
    try:
        print(run(data, password))
    except PasswordRequired:
        print(json.dumps({"workerError": "PASSWORD_REQUIRED"}))
        return 3
    except UnsupportedVariant:
        print(json.dumps({"workerError": "UNSUPPORTED_VARIANT"}))
        return 3
    except DecodeError:
        if password:
            print(json.dumps({"workerError": "AUTH_FAILED"}))
            return 3
        print("Archivo .sshtun inválido.", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
