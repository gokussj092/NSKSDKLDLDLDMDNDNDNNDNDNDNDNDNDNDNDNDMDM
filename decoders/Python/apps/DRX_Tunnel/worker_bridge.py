#!/usr/bin/env python3
"""Worker entry point for .drx files (DRX TUNNEL 1.1).

Contract with cloud/workers/python/engine.py (protected "drx" route):
invoked as [python, worker_bridge.py, <input.drx>] with the credentials
JSON ({"password": ...}) piped on stdin when the caller supplied one.
DRX2/DRX4/SKYVPN1 need the exporter passphrase: exit 3 +
{"workerError": "PASSWORD_REQUIRED"} when none was supplied,
"AUTH_FAILED" on a wrong one. DRX1 (app-installation KeyStore key)
and DRX3 (paired-device RSA private key) cannot open anywhere else:
they return an honest sealed result (decryptionStatus
sealed_app_bound / sealed_paired_device, 0 fields decrypted) instead
of a fake success. Plain-JSON .drx profiles open complete.
Passwords never travel in argv, env or logs.
"""
import json
import sys
from pathlib import Path

from drx_tunnel import AuthFailed, DecodeError, PasswordRequired, decrypt_drx


def main() -> int:
    if len(sys.argv) != 2:
        print("Uso: worker_bridge.py archivo.drx", file=sys.stderr)
        return 2
    password = None
    raw = sys.stdin.read() if not sys.stdin.isatty() else ""
    if raw.strip():
        try:
            password = json.loads(raw).get("password") or None
        except (ValueError, AttributeError):
            password = None
    try:
        text = Path(sys.argv[1]).read_text(encoding="utf-8")
    except (OSError, UnicodeError):
        print("Archivo .drx invalido.", file=sys.stderr)
        return 1
    try:
        result = decrypt_drx(text, password)
    except PasswordRequired:
        print(json.dumps({"workerError": "PASSWORD_REQUIRED"}))
        return 3
    except AuthFailed:
        print(json.dumps({"workerError": "AUTH_FAILED"}))
        return 3
    except DecodeError:
        print("Archivo .drx invalido.", file=sys.stderr)
        return 1
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
