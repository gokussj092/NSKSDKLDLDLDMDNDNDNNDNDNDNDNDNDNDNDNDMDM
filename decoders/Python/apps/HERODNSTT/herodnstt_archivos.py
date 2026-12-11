#!/usr/bin/env python3
"""Worker wrapper for .hdt files of HERODNSTT (com.mahboub.herodnsttt).

Entry point used by cloud/workers/python/engine.py ("hdt" C8 engine):
takes the input file as a positional path, prints the decrypted JSON
on stdout, and exits 0. Credentials arrive on stdin as JSON
({"password": ...}) only when invoked with --password-stdin (the
engine's worker_bridge.py appends that flag); passwords never travel
on argv, env or logs.

Exit codes (engine contract, see OneFTunnel/file_decoder.py):
- 0: decoded JSON on stdout.
- 3: {"workerError": "PASSWORD_REQUIRED"} on stdout when the file is
  a v2 herodnstt-secure:// envelope and no password was supplied;
  {"workerError": "AUTH_FAILED"} when the password fails the GCM tag;
  {"workerError": "INVALID_CREDENTIALS"} for a malformed password.
- 1: any other decode error (code on stderr).
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from cryptography.exceptions import InvalidTag

from herodnstt import MAX_BYTES, decode_text

MAX_STDIN_CREDENTIALS = 32769


def _password_from_stdin() -> str | None:
    incoming = sys.stdin.buffer.read(MAX_STDIN_CREDENTIALS)
    credentials = json.loads(incoming)
    if (len(incoming) > 32768 or not isinstance(credentials, dict)
            or set(credentials) - {"password"}):
        raise ValueError("INVALID_CREDENTIALS")
    password = credentials.get("password")
    if password is not None and (not isinstance(password, str)
                                 or not 0 < len(password.encode("utf-8")) <= 4096):
        raise ValueError("INVALID_CREDENTIALS")
    return password


def decode_path(path, password=None):
    data = Path(path)
    if data.stat().st_size > MAX_BYTES:
        raise ValueError("INVALID_INPUT")
    return decode_text(data.read_text(encoding="utf-8", errors="replace"),
                       password)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        description="Decodifica archivos .hdt de HERODNSTT.")
    parser.add_argument("archivo", help="Archivo .hdt a decodificar")
    parser.add_argument("-o", "--output", help="Archivo JSON de salida")
    parser.add_argument("--password-stdin", action="store_true",
                        help="Leer la contrasena como JSON desde stdin")
    args = parser.parse_args(argv)
    try:
        password = _password_from_stdin() if args.password_stdin else None
        result = decode_path(args.archivo, password)
    except InvalidTag:
        print(json.dumps({"workerError": "AUTH_FAILED"}))
        return 3
    except ValueError as exc:
        message = str(exc)
        if "password-protected" in message:
            print(json.dumps({"workerError": "PASSWORD_REQUIRED"}))
            return 3
        if "8-128 characters" in message or message == "INVALID_CREDENTIALS":
            print(json.dumps({"workerError": "INVALID_CREDENTIALS"}))
            return 3
        print("ERROR: %s" % exc, file=sys.stderr)
        return 1
    except (OSError, UnicodeError) as exc:
        print("ERROR: %s" % exc, file=sys.stderr)
        return 1
    text = json.dumps(result, ensure_ascii=False, indent=2)
    if args.output:
        Path(args.output).write_text(text + "\n", encoding="utf-8")
    else:
        print(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
