#!/usr/bin/env python3
"""AMBER CUSTOM: .rr files only (RR01/RR02/RR03).

Standalone Python 3.10+; requiere `cryptography` (AES-256-GCM).
RR02 pide la contrasena del exportador; RR03 consulta el servidor
de claves de la app. Para el metodo completo ver amber_custom.py
y README.md en este directorio.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from amber_custom import DecodeError, decrypt_file, summarize

MAX_BYTES = 32 * 1024 * 1024


def decode_path(path, password=None):
    data = Path(path)
    if data.stat().st_size > MAX_BYTES:
        raise DecodeError("La entrada supera el limite de tamano.")
    return decrypt_file(path, password=password)


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Decodifica archivos .rr de AMBER CUSTOM.")
    parser.add_argument("archivo", help="Archivo .rr a decodificar")
    parser.add_argument("-o", "--output", help="Archivo JSON de salida")
    parser.add_argument("--password", help="Contrasena del exportador (RR02)")
    args = parser.parse_args(argv)
    try:
        result = decode_path(args.archivo, password=args.password)
    except (OSError, DecodeError) as exc:
        print("ERROR: %s" % exc, file=sys.stderr)
        return 1
    text = json.dumps(result, ensure_ascii=False, indent=2)
    if args.output:
        Path(args.output).write_text(text + "\n", encoding="utf-8")
    else:
        print(text)
    print(summarize(result), file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
