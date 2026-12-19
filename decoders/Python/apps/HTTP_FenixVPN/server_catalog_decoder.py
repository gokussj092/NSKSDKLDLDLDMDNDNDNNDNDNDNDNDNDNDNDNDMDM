#!/usr/bin/env python3
"""Download HTTP FenixVPN 21.7's fixed server catalog and print complete JSON.

21.7 rotated the server catalog source; the 19.4 source now serves
an update-notice stub ("ACTUALIZA NUESTRA APP", Version 1598, one
plain-text entry). The users catalog source is unchanged and still
live. No arbitrary URL is accepted and redirects are denied.
"""
from __future__ import annotations
import argparse
from pathlib import Path
import sys
from urllib.request import Request, HTTPRedirectHandler, build_opener

if __package__:
    from .codec import DecodeError, MAX_BYTES, decode_catalog, render
else:
    from codec import DecodeError, MAX_BYTES, decode_catalog, render

CATALOG_URL = "https://raw.githubusercontent.com/Fenix1998x/GEN-SERVIDORES-NUEVO-13-12-2026-ACTUAL-ESTE/refs/heads/main/Fenix"
USERS_URL = "https://raw.githubusercontent.com/Fenix1998x/NEW-GEN-USUARIOS-JUNIO-2026/refs/heads/main/Usuarios"


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise DecodeError("El proveedor intentó redirigir la descarga.")


def download(*, users=False) -> bytes:
    request = Request(USERS_URL if users else CATALOG_URL, headers={"User-Agent": "HTTP FenixVPN/21.7", "Accept-Encoding": "identity"})
    try:
        with build_opener(_NoRedirect()).open(request, timeout=25) as response:
            if response.status != 200 or response.headers.get("Content-Encoding", "identity") != "identity":
                raise DecodeError("Respuesta remota inválida.")
            data = response.read(MAX_BYTES + 1)
    except OSError as exc:
        raise DecodeError("No se pudo descargar el catálogo autorizado.") from exc
    if not data or len(data) > MAX_BYTES or data.lstrip().startswith(b"<"):
        raise DecodeError("Catálogo remoto vacío, incompatible o superior a 8 MiB.")
    return data


def run(data: bytes) -> str:
    """Offline worker entry point for either original catalog type."""
    return render(decode_catalog(data))


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("file", nargs="?", type=Path, help="Copia cifrada; sin archivo descarga los servidores")
    parser.add_argument("--stdin", action="store_true", help="Leer una copia cifrada sin red")
    parser.add_argument("--users", action="store_true", help="Descargar el catálogo separado de perfiles de usuario")
    args = parser.parse_args()
    if sum((bool(args.file), args.stdin, args.users)) > 1:
        parser.error("Elige archivo, --stdin o --users.")
    try:
        if args.file:
            with args.file.open("rb") as stream:
                data = stream.read(MAX_BYTES + 1)
        elif args.stdin:
            data = sys.stdin.buffer.read(MAX_BYTES + 1)
        else:
            data = download(users=args.users)
        print(run(data))
        return 0
    except (OSError, ValueError) as exc:
        print(str(exc) if isinstance(exc, DecodeError) else "No se pudo leer el catálogo.", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
