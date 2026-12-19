#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""MegaTunnel 1.17.1: catalogo vivo (proveedor megatunnel) o copia offline.

Sin argumentos / --download descarga la fuente fija G2.updater;
con archivo o --stdin abre una copia cifrada. Resultado solo datos
(sin IDs de anuncios), campos ocultos abiertos por escaneo generico.
Solo stdlib.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path
from urllib.request import HTTPRedirectHandler, Request, build_opener

if __package__:
    from .codec import (CATALOG_URL, MAX_BYTES, DecodeError,
                        decode_catalog, encrypt_catalog, hide_field, render)
else:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from codec import (CATALOG_URL, MAX_BYTES, DecodeError,
                       decode_catalog, encrypt_catalog, hide_field, render)

__all__ = ["CATALOG_URL", "MAX_BYTES", "DecodeError", "download",
           "run", "decode", "main"]


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args):
        raise DecodeError("FORMAT_ERROR",
                          "La fuente MegaTunnel intento redirigir.")


def download() -> bytes:
    request = Request(CATALOG_URL, headers={
        "User-Agent": "MegaTunnel/1.17.1",
        "Accept-Encoding": "identity",
    })
    try:
        with build_opener(_NoRedirect()).open(request, timeout=25) as resp:
            if resp.status != 200 or resp.headers.get(
                    "Content-Encoding", "identity") != "identity":
                raise DecodeError("FORMAT_ERROR",
                                  "Respuesta remota MegaTunnel invalida.")
            data = resp.read(MAX_BYTES + 1)
    except DecodeError:
        raise
    except OSError as exc:
        raise DecodeError("FORMAT_ERROR",
                          "No se pudo descargar el catalogo MegaTunnel."
                          ) from exc
    if not data or len(data) > MAX_BYTES or data.lstrip().startswith(b"<"):
        raise DecodeError("FORMAT_ERROR",
                          "Catalogo MegaTunnel vacio o incompatible.")
    return data


def decode(data) -> dict:
    return decode_catalog(data)


def run(data: bytes) -> str:
    return render(decode_catalog(data))


def _self_test() -> int:
    doc = {"version": "t", "reset": False, "banner_id": "x",
           "Servers": [{"name": "s", "server_host": hide_field("h.example"),
                        "future_field": hide_field("future-value")}],
           "Tweaks": []}
    out = decode_catalog(encrypt_catalog(doc, b"\x02" * 12))
    assert out["Servers"][0]["server_host"] == "h.example"
    assert out["Servers"][0]["future_field"] == "future-value"
    assert "banner_id" not in out
    print("MegaTunnel catalog self-test OK")
    return 0


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("file", nargs="?", type=Path)
    modes.add_argument("--stdin", action="store_true")
    modes.add_argument("--download", action="store_true")
    modes.add_argument("--self-test", action="store_true")
    args = parser.parse_args(argv)
    try:
        if args.self_test:
            return _self_test()
        if args.file:
            with args.file.open("rb") as stream:
                data = stream.read(MAX_BYTES + 1)
        elif args.stdin:
            data = sys.stdin.buffer.read(MAX_BYTES + 1)
        else:
            data = download()
        print(run(data))
        return 0
    except (OSError, ValueError) as exc:
        print(f"No se pudo abrir el catalogo MegaTunnel: {exc}",
              file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
