#!/usr/bin/env python3
"""Download MAYA TUN PRO 43.0's fixed catalog or open an offline copy.

Standard library only. Live note (2026-12-18): the fixed endpoint
answers HTTP 302 to a YouTube video for every User-Agent tried, so
``--download`` fails honestly (redirects are refused, exactly like
the broker) until the operator revives it. The bundled catalog
(``res/raw/noobdev.js``, Version 1.0, 29 servers / 337 tweaks,
2,179/2,179 fields, 0 sealed) and any downloaded/local copy open
through ``run(data)`` / a file / ``--stdin``.
"""
from __future__ import annotations
import argparse
from pathlib import Path
import sys
from urllib.request import Request, HTTPRedirectHandler, build_opener
if __package__:
    from .codec import CATALOG_URL, DecodeError, MAX_BYTES, decode_catalog, render
else:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from codec import CATALOG_URL, DecodeError, MAX_BYTES, decode_catalog, render


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise DecodeError('El proveedor intentó redirigir la descarga fija.')


def download() -> bytes:
    # Plain GET, like the app (no headers, no auth). The User-Agent
    # 'MAYA TUN PRO' matches the broker entry (server-vpn-provider.mjs).
    request = Request(CATALOG_URL, headers={'User-Agent': 'MAYA TUN PRO', 'Accept-Encoding': 'identity'})
    try:
        with build_opener(_NoRedirect()).open(request, timeout=25) as response:
            if response.status != 200 or response.headers.get('Content-Encoding', 'identity') != 'identity':
                raise DecodeError('Respuesta remota inválida.')
            data = response.read(MAX_BYTES + 1)
    except OSError:
        raise DecodeError('No se pudo descargar el catálogo autorizado.') from None
    if not data or len(data) > MAX_BYTES or data.lstrip().startswith(b'<'):
        raise DecodeError('Catálogo remoto vacío o incompatible.')
    return data


def run(data: bytes) -> str:
    return render(decode_catalog(data))


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__)
    modes = p.add_mutually_exclusive_group()
    modes.add_argument('file', nargs='?', type=Path)
    modes.add_argument('--stdin', action='store_true')
    modes.add_argument('--download', action='store_true', help='Descargar la única fuente HTTPS fija (predeterminado)')
    a = p.parse_args()
    try:
        if a.file:
            with a.file.open('rb') as stream:
                data = stream.read(MAX_BYTES + 1)
        elif a.stdin:
            data = sys.stdin.buffer.read(MAX_BYTES + 1)
        else:
            data = download()
        sys.stdout.write(run(data))
        return 0
    except (OSError, ValueError):
        print('No se pudo leer el catálogo completo de MAYA TUN PRO.', file=sys.stderr)
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
