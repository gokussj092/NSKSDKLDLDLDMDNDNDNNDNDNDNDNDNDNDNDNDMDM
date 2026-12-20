#!/usr/bin/env python3
"""Download the observed build1442 v2 updater or decode its saved catalog.

The broker performs the signed POST and packs {kind, timestamp, body}
because the envelope password ends with the signed timestamp; run()
accepts that bundle or a raw saved envelope (timestamp then comes from
SPDECODE_HALCON_TIMESTAMP, or none for the unsigned backup/1391 form).
"""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import sys
import time
from urllib.parse import urlencode
from urllib.request import Request, HTTPRedirectHandler, build_opener
if __package__:
    from .codec import DecodeError, MAX_BYTES, catalog_password, decode_catalog, render
else:
    from codec import DecodeError, MAX_BYTES, catalog_password, decode_catalog, render

SOURCE = 'https://panel-apk.viofull.com/api_v2_get_config_prod.php'
USER_AGENT = 'Dalvik/2.1.0'
REQUEST_SECRET_ENV = 'SPDECODE_HALCON_REQUEST_SECRET'
BUNDLE_KIND = 'spdecode-halcon-catalog-v2'

def request_data(timestamp=None):
    secret = os.environ.get(REQUEST_SECRET_ENV, '')
    if not re.fullmatch(r'[!-~]{64}', secret):
        raise DecodeError('Acceso del actualizador Halcon no configurado.')
    stamp = str(int(time.time()) if timestamp is None else timestamp)
    if not re.fullmatch(r'[0-9]{1,12}', stamp):
        raise DecodeError('Fecha del actualizador Halcon no válida.')
    signature = hashlib.sha256((stamp + secret).encode()).hexdigest()
    headers = {'User-Agent': USER_AGENT, 'Accept-Encoding': 'identity',
        'Content-Type': 'application/x-www-form-urlencoded', 'X-Auth-Hash': signature,
        'X-Timestamp': stamp, 'X-App-ID': 'HalconRNet_2026', 'X-HWID': 'unknown',
        'X-Play-Integrity-Token': '', 'X-Integrity-Status': 'pi_error',
        'X-Integrity-Error': 'PI_UNKNOWN', 'X-Integrity-Msg': 'Sin resultado',
        'X-App-Version': '5.0.6(1442)', 'X-Vpn-Active': '0'}
    body = urlencode({'hash': signature, 'timestamp': stamp,
        'integrity_status': 'pi_error', 'integrity_error': 'PI_UNKNOWN',
        'integrity_msg': 'Sin resultado', 'app_version': '5.0.6(1442)',
        'vpn_active': '0'}).encode()
    return headers, body, stamp

class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        raise DecodeError('El actualizador Halcon intentó redirigir la descarga.')

def download():
    # Fail before DNS when either required secret is absent.
    catalog_password()
    headers, body, stamp = request_data()
    try:
        with build_opener(_NoRedirect()).open(Request(SOURCE, data=body, headers=headers), timeout=30) as response:
            if response.status != 200 or response.headers.get('Content-Encoding', 'identity') != 'identity':
                raise DecodeError('Respuesta del actualizador Halcon incompatible.')
            data = response.read(MAX_BYTES + 1)
        if not data or len(data) > MAX_BYTES or data.lstrip().startswith(b'<'):
            raise DecodeError('Respuesta Halcon vacía, HTML o superior al límite.')
        return data, stamp
    except OSError as exc:
        raise DecodeError('No se pudo descargar el catálogo Halcon.') from exc

def run(data):
    if isinstance(data, bytes) and data.lstrip().startswith(b'{'):
        try:
            bundle = json.loads(data)
        except ValueError:
            bundle = None
        if isinstance(bundle, dict) and bundle.get('kind') == BUNDLE_KIND:
            if set(bundle) != {'kind', 'timestamp', 'body'}:
                raise DecodeError('Bundle Halcon incompatible.')
            try:
                body = base64.b64decode(bundle['body'], validate=True)
            except (ValueError, TypeError) as exc:
                raise DecodeError('Bundle Halcon incompatible.') from exc
            return render(decode_catalog(body, bundle['timestamp']))
    return render(decode_catalog(data))

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('file', nargs='?', type=Path)
    p.add_argument('--stdin', action='store_true')
    a = p.parse_args()
    if a.file and a.stdin: p.error('Elige archivo o --stdin.')
    try:
        if a.file:
            with a.file.open('rb') as source: data = source.read(MAX_BYTES + 1)
            print(run(data))
        elif a.stdin:
            print(run(sys.stdin.buffer.read(MAX_BYTES + 1)))
        else:
            data, stamp = download()
            print(render(decode_catalog(data, stamp)))
        return 0
    except (ValueError, OSError, RecursionError):
        print('No se pudo obtener el catálogo Halcon completo.', file=sys.stderr)
        return 1

if __name__ == '__main__': raise SystemExit(main())
