#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""HTTP Tweak — catalogo publico de servidores.
SP-DECODE / com.wyrhub.tun 1.8.24 (versionCode 652), arm64-v8a.

Origen del catalogo (verificado en vivo 2026-11-14):
  Primario: el JSON publico que la propia app lee de su repo GitHub
  (campo github.public_servers del config descifrado):
    https://raw.githubusercontent.com/Wyr-Hub/HTTPTweak/refs/heads/main/public_servers.json
  Respaldo: la pagina web renderizada https://httptweak.com/public-servers
  (misma lista, sin cargas ni detalles; solo tipos de tunel).
  Tweaks publicos (hoy vacio {}):
    https://raw.githubusercontent.com/Wyr-Hub/HTTPTweak/refs/heads/main/public_tweaks.json

La app (cliente Ltb) hace GET con:
  Accept: application/json,text/plain,*/*
  timeout de conexion 15 s, lectura 30 s.
No requiere API key, registro ni HWID para el catalogo PUBLICO.
El resto de la API (/v1/config/*, /v1/device/*, /v1/auth/*) si requiere
registro de dispositivo / API key de usuario; no se usa aqui.

Servidores en vivo (reverificado 2026-12-18, build 652, los 5 online;
public_servers.json 1233 B SHA-256 281cca6a..., public_tweaks.json {}
3 B; GET 200 dos veces sin cuenta/HWID/Play Integrity):
  atl-global     Global   SSH              15%
  atl-global-cf  Global   SSH              20%
  vb-pl-1        Poland   V2Ray Shadowsocks 34%
  vb-pl-2        Poland   V2Ray Shadowsocks 45%
  vb-ca-1        Canada   V2Ray Shadowsocks 29%

Solo stdlib. Salida JSON por stdout (o --out archivo).
"""
import argparse
import json
import re
import sys
import urllib.error
import urllib.request

APP_PACKAGE = 'com.wyrhub.tun'
APP_VERSION = '1.8.24'
APP_VERSION_CODE = 652

PUBLIC_SERVERS_URL = ('https://raw.githubusercontent.com/Wyr-Hub/HTTPTweak/'
                      'refs/heads/main/public_servers.json')
PUBLIC_TWEAKS_URL = ('https://raw.githubusercontent.com/Wyr-Hub/HTTPTweak/'
                     'refs/heads/main/public_tweaks.json')
PUBLIC_SERVERS_PAGE = 'https://httptweak.com/public-servers'
API_BASE = 'https://httptweak.com/api'

# La app usa HttpURLConnection (Java) con estos headers en el cliente Ltb.
HEADERS = {
    'Accept': 'application/json,text/plain,*/*',
    'User-Agent': ('Mozilla/5.0 (Linux; Android 14; Pixel 9) AppleWebKit/537.36 '
                   '(KHTML, like Gecko) Chrome/120.0 Mobile Safari/537.36'),
}


def _get(url, timeout=30):
    req = urllib.request.Request(url, headers=HEADERS, method='GET')
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.status, resp.read()


def fetch_public_servers(url=PUBLIC_SERVERS_URL):
    """Devuelve el dict del catalogo publico (tunnel_types + servers)."""
    status, data = _get(url)
    if status != 200:
        raise RuntimeError('HTTP %s en %s' % (status, url))
    doc = json.loads(data.decode('utf-8'))
    if not isinstance(doc, dict) or 'servers' not in doc:
        raise ValueError('el JSON no trae "servers": %s' % url)
    return doc


def fetch_public_tweaks(url=PUBLIC_TWEAKS_URL):
    status, data = _get(url)
    if status != 200:
        raise RuntimeError('HTTP %s en %s' % (status, url))
    return json.loads(data.decode('utf-8'))


def fetch_public_servers_page(url=PUBLIC_SERVERS_PAGE):
    """Respaldo: la pagina web lista los tipos de tunel (sin detalle)."""
    status, data = _get(url)
    if status != 200:
        raise RuntimeError('HTTP %s en %s' % (status, url))
    text = data.decode('utf-8', errors='replace')
    text = re.sub(r'<[^>]+>', ' ', text)
    text = re.sub(r'\s+', ' ', text)
    return text.strip()


def _archivos():
    import importlib.util
    import os
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                        'HTTP_Tweak_archivos.py')
    spec = importlib.util.spec_from_file_location('HTTP_Tweak_archivos', path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def decode_catalog(raw):
    """Cuerpo de una fuente (servers o tweaks) -> documento solo-datos
    con escaneo generico recursivo; sellados en decryptionStatus.
    El catalogo publico es JSON en claro: nada que descifrar hoy
    (37 campos hoja en servers, tweaks {}), 0 sellados."""
    if isinstance(raw, (bytes, bytearray)):
        text = bytes(raw).decode('utf-8-sig')
    else:
        text = str(raw)
    doc = json.loads(text)
    if not isinstance(doc, (dict, list)):
        raise ValueError('catalogo HTTP Tweak no es un documento JSON')
    scanned, stats = _archivos().scan_fields(doc)
    if stats['sealed'] and isinstance(scanned, dict):
        scanned = dict(scanned)
        scanned['decryptionStatus'] = {
            'complete': False, 'unresolvedFields': len(stats['sealed']),
            'locations': stats['sealed']}
    return scanned


decode = decode_catalog


def catalog(url=PUBLIC_SERVERS_URL):
    doc = decode_catalog(json.dumps(fetch_public_servers(url)))
    servers = doc.get('servers', [])
    out = dict(doc)
    out['app'] = 'HTTP Tweak'
    out['package'] = APP_PACKAGE
    out['version'] = APP_VERSION
    out['version_code'] = APP_VERSION_CODE
    out['servers_online'] = sum(1 for s in servers
                                 if isinstance(s, dict)
                                 and s.get('status') == 'online')
    out['servers_total'] = len(servers)
    return out


def _self_test():
    doc = {'tunnel_types': {'ssh': {'name': 'SSH'}},
           'servers': [{'id': 'synthetic-1', 'country': 'Test',
                        'name': 'Synthetic', 'tunnel_type': 'ssh',
                        'status': 'online', 'load_percent': 1,
                        'tier': '', 'tags': [], 'extra_kept': True}],
           'banner_ad': 'ca-app-pub-0000000000000000/0000000000'}
    out = decode_catalog(json.dumps(doc))
    assert out['servers'][0]['extra_kept'] is True
    assert 'banner_ad' not in out and 'decryptionStatus' not in out
    assert decode_catalog(b'{}') == {}
    print('self-test OK: catalogo sintetico solo-datos, campos '
          'preservados, tweaks vacio OK')
    return True


def _live_test():
    print('self-test: catalogo en vivo desde %s' % PUBLIC_SERVERS_URL)
    cat = catalog()
    assert cat['servers_total'] >= 1, 'sin servidores'
    assert cat['servers_online'] == cat['servers_total'], \
        'hay servidores no online: %s' % cat
    ids = {s['id'] for s in cat['servers']}
    for want in ('atl-global', 'vb-pl-1', 'vb-ca-1'):
        assert want in ids, 'falta servidor esperado %s (ids: %s)' % (want, ids)
    for s in cat['servers']:
        assert s['tunnel_type'] in ('ssh', 'v2ray_ss'), \
            'tunnel_type inesperado: %r' % s['tunnel_type']
        assert s['status'] == 'online'
    print('self-test OK: %d servidores, %d online; tipos %s'
          % (cat['servers_total'], cat['servers_online'],
             sorted({s['tunnel_type'] for s in cat['servers']})))
    for s in cat['servers']:
        print('  - %-14s %-8s %-28s %s%%' % (
            s['id'], s['country'], s['name'], s['load_percent']))
    tw = fetch_public_tweaks()
    print('self-test OK: public_tweaks.json responde (%s)'
          % ('vacio' if not tw else '%d claves' % len(tw)))
    return True


def main(argv=None):
    ap = argparse.ArgumentParser(
        description='Catalogo publico de servidores de HTTP Tweak.')
    ap.add_argument('--url', default=PUBLIC_SERVERS_URL,
                    help='URL del JSON de servidores publicos')
    ap.add_argument('--out', help='escribir el JSON del catalogo en archivo')
    ap.add_argument('--tweaks', action='store_true',
                    help='incluir tambien public_tweaks.json')
    ap.add_argument('--self-test', action='store_true',
                    help='verificacion sintetica offline y salir')
    ap.add_argument('--live-test', action='store_true',
                    help='verificar el catalogo en vivo y salir')
    args = ap.parse_args(argv)
    if args.self_test:
        return 0 if _self_test() else 1
    if args.live_test:
        return 0 if _live_test() else 1
    cat = catalog(args.url)
    if args.tweaks:
        cat['public_tweaks'] = fetch_public_tweaks()
    out = json.dumps(cat, indent=2, ensure_ascii=False)
    if args.out:
        with open(args.out, 'w', encoding='utf-8') as fh:
            fh.write(out)
        print('escrito %s (%d servidores)' % (args.out, cat['servers_total']))
    else:
        print(out)
    return 0


if __name__ == '__main__':
    sys.exit(main())
