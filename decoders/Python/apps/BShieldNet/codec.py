"""B SHIELD NET 2.9 (29) catalog/file/text via the shared RENZ route.

No new crypto and NO new profile in ``decoders/Python/renz.py``:
the envelope and every nested field dispatch EXPLICITLY to the
existing profile ``bshield`` (same seed/IV/salt, same live catalog
URL, same ``.bshield`` suffix and ``bshieldnet://`` / ``bshield://``
schemes). Revalidated 2026-12-18 against the received Play APKS
(``xyz.bshieldnet.org`` 2.9, versionCode 29; the ``_20`` in the
file name is not the versionCode): seed/IV/salt sit in the arm64
``libovpn3.so`` at 0x27f4a8 / 0x27f4c8 / 0x27f488, unchanged, and
the live catalog blob is byte-identical to the 2026-11-24 one
(Version 7.34, 90 servers, 792 networks).

Outer envelope (mode 0): Base64 -> AES-128-CBC (key =
SHA-256(KEY_SEED)[:16], fixed IV, PKCS7) -> custom XXTEA (delta
0x7A56D3E1, 6 + 52/n rounds) -> subtract 2 per byte -> JSON.

Inner fields use the three RENZ modes, opened by a generic
recursive scan (no field-name whitelist, so a future field opens
too):

- mode 0: same envelope as the outer one;
- mode 1: Base64 -> Threefish-256 blocks of 32 B (tweak
  ``(index, index * 64)``, HKDF-SHA256 key from seed/salt) ->
  AES-128-CBC (HKDF 16 B key, fixed IV, PKCS7). The zero fill
  after the CBC ciphertext is trimmed only up to the next AES
  boundary and the padding is validated; the lax shared
  ``renz_decrypt_speciale`` strips every trailing zero, which
  eats legitimate ciphertext zeros and left
  ``Networks[601].Payload`` sealed in the live catalog;
- mode 2: Base64 -> XXTEA (PBKDF2-HMAC-SHA256 seed/salt, 100k)
  -> AES-256-CBC (same PBKDF2 key, IV = first 16 bytes).

A value is only treated as an envelope when its shape matches
(strict Base64, raw length multiple of 16, or multiple of 16
plus 4 for mode 2) and a mode only counts as opened when PKCS7
padding, the XXTEA length word, strict UTF-8 and printability
all validate. Plain lookalikes (hex-64 keys, UUIDs, ports,
words, URLs, empty strings) are left untouched and are never
reported sealed. A shaped value that no mode opens stays
encoded, is counted by location in the stats and is reported
in ``decryptionStatus`` (partial honest); nothing is invented,
removed or replaced with None. The result JSON is data only:
no download API, ad ID or script path is added.
"""
from __future__ import annotations
import base64
import hashlib
import json
from pathlib import Path
import re
import struct
import sys

from Crypto.Cipher import AES
from Crypto.Util.Padding import unpad

if __package__ and __package__.startswith('decoders.'):
    from ... import renz as shared
else:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
    import renz as shared

MAX_BYTES = 8 * 1024 * 1024
CATALOG_URL = ('https://raw.githubusercontent.com/snapb/B-SHIELD-NET-2026/'
               'refs/heads/main/b_shield_net_2026')
PROFILE = 'bshield'

_MATERIAL = shared.RENZ_KEYS[PROFILE]
_KEY16 = hashlib.sha256(_MATERIAL['KEY_SEED']).digest()[:16]
_HKDF16 = shared.renz_generate_hkdf_key(
    _MATERIAL['KEY_SEED'], _MATERIAL['FIXED_SALT'])
_HKDF32 = shared.renz_generate_hkdf32_key(
    _MATERIAL['KEY_SEED'], _MATERIAL['FIXED_SALT'])
_PBKDF32 = hashlib.pbkdf2_hmac(
    'sha256', _MATERIAL['KEY_SEED'], _MATERIAL['FIXED_SALT'], 100000, 32)


class DecodeError(ValueError):
    pass


def _unique(pairs):
    out = {}
    for key, value in pairs:
        if key in out:
            raise DecodeError('JSON ambiguo.')
        out[key] = value
    return out


def _invalid_constant(value):
    raise DecodeError('Constante JSON inválida.')


def _b64(text: str) -> bytes:
    if not isinstance(text, str) or not text:
        raise DecodeError('Campo Base64 inválido.')
    return base64.b64decode(''.join(text.split()), validate=True)


def _xxtea(raw: bytes, key: bytes) -> bytes:
    if len(raw) < 8 or len(raw) % 4:
        raise DecodeError('Longitud XXTEA inválida.')
    value, length = shared.renz_xxtea_decrypt_custom(raw, key)
    if not length:
        raise DecodeError('Contenido XXTEA inválido.')
    return value


def decode_main(text: str) -> str:
    """Mode 0: outer envelope and most inner fields."""
    raw = _b64(text)
    if not raw or len(raw) % 16:
        raise DecodeError('Sobre CBC inválido.')
    plain = unpad(AES.new(_KEY16, AES.MODE_CBC, _MATERIAL['IV']).decrypt(raw), 16)
    return bytes((v - 2) & 255 for v in _xxtea(plain, _KEY16)).decode('utf-8')


def decode_special(text: str) -> str:
    """Mode 1: Threefish-256 + AES-128-CBC (host/path/payload fields)."""
    raw = _b64(text)
    if not raw or len(raw) % 32:
        raise DecodeError('Bloques Threefish incompletos.')
    words = list(struct.unpack('<4Q', _HKDF32))
    clear = bytearray()
    for offset in range(0, len(raw), 32):
        index = offset // 32
        subkeys = shared.threefish_set_key(256, words, [index, index * 64])
        out = [0, 0, 0, 0]
        shared.threefish_decrypt256_block(
            subkeys, list(struct.unpack('<4Q', raw[offset:offset + 32])), out)
        clear.extend(struct.pack('<4Q', *out))
    # Zero fill follows the CBC ciphertext. Trim only to the next AES
    # boundary (legitimate ciphertext zeros survive) and let the
    # PKCS7 padding validate the result.
    size = ((len(bytes(clear).rstrip(b'\0')) + 15) // 16) * 16
    clear = bytes(clear[:size])
    if not clear or len(clear) % 16:
        raise DecodeError('Contenido Threefish/CBC inválido.')
    return unpad(
        AES.new(_HKDF16, AES.MODE_CBC, _MATERIAL['IV']).decrypt(clear),
        16).decode('utf-8')


def decode_sensitive(text: str) -> str:
    """Mode 2: XXTEA + AES-256-CBC (Username/Password fields)."""
    raw = _b64(text)
    clear = _xxtea(raw, _PBKDF32)
    if len(clear) < 32 or len(clear) % 16:
        raise DecodeError('Sobre de credenciales inválido.')
    # The native AES-256-CBC uses the first 16 bytes as the IV.
    return unpad(
        AES.new(_PBKDF32, AES.MODE_CBC, clear[:16]).decrypt(clear[16:]),
        16).decode('utf-8')


_B64_RE = re.compile(r'[A-Za-z0-9+/]+={0,2}\Z')
_HEX64_RE = re.compile(r'[0-9a-fA-F]{64}\Z')


def _is_envelope(value) -> bool:
    """True only for the exact RENZ envelope shapes.

    Strict Base64 whose raw length is >= 16 and a multiple of 16
    (mode 0 AES block; mode 1 Threefish 32 B block, also a
    multiple of 16) or a multiple of 16 plus 4 with >= 36 B
    (mode 2: IV 16 + CBC ciphertext + XXTEA length word 4).
    Plain lookalikes stay out: hex-64 keys (SlowDNS PubKey once
    opened), UUIDs with dashes, ports, words and URLs are not
    envelopes and are never reported sealed.
    """
    if not isinstance(value, str) or len(value) < 24 or len(value) % 4:
        return False
    if _HEX64_RE.match(value) or not _B64_RE.match(value):
        return False
    try:
        raw = base64.b64decode(value, validate=True)
    except Exception:
        return False
    if len(raw) >= 16 and len(raw) % 16 == 0:
        return True
    return len(raw) >= 36 and len(raw) % 16 == 4


def _open_field(value: str):
    """Open one envelope trying the modes its shape allows.

    Raw length % 16 == 4 can only be mode 2; a multiple of 32
    tries mode 1 before mode 0; the rest mode 0 before mode 1.
    A clear text is accepted only when it is strict printable
    UTF-8 (padding and XXTEA length already validated inside
    each mode), so a wrong mode cannot mangle a field with
    printable garbage. Returns None when sealed.
    """
    raw_len = len(base64.b64decode(value, validate=True))
    if raw_len % 16 == 4:
        order = (decode_sensitive,)
    elif raw_len % 32 == 0:
        order = (decode_special, decode_main)
    else:
        order = (decode_main, decode_special)
    for fn in order:
        try:
            text = fn(value)
        except Exception:
            continue
        if text and all(c in '\n\r\t' or ord(c) >= 32 for c in text):
            return text
    return None


def decode_fields(doc, workers=None, strict=False):
    """Generic recursive field scan with counts.

    Opens every envelope-shaped string at any depth (no name
    whitelist), keeps every key and value, and leaves a sealed
    field encoded while reporting its location in the stats.
    A decrypted string that is itself a JSON object/array is
    scanned inside and only re-serialised if something opened.
    Returns ``(document, stats)`` with counts/locations and no
    values; the input document is not mutated. ``workers`` is
    accepted for bridge compatibility and ignored.
    """
    stats = {'locations': 0, 'unique': 0, 'decoded': 0, 'failed': 0,
             'decoded_unique': 0, 'failed_unique': 0, 'failed_fields': []}
    cache = {}

    def open_cached(value):
        if value not in cache:
            cache[value] = _open_field(value)
            stats['unique'] += 1
            if cache[value] is None:
                stats['failed_unique'] += 1
            else:
                stats['decoded_unique'] += 1
        return cache[value]

    def walk(node, where, envelope=True):
        if isinstance(node, dict):
            return {name: walk(value, '%s.%s' % (where, name) if where
                               else str(name))
                    for name, value in node.items()}
        if isinstance(node, list):
            return [walk(value, '%s[%d]' % (where, index))
                    for index, value in enumerate(node)]
        if isinstance(node, str) and node:
            if envelope and _is_envelope(node):
                stats['locations'] += 1
                opened = open_cached(node)
                if opened is None:
                    stats['failed'] += 1
                    stats['failed_fields'].append(where)
                    return node
                stats['decoded'] += 1
                return walk(opened, where, envelope=False)
            stripped = node.strip()
            if stripped[:1] in ('{', '['):
                try:
                    inner = json.loads(stripped)
                except ValueError:
                    inner = None
                if isinstance(inner, (dict, list)):
                    before = stats['decoded']
                    scanned = walk(inner, where)
                    if stats['decoded'] > before:
                        return json.dumps(scanned, ensure_ascii=False)
            return node
        return node

    result = walk(doc, '')
    if strict and stats['failed']:
        raise DecodeError('campos internos sin abrir: '
                          + ', '.join(stats['failed_fields'][:10]))
    return result, stats


def _with_status(doc, stats):
    if stats['failed'] and isinstance(doc, dict):
        doc = dict(doc)
        doc['decryptionStatus'] = {
            'complete': False,
            'unresolvedFields': stats['failed'],
            'locations': stats['failed_fields'],
        }
    return doc


def open_outer(data: bytes) -> dict:
    if not isinstance(data, bytes) or not data or len(data) > MAX_BYTES:
        raise DecodeError('Entrada vacía o superior a 8 MiB.')
    try:
        text = decode_main(data.decode('utf-8-sig').strip())
    except Exception:
        raise DecodeError('Sobre exterior inválido para B SHIELD NET 2.9.') from None
    try:
        doc = json.loads(text, object_pairs_hook=_unique,
                         parse_constant=_invalid_constant)
    except ValueError:
        raise DecodeError('Sobre exterior sin JSON válido.') from None
    if (not isinstance(doc, dict) or 'Version' not in doc or
            not isinstance(doc.get('Servers'), list) or not doc['Servers'] or
            not isinstance(doc.get('Networks'), list) or not doc['Networks']):
        raise DecodeError('Faltan secciones completas del catálogo.')
    return doc


def decode_catalog(data: bytes) -> dict:
    """Catalog blob -> data-only document, every field opened.

    Sealed fields (none in the live 7.34 catalog: 4,891/4,891
    locations open) stay encoded and are reported in
    ``decryptionStatus`` instead of being dropped or invented.
    """
    try:
        doc = open_outer(data)
        doc, stats = decode_fields(doc)
        if (not isinstance(doc.get('Servers'), list) or not doc['Servers'] or
                not isinstance(doc.get('Networks'), list) or not doc['Networks']):
            raise DecodeError('Faltan secciones completas del catálogo.')
        return _with_status(doc, stats)
    except DecodeError:
        raise
    except (ValueError, UnicodeError, KeyError, TypeError,
            RecursionError, OverflowError):
        raise DecodeError('Catálogo inválido o incompatible con B SHIELD NET 2.9.') from None


def decode_profile(payload: str):
    """One ``.bshield`` / link payload -> config with fields opened.

    Same generic scan as the catalog; a sealed inner field is
    reported in ``decryptionStatus`` inside a dict config.
    """
    try:
        text = decode_main(payload.strip())
        config = json.loads(text, object_pairs_hook=_unique,
                            parse_constant=_invalid_constant)
    except DecodeError:
        raise
    except Exception:
        raise DecodeError('Perfil B SHIELD NET inválido.') from None
    if not isinstance(config, (dict, list)):
        raise DecodeError('Perfil B SHIELD NET inválido.')
    config, stats = decode_fields(config)
    return _with_status(config, stats)


def render(doc) -> str:
    return json.dumps(doc, ensure_ascii=False, indent=2, allow_nan=False) + '\n'
