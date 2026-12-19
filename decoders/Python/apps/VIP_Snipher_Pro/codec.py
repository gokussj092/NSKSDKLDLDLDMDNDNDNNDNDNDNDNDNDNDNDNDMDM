"""VIP Snipher Pro 2.9 (29): complete offline RENZ catalogs.

Generic recursive field scan (revalidated 2026-12-18, same build 29):
every Base64 envelope candidate in the document is tried against all
three modes (known-schema mode first); nothing is dropped, plain and
empty values, types and lists are preserved, and any candidate that
stays sealed is kept verbatim and reported in decryptionStatus
(honest partial) instead of rejecting the whole catalog.
CBC/XXTEA/Threefish validate structure and padding, not authenticity.
"""
from __future__ import annotations
import base64
import hashlib
import hmac
import json
from pathlib import Path
import re
import struct
import sys
import unicodedata
from Crypto.Cipher import AES
from Crypto.Util.Padding import unpad

if __package__ and __package__.startswith('decoders.'):
    from ... import renz
    from ..HTTP_FenixVPN import codec as shared
else:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
    import renz
    from apps.HTTP_FenixVPN import codec as shared

DecodeError = shared.DecodeError
MAX_BYTES = shared.MAX_BYTES
render = shared.render
SEED = bytes.fromhex('1fea453c1c20a9366214bf96b64a26f1b76e32660d02ab66a1ddc878936186b1')
SALT = bytes.fromhex('c9c5fd1cace2fe51e213935313b2f03ba055190f23b4aced90c36cf3cb43d291')
IV = bytes.fromhex('82aa46e488644f9f3af6b61b69d214cd')
KEY16 = hashlib.sha256(SEED).digest()[:16]

def _hkdf(salt, size):
    prk = hmac.new(salt, SEED, hashlib.sha256).digest()
    return hmac.new(prk, b'\x01', hashlib.sha256).digest()[:size]

HKDF16 = _hkdf(SALT[:16], 16)
HKDF32 = _hkdf(SALT, 32)
PBKDF32 = hashlib.pbkdf2_hmac('sha256', SEED, SALT, 100000, 32)
SERVER_FIELDS = {0: ('Name', 'Subname', 'OpenVPNTCPPort', 'OpenVPNSSLPort', 'UDPSSLPort',
                     'CloudfrontDNS', 'flag', 'Obfs', 'CustomCert'),
                 1: ('ServerIPHost',), 2: ('Username', 'Password')}
NETWORK_FIELDS = {0: ('Name', 'Info', 'DNSResolver', 'TLSVersion'), 1: ('SNIHost', 'Payload')}
NESTED_FIELDS = {
    ('Servers', 'SlowDNS'): {0: ('NSNameServer', 'PubKey')},
    ('Servers', 'V2Ray'): {0: ('UUID',), 1: ('PATH', 'V2RayHost')},
    ('Networks', 'ProxySettings'): {0: ('Squid', 'Port')},
    ('Networks', 'V2Ray'): {1: ('SNIHost', 'CustomV2RAYConfig')},
}

def _b64(text):
    if not isinstance(text, str) or not text or len(text.encode('utf-8')) > MAX_BYTES:
        raise DecodeError('Campo VIP Snipher inválido.')
    return base64.b64decode(''.join(text.split()), validate=True)

def _xxtea(raw, key):
    if len(raw) < 8 or len(raw) % 4:
        raise DecodeError('Longitud XXTEA inválida.')
    result, size = renz.renz_xxtea_decrypt_custom(raw, key)
    if not size:
        raise DecodeError('Contenido XXTEA inválido.')
    return result

def decode_main(text):
    raw = _b64(text)
    if not raw or len(raw) % 16:
        raise DecodeError('Sobre VIP Snipher inválido.')
    raw = unpad(AES.new(KEY16, AES.MODE_CBC, IV).decrypt(raw), 16)
    return bytes((v - 2) & 255 for v in _xxtea(raw, KEY16)).decode('utf-8')

def decode_special(text):
    raw = _b64(text)
    if not raw or len(raw) % 32:
        raise DecodeError('Bloques Threefish inválidos.')
    schedule = renz.threefish_set_key(256, list(struct.unpack('<4Q', HKDF32)), [0, 0])
    clear = bytearray()
    for offset in range(0, len(raw), 32):
        words = [0, 0, 0, 0]
        renz.threefish_decrypt256_block(schedule, list(struct.unpack('<4Q', raw[offset:offset + 32])), words)
        clear.extend(struct.pack('<4Q', *words))
    # Zero fill is outside AES. Retain legitimate ciphertext zeros up to its
    # next block boundary, then require valid PKCS7 and UTF-8.
    size = ((len(bytes(clear).rstrip(b'\0')) + 15) // 16) * 16
    if not size:
        raise DecodeError('Contenido Threefish vacío.')
    return unpad(AES.new(HKDF16, AES.MODE_CBC, IV).decrypt(bytes(clear[:size])), 16).decode('utf-8')

def decode_sensitive(text):
    raw = _xxtea(_b64(text), PBKDF32)
    if len(raw) < 32 or len(raw) % 16:
        raise DecodeError('Sobre de credenciales inválido.')
    return unpad(AES.new(PBKDF32, AES.MODE_CBC, raw[:16]).decrypt(raw[16:]), 16).decode('utf-8')

def open_outer(data):
    return json.loads(decode_main(shared._bounded(data).decode('utf-8-sig').strip()),
                      object_pairs_hook=shared._unique, parse_constant=shared._constant)

_MODES = (decode_main, decode_special, decode_sensitive)
_CANDIDATE = re.compile(r"[A-Za-z0-9+/=]+")

def _known_modes():
    known = {}
    for schema in (SERVER_FIELDS, NETWORK_FIELDS, {2: ("Username", "Password")}):
        for mode, names in schema.items():
            for name in names:
                known.setdefault(name, mode)
    for schema in NESTED_FIELDS.values():
        for mode, names in schema.items():
            for name in names:
                known.setdefault(name, mode)
    return known

_KNOWN_MODES = _known_modes()

def _is_candidate(value):
    # Shortest real envelope in the bundled catalog is 24 Base64 chars;
    # plain values (Version, Notes, hex keys already clear) stay plain.
    return (len(value) >= 24 and len(value) % 4 == 0
            and _CANDIDATE.fullmatch(value) is not None)

def _is_clear(text):
    return bool(text) and all(
        unicodedata.category(char)[0] != "C" or char in "\r\n\t"
        for char in text)

def decode_fields_with_stats(doc):
    """Open every envelope candidate recursively; report sealed ones."""
    cache = {}
    stats = {"locations": 0, "decoded": 0, "sealed": 0, "sealed_fields": []}

    def open_value(value, hint):
        if value in cache:
            return cache[value]
        order = [hint] + [mode for mode in range(3) if mode != hint] \
            if hint is not None else [0, 1, 2]
        result = None
        for mode in order:
            try:
                clear = _MODES[mode](value)
            except Exception:
                continue
            if _is_clear(clear):
                result = clear
                break
        cache[value] = result
        return result

    def walk(node, path):
        if isinstance(node, dict):
            return {key: walk(item, f"{path}/{key}") for key, item in node.items()}
        if isinstance(node, list):
            return [walk(item, f"{path}[{index}]") for index, item in enumerate(node)]
        if not isinstance(node, str) or not node:
            return node
        key = path.rsplit("/", 1)[-1].split("[")[0]
        hint = _KNOWN_MODES.get(key)
        if hint is None and not _is_candidate(node):
            return node
        if hint is not None and not _is_candidate(node):
            # A known encrypted field with a malformed envelope is sealed,
            # never silently presented as cleartext.
            stats["locations"] += 1
            stats["sealed"] += 1
            stats["sealed_fields"].append(path)
            return node
        stats["locations"] += 1
        clear = open_value(node, hint)
        if clear is None:
            stats["sealed"] += 1
            stats["sealed_fields"].append(path)
            return node
        stats["decoded"] += 1
        return clear

    return walk(doc, ""), stats

def decode_catalog(data: bytes) -> dict:
    try:
        doc = open_outer(data)
        shared._validate(doc)
        if (not isinstance(doc, dict) or not isinstance(doc.get("Version"), str) or not doc["Version"] or
                any(not isinstance(doc.get(k), list) or not doc[k] for k in ("Servers", "Networks"))):
            raise DecodeError("Estructura de catálogo VIP Snipher incompatible.")
        for section in ("Servers", "Networks"):
            for item in doc[section]:
                if not isinstance(item, dict) or not isinstance(item.get("Name"), str):
                    raise DecodeError("Perfil sin nombre.")
                for name in _KNOWN_MODES:
                    if name in item and item[name] is not None and not isinstance(item[name], str):
                        raise DecodeError("Campo cifrado sin texto.")
        doc, stats = decode_fields_with_stats(doc)
        if stats["sealed"]:
            doc = dict(doc)
            doc["decryptionStatus"] = {
                "complete": False,
                "fieldEnvelopes": stats["locations"],
                "fieldsDecoded": stats["decoded"],
                "fieldsSealed": stats["sealed"],
                "sealedFields": stats["sealed_fields"],
            }
        shared._validate(doc)
        render(doc)
        return doc
    except DecodeError:
        raise
    except (ValueError, UnicodeError, TypeError, KeyError, RecursionError, OverflowError) as exc:
        raise DecodeError("Catálogo inválido o incompatible con VIP Snipher Pro 2.9.") from exc
