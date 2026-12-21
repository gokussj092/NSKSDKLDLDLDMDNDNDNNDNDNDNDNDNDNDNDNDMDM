#!/usr/bin/env python3
"""Solid Tunnel VPN v1.0.8.8/code 9 (solid.solidudptunnel.vpn) decoder (CAT 164).

New supplied identity, CONNECTED live catalog + .solid file route.
Live: GET https://strongteam.co/api/ultrasystem/ultrav3.txt (native
Libv2ray.cu/gfc in libgojni.so, Go-http-client/2.0), verified
2026-12-20: Version 5.54, 40 servers, 900 networks, 20294 leaf
fields, 4862 nested envelopes opened, 0 sealed. Bundled
assets/configfile.json is the same catalog at Version 3.95
(56 servers, 859 networks, 17622 leaves, 4513 envelopes).
Envelope (same family method as NUR TUNNEL .solid, already in the
repo): Base64 carrier, export form inserts one byte at index 3
(length 1 mod 4, live catalog and exported .solid profile), internal
form is direct Base64 (length 0 mod 4, bundled catalog); salt 16 |
nonce 12 | AES-256-GCM ciphertext+tag, Argon2id t=3 m=8192KiB p=1,
salt as AAD. Nested field envelopes open recursively with a generic
candidate scan (any field, not a name list); failures stay explicit
in stats["sealed"], never invented. Field opening is parallel
(workers=6): thousands of Argon2id envelopes, catalog budget 120 s
on the worker (NUR catalog precedent, same parameters).
File: .solid already registered (348 formats, shared with NUR
TUNNEL VPN, same Name/TunnelType profile schema; export in
NetworkAdapter.u via Libv2ray.encrypt, import in ConfigFileParser).
This module is the supplied FILE_ROUTES override and accepts both
apps' profiles. Synthetic .solid verified; a real .solid exported
by v1.0.8.8 is still missing.
Text: no own scheme (manifest only v2rayng://install-config /
install-sub, generic and already registered). Cloud: subscription
import is generic v2rayNG, no Solid reference route connected.
Play Integrity/AppCheck: no evidence in dex strings (PairIP license
only); live catalog answers anonymously, no phone ZIP needed.
No tokens; envelope material below is the same already in the repo
decoder decoders/Python/nur_tunnel_solid.py, operative script only.
"""
from __future__ import annotations
import base64, binascii, json, re, sys
from concurrent.futures import ProcessPoolExecutor
from argon2.low_level import Type, hash_secret_raw
from Crypto.Cipher import AES

MAX_INPUT = 16 * 1024 * 1024
_EXPORT_SECRET = b"/4ssU0OjjtKH8AheiAxnc3DwSGDzsy+8"
_INTERNAL_SECRET = b"NurChickenPowder"
_BASE64 = re.compile(r"[A-Za-z0-9+/]*={0,2}\Z")

class DecodeError(ValueError):
    def __init__(self, code, message):
        self.code = code; super().__init__(message)

def _text(data):
    if isinstance(data, (bytes, bytearray)):
        if len(data) > MAX_INPUT: raise DecodeError("SIZE_LIMIT", "Input exceeds 16 MiB.")
        try: text = bytes(data).decode("utf-8-sig")
        except UnicodeError: raise DecodeError("FORMAT_ERROR", "Input is not UTF-8.") from None
    else:
        text = str(data)
    text = "".join(text.split())
    if not text or len(text) > MAX_INPUT or not text.isascii():
        raise DecodeError("FORMAT_ERROR", "Empty or invalid encrypted input.")
    return text

def _open(text):
    if len(text) % 4 == 1 and len(text) >= 61:
        carrier, secret = text[:3] + text[4:], _EXPORT_SECRET
    elif len(text) % 4 == 0 and len(text) >= 60:
        carrier, secret = text, _INTERNAL_SECRET
    else:
        raise DecodeError("FORMAT_ERROR", "Unsupported envelope length.")
    if not _BASE64.fullmatch(carrier):
        raise DecodeError("FORMAT_ERROR", "Invalid Base64 envelope.")
    try: raw = base64.b64decode(carrier, validate=True)
    except (binascii.Error, ValueError):
        raise DecodeError("FORMAT_ERROR", "Invalid Base64 envelope.") from None
    if len(raw) < 44: raise DecodeError("TRUNCATED", "Missing salt, nonce or GCM tag.")
    salt, nonce = raw[:16], raw[16:28]
    key = hash_secret_raw(secret, salt, time_cost=3, memory_cost=8192,
                          parallelism=1, hash_len=32, type=Type.ID, version=19)
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce, mac_len=16)
    cipher.update(salt)
    try: clear = cipher.decrypt_and_verify(raw[28:-16], raw[-16:])
    except ValueError: raise DecodeError("AUTH_FAILED", "GCM authentication failed.") from None
    try: return clear.decode("utf-8")
    except UnicodeError: raise DecodeError("INVALID_PLAINTEXT", "Plaintext is not UTF-8.") from None

def _candidate(value):
    text = value.strip().replace("\r", "").replace("\n", "")
    if len(text) < 60 or len(text) % 4 not in (0, 1): return False
    if len(text) % 2 == 0 and re.fullmatch(r"[0-9a-fA-F]+", text): return False
    carrier = text[:3] + text[4:] if len(text) % 4 == 1 else text
    return bool(_BASE64.fullmatch(carrier))

def _open_one(value):
    try: return _open(value.strip().replace("\r", "").replace("\n", ""))
    except Exception: return None

def _open_fields(document, workers=6):
    """Generic recursive scan: open every candidate envelope anywhere."""
    stats = {"decrypted": 0, "sealed": 0}
    for _round in range(4):
        values = []
        def collect(node):
            if isinstance(node, dict):
                for item in node.values(): collect(item)
            elif isinstance(node, list):
                for item in node: collect(item)
            elif isinstance(node, str) and _candidate(node):
                values.append(node)
        collect(document)
        if not values: break
        unique = list(dict.fromkeys(values))
        if workers and workers > 1 and len(unique) > 8:
            with ProcessPoolExecutor(max_workers=workers) as pool:
                opened = list(pool.map(_open_one, unique, chunksize=20))
        else:
            opened = [_open_one(v) for v in unique]
        mapping = dict(zip(unique, opened))
        progress = any(v is not None for v in opened)
        def replace(node):
            if isinstance(node, dict):
                return {k: replace(v) for k, v in node.items()}
            if isinstance(node, list):
                return [replace(v) for v in node]
            if isinstance(node, str) and node in mapping and mapping[node] is not None:
                stats["decrypted"] += 1
                return mapping[node]
            return node
        document = replace(document)
        if not progress: break
    remaining = []
    def collect2(node):
        if isinstance(node, dict):
            for item in node.values(): collect2(item)
        elif isinstance(node, list):
            for item in node: collect2(item)
        elif isinstance(node, str) and _candidate(node):
            remaining.append(node)
    collect2(document)
    stats["sealed"] = len(remaining)
    return document, stats

def _document(raw):
    plain = _open(_text(raw))
    try: document = json.loads(plain)
    except (ValueError, RecursionError):
        raise DecodeError("INVALID_JSON", "Authenticated data is not JSON.") from None
    if not isinstance(document, dict):
        raise DecodeError("INVALID_JSON", "Expected a JSON object.")
    return document

def decode_catalog(raw, workers=6):
    """Live/bundled catalog -> (complete data-only doc, stats)."""
    document = _document(raw)
    if (not isinstance(document.get("Version"), str)
            or not isinstance(document.get("Servers"), list)
            or not isinstance(document.get("Networks"), list)
            or not all(isinstance(e, dict) for e in document["Servers"] + document["Networks"])):
        raise DecodeError("WRONG_DOCUMENT", "Expected Solid Tunnel server catalog.")
    return _open_fields(document, workers=workers)

def decode_file(raw, workers=6):
    """Exported .solid profile -> (complete data-only doc, stats)."""
    document = _document(raw)
    if not isinstance(document.get("Name"), str) or not isinstance(document.get("TunnelType"), str):
        raise DecodeError("WRONG_DOCUMENT", "Expected .solid profile (Name/TunnelType).")
    return _open_fields(document, workers=workers)

def decode(raw):
    document, _stats = decode_catalog(raw)
    return document

def encode_synthetic(document, export=True):
    """Synthetic round-trip helper (tests only); str stays plain text."""
    import os
    plain = document.encode() if isinstance(document, str) else json.dumps(
        document, separators=(",", ":"), ensure_ascii=False).encode()
    salt, nonce = os.urandom(16), os.urandom(12)
    secret = _EXPORT_SECRET if export else _INTERNAL_SECRET
    key = hash_secret_raw(secret, salt, time_cost=3, memory_cost=8192,
                          parallelism=1, hash_len=32, type=Type.ID, version=19)
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce, mac_len=16)
    cipher.update(salt)
    body, tag = cipher.encrypt_and_digest(plain)
    carrier = base64.b64encode(salt + nonce + body + tag).decode()
    return carrier[:3] + "A" + carrier[3:] if export else carrier

def main():
    if len(sys.argv) != 2: return 2
    try:
        from pathlib import Path
        raw = Path(sys.argv[1]).read_bytes()
        try: document, stats = decode_catalog(raw)
        except DecodeError as error:
            if error.code != "WRONG_DOCUMENT": raise
            document, stats = decode_file(raw)
    except (DecodeError, OSError) as error:
        print(json.dumps({"error": getattr(error, "code", "IO_ERROR")}), file=sys.stderr)
        return 1
    if stats["sealed"]:
        document = dict(document)
        document["decryptionStatus"] = {"complete": False, "sealedFields": stats["sealed"]}
    sys.stdout.write(json.dumps(document, indent=2, ensure_ascii=False) + "\n")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
