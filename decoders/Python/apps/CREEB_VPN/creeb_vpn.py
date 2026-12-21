#!/usr/bin/env python3
"""CREEB VPN 50.6/code 56 (com.creebtunnel.vpn) supplied codec.

CAT 164 same tanda (2026-12-21, not deployed). Distinct from
CreebTunnel dev.creebtunnel.app (.cret): this is the SocksHttp/V2Ray
family with .crev files.

Scheme (from the APK): modified XXTEA (delta 0x9A7393B4, key padded/
truncated to 16 bytes), Base64. Outer envelope (.crev file, live
catalog, assets/data.creeb, cloud content) uses the outer key; inner
server/tweak fields (ServerIP/User/Pass/ProxyIP/Cloud/Slowchave/
Nameserver/V2RAY_URI/UDP/WireGuard/OVPN/Payload/SNI/...) use the
inner Unicode key. Everything opens offline; no Keystore and no
Play Integrity material is needed to decrypt.

Routes: .crev file complete on synthetic round-trip (real exported
sample still missing; import also accepts direct JSON / Base64-JSON
fallbacks like the app). No proprietary text scheme. Cloud: Firestore
cloud_configs/CREEBVPN-XXXXXXXXXX content is plain JSON with the
same inner encryption; REST is public and connectable, but no real
cloud ID has been supplied yet, so no cloud route is registered.
Live catalog POST app-update-manifest: complete v3.6 (7 servers /
280 tweaks, 2154 leaves, 0 sealed) while the server keeps
bypassActive and accepts the empty integrity token; if bypass is
turned off, Play Integrity seals the live route and it fails closed.
Bundled assets/data.creeb v1.0.0 (1/1, 24 leaves, 0 sealed).

Result JSON is decrypted data only. Sealed candidates that do not
open are reported in decryptionStatus, never silently dropped.
"""
from __future__ import annotations

import base64
import json
import re
import struct
import sys

DELTA = 0x9A7393B4
MASK = 0xFFFFFFFF
KEY_OUTER = b"DEV_CREEB"
KEY_INNER = "\u1780\u178e\u178a\u178c\u1781\u1788\u1782".encode("utf-8")
MAX_BYTES = 8 * 1024 * 1024


class DecodeError(ValueError):
    """Sanitized errors; never include configuration values."""


def _mx(total, y, z, p, e, k):
    return ((((z >> 5) ^ ((y << 2) & MASK)) + ((y >> 3) ^ ((z << 4) & MASK)))
            ^ (((total ^ y) + (k[(p & 3) ^ e] ^ z)) & MASK)) & MASK


def _words(data):
    return list(struct.unpack("<%dI" % (len(data) // 4), data))


def _key_words(key):
    return list(struct.unpack("<4I", key.ljust(16, b"\0")[:16]))


def xxtea_decrypt(data: bytes, key: bytes):
    if len(data) < 8 or len(data) % 4:
        return None
    v = _words(data)
    k = _key_words(key)
    n = len(v)
    total = ((6 + 52 // n) * DELTA) & MASK
    y = v[0]
    while total:
        e = (total >> 2) & 3
        for p in range(n - 1, 0, -1):
            z = v[p - 1]
            v[p] = (v[p] - _mx(total, y, z, p, e, k)) & MASK
            y = v[p]
        z = v[n - 1]
        v[0] = (v[0] - _mx(total, y, z, 0, e, k)) & MASK
        y = v[0]
        total = (total - DELTA) & MASK
    out = struct.pack("<%dI" % n, *v)
    length = v[-1]
    return out[:length] if len(out) - 7 <= length <= len(out) - 4 else None


def xxtea_encrypt(data: bytes, key: bytes) -> bytes:
    """Inverse of xxtea_decrypt; used by synthetic tests/round-trips."""
    length = len(data)
    padded = data + b"\0" * ((4 - length % 4) % 4)
    v = _words(padded) + [length]
    k = _key_words(key)
    n = len(v)
    rounds = 6 + 52 // n
    total = 0
    z = v[-1]
    for _ in range(rounds):
        total = (total + DELTA) & MASK
        e = (total >> 2) & 3
        for p in range(n - 1):
            y = v[p + 1]
            v[p] = (v[p] + _mx(total, y, z, p, e, k)) & MASK
            z = v[p]
        y = v[0]
        v[n - 1] = (v[n - 1] + _mx(total, y, z, n - 1, e, k)) & MASK
        z = v[n - 1]
    return struct.pack("<%dI" % n, *v)


def _dec_str(text, key):
    try:
        plain = xxtea_decrypt(base64.b64decode(text.strip(), validate=True), key)
    except Exception:
        return None
    if plain is None:
        return None
    try:
        return plain.decode("utf-8")
    except Exception:
        return None


def decode_config(text: str):
    """Outer .crev/live/cloud text -> (dict, sealed locations)."""
    if not isinstance(text, str) or not text.strip():
        raise DecodeError("Entrada vacia o incompatible con CREEB VPN.")
    text = text.strip()
    try:
        if text.startswith("{"):
            doc = json.loads(text)
        else:
            plain = _dec_str(text, KEY_OUTER)
            if plain is not None:
                doc = json.loads(plain)
            else:  # App import fallback: Base64 of plain JSON.
                doc = json.loads(base64.b64decode(text, validate=True))
    except Exception as exc:
        raise DecodeError("No se pudo descifrar el documento CREEB VPN.") from exc
    if not isinstance(doc, dict) or not doc:
        raise DecodeError("Documento CREEB VPN incompatible.")
    sealed = []

    def walk(value, path=""):
        if isinstance(value, dict):
            return {k: walk(v, path + "/" + str(k)) for k, v in value.items()}
        if isinstance(value, list):
            return [walk(v, "%s[%d]" % (path, i)) for i, v in enumerate(value)]
        if (isinstance(value, str) and len(value) >= 16
                and re.fullmatch(r"[A-Za-z0-9+/=]+", value.strip())):
            for key in (KEY_INNER, KEY_OUTER):
                plain = _dec_str(value, key)
                if plain is not None and plain and sum(
                        c.isprintable() or c in "\r\n\t" for c in plain) >= 0.95 * len(plain):
                    return plain
            sealed.append(path)
        return value

    return walk(doc), sealed


def decode(raw) -> dict:
    """Supplied bridge contract: file bytes or catalog text -> dict."""
    if isinstance(raw, bytes):
        if not raw or len(raw) > MAX_BYTES:
            raise DecodeError("Entrada vacia o superior a 8 MiB.")
        raw = raw.decode("utf-8-sig")
    doc, sealed = decode_config(raw)
    if sealed:
        doc = dict(doc)
        doc["decryptionStatus"] = {"complete": False,
                                    "sealedFields": len(sealed),
                                    "locations": sealed}
    return doc


def main(argv=None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if len(argv) != 1:
        return 2
    try:
        with open(argv[0], "rb") as stream:
            doc = decode(stream.read(MAX_BYTES + 1))
    except Exception:
        print("No se pudo abrir el archivo .crev completo.", file=sys.stderr)
        return 1
    sys.stdout.write(json.dumps(doc, ensure_ascii=False, indent=2) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
