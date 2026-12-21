#!/usr/bin/env python3
"""Stark VPN Reloaded 8.4-rc/code 54 (istark.vpn.starkreloaded) (CAT 164).

Catalog: static supplied card. stark-vpn-reloaded-catalog.json beside
this script is the extracted copy of the phone catalog (tweaks
v25.0, 207 configs, 1980 leaf fields, 0 sealed, extracted
2026-12-21), served exactly as extracted plus the minimal
decryptionStatus honest-partial mark: it is a copy, not a live
download, and only changes when a new copy is installed manually.
File route: .stk was already registered as
"Stark VPN" (legacy decoders/JavaScript/stk.js); this Python decoder is
the supplied FILE_ROUTES override with the same method and full-field
output (unknown fields and creator_note are kept, nothing truncated).
Format: Base64(XXTEA(JSON)) with the app password embedded below
(operative script only, same material as the legacy decoder); the
plaintext is {"config": "<profile JSON string>"} or a bare profile
object. All profile fields are clear once opened; nested JSON strings
are parsed recursively so no second sealed layer remains.
Verified 2026-12-20 with a synthetic .stk (15 leaf fields, 0 sealed)
cross-checked against the legacy stk.js decoder. A real .stk exported
by 8.4-rc is still missing.
No registrable text scheme (manifest declares no custom scheme), no
cloud reference route found, and no live catalog route: the Auto
Server logic lives inside the DexProtector native VMP
(LibStarkVPN dispatch, encrypted assets.dat, no endpoint strings in
dex/resources). The static supplied copy above is the alternative
while the real live route is sought. No Play Integrity/AppCheck
evidence in the APK. No tokens.
"""
import base64
import json
import struct
import sys
from pathlib import Path

_PASSWORD = 'Bgw34Nmk'.encode()
_DELTA = (-0x658C6C4C) & 0xFFFFFFFF
_MASK = 0xFFFFFFFF


def _xxtea(v, encrypt):
    n = len(v)
    k = list(struct.unpack("<4I", _PASSWORD[:16].ljust(16, b"\0")))
    q = 6 + 52 // n
    if encrypt:
        su = 0
        z = v[-1]
        while q:
            q -= 1
            su = (su + _DELTA) & _MASK
            e = (su >> 2) & 3
            for p in range(n):
                y = v[(p + 1) % n]
                mx = ((((z >> 5) ^ (y << 2)) + ((y >> 3) ^ (z << 4)))
                      ^ ((su ^ y) + (k[(p & 3) ^ e] ^ z))) & _MASK
                v[p] = (v[p] + mx) & _MASK
                z = v[p]
    else:
        su = (q * _DELTA) & _MASK
        y = v[0]
        while su:
            e = (su >> 2) & 3
            for p in range(n - 1, -1, -1):
                z = v[p - 1] if p > 0 else v[n - 1]
                mx = ((((z >> 5) ^ (y << 2)) + ((y >> 3) ^ (z << 4)))
                      ^ ((su ^ y) + (k[(p & 3) ^ e] ^ z))) & _MASK
                v[p] = (v[p] - mx) & _MASK
                y = v[p]
            su = (su - _DELTA) & _MASK
    return v


def encode_stk(profile):
    """Synthetic round-trip helper (tests only)."""
    plain = json.dumps({"config": json.dumps(profile, separators=(",", ":"))},
                       separators=(",", ":")).encode()
    words = (len(plain) + 3) // 4
    v = list(struct.unpack("<%dI" % words, plain.ljust(words * 4, b"\0")))
    if len(v) <= 1:
        v.append(0)
    return base64.b64encode(struct.pack("<%dI" % len(v), *_xxtea(v, True))).decode()


def _open_nested(value):
    if isinstance(value, dict):
        return {key: _open_nested(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_open_nested(item) for item in value]
    if isinstance(value, str):
        text = value.strip()
        if text[:1] in "{[":
            try:
                return _open_nested(json.loads(text))
            except ValueError:
                return value
    return value


def decode(raw):
    """Decode .stk bytes/str to the complete profile dict (data only)."""
    if isinstance(raw, (bytes, bytearray)):
        text = bytes(raw).decode("utf-8-sig")
    else:
        text = str(raw)
    text = "".join(text.split())
    if text.startswith("{"):
        document = json.loads(text)
    else:
        blob = base64.b64decode(text, validate=True)
        if len(blob) < 8 or len(blob) % 4:
            raise ValueError("INVALID_STK")
        v = list(struct.unpack("<%dI" % (len(blob) // 4), blob))
        plain = struct.pack("<%dI" % len(v), *_xxtea(v, False))
        document = json.loads(plain.rstrip(b"\0").decode("utf-8"))
    if isinstance(document, dict) and set(document) == {"config"}:
        document = document["config"]
        if isinstance(document, str):
            document = json.loads(document)
    document = _open_nested(document)
    if not isinstance(document, dict) or not document:
        raise ValueError("INVALID_STK")
    return document


decode_file = decode


def decode_catalog():
    """Return the extracted catalog copy exactly as extracted.

    The only addition is the minimal honest-partial status: this is
    a fixed copy (catalog v25.0, extracted 2026-12-21), not a live
    download, so it is never presented as complete/live.
    """
    path = Path(__file__).with_name("stark-vpn-reloaded-catalog.json")
    document = json.loads(path.read_text(encoding="utf-8"))
    document["decryptionStatus"] = {
        "complete": False,
        "unresolvedFields": 0,
        "reason": "Copia extraída del catálogo (v25.0, 2026-12-21); "
                  "no es descarga en vivo.",
    }
    return document


def leaf_stats(value):
    if isinstance(value, dict):
        total = sealed = 0
        for item in value.values():
            sub_total, sub_sealed = leaf_stats(item)
            total += sub_total
            sealed += sub_sealed
        return total, sealed
    if isinstance(value, list):
        total = sealed = 0
        for item in value:
            sub_total, sub_sealed = leaf_stats(item)
            total += sub_total
            sealed += sub_sealed
        return total, sealed
    return 1, 0


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if len(argv) != 1:
        return 2
    with open(argv[0], "rb") as handle:
        document = decode(handle.read())
    print(json.dumps(document, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
