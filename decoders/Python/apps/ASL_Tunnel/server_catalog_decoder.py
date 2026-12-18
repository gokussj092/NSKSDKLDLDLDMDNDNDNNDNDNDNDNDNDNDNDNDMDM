#!/usr/bin/env python3
"""SP-DECODE server-side catalog decoder for ASL TUNNEL VPN 3.0.

Bridge contract (cloud/workers/python/catalog_vpn_bridge.py): the
broker downloads the live catalog (plain GET
https://raw.githubusercontent.com/th3fre/Testing/refs/heads/main/Alt)
and passes the raw Base64 envelope here; run() returns the decrypted
catalog as one JSON string, data only (no DefUpdateURL/updater/
cardLink, no ad-unit IDs). A field that stays sealed is reported in
decryptionStatus, never hidden.

Revalidated 2026-12-18 (same build 3.0/code 3 already integrated):
live Version 20.14, 35 servers, 293 tweaks, 3,929/3,929 field
envelopes open, 0 sealed, generic recursive scan. See asltunnel.py.
"""
from __future__ import annotations

import json

if __package__:
    from .asltunnel import DecodeError, decode
else:
    from asltunnel import DecodeError, decode


def decode_catalog(data: bytes) -> dict:
    """Raw envelope text (bytes) -> fully-decrypted catalog dict."""
    if not isinstance(data, (bytes, str)) or not data:
        raise DecodeError("FORMAT_ERROR", "Catálogo vacío.")
    return decode(data)


def run(data: bytes) -> str:
    """Bridge entry point: bytes -> JSON string."""
    return json.dumps(decode_catalog(data), ensure_ascii=False,
                      indent=2, allow_nan=False) + "\n"
