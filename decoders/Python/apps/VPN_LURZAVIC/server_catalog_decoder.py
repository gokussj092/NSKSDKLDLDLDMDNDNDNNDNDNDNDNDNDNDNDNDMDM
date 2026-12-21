#!/usr/bin/env python3
"""VPN LURZAVIC 5.0.0/code 1935 (app.lurzavic) — server catalog bridge entry (CAT 164).

Broker downloads the live catalog over gRPC (downloadDtunnelVpn) and
passes the AES-256-GCM ``data`` envelope; run() returns the decrypted
profile list as one JSON string, with url_check_user (check-user API)
stripped: decrypted data only, no download/check APIs, no ad IDs.
Verified live 2026-12-20: catalog v1649, 5 profiles, 4 categories, 175 leaf fields, 0 sealed (auth null = user-supplied credentials).
"""
from __future__ import annotations

import json

if __package__:
    from .vpn_lurzavic import decode_catalog
else:
    from vpn_lurzavic import decode_catalog


def run(data: bytes) -> str:
    profiles = decode_catalog(data)
    for profile in profiles:
        profile.pop("url_check_user", None)
    return json.dumps(profiles, ensure_ascii=False, indent=2) + "\n"
