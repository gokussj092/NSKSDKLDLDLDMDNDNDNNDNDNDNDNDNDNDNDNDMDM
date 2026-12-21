#!/usr/bin/env python3
"""THE KING VPN 5.0.0/code 100 (app.thekingvpn) — server catalog bridge entry (CAT 164).

Broker downloads the live catalog over gRPC (downloadDtunnelVpn) and
passes the AES-256-GCM ``data`` envelope; run() returns the decrypted
profile list as one JSON string, with url_check_user (check-user API)
stripped: decrypted data only, no download/check APIs, no ad IDs.
Verified live 2026-12-20: catalog v111, 12 profiles (all SSH_DIRECT), 4 categories, 420 leaf fields, 0 sealed (auth null = user-supplied).
"""
from __future__ import annotations

import json

if __package__:
    from .the_king_vpn import decode_catalog
else:
    from the_king_vpn import decode_catalog


def run(data: bytes) -> str:
    profiles = decode_catalog(data)
    for profile in profiles:
        profile.pop("url_check_user", None)
    return json.dumps(profiles, ensure_ascii=False, indent=2) + "\n"
