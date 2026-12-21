#!/usr/bin/env python3
"""SilkRoad VPN 5.0.0/code 1930 (com.silkroadvpn.pro) — server catalog bridge entry (CAT 164).

Broker downloads the live catalog over gRPC (downloadDtunnelVpn) and
passes the AES-256-GCM ``data`` envelope; run() returns the decrypted
profile list as one JSON string, with url_check_user (check-user API)
stripped: decrypted data only, no download/check APIs, no ad IDs.
Verified live 2026-12-20: 30 profiles, 5 categories, 1152 leaf fields (1122 after stripping url_check_user), 0 sealed.
"""
from __future__ import annotations

import json

if __package__:
    from .silkroad_vpn import decode_catalog
else:
    from silkroad_vpn import decode_catalog


def run(data: bytes) -> str:
    profiles = decode_catalog(data)
    for profile in profiles:
        profile.pop("url_check_user", None)
    return json.dumps(profiles, ensure_ascii=False, indent=2) + "\n"
