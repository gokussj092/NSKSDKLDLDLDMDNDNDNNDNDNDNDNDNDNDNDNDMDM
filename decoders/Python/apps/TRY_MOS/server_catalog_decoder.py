#!/usr/bin/env python3
"""TRY MOS 5.0.0/code 3 (com.trymos.lite) — server catalog bridge entry (CAT 164).

Broker downloads the live catalog over gRPC (downloadDtunnelVpn) and
passes the AES-256-GCM ``data`` envelope; run() returns the decrypted
profile list as one JSON string, with url_check_user (check-user API)
stripped: decrypted data only, no download/check APIs, no ad IDs.
Verified live 2026-12-20: catalog v1341, 9 profiles, 4 categories, 312 leaf fields (303 after stripping url_check_user), 0 sealed, auth empty.
"""
from __future__ import annotations

import json

if __package__:
    from .trymos import decode_catalog
else:
    from trymos import decode_catalog


def run(data: bytes) -> str:
    profiles = decode_catalog(data)
    for profile in profiles:
        profile.pop("url_check_user", None)
    return json.dumps(profiles, ensure_ascii=False, indent=2) + "\n"
