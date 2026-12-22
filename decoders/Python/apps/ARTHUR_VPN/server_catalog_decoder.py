#!/usr/bin/env python3
"""ARTHUR VPN server catalog bridge entry (CAT 165).

Broker downloads the free-network list and each free tunnel config
and passes the JSON bundle; run() validates it and returns decrypted
data only (no download APIs, no tokens, no ad IDs).
"""
from __future__ import annotations

import json

if __package__:
    from .arthur_vpn import decode_catalog
else:
    from arthur_vpn import decode_catalog


def run(data: bytes) -> str:
    return json.dumps(decode_catalog(data), ensure_ascii=False, indent=2) + "\n"
