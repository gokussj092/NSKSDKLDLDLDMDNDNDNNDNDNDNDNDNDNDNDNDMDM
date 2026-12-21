#!/usr/bin/env python3
"""BOOST server catalog bridge entry (CAT 164 same tanda).

Broker downloads guest + main/game/stream catalogs and passes the
decrypted JSON bundle; run() validates it and returns decrypted data
only (no download APIs, no tokens, no ad IDs).
"""
from __future__ import annotations

import json

if __package__:
    from .boost import decode_catalog
else:
    from boost import decode_catalog


def run(data: bytes) -> str:
    return json.dumps(decode_catalog(data), ensure_ascii=False, indent=2) + "\n"
