#!/usr/bin/env python3
"""SSH T PROJECT 1.1.5/code 6018 (app.sshtproject.lite) — server catalog bridge entry (CAT 164).

Broker downloads the live catalog (REST GET https://grpc-vtunnel.sshtproject.com/api/v1/config/bundle (301 to painel-vtunnel.sshtproject.com) with X-App-Id from the SPDECODE_SSHTPROJECT_CLIENT_ID server env; plain JSON {configs,categories,endpoints,hash,timestamp}.) and passes the bytes
here; run() returns the decrypted document as one JSON string with
checkUserUrl stripped. Verified live 2026-12-20: 80 configs, 22 categories, 10 endpoints, 5908 leaf fields, 0 sealed (username/password/uuid empty by design: the user supplies the SSH account).
"""
from __future__ import annotations

import json

if __package__:
    from .codec import decode_catalog_bytes
else:
    from codec import decode_catalog_bytes


def run(data: bytes) -> str:
    return json.dumps(decode_catalog_bytes(data), ensure_ascii=False, indent=2) + "\n"
