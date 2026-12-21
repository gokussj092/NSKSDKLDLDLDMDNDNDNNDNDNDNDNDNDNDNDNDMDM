#!/usr/bin/env python3
"""ZR CONECTA VPN 1.1.6/code 456 (app.zrconectavpn) — server catalog bridge entry (CAT 164).

Broker downloads the live catalog (gRPC com.app.config.ConfigService/GetConfigBundle on grpc-vtunnel.sshtproject.com:443, empty request, x-app-id from the SPDECODE_ZR_CONECTA_VPN_APP_ID server env; plain protobuf ConfigBundleResponse.) and passes the bytes
here; run() returns the decrypted document as one JSON string with
checkUserUrl stripped. Verified live 2026-12-20: 1 config, 1 category, 0 endpoints, 54 leaf fields, 0 sealed (username/password empty by design: template config).
"""
from __future__ import annotations

import json

if __package__:
    from .codec import decode_catalog_bytes
else:
    from codec import decode_catalog_bytes


def run(data: bytes) -> str:
    return json.dumps(decode_catalog_bytes(data), ensure_ascii=False, indent=2) + "\n"
