#!/usr/bin/env python3
"""SP-DECODE server-side catalog decoder for Conecta HTTP 5.0.0/code 543.

White-label DTunnel framework (package app.conecta.pro). Live catalog is
the same gRPC service as DTunnel VPN: grpc.dtunnel.com.br:443,
com.app.config.ConfigService/getConfigsV2, request {user_id}, metadata
client-version: 5.0.0. The broker downloader (downloadConectaHttp in
server-vpn-provider.mjs) extracts response field `data` (AES-256-GCM
envelope, key inline in the response) and passes it here; run() returns
the decrypted profile list as one JSON string.

The user_id is a SERVER SECRET: it lives only in
SPDECODE_CONECTA_HTTP_REQUEST_ID (operator env, private ZIP for Pedro,
like UT Loop Lite/Cloud Custom/NOYPI); never in repo/chat/result.
Result strips url_check_user (checkuser API) from every profile; no
download API, no ad IDs, no user_id in the output.

VERIFIED_LIVE 2026-12-18: catalog version 8631 (getVersion), 12 profiles
in 6 categories (SSH_PROXY x10, SSH_BHTTP x2), 454 leaf fields, 442 after
stripping url_check_user, 0 sealed. No Play Integrity/AppCheck/PairIP.
"""
from __future__ import annotations
import json
if __package__:
    from .conecta import decode_catalog
else:
    from conecta import decode_catalog

def run(data: bytes) -> str:
    profiles = decode_catalog(data)
    for profile in profiles:
        profile.pop("url_check_user", None)
    return json.dumps(profiles, ensure_ascii=False, indent=2) + "\n"
