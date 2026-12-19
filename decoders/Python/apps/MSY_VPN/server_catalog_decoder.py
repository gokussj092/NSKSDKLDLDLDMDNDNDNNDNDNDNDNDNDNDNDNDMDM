#!/usr/bin/env python3
"""SP-DECODE server-side catalog decoder for MSY VPN Tunnel 11.4.7.

Bridge contract (see cloud/workers/python/catalog_vpn_bridge.py): the
broker downloads the live catalog (plain HTTP GET
http://servers.jk5.fun/servers.json via the dedicated downloader
downloadMsyVpn in cloud/web/lib/server-vpn-provider.mjs) and passes
the raw encrypted body here; run() returns the decrypted catalog as
one JSON string.

The body is a single AES-128-GCM envelope (nonce 12 B, key =
SHA-256(app salt)[:16], pure Python, stdlib only); parse_catalog()
exposes it as {catalog_version, app_version, app_version_name,
app_url, app_msg, servers, configs, decryptionStatus} with a generic
recursive scan (nested blobs opened or reported sealed, unknown keys
and future transports preserved, nothing dropped). The result JSON
carries NO download API: the endpoint lives in msyvpn.py (and the
broker PROVIDERS entry), never in the result.

VERIFIED_LIVE 2026-12-18 (build 157): catalog_version 97, 2 servers,
19 configs (incl. the new udpx transport), 191 leaf fields, 0 sealed.
"""
from __future__ import annotations

import json

if __package__:
    from .msyvpn import decrypt_raw_data, parse_catalog
else:
    from msyvpn import decrypt_raw_data, parse_catalog


def decode_catalog(data: bytes) -> dict:
    """Raw encrypted body (bytes) -> catalog dict."""
    return parse_catalog(json.loads(decrypt_raw_data(data)))


def run(data: bytes) -> str:
    """Bridge entry point: bytes -> JSON string."""
    return json.dumps(decode_catalog(data), ensure_ascii=False, indent=2) + "\n"
