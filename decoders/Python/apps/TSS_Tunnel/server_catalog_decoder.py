#!/usr/bin/env python3
"""TSS Tunnel TS 1.2090 (com.tss.tunnel, versionCode 18) - live catalog
decoder.

Bridge contract (see cloud/workers/python/catalog_vpn_bridge.py): the
broker downloads the live feed and passes the raw bytes here; run()
returns the decoded catalog as one JSON string. No network I/O in run().

Feed (live, OpenVPNClient.W() -> Volley StringRequest, plain GET, no
headers, no body, no auth):
  GET https://habibipro.xyz/api/app?json=3ec1d9e370d9e45a9748
  User-Agent: Dalvik/2.1.0 (Linux; U; Android 14)
The server (Cloudflare) answers 403 to a bare Python-urllib UA, so the
broker must send the Dalvik UA the app's own HttpURLConnection sends.
Response: HTTP 200, application/json, a single-line Base64 blob.
Outer layer: XXTEA (delta 2656512433), key "Princie!" zero-padded to
16 bytes. Inner layer: the top-level Username / Password are
Base64(XXTEA(...)) with the same key and decrypt to the shared VPN
credentials. Every other field is plain text. The result is the
decoded catalog only (app identification + catalog fields) - no
download APIs, no diagnostics.

AUTO-FILL (Pedro's decision, 2026-11-29): the live catalog's
per-server username/password are empty strings; the shared
credentials live only in the top-level Username/Password. After
decoding, run() fills every server entry in Free_servers /
Premium_servers / Vip_servers / Private_servers whose username or
password is empty or missing from the catalog's top-level
Username/Password, so the server-side auth-user-pass is complete.
A per-server credential that is already set is NEVER overwritten.
The top-level Username/Password stay in the result exactly as the
catalog provides them. See decoders/Python/apps/TSS_Tunnel/README.md
and analysis/com.tss.tunnel/18/RESULTS.md.

VERIFIED_LIVE 2026-11-30: catalog Version 11.142, 32 free servers
(princecf 11, princews 10, princehttp 10, princeudp 1),
Premium/Vip/Private 0, 1712 payloads, 0 encoded values remain.
(Live Version churned 11.138 -> 11.141 -> 11.142 during integration;
the live catalog rotates, counts stable.)
"""
from __future__ import annotations

import json

if __package__:
    from .tss_tunnel import decode_catalog_blob
else:
    from tss_tunnel import decode_catalog_blob

_SERVER_LISTS = ("Free_servers", "Premium_servers", "Vip_servers",
                 "Private_servers")


def autofill_server_credentials(catalog: dict) -> dict:
    """Fill empty per-server credentials from the top-level shared ones.

    Pedro's decision (2026-11-29): per-server username/password that
    are empty or missing take the catalog's top-level Username /
    Password. Credentials already set on a server are preserved.
    Returns the same dict (mutated in place).
    """
    username = catalog.get("Username")
    password = catalog.get("Password")
    if not isinstance(username, str) or not username:
        username = None
    if not isinstance(password, str) or not password:
        password = None
    if username is None and password is None:
        return catalog
    for key in _SERVER_LISTS:
        for server in catalog.get(key, []) or []:
            if not isinstance(server, dict):
                continue
            if username is not None and not server.get("username"):
                server["username"] = username
            if password is not None and not server.get("password"):
                server["password"] = password
    return catalog


def decode_catalog_bytes(data: bytes) -> dict:
    """Raw blob bytes (Base64 text) -> fully-decrypted catalog dict."""
    if not isinstance(data, (bytes, bytearray)) or not data:
        raise ValueError("empty TSS Tunnel catalog")
    try:
        text = bytes(data).decode("utf-8-sig").strip()
    except UnicodeError:
        raise ValueError("TSS Tunnel catalog is not UTF-8") from None
    if not text:
        raise ValueError("empty TSS Tunnel catalog")
    try:
        catalog = decode_catalog_blob(text)
    except (ValueError, TypeError, KeyError):
        raise ValueError(
            "TSS Tunnel catalog invalid or incompatible with TS 1.2090"
        ) from None
    if not isinstance(catalog, dict):
        raise ValueError("TSS Tunnel catalog has no valid JSON")
    return catalog


def run(data: bytes) -> str:
    """Bridge contract: catalog bytes -> catalog JSON string.

    Raises ValueError on empty input, undecodable text, or a catalog
    that yields no servers and no payloads. Never performs network
    I/O and never emits download URLs or keys in the result. The
    decoded catalog carries the shared credentials (top-level
    Username/Password and, after auto-fill, each server entry) as the
    app's own catalog provides them.
    """
    catalog = decode_catalog_bytes(data)
    autofill_server_credentials(catalog)
    if not any(catalog.get(key) for key in _SERVER_LISTS) \
            and not catalog.get("Payloads"):
        raise ValueError("TSS Tunnel catalog produced no servers")
    return json.dumps(catalog, ensure_ascii=False, indent=2) + "\n"


def main() -> int:
    """Local verification CLI only: decode a saved catalog blob.

    Usage: server_catalog_decoder.py <catalog.blob>
    (The broker fetches the live catalog; this CLI never downloads.)
    """
    import sys
    from pathlib import Path

    if len(sys.argv) != 2:
        print("usage: server_catalog_decoder.py <catalog.blob>",
              file=sys.stderr)
        return 2
    data = Path(sys.argv[1]).read_bytes()
    try:
        print(run(data))
    except ValueError as exc:
        print("error: %s" % exc, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
