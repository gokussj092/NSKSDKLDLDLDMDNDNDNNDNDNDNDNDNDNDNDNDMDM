#!/usr/bin/env python3
"""CreebTunnel 2.8 (dev.creebtunnel.app, versionCode 20) - live catalog decoder.

Bridge contract (see cloud/workers/python/catalog_vpn_bridge.py): the
broker downloads the live feed and passes the raw bytes here; run()
returns the decoded catalog as one JSON string. No network I/O in run().

Feed (live, OpenVPNClient checkUpdateShan -> plain GET, no local proxy):
  GET https://box5gspeedpro.mvpn-tunnel.click/uploads/json/7ff3f67a7d2caa8e38e2.json
  User-Agent: Mozilla
  Accept-Language: en-US,en;q=0.8
  Referer: google.com
Response: raw JSON, or one Z5 layer (invisible-hex -> Base64 ->
AES-256-CBC, key SHA-256 of the UPPERCASE hex of "shan", IV 0), or Z5
after removing the "Telegram@noob_xman" watermark. The MTK config
(FileName "MtkNEw", Version 1.0.2) opens 100%: 12 real servers + 10
networks, 0 failed_fields. The bundled "shanz" config (FileName
"shanz", Version 1.1, 1 placeholder server + 1 placeholder network)
is NOT fetched live: its 10 fields stay sealed because the key is not
in the APK (see analysis/dev.creebtunnel.app/16/RESULTS.md).

Live download NOT confirmed from a normal network: retested 2026-12-18
with the exact 2.8 request (checkUpdateShan: GET, User-Agent Mozilla,
Accept-Language en-US,en;q=0.8, Referer google.com; local proxy
127.0.0.1:10808 only while the tunnel is active) and the server still
closes without replying from the sandbox. No Play Integrity or session
gates the download. The phone catalog v8.9 (21 servers/100 networks)
decrypts 290/290 fields with the in-app XXTEA key (channel ZIP).

Vendor endpoints are stripped from the result (Pedro's rule: no
download APIs in a result JSON): config_url, account_api,
cloud_get_api and cloud_post_api are removed. Everything else is the
decrypted catalog exactly as the app provides it.

VERIFIED_BUNDLED 2026-12-03: bundled configs reproduced byte for byte
from the XAPK (shanz 1.1 + MtkNEw 1.0.2). Live version/counts pending
a normal-network fetch.
"""
from __future__ import annotations

import json

if __package__:
    from .Creeb_Tunnel import DecodeError, decode_config, parse_remote
else:
    from Creeb_Tunnel import DecodeError, decode_config, parse_remote

# Vendor endpoints (update/auth/edit): never in a result JSON.
_STRIPPED_KEYS = ("config_url", "account_api", "cloud_get_api",
                  "cloud_post_api")


def decode_catalog_bytes(data: bytes) -> dict:
    """Raw live-response bytes -> fully-decoded MTK config dict."""
    if not isinstance(data, (bytes, bytearray)) or not data:
        raise ValueError("empty CreebTunnel catalog")
    try:
        text = bytes(data).decode("utf-8-sig")
    except UnicodeError:
        raise ValueError("CreebTunnel catalog is not UTF-8") from None
    if not text.strip():
        raise ValueError("empty CreebTunnel catalog")
    try:
        config = parse_remote(text)
    except DecodeError:
        raise ValueError(
            "CreebTunnel catalog invalid or incompatible with 2.8"
        ) from None
    if not isinstance(config, dict):
        raise ValueError("CreebTunnel catalog has no valid JSON")
    decoded, failed = decode_config(config)
    for key in _STRIPPED_KEYS:
        decoded.pop(key, None)
    if failed:
        decoded["decryptionStatus"] = {
            "complete": False,
            "unresolvedFields": len(failed),
            "locations": failed,
        }
    return decoded


def run(data: bytes) -> str:
    """Bridge contract: catalog bytes -> catalog JSON string.

    Raises ValueError on empty input, undecodable text, or a catalog
    that yields no servers. Never performs network I/O and never emits
    download URLs in the result.
    """
    catalog = decode_catalog_bytes(data)
    if not isinstance(catalog.get("FileName"), str) or not catalog.get("FileName"):
        raise ValueError("CreebTunnel catalog has no FileName")
    if not isinstance(catalog.get("Version"), str) or not catalog.get("Version"):
        raise ValueError("CreebTunnel catalog has no Version")
    if not isinstance(catalog.get("Servers"), list) or not catalog["Servers"]:
        raise ValueError("CreebTunnel catalog produced no servers")
    if not isinstance(catalog.get("HTTPNetworks"), list):
        raise ValueError("CreebTunnel catalog has no HTTPNetworks")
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
