#!/usr/bin/env python3
"""GTK VPN 1.0.1750 (com.getkvpn, versionCode 177735689) - live catalog decoder.

Bridge contract (see cloud/workers/python/catalog_vpn_bridge.py): the
broker downloads the live feed and passes the raw bytes here; run()
returns the decoded catalog as one JSON string. No network I/O in run().

Feed (live, GTKX handshake, no account, no registration, no token):
  GET https://gtkpro.xyz:9443/api/servers
  X-App-Version: 1.0.1750, X-Kx-Pub/X-Kx-Nonce (ephemeral EC P-256),
  X-Lazy-Creds: 1
The broker (server-vpn-provider.mjs downloadGtkVpn) performs the
handshake and opens the GTKX box (ECDH + HKDF-SHA256 +
AES-256-GCM); this decoder receives the decrypted plain JSON
{"ok": true, "count": N, "servers": [...]}. The plain list without
the handshake is dead server-side ({"ok": false, "outdated": true,
"minVersion": "1.0.1723", "servers": []} for every version).

The list is LAZY only (id/name/description/category/proto/host/
port/order/minPlan/sponsor): full per-server credentials live on
GET /api/servers/{id}/connect, Play-Integrity gated (anonymous
live 403 integrity_required). The result is therefore PARTIAL
honest: decryptionStatus.complete=false, one unresolved credential
set per server; Pedro can send the full catalog from his phone via
the channel. There is no catalog version field in the API; the
fetch date is the version marker.

VERIFIED_LIVE 2026-12-18: 70 servers (53 free, 17 premium), two
GTKX fetches with identical decrypted documents, 702 leaf fields,
0 sealed envelopes.
"""
from __future__ import annotations

import json

if __package__:
    from .GTK_VPN import DecodeError, decode
else:
    from GTK_VPN import DecodeError, decode


def decode_catalog_bytes(data: bytes) -> dict:
    """Raw live-response bytes -> validated servers document."""
    if not isinstance(data, (bytes, bytearray)) or not data:
        raise ValueError("empty GTK VPN catalog")
    try:
        text = bytes(data).decode("utf-8-sig")
    except UnicodeError:
        raise ValueError("GTK VPN catalog is not UTF-8") from None
    if not text.strip():
        raise ValueError("empty GTK VPN catalog")
    try:
        doc = decode(text)
    except DecodeError:
        raise ValueError(
            "GTK VPN catalog invalid or incompatible with 1.0.1750"
        ) from None
    if not isinstance(doc, dict):
        raise ValueError("GTK VPN catalog has no valid JSON")
    return doc


def run(data: bytes) -> str:
    """Bridge contract: catalog bytes -> catalog JSON string.

    Raises ValueError on empty input, undecodable text, or a catalog
    that yields no servers. Never performs network I/O and never emits
    download URLs in the result.
    """
    doc = decode_catalog_bytes(data)
    if doc.get("ok") is not True:
        raise ValueError("GTK VPN catalog is not ok")
    servers = doc.get("servers")
    if not isinstance(servers, list) or not servers:
        raise ValueError("GTK VPN catalog produced no servers")
    if isinstance(doc.get("count"), int) and doc["count"] != len(servers):
        raise ValueError("GTK VPN catalog count does not match servers")
    return json.dumps(doc, ensure_ascii=False, indent=2) + "\n"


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
