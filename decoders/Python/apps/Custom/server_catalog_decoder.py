#!/usr/bin/env python3
"""Custom v1.4 (xyz.arjienx.custom) - live plain-text catalog decoder.

Bridge contract (see cloud/workers/python/catalog_vpn_bridge.py): the
broker downloads the live feed and passes the raw bytes here; run()
returns the decoded catalog as one JSON string. No network I/O in run().

Feed (live, "Arjienx Imports", MainActivity.B + o/z90.java + o/u90.java):
  GET https://cdn.jsdelivr.net/gh/arjienx/imports@main/custom
  User-Agent: Mozilla/5.0, 10 s timeouts, manual redirects (max 6),
  HTTPS only, body truncated to 1 MiB. Plain text: one
  `arjienx://z<nivel><base64url>` link per line (blank lines between
  them). No version field, no server list: the file holds config
  templates + real profiles, and changes when the GitHub repo
  arjienx/imports (branch main, path `custom`) changes.

NO CATALOG VERSION: the file carries no version number and no fetch
timestamp; a later re-fetch may return different links. That is the
app's own behaviour, not an error. Precedent: DGM Tunnel (CAT 103)
is also a public rotating feed served as a card.

The result is the decoded catalog only (app, package, versionName,
versionCode, profiles) - no download APIs, no credentials, no keys,
no diagnostics. The live catalog holds no user/password credentials
at all (6 backend templates + 1 real OVPN profile), so the complete
copy and the redacted copy are the same document.

VERIFIED_LIVE 2026-11-28: 7 links, 7 profiles decoded -- 6 backend
templates (custom/dnstt/slipstream x gtm/pisowifi) + 1 real profile
("[JP] TNT No Load", host api.mypocketdoctor.com, DIRECT_PAYLOAD).
"""
from __future__ import annotations

import json

if __package__:
    from .codec import CATALOG_MAX_BYTES, decode_catalog_bytes, catalog_result
else:
    from codec import CATALOG_MAX_BYTES, decode_catalog_bytes, catalog_result


def run(data: bytes) -> str:
    """Bridge contract: catalog bytes -> catalog JSON string.

    Raises ValueError on empty input, oversize input, undecodable
    text, or a catalog that yields no profiles. Never performs network
    I/O and never emits download URLs, credentials or keys in the
    result.
    """
    if not isinstance(data, (bytes, bytearray)) or not data:
        raise ValueError("empty Custom catalog")
    if len(data) > CATALOG_MAX_BYTES:
        raise ValueError("Custom catalog exceeds 1 MiB")
    cat = decode_catalog_bytes(bytes(data))
    if not cat["profiles"]:
        raise ValueError("Custom catalog produced no profiles")
    doc = catalog_result(cat["profiles"], unresolved=cat.get("unresolved",0))
    return json.dumps(doc, ensure_ascii=False, indent=2) + "\n"


def main() -> int:
    """Local verification CLI only: decode a saved catalog file.

    Usage: server_catalog_decoder.py <catalog.txt>
    (The broker fetches the live catalog; this CLI never downloads.
    To verify against the live feed, use codec.py catalog.)
    """
    import sys
    from pathlib import Path

    if len(sys.argv) != 2:
        print("usage: server_catalog_decoder.py <catalog.txt>", file=sys.stderr)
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
