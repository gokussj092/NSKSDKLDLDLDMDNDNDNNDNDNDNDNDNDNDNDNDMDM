#!/usr/bin/env python3
"""VPN 1.1.31 (com.vpn.unlimited.proxy.hotspot.fast, code 62): static catalog.

Verified 2026-12-24 by decompiling classes6.dex (jadx): the app has no
server-list endpoint, no file import/export, no text/cloud scheme. The
country picker is a hardcoded UI list (popular 6 + ~195 countries,
CountryItem name/flag/isFree) and the selection does not change the
config: VpnScreen always builds the same single ShadowsocksConfig
(ui/s.java) and passes it to VpnViewModel.c -> SsVpnService
(VpnService, 10.0.0.2/24, DNS 8.8.8.8, route 0.0.0.0/0, MTU 1500).
TCP 149.22.87.240:443 answered on 2026-12-24.

So the catalog is the embedded one below: 1 server, all fields open,
0 sealed, complete but static (manual refresh with a new APK, like
Jeph-BF SUPPLIED_STATIC). The ss:// link is derived, not an app format.
"""
from __future__ import annotations

import argparse
import base64
import json
import sys
from pathlib import Path
from urllib.parse import quote

SERVERS = [
    {
        "host": "149.22.87.240",
        "port": 443,
        "method": "aes-128-gcm",
        "password": "shadowsocks",
        "name": "[openproxylist.com] JP 1291802",
        "protocol": "shadowsocks",
    }
]


def ss_link(server):
    userinfo = base64.urlsafe_b64encode(
        f"{server['method']}:{server['password']}".encode()
    ).decode().rstrip("=")
    return (f"ss://{userinfo}@{server['host']}:{server['port']}"
            f"#{quote(server['name'])}")


def decode():
    servers = [dict(s, link=ss_link(s)) for s in SERVERS]
    return {"servers": servers, "_opened": len(servers),
            "_sealed": [], "_isPartial": False}


def decode_catalog(raw=None):
    """Static supplied entry (bridge marker): embedded catalog only."""
    doc = decode()
    doc.pop("_opened", None); doc.pop("_sealed", None); doc.pop("_isPartial", None)
    return doc


def summary(doc):
    return {"servers": len(doc["servers"]), "opened": doc["_opened"],
            "sealed": 0, "isPartial": False, "static": True}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--summary", action="store_true")
    parser.add_argument("-o", "--output", type=Path)
    args = parser.parse_args(argv)
    doc = decode()
    rendered = json.dumps(summary(doc) if args.summary else doc,
                          ensure_ascii=False, indent=2) + "\n"
    if args.output:
        if args.output.exists():
            print(json.dumps({"error": "OUTPUT_EXISTS"}), file=sys.stderr)
            return 1
        args.output.write_text(rendered, encoding="utf-8")
    else:
        sys.stdout.write(rendered)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
