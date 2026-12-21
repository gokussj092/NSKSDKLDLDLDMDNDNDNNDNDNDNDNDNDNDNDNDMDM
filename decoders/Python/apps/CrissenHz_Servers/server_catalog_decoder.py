#!/usr/bin/env python3
"""CrissenHz Servers 8.5/code 85 (com.crissenhz.servers) — live catalog (CAT 164).

CrissenHz is a TeamHz-family white-label: its Firebase Remote Config
resolves the SAME paired sources as TeamHz Plus (servers/users), so the
broker fetches both as PAIRED_SOURCES and packs them into the shared
spdecode-teamhz-plus-catalogs-v1 bundle; this entry reuses the TeamHz
Plus decoder and only relabels the provider. Verified live 2026-12-20:
servers Version 396 (42 servers) + users Version 406 (1 user), 647 leaf
fields, 98 sealed AEAD field values (ENCRYPTED_FIELDS_PENDING) — the
result is PARTIAL and the card carries the "(Parcial)" label, exactly
like TeamHz Plus. No tokens, no cloud route. The .sks file route and
hexsecure:// text route are already registered (HTTP FenixVPN family /
TeamHz Plus) and are not duplicated; no real .sks/hexsecure sample yet
(synthetic .sks opens with the registered decoder).
"""
from __future__ import annotations

import json

try:
    from decoders.Python.apps.TeamHz_Plus.server_catalog_decoder import (
        decode_catalog as _teamhz_decode_catalog,
    )
except ImportError:  # direct/local use beside the TeamHz_Plus folder
    import sys
    from pathlib import Path

    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "TeamHz_Plus"))
    from server_catalog_decoder import decode_catalog as _teamhz_decode_catalog  # type: ignore


def decode_catalog(data: bytes) -> dict:
    result = _teamhz_decode_catalog(data)
    result["provider"] = "crissenhz-servers"
    return result


def run(data: bytes) -> str:
    result = decode_catalog(data)
    servers = result["catalogs"]["servers"]
    if not isinstance(servers.get("Version"), (str, int)) or not str(servers.get("Version")):
        raise ValueError("CrissenHz Servers catalog has no Version")
    if not isinstance(servers.get("Servers"), list) or not servers["Servers"]:
        raise ValueError("CrissenHz Servers catalog produced no servers")
    return json.dumps(result, ensure_ascii=False, indent=2) + "\n"
