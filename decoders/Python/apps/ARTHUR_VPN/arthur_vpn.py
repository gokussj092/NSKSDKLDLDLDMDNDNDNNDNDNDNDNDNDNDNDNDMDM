#!/usr/bin/env python3
"""ARTHUR VPN free-network catalog decoder (CAT 165).

The broker (server-vpn-provider.mjs downloadArthurVpn) reproduces the
app exactly: GET /v1/free -> items[{id,label}], then POST
/v1/free/connect {id} per item -> {label, tunnel:{host,port,user,
password,host_key,payload,sni,proxy_host,proxy_port,max_devices}}.
No auth, no code, no Play Integrity/AppCheck on the free route
(1.15.1/code 38, signed in-app update from the sent 1.10.1/code 25).
The coded (Orange) route needs the user's own activation code and is
not part of this catalog. Output is decrypted data only: no download
APIs, no tokens, no ad IDs. Fail closed on any malformed item.
"""
from __future__ import annotations

import json


def decode_catalog(data: bytes) -> dict:
    doc = json.loads(data.decode("utf-8"))
    if not isinstance(doc, dict) or not isinstance(doc.get("items"), list)             or not doc["items"]:
        raise ValueError("ARTHUR_VPN_CATALOG_INVALID")
    servers = []
    for item in doc["items"]:
        if not isinstance(item, dict):
            raise ValueError("ARTHUR_VPN_CATALOG_INVALID")
        tunnel = item.get("tunnel")
        if not isinstance(tunnel, dict) or not tunnel:
            raise ValueError("ARTHUR_VPN_CATALOG_INVALID")
        for field in ("host", "user", "password"):
            if not str(tunnel.get(field) or "").strip():
                raise ValueError("ARTHUR_VPN_CATALOG_INVALID")
        servers.append({
            "id": item.get("id"),
            "label": item.get("label"),
            "tunnel": tunnel,
        })
    return {"servers": servers}
