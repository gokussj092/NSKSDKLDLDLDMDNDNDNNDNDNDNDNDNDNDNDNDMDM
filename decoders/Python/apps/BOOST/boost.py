"""BOOST 3.7.11/code 100112 (com.proxy.fastnode) catalog validation.

The broker (server-vpn-provider.mjs downloadBoostVpn) owns the live
transport exactly like the app: guest oath_login with the operator
android_id from SPDECODE_BOOST_ANDROID_ID, V-* headers, random AES-128-CBC
key/IV wrapped RSA-4096 PKCS1 in V-Encrypt-Key, POST bodies and response
`data` AES-CBC/base64. It passes the three decrypted catalog sources
(main /api/v4/node/list, game, stream) as one JSON document; this module
validates the structure and counts leaves/sealed-looking values.
Verified live 2026-12-20: main 26 countries/124 nodes, game 8/29,
stream 7/32, 3773 leaf fields, 0 sealed. No Play Integrity/AppCheck.
"""
from __future__ import annotations

import json
import re

_SEALED = re.compile(r"^[A-Za-z0-9+/=_-]{40,}$")


def _leaves(value) -> int:
    if isinstance(value, dict):
        return sum(_leaves(v) for v in value.values())
    if isinstance(value, list):
        return sum(_leaves(v) for v in value)
    return 1


def _sealed(value) -> int:
    if isinstance(value, dict):
        return sum(_sealed(v) for v in value.values())
    if isinstance(value, list):
        return sum(_sealed(v) for v in value)
    if isinstance(value, str) and _SEALED.match(value) and not value.startswith("http"):
        return 1
    return 0


def decode_catalog(data: bytes) -> dict:
    doc = json.loads(data.decode("utf-8"))
    if not isinstance(doc, dict) or set(doc) != {"main", "game", "stream"}:
        raise ValueError("BOOST catalog bundle shape invalid")
    main, game, stream = doc["main"], doc["game"], doc["stream"]
    if not isinstance(main.get("countrys"), list) or not main["countrys"]:
        raise ValueError("BOOST main catalog empty")
    if not isinstance(game.get("game_list"), list) or not game["game_list"]:
        raise ValueError("BOOST game catalog empty")
    if not isinstance(stream.get("stream_list"), list) or not stream["stream_list"]:
        raise ValueError("BOOST stream catalog empty")
    for source in (main, game, stream):
        if _sealed(source):
            raise ValueError("BOOST catalog still has sealed fields")
    return doc


def stats(doc: dict) -> dict:
    return {
        "countries": len(doc["main"]["countrys"]),
        "main_nodes": sum(len(c.get("nodes") or []) for c in doc["main"]["countrys"]),
        "games": len(doc["game"]["game_list"]),
        "game_nodes": sum(len(c.get("nodes") or []) for c in doc["game"]["game_list"]),
        "streams": len(doc["stream"]["stream_list"]),
        "stream_nodes": sum(len(c.get("nodes") or []) for c in doc["stream"]["stream_list"]),
        "leaves": _leaves(doc),
        "sealed": _sealed(doc),
    }
