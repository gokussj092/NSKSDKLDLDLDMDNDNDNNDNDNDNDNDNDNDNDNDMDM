#!/usr/bin/env python3
"""TeamHz Plus 16.2 (rx.teamhz.plus, versionCode 162) - live catalog decoder.

Bridge contract (see cloud/workers/python/catalog_vpn_bridge.py): the
broker downloads the live feed and passes the raw bytes here; run()
returns the decoded catalog as one JSON string. No network I/O in run().

Feed (live, Firebase Remote Config project teamhzpro, parameters
Servers30Oct / teamusers30Oct; plain GET, no headers, no auth):
  servers: https://raw.githubusercontent.com/alisa-gits/All-in-One/refs/heads/main/alisaww.json
  users:   https://raw.githubusercontent.com/alisa-gits/All-in-One/refs/heads/main/archivo.json
The broker fetches both as PAIRED_SOURCES and packs them into one
bundle:
  {"kind": "spdecode-teamhz-plus-catalogs-v1",
   "catalogs": {"servers": "<base64 blob>", "users": "<base64 blob>"}}
run() also accepts a single servers blob (custom-hex text) for direct
use and testing. Each blob is custom-hex -> Base64 -> AES-256-CBC
(key SHA-256 of the UPPERCASE hex of "#HzPRO@WWMTP+apps!!", IV 16
zero bytes) -> JSON UTF-8.

FIELD LAYER NOT SOLVED (honest remainder): inside the decrypted
catalogs, the connection fields are themselves encrypted Base64url
blobs (libsodium ChaCha20-Poly1305 AEAD, nonce||ct||tag; the 32-byte
key is a substring of a string the native code never identifies, so
no key in the APK opens them). run() keeps those fields exactly as
the app stores them and reports them in "decryptionStatus"
(complete False, unresolvedFields = number of sealed field values,
locations capped at 100). The result is therefore PARTIAL: the
worker marks it with the ENCRYPTED_FIELDS_PENDING warning, same
pattern as MM Tunnel / Katiba VPN. Server counts, names, flags,
ports and types are all in clear text; only the connection values
(ServerIP/SNI/Payload/credentials/...) stay sealed.

The alternate alexa53 sources (teamservers/teamuser/serversjanuarys/
usersjanuarys/keyhz/sep19) use the same container with a DIFFERENT,
unrecovered key and are NOT fetched by the broker.

VERIFIED_LIVE 2026-12-20 (16.2/code 162, CAT 164): servers Version 396 (42 servers), users
Version 406 (1 user "miami"); re-fetch byte-identical. Bundled
assets (same chain): lulu.png Version 300 (5 servers), r4c8.dat
Version 282 (1 user "sourceus") - decoded by
TeamHz_Plus_archivos.py, not by this bridge.
"""
from __future__ import annotations

import base64
import json
import re

if __package__:
    from .TeamHz_Plus import decrypt_catalog_text
else:
    from TeamHz_Plus import decrypt_catalog_text

BUNDLE_KIND = "spdecode-teamhz-plus-catalogs-v1"
BUNDLE_SOURCES = ("servers", "users")

# Connection fields that stay sealed AEAD blobs in the decrypted docs.
_SEALED_SERVER_FIELDS = (
    "ServerIP", "SNI", "Payload", "ServerUser", "ServerPass",
    "ProxyIP", "Nameserver", "Slowchave", "Slowdns",
    "udpserver", "udpbuffer", "v2rayJson",
)
_SEALED_USER_FIELDS = (
    "Username", "Password", "Obfs", "Auth", "ID", "Path",
)
_MAX_LOCATIONS = 100

# Sealed AEAD blobs are Base64 (standard or URL-safe, padding kept or
# stripped), never shorter than 32 chars in the live catalog (min 32,
# max 1680, v396/v406). Plaintext values are short hostnames, empty
# strings or readable text, so length + alphabet is a reliable
# discriminator: a short or non-Base64 value is NOT counted sealed.
_SEALED_SHAPE = re.compile(r"[A-Za-z0-9_+/=-]{32,}\Z")


def _is_sealed(value) -> bool:
    return isinstance(value, str) and bool(_SEALED_SHAPE.fullmatch(value))


class DecodeError(ValueError):
    pass


def _decode_blob(raw: bytes) -> dict:
    """One custom-hex catalog blob -> decrypted JSON dict."""
    try:
        doc = decrypt_catalog_text(raw.decode("utf-8-sig"))
    except (ValueError, RuntimeError, UnicodeError):
        raise DecodeError(
            "TeamHz Plus catalog invalid or incompatible with 16.2."
        ) from None
    if not isinstance(doc, dict):
        raise DecodeError("TeamHz Plus catalog has no valid JSON.")
    return doc


def _count_sealed(servers: dict, users: dict) -> tuple[int, list[str]]:
    """Count sealed AEAD field values (locations capped)."""
    locations: list[str] = []
    total = 0
    for index, server in enumerate(servers.get("Servers") or []):
        if not isinstance(server, dict):
            continue
        for field in _SEALED_SERVER_FIELDS:
            value = server.get(field)
            if _is_sealed(value):
                total += 1
                if len(locations) < _MAX_LOCATIONS:
                    locations.append("servers[%d].%s" % (index, field))
    for index, user in enumerate(users.get("Usuarios") or []):
        if not isinstance(user, dict):
            continue
        for field in _SEALED_USER_FIELDS:
            value = user.get(field)
            if _is_sealed(value):
                total += 1
                if len(locations) < _MAX_LOCATIONS:
                    locations.append("users[%d].%s" % (index, field))
    return total, locations


def decode_catalog(data: bytes) -> dict:
    """Paired bundle bytes or a single servers blob -> merged catalog."""
    if not isinstance(data, bytes) or not data:
        raise DecodeError("TeamHz Plus catalog is empty.")
    if len(data) > 8 * 1024 * 1024:
        raise DecodeError("TeamHz Plus catalog is too large.")
    try:
        bundle = json.loads(data.decode("utf-8-sig"))
    except (ValueError, UnicodeError):
        bundle = None
    if isinstance(bundle, dict) and bundle.get("kind") == BUNDLE_KIND:
        catalogs = bundle.get("catalogs")
        if not isinstance(catalogs, dict) or \
                sorted(catalogs) != sorted(BUNDLE_SOURCES):
            raise DecodeError("TeamHz Plus bundle has wrong sources.")
        servers = _decode_blob(base64.b64decode(catalogs["servers"]))
        users = _decode_blob(base64.b64decode(catalogs["users"]))
    else:
        # Single servers blob (custom-hex text), direct use / testing.
        servers = _decode_blob(data)
        users = {}
    sealed, locations = _count_sealed(servers, users)
    result = {
        "provider": "teamhz-plus",
        "complete": True,
        "catalogs": {"servers": servers, "users": users},
    }
    if sealed:
        result["decryptionStatus"] = {
            "complete": False,
            "unresolvedFields": sealed,
            "locations": locations,
        }
    return result


def run(data: bytes) -> str:
    """Bridge contract: catalog bytes -> catalog JSON string.

    Raises ValueError on empty input, undecodable text, or a catalog
    that yields no servers. Never performs network I/O and never emits
    download URLs in the result.
    """
    result = decode_catalog(data)
    servers = result["catalogs"]["servers"]
    if not isinstance(servers.get("Version"), (str, int)) or \
            not str(servers.get("Version")):
        raise ValueError("TeamHz Plus catalog has no Version")
    if not isinstance(servers.get("Servers"), list) or \
            not servers["Servers"]:
        raise ValueError("TeamHz Plus catalog produced no servers")
    return json.dumps(result, ensure_ascii=False, indent=2) + "\n"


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
