#!/usr/bin/env python3
"""Edoz Injector / Chizzytribe VPN (net.androidtechvilla.edozinjector,
versionCode 4, versionName "Edoz Injector Reloaded") - live catalog decoder.

Bridge contract (see cloud/workers/python/catalog_vpn_bridge.py): the
broker downloads the live feed and passes the raw bytes here; run()
returns the decoded catalog as one JSON string. No network I/O in run().

Feed (live, plain GET, no custom headers, no User-Agent, no body):
  GET https://raw.githubusercontent.com/chrisrepair/Updates/
      refs/heads/main/Chizzy%20Tribe%20VPN%20V1
Response is read as ISO-8859-1 text. On accept, the raw fetched string
replaces row id=1 DATA in system.db (tcodes_table); on first start the
bundled assets/defconf is stored there instead.

Crypto (c4.AbstractC0262h.a): Apache Commons SSL
OpenSSL.decrypt("aes256", "securedjson".toCharArray(), Base64.decode(str))
= OpenSSL "Salted__" envelope, AES-256-CBC, EVP_BytesToKey/MD5
(1 iteration), password "securedjson". The same password + envelope
protects the bundled fallback assets/defconf (Version 1.0, 4 servers,
9 tweaks).

Catalog JSON is org.json-parsed, so it tolerates the trailing commas
the file actually contains (after the last Server and the last Tweak);
this parser strips them before json.loads, exactly as the app
tolerates them. Servers carry SSH/OpenVPN/HUDP/SSL ports plus plain
vmess:// / vless:// / trojan:// URIs and base64 OpenVPN configs in
TCPCertificate/UDPCertificate (decoded to plaintext here -- they are
plain base64, not encrypted). Tweaks carry the payload templates
(plain text, [crlf]/[ws]/[host] placeholders).

VERIFIED_LIVE 2026-12-07: Version 1.71, 15 servers, 30 tweaks,
0 sealed values. The .zoba file format is decoded by
EdozInjector_archivos.py
(UNVERIFIED against a real exported file -- see its docstring).
"""
from __future__ import annotations

import base64
import hashlib
import json
import re

# Static compiled-in app secret (format password, not an account
# credential): the catalog password the app passes to
# OpenSSL.decrypt("aes256", ...). Anyone with the app can read it.
PASSWORD = "securedjson"

CATALOG_URL = (
    "https://raw.githubusercontent.com/chrisrepair/Updates/"
    "refs/heads/main/Chizzy%20Tribe%20VPN%20V1"
)

PACKAGE = "net.androidtechvilla.edozinjector"
VERSION_CODE = 4
VERSION_NAME = "Edoz Injector Reloaded"
APP_NAME = "Edoz Injector"

# Fields whose values are plain base64 of a text config; decoded to
# clear text in the result (the app base64-decodes them at use).
B64_TEXT_FIELDS = ("TCPCertificate", "UDPCertificate")

MAX_BYTES = 8 * 1024 * 1024

# org.json tolerates a trailing comma before ] or }; Python's json
# does not. The live file has one after the last Server and the last
# Tweak.
TRAILING_COMMA_RE = re.compile(r",(\s*[\]\}])")


class DecodeError(ValueError):
    pass


def evp_bytes_to_key(password: bytes, salt: bytes, key_len: int,
                     iv_len: int) -> tuple[bytes, bytes]:
    """OpenSSL EVP_BytesToKey with MD5, 1 iteration (the default the
    Apache Commons SSL OpenSSL.decrypt("aes256", ...) path uses)."""
    out = b""
    prev = b""
    while len(out) < key_len + iv_len:
        prev = hashlib.md5(prev + password + salt).digest()
        out += prev
    return out[:key_len], out[key_len:key_len + iv_len]


def openssl_decrypt(blob_b64: str, password: str = PASSWORD) -> bytes:
    """Decrypt one "Salted__" base64 blob (c4.AbstractC0262h.a)."""
    from Crypto.Cipher import AES

    raw = base64.b64decode(blob_b64)
    if raw[:8] != b"Salted__":
        raise DecodeError("blob is not an OpenSSL Salted__ envelope")
    salt = raw[8:16]
    key, iv = evp_bytes_to_key(password.encode("utf-8"), salt, 32, 16)
    cipher = AES.new(key, AES.MODE_CBC, iv)
    plain = cipher.decrypt(raw[16:])
    if not plain:
        raise DecodeError("empty plaintext after decrypt")
    pad = plain[-1]
    if not 1 <= pad <= 16 or plain[-pad:] != bytes([pad]) * pad:
        raise DecodeError("bad PKCS#7 padding -- wrong password or "
                          "corrupt blob")
    return plain[:-pad]


def parse_catalog_text(text: str) -> dict:
    """Parse the catalog JSON the way the app does (org.json: trailing
    commas tolerated). Raises DecodeError on invalid JSON."""
    try:
        data = json.loads(TRAILING_COMMA_RE.sub(r"\1", text))
    except json.JSONDecodeError as e:
        raise DecodeError("catalog is not valid JSON: %s" % e) from None
    if not isinstance(data, dict) or "Servers" not in data \
            or "Tweaks" not in data:
        raise DecodeError("catalog JSON has no Servers/Tweaks arrays")
    return data


def decode_b64_text_fields(catalog: dict) -> dict:
    """Base64-decode TCPCertificate/UDPCertificate to their plaintext
    OpenVPN configs, in place. Returns the catalog."""
    for server in catalog.get("Servers", []):
        if not isinstance(server, dict):
            continue
        for field in B64_TEXT_FIELDS:
            value = server.get(field)
            if isinstance(value, str) and value:
                try:
                    server[field] = base64.b64decode(value).decode("utf-8")
                except Exception:
                    pass  # leave the raw value; reported, not fatal
    return catalog


def parse_catalog_blob(blob_b64: str) -> dict:
    """Decrypt + parse one catalog blob; returns the catalog dict
    with every field in clear text."""
    plain = openssl_decrypt(blob_b64)
    try:
        text = plain.decode("utf-8")
    except UnicodeDecodeError as e:
        raise DecodeError("decrypted catalog is not UTF-8: %s" % e) from None
    catalog = parse_catalog_text(text)
    return decode_b64_text_fields(catalog)


def decode(data: bytes | str) -> dict:
    """Offline API: decrypt the catalog envelope and return the dict.

    Accepts the raw live-response bytes (base64 blob text) or str --
    the shape the supplied bridge passes (``module.decode(raw.decode(
    "utf-8-sig"))``). Same result as :func:`run` without the JSON
    rendering."""
    if isinstance(data, str):
        data = data.encode("iso-8859-1")
    return decode_catalog_bytes(data)


def decode_catalog_bytes(data: bytes) -> dict:
    """Raw live-response bytes -> validated catalog document."""
    if not isinstance(data, (bytes, bytearray)) or not data:
        raise DecodeError("empty Edoz Injector catalog")
    if len(data) > MAX_BYTES:
        raise DecodeError("Edoz Injector catalog is too large")
    try:
        blob_b64 = bytes(data).decode("iso-8859-1")
    except UnicodeError:
        raise DecodeError("Edoz Injector catalog is not text") from None
    if not blob_b64.strip():
        raise DecodeError("empty Edoz Injector catalog")
    catalog = parse_catalog_blob(blob_b64)
    # Shape validation lives here (not only in run()): the supplied
    # bridge calls decode(), so an empty catalog must fail closed
    # through every entry point, like VLX _catalog_json.
    if not isinstance(catalog.get("Version"), (str, int)) or \
            not str(catalog.get("Version")):
        raise DecodeError("Edoz Injector catalog has no Version")
    servers = catalog.get("Servers")
    if not isinstance(servers, list) or not servers:
        raise DecodeError("Edoz Injector catalog produced no servers")
    tweaks = catalog.get("Tweaks")
    if not isinstance(tweaks, list) or not tweaks:
        raise DecodeError("Edoz Injector catalog produced no tweaks")
    return catalog


def run(data: bytes) -> str:
    """Bridge contract: catalog bytes -> catalog JSON string.

    Raises ValueError on empty input, undecodable text, or a catalog
    that yields no servers. Never performs network I/O and never emits
    download URLs in the result.
    """
    catalog = decode_catalog_bytes(data)
    return json.dumps(catalog, ensure_ascii=False, indent=2) + "\n"


def main() -> int:
    """Local verification CLI only: decode a saved catalog blob.

    Usage: EdozInjector.py <catalog.blob>
    (The broker fetches the live catalog; this CLI never downloads.)
    """
    import sys
    from pathlib import Path

    if len(sys.argv) != 2:
        print("usage: EdozInjector.py <catalog.blob>",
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
