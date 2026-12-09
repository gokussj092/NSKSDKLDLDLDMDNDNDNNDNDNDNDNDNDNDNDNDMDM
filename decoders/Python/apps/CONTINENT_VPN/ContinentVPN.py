#!/usr/bin/env python3
"""CONTINENT VPN (com.socksfast.vpn, versionName 1.1.6, versionCode 16):
live catalog client + catalog parser.

Standalone Python 3.10+; requires pycryptodome (Crypto.Cipher) for
the catalog decryption. No APK needed at runtime.

Method verified against THIS APK (jadx 1.5.3 on the extracted APK;
file name says v2.0 but the manifest says 1.1.6/16):

  * Live catalog (util/ConfigUpdate + util/ConfigVersionCheck,
    called from MainActivity.updateConfig):
      - Version marker: GET
        https://raw.githubusercontent.com/freecont/freesurf/refs/heads/main/v.json
        (currently "1"; the catalog JSON itself has "Version": "").
      - Catalog discovery: GET
        https://api.github.com/repos/freecont/freesurf/contents/?ref=main
        and take the download_url of the first entry whose name
        ends with ".json" and is not "v.json" (currently
        free237.json; the hardcoded free.json URL in ConfigUpdate
        is stale and 404s).
      - File fetch: plain GET with header
        User-Agent: ContinentVPN-App (set by ConfigUpdate.fetchUrl).
        The fetched file is saved verbatim to filesDir/Config.json.
  * Catalog crypto (util/AESCrypt + util/ConfigUtil, PASSWORD
    "kamersurf"):
      - The file text is 2 chars per byte: each byte is two
        characters from the 17-char PAKYUKA alphabet below
        (index = nibble; the 17th char U+1704 never occurs in the
        data). genString() maps each pair back to one byte.
      - The resulting bytes are a base64 string; base64-decoding
        gives the AES ciphertext.
      - AES-256-CBC/PKCS7, IV = 16 zero bytes, key = SHA-256 of
        the ASCII uppercase hex of the UTF-8 bytes of the password
        (Jakey: "kamersurf" -> "6B616D657273757266" -> SHA-256).
      - Plaintext is the catalog JSON: {"Version", "ReleaseNotes",
        "Servers": [...]}. Every server field decrypts to clear
        text; v2rayJson values are plain nested V2Ray JSON strings.
  * Catalog JSON (live, 2026-12-09): 7 servers, 6 usable
    (1 placeholder "OTHER CONFIGS" with no connection data),
    2 distinct HTTP payloads, Version "".
  * The app defines no text-link URI scheme: no custom scheme in
    the manifest and no vmess://, vless://, trojan:// or ss://
    strings in the DEX. Files are imported only as .cont/.json
    through ACTION_VIEW (content/file) or the in-app picker; see
    ContinentVPN_archivos.py.

Usage:
    ContinentVPN.py --live [-o result.json]
    ContinentVPN.py --parse saved_catalog.txt [-o result.json]
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import sys
import urllib.request

APP_NAME = "CONTINENT VPN"
PACKAGE = "com.socksfast.vpn"
VERSION_NAME = "1.1.6"
VERSION_CODE = 16
API_CONTENTS_URL = (
    "https://api.github.com/repos/freecont/freesurf/contents/?ref=main")
VERSION_URL = (
    "https://raw.githubusercontent.com/freecont/freesurf/refs/heads/main/v.json")
USER_AGENT = "ContinentVPN-App"
PASSWORD = "kamersurf"

# AESCrypt.PAKYUKA, exact byte array from the APK (jadx).
_PAKYUKA_BYTES = [
    -37, -90, -31, -100, -111, -31, -100, -112, -31, -100, -113,
    -31, -100, -114, -31, -100, -116, -31, -100, -120, -31, -100,
    -121, -31, -100, -122, -31, -100, -126, -31, -100, -127,
    -31, -100, -128, -31, -100, -117, -31, -100, -118, -31, -100,
    -119, -31, -100, -123, -31, -100, -124,
]
PAKYUKA = bytes(b & 0xFF for b in _PAKYUKA_BYTES).decode("utf-8")
_PAKYUKA_INDEX = {c: i for i, c in enumerate(PAKYUKA)}

from Crypto.Cipher import AES
from Crypto.Util.Padding import unpad


class ContinentError(Exception):
    pass


def gen_string(obfuscated: str) -> bytes:
    """AESCrypt.genString: baybayin-nibble pairs -> raw bytes."""
    text = obfuscated.strip()
    if len(text) % 2:
        raise ContinentError("obfuscated text has odd length")
    try:
        return bytes(
            ((_PAKYUKA_INDEX[text[2 * i]] * 16
              + _PAKYUKA_INDEX[text[2 * i + 1]]) & 0xFF)
            for i in range(len(text) // 2))
    except KeyError as e:
        raise ContinentError(
            "character %r is not in the PAKYUKA alphabet" % e)


def _aes_key(password: str = PASSWORD) -> bytes:
    """AESCrypt.generateKey(Jakey(password)): SHA-256 of the
    uppercase hex of the password bytes."""
    ja = password.encode("utf-8").hex().upper().encode("ascii")
    return hashlib.sha256(ja).digest()


def decrypt_catalog_text(obfuscated: str) -> dict:
    """AESCrypt.decrypt(PASSWORD, text) + JSON parse. Returns the
    catalog dict with every field in clear text."""
    raw_b64 = gen_string(obfuscated)
    try:
        ciphertext = base64.b64decode(raw_b64)
    except Exception as e:
        raise ContinentError("genString output is not base64: %s" % e)
    try:
        plain = unpad(
            AES.new(_aes_key(), AES.MODE_CBC, bytes(16)).decrypt(ciphertext),
            16)
    except ValueError as e:
        raise ContinentError("AES-CBC decrypt/padding failed: %s" % e)
    try:
        text = plain.decode("utf-8")
    except UnicodeDecodeError as e:
        raise ContinentError("decrypted catalog is not UTF-8: %s" % e)
    try:
        return json.loads(text)
    except json.JSONDecodeError as e:
        raise ContinentError("decrypted catalog is not JSON: %s" % e)


def encrypt_catalog_text(catalog: dict) -> str:
    """AESCrypt.encrypt(PASSWORD, json): the exact inverse of
    decrypt_catalog_text (Jacodes of base64 of AES-CBC)."""
    plain = json.dumps(catalog, ensure_ascii=False,
                       separators=(",", ":")).encode("utf-8")
    pad_len = 16 - len(plain) % 16
    ciphertext = AES.new(_aes_key(), AES.MODE_CBC, bytes(16)).encrypt(
        plain + bytes([pad_len]) * pad_len)
    b64 = base64.b64encode(ciphertext)
    return "".join(PAKYUKA[(b & 0xF0) >> 4] + PAKYUKA[b & 0x0F]
                   for b in b64)


def _http_get(url: str, timeout: int = 30) -> bytes:
    req = urllib.request.Request(
        url, method="GET", headers={"User-Agent": USER_AGENT})
    last_err = None
    for _ in range(3):
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                if resp.status != 200:
                    raise ContinentError(
                        "GET %s -> HTTP %s" % (url, resp.status))
                return resp.read()
        except ContinentError:
            raise
        except Exception as e:  # transient network error: retry
            last_err = e
    raise ContinentError("GET %s failed: %s" % (url, last_err))


def fetch_live_catalog(timeout: int = 30) -> tuple[dict, str, str]:
    """Replicate ConfigUpdate + ConfigVersionCheck. Returns
    (catalog, live_file_name, version_marker)."""
    try:
        marker = _http_get(VERSION_URL, timeout).decode("utf-8").strip()
    except ContinentError:
        marker = ""
    listing = json.loads(_http_get(API_CONTENTS_URL, timeout).decode("utf-8"))
    live_name = ""
    download_url = ""
    for entry in listing:
        name = entry.get("name", "").lower()
        if name.endswith(".json") and name != "v.json":
            live_name = entry.get("name", "")
            download_url = entry.get("download_url", "")
            break
    if not download_url:
        raise ContinentError(
            "no catalog .json file (other than v.json) in the repo listing")
    blob = _http_get(download_url, timeout).decode("utf-8")
    return decrypt_catalog_text(blob), live_name, marker


def result_envelope(catalog: dict, live_file: str = "",
                    version_marker: str = "") -> dict:
    """Result JSON: app identification + decrypted catalog data only.
    No download URLs, no diagnostics."""
    return {
        "app": APP_NAME,
        "package": PACKAGE,
        "version_name": VERSION_NAME,
        "version_code": VERSION_CODE,
        "catalog_version": catalog.get("Version"),
        "catalog_file": live_file,
        "version_marker": version_marker,
        "catalog": catalog,
    }


def main(argv=None):
    ap = argparse.ArgumentParser(
        description="CONTINENT VPN live catalog client.")
    ap.add_argument("--live", action="store_true",
                    help="fetch the live catalog from the update URLs")
    ap.add_argument("--parse", metavar="FILE",
                    help="decrypt a saved catalog file (obfuscated text)")
    ap.add_argument("--output", "-o",
                    help="write the result JSON here")
    args = ap.parse_args(argv)

    live_file = ""
    marker = ""
    try:
        if args.live:
            catalog, live_file, marker = fetch_live_catalog()
        elif args.parse:
            with open(args.parse, "r", encoding="utf-8") as f:
                catalog = decrypt_catalog_text(f.read())
        else:
            ap.error("nothing to do: use --live or --parse")
    except (ContinentError, OSError) as e:
        print("ERROR: %s" % e, file=sys.stderr)
        return 1

    out = result_envelope(catalog, live_file, marker)
    text = json.dumps(out, ensure_ascii=False, indent=2)
    if args.output:
        with open(args.output, "w", encoding="utf-8") as f:
            f.write(text + "\n")
    else:
        print(text)
    servers = catalog.get("Servers", [])
    usable = [s for s in servers if s.get("ServerIP") or s.get("v2rayJson")]
    print("catalog Version %r: %d servers (%d usable)"
          % (catalog.get("Version"), len(servers), len(usable)),
          file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
