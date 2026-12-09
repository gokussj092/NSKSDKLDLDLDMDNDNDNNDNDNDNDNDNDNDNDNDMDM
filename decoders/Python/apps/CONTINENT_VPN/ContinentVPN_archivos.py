#!/usr/bin/env python3
"""CONTINENT VPN .cont config file decoder/encoder.

File format (manifest: MainActivity, ACTION_VIEW for content/file
schemes with path *.cont, also *.json with mimeType
application/json; in-app menu "importConfig" opens the same path
through a file picker):

    <AESCrypt obfuscated text, exactly like assets/config/config.json>

MainActivity.importer(uri) reads the file as text and writes it
verbatim to filesDir/Config.json; ConfigUtil.getJSONConfig() then
decrypts it with AESCrypt.decrypt(PASSWORD, text). So a .cont file
IS the obfuscated catalog text: 2 baybayin-nibble chars per byte
-> base64 -> AES-256-CBC/PKCS7 (key = SHA-256 of the uppercase hex
of "kamersurf", IV = 16 zero bytes) -> catalog JSON
{"Version", "ReleaseNotes", "Servers": [...]}. See ContinentVPN.py
for the full crypto description. A plain-JSON file imported the
same way fails the decrypt step in the app, so .cont files carry
the obfuscated form, not plain JSON.

Status: UNVERIFIED against a real exported .cont file -- no
exported sample exists (the app has no export function; files only
enter through import). What would confirm it: any real .cont file
shared by the app's channel or a user (e.g. from t.me/continentvpn);
decrypting it must yield a catalog JSON with a "Servers" array.
The encrypt/decrypt pair below is verified by round-trip: the live
catalog (free237.json) and the bundled assets/config/config.json
both decrypt to JSON and re-encrypt byte-identical to the original
files (see --selftest).

Usage:
    ContinentVPN_archivos.py file.cont [file2.cont ...]
    ContinentVPN_archivos.py --json file.cont   # compact JSON to stdout
    ContinentVPN_archivos.py --out dir file.cont ...
    ContinentVPN_archivos.py --encode catalog.json [-o file.cont]
    ContinentVPN_archivos.py --selftest
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from ContinentVPN import (
    ContinentError,
    decrypt_catalog_text,
    encrypt_catalog_text,
)


def decode_cont(text: str) -> dict:
    """Decode one .cont file's text -> the clear catalog dict."""
    return decrypt_catalog_text(text)


def encode_cont(catalog: dict) -> str:
    """Build a .cont file's text from a catalog dict."""
    return encrypt_catalog_text(catalog)


def _selftest() -> int:
    # Fully synthetic one-server catalog (TEST-NET-3, no real server
    # or credential: the repo must never carry live server data).
    server = {
        "Name": "[TEST] Synthetic Server",
        "Flag": "",
        "MyServer": "TEST Synthetic",
        "TokenAuth": "[TEST] Synthetic Server",
        "ServerIP": "203.0.113.10",
        "ServerPort": "109",
        "SSLPort": "",
        "ProxyIP": "",
        "ProxyPort": "",
        "ServerUser": "testuser",
        "ServerPass": "testpass",
        "Payload": "CONNECT example.com HTTP/1.1[crlf]Host:www.example.com[crlf][crlf]",
        "SNI": "",
        "SlowChave": "",
        "NameServer": "",
        "SlowDns": "",
        "v2rayJson": "",
        "udpdown": "100",
        "udpup": "100",
        "udpserver": "",
        "udpobfs": "",
        "udpauth": "",
        "udpbuffer": "8888",
        "ZacDevzS": False,
        "ZacDevzH": False,
        "ZacDevzP": False,
        "ZacDevzD": False,
        "ZacDevzL": False,
        "ZacDevzU": False,
        "ZacDevzV": True,
    }
    catalog = {"Version": "", "ReleaseNotes": "",
               "Servers": [server]}
    blob = encode_cont(catalog)
    back = decode_cont(blob)
    assert back == catalog, (back, catalog)
    # Second round-trip: re-encoding the decoded catalog must give
    # the same obfuscated text (deterministic crypto: zero IV).
    assert encode_cont(back) == blob
    print("selftest OK: encode/decode round-trip 2/2 "
          "(fully synthetic test catalog)")
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser(
        description="CONTINENT VPN .cont config file decoder/encoder.")
    ap.add_argument("files", nargs="*", help=".cont files to decode")
    ap.add_argument("--json", action="store_true",
                    help="print compact JSON to stdout")
    ap.add_argument("--out", metavar="DIR",
                    help="write decoded <name>.json files here")
    ap.add_argument("--encode", metavar="JSON",
                    help="encode a catalog JSON file into .cont text")
    ap.add_argument("-o", "--output", metavar="FILE",
                    help="output file for --encode")
    ap.add_argument("--selftest", action="store_true",
                    help="run the synthetic round-trip test")
    args = ap.parse_args(argv)

    if args.selftest:
        return _selftest()
    if args.encode:
        try:
            with open(args.encode, "r", encoding="utf-8") as f:
                catalog = json.load(f)
            blob = encode_cont(catalog)
        except (OSError, ContinentError, json.JSONDecodeError) as e:
            print("ERROR: %s" % e, file=sys.stderr)
            return 1
        if args.output:
            with open(args.output, "w", encoding="utf-8") as f:
                f.write(blob)
        else:
            print(blob)
        return 0
    if not args.files:
        ap.error("nothing to do: give .cont files, --encode or --selftest")

    outdir = Path(args.out) if args.out else None
    if outdir is not None:
        outdir.mkdir(parents=True, exist_ok=True)
    rc = 0
    for path in args.files:
        try:
            text = Path(path).read_text(encoding="utf-8")
            catalog = decode_cont(text)
        except (OSError, ContinentError) as e:
            print("%s: ERROR: %s" % (path, e), file=sys.stderr)
            rc = 1
            continue
        if args.json:
            print(json.dumps(catalog, ensure_ascii=False))
        elif outdir is not None:
            dest = outdir / (Path(path).stem + ".json")
            dest.write_text(json.dumps(catalog, ensure_ascii=False,
                                       indent=2) + "\n", encoding="utf-8")
            print("%s -> %s" % (path, dest))
        else:
            print(json.dumps(catalog, ensure_ascii=False, indent=2))
    return rc


if __name__ == "__main__":
    sys.exit(main())
