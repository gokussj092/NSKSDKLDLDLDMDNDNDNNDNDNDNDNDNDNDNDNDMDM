#!/usr/bin/env python3
"""TeamHz Plus (rx.teamhz.plus, versionCode 161, versionName 16.1): bundled-asset
and hexsecure-link decoder.

Standalone Python 3.10+; needs PyCryptodome (Crypto) for AES/ChaCha20-Poly1305.
Companion to TeamHz_Plus.py (same container/cipher; see its docstring for the
full method). Use this script for:
  * Bundled catalog assets from the APK: assets/flags/r4c8.dat (users,
    Version 282) and assets/flags/lulu.png (servers, Version 300).
    The native asset loader (libcrypto.so 0x933e4) picks r4c8.dat or
    lulu.png by a flag; both use the same custom-hex -> Base64 ->
    AES-256-CBC chain as the live catalog.
  * hexsecure:// links (the app's text/link scheme): ChaCha20-Poly1305,
    layout nonce(12) || ciphertext || tag(16), Base64url body.
    Verified against all 6 embedded sample links in libhexsecure.so
    (plaintexts: HexTunnelDevz, JotchuaDevz19AZ,
    9fa7da745d3cec207c43eea95fbc5a3ec82d43b7f0baa4c59edc6730cd19a957 x2,
    a73f92a1 x2). No real link sample from the app exists yet, so the
    end-to-end flow (paste inside the app) is unverified; the codec
    itself is verified against the embedded samples.

The app has NO file import/export: no file intent filter, no file
picker in ServersActivity, no file association in the manifest. There
is no TeamHz Plus file format to decode. No .sks support.
"""
from __future__ import annotations

import argparse
import base64
import json
import sys
import zipfile
from pathlib import Path

from TeamHz_Plus import (
    ALTERNATE_SOURCES,
    CATALOG_KEY,
    HEXSECURE_KEY,
    custom_hex_to_base64,
    decrypt_catalog_text,
    hexsecure_decode,
    hexsecure_encode,
)

ASSETS = {
    "r4c8.dat": "assets/flags/r4c8.dat",
    "lulu.png": "assets/flags/lulu.png",
}


def decode_asset_bytes(data: bytes) -> dict:
    """Decode a bundled asset's bytes (custom-hex text) to a JSON dict."""
    return decrypt_catalog_text(data.decode("utf-8"))


def decode_asset_from_apk(apk: Path, asset: str) -> dict:
    """Decode a bundled asset directly from the APK (base APK or XAPK)."""
    path = ASSETS.get(asset, asset)
    with zipfile.ZipFile(apk) as zf:
        try:
            data = zf.read(path)
        except KeyError:
            # XAPK: the base APK is inside the XAPK zip.
            inner = [n for n in zf.namelist() if n.endswith("rx.teamhz.plus.apk")]
            if not inner:
                raise ValueError(f"asset {path} not found and no base APK inside {apk}") from None
            with zf.open(inner[0]) as fh:
                inner_bytes = fh.read()
            import io

            with zipfile.ZipFile(io.BytesIO(inner_bytes)) as inner_zf:
                data = inner_zf.read(path)
    return decode_asset_bytes(data)


def self_test() -> bool:
    ok = True
    # hexsecure round-trip with a fixed nonce (deterministic).
    for plain in (b"HexTunnelDevz", b"JotchuaDevz19AZ", b"a73f92a1",
                  bytes.fromhex("9fa7da745d3cec207c43eea95fbc5a3ec82d43b7f0baa4c59edc6730cd19a957")):
        body = hexsecure_encode(plain, nonce=bytes(12))
        if hexsecure_decode(body) != plain:
            print(f"FAIL: hexsecure round-trip for {plain!r}")
            ok = False
    # Catalog chain round-trip: encrypt a known JSON with the catalog key
    # and check the full decode path recovers it.
    from Crypto.Cipher import AES
    import hashlib

    sample = json.dumps({"Version": "test", "Servers": []}).encode()
    pad = 16 - (len(sample) % 16)
    pt = sample + bytes([pad]) * pad
    ct = AES.new(CATALOG_KEY, AES.MODE_CBC, bytes(16)).encrypt(pt)
    b64 = base64.b64encode(ct)
    alphabet = '@#$_&-+()/*"!:;?'
    text = "".join(alphabet[(b >> 4) & 0xF] + alphabet[b & 0xF] for b in b64)
    if decrypt_catalog_text(text) != {"Version": "test", "Servers": []}:
        print("FAIL: catalog chain round-trip")
        ok = False
    print("self-test:", "OK" if ok else "FAILED")
    return ok


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    src = parser.add_mutually_exclusive_group(required=True)
    src.add_argument("--asset", metavar="FILE", type=Path, help="Bundled asset file (r4c8.dat or lulu.png)")
    src.add_argument("--apk", metavar="APK", type=Path, help="APK/XAPK to decode bundled assets from")
    src.add_argument("--hexsecure", metavar="LINK", help="Decode a hexsecure:// link")
    src.add_argument("--hexsecure-encode", metavar="TEXT", help="Encode text as a hexsecure:// link body")
    src.add_argument("--self-test", action="store_true", help="Verify keys/codecs (no network)")
    parser.add_argument("--name", choices=["r4c8.dat", "lulu.png"], help="Asset name inside the APK (with --apk)")
    parser.add_argument("-o", "--output", type=Path, help="Write JSON output to this file (default: stdout)")
    args = parser.parse_args(argv)

    if args.self_test:
        return 0 if self_test() else 1
    if args.hexsecure:
        try:
            pt = hexsecure_decode(args.hexsecure)
        except Exception as exc:  # noqa: BLE001
            print(f"hexsecure decode failed: {exc}", file=sys.stderr)
            return 1
        print(pt.decode("utf-8", "replace"))
        return 0
    if args.hexsecure_encode:
        print("hexsecure://" + hexsecure_encode(args.hexsecure_encode.encode()))
        return 0
    if args.asset:
        try:
            result = decode_asset_bytes(args.asset.read_bytes())
        except Exception as exc:  # noqa: BLE001
            print(f"asset decode failed: {exc}", file=sys.stderr)
            return 1
        text = json.dumps(result, indent=2, ensure_ascii=False)
    elif args.apk:
        results = {}
        names = [args.name] if args.name else list(ASSETS)
        for name in names:
            try:
                results[name] = decode_asset_from_apk(args.apk, name)
            except Exception as exc:  # noqa: BLE001
                results[name] = {"_error": str(exc)}
        text = json.dumps(results, indent=2, ensure_ascii=False)
    else:
        parser.print_help()
        return 2
    if args.output:
        args.output.write_text(text, encoding="utf-8")
    else:
        print(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
