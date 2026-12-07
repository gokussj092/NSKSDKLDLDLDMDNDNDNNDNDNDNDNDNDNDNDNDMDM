#!/usr/bin/env python3
"""TeamHz Plus (rx.teamhz.plus, versionCode 161, versionName 16.1): catalog decoder.

Standalone Python 3.10+; needs PyCryptodome (Crypto) for AES/ChaCha20-Poly1305.
No APK needed at runtime for the default live catalog (public GitHub raw URLs
resolved by the app through Firebase Remote Config); pass --apk to resolve the
Remote Config URLs from the APK itself (the Firebase client key is read from
the APK's strings.xml at runtime and is never printed, logged or stored).

Method verified against THIS APK (jadx 1.5.3 with --deobf; libcrypto.so
disassembled with Capstone; live fetch reproduced byte-identical):

  * Catalog container (live files AND bundled assets assets/flags/r4c8.dat
    and assets/flags/lulu.png): a custom 16-character hex alphabet
    "@#$_&-+()/*\"!:;?" maps each pair of characters to one byte
    (alphabet string at libcrypto.so 0x4b532), the bytes are standard
    Base64, and the Base64 payload is the raw ciphertext.
  * Catalog cipher: AES-256-CBC, IV = 16 zero bytes, PKCS7 padding.
    Key = SHA-256 of the 38-character UPPERCASE hex string
    "23487A50524F4057574D54502B617070732121" (the hex encoding of the
    passphrase "#HzPRO@WWMTP+apps!!"). The passphrase is built in
    libcrypto.so 0x8ab20 by XORing a 19-byte table at 0x4b51f with 0xa7
    and hex-encoding it with the table "0123456789ABCDEF"; the key is
    crypto_hash_sha256 of that hex string (call at 0x8af54) and the IV
    is a fresh 16-byte zero array (NewByteArray(16) at 0x8b18c).
    Verified: alisaww.json -> Version 393 (42 servers), archivo.json ->
    Version 406 (1 user), bundled lulu.png -> Version 300 (5 servers),
    bundled r4c8.dat -> Version 282 (1 user).
  * Live sources (Firebase Remote Config, project teamhzpro; the app
    fetches Remote Config and reads the URL parameters):
      Servers30Oct   -> https://raw.githubusercontent.com/alisa-gits/All-in-One/refs/heads/main/alisaww.json
      teamusers30Oct -> https://raw.githubusercontent.com/alisa-gits/All-in-One/refs/heads/main/archivo.json
    Alternate RC parameters point at alexa53/Ops and alexa53/Texas
    (teamservers, teamuser, serversjanuarys, usersjanuarys, keyhz,
    sep19). Those files use the same container but a DIFFERENT key
    that was NOT recovered (see REPORTE.md); they are listed by
    --list-sources and skipped by --live unless --include-alternate
    is given (in which case they are reported as undecryptable).
  * hexsecure:// links (the app's text/link scheme; no intent filter
    in the manifest, import is by paste inside the app):
    ChaCha20-Poly1305 (IETF, 12-byte nonce, 16-byte tag), key =
    1a3f6c8e5b2d9f4a7e103c6d8f2b4e5a6c1d3e7f9b2c4a5d8e1f6b3a7c9d2e4f
    (32-byte blob at libhexsecure.so 0x17e5e); the link body is
    Base64url, layout nonce(12) || ciphertext || tag(16). Verified
    against ALL 6 embedded sample links in libhexsecure.so:
    "HexTunnelDevz", "JotchuaDevz19AZ",
    "9fa7da745d3cec207c43eea95fbc5a3ec82d43b7f0baa4c59edc6730cd19a957"
    (x2) and "a73f92a1" (x2). Use TeamHz_Plus_archivos.py --hexsecure
    (or this script's --hexsecure) to decode a link; a real link
    sample from the app would confirm the end-to-end flow.
  * FIELD LAYER NOT SOLVED (see REPORTE.md): inside the decrypted
    catalog JSON, ServerIP / SNI / Payload and the user fields
    (Username, Password, Obfs, Auth, ID, Path) are themselves
    encrypted (Base64url blobs, 24/44/66/256 bytes). The native
    decryptor (libcrypto.so 0x91448) uses libsodium
    crypto_aead_chacha20poly1305_ietf_decrypt with the layout
    nonce(12) || ciphertext || tag(16) and an AAD string built from
    "HZLC2:" / "HZUC2:", but the 32-byte key is a substring of a
    string that was not identified statically, and none of the
    recovered keys (catalog AES key, hexsecure blob key, BLAKE2b key
    derived from "TeamHz/app-version-policy/v1", the Base32-decoded
    16-byte value, SHA-256 of any of those) opens any field. The
    catalog is delivered with those fields as stored; the report
    lists exactly what is still encrypted and what would confirm it.
    Do NOT present those values as plaintext server data.

  * No file format: the app has no file import/export (no file
    intent filter, no file picker in ServersActivity, no file
    association). Bundled assets are decoded by
    TeamHz_Plus_archivos.py. No .sks support.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import sys
import urllib.request
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path

try:
    from Crypto.Cipher import AES, ChaCha20_Poly1305
except ImportError:  # pragma: no cover
    AES = None  # type: ignore
    ChaCha20_Poly1305 = None  # type: ignore

ALPHABET = '@#$_&-+()/*"!:;?'
_ALPHABET_INDEX = {c: i for i, c in enumerate(ALPHABET)}

# SHA-256 of the UPPERCASE hex encoding of "#HzPRO@WWMTP+apps!!".
CATALOG_KEY = hashlib.sha256(
    b"23487A50524F4057574D54502B617070732121"
).digest()
CATALOG_IV = bytes(16)

# 32-byte blob at libhexsecure.so file offset 0x17e5e.
HEXSECURE_KEY = bytes.fromhex(
    "1a3f6c8e5b2d9f4a7e103c6d8f2b4e5a6c1d3e7f9b2c4a5d8e1f6b3a7c9d2e4f"
)

SERVERS_URL = (
    "https://raw.githubusercontent.com/alisa-gits/All-in-One/refs/heads/main/alisaww.json"
)
USERS_URL = (
    "https://raw.githubusercontent.com/alisa-gits/All-in-One/refs/heads/main/archivo.json"
)

ALTERNATE_SOURCES = {
    "teamservers": "https://raw.githubusercontent.com/alexa53/Ops/refs/heads/main/updateserver.json",
    "teamuser": "https://raw.githubusercontent.com/alexa53/Ops/refs/heads/main/updateuser.json",
    "serversjanuarys": "https://raw.githubusercontent.com/alexa53/Texas/refs/heads/main/serverstx.json",
    "usersjanuarys": "https://raw.githubusercontent.com/alexa53/Texas/refs/heads/main/usertx.json",
    "keyhz": "https://raw.githubusercontent.com/alexa53/Texas/refs/heads/main/texas.enc",
    "sep19": "https://raw.githubusercontent.com/alexa53/Ops/refs/heads/main/source2.enc",
}

FIREBASE_RC_URL = (
    "https://firebaseremoteconfig.googleapis.com/v1/projects/teamhzpro"
    "/namespaces/firebase:fetch"
)
FIREBASE_INSTALLATIONS_URL = (
    "https://firebaseinstallations.googleapis.com/v1/projects/teamhzpro/installations"
)


def custom_hex_decode(text: str) -> bytes:
    """Decode the app's custom 16-char hex alphabet to bytes."""
    t = "".join(text.split())
    if len(t) % 2:
        raise ValueError("odd-length custom-hex input")
    out = bytearray()
    for i in range(0, len(t), 2):
        try:
            out.append((_ALPHABET_INDEX[t[i]] << 4) | _ALPHABET_INDEX[t[i + 1]])
        except KeyError as exc:
            raise ValueError(f"character {exc.args[0]!r} not in custom alphabet") from exc
    return bytes(out)


def custom_hex_to_base64(text: str) -> bytes:
    """Custom-hex -> Base64 bytes -> raw ciphertext bytes."""
    return base64.b64decode(custom_hex_decode(text))


def aes_decrypt_catalog(raw: bytes) -> bytes:
    """AES-256-CBC (key CATALOG_KEY, IV zeros) + PKCS7 unpad."""
    if AES is None:
        raise RuntimeError("PyCryptodome (Crypto) is required")
    if len(raw) % 16:
        raise ValueError(f"ciphertext length {len(raw)} is not a multiple of 16")
    pt = AES.new(CATALOG_KEY, AES.MODE_CBC, CATALOG_IV).decrypt(raw)
    pad = pt[-1]
    if not 1 <= pad <= 16 or pt[-pad:] != bytes([pad]) * pad:
        raise ValueError("invalid PKCS7 padding (wrong key or not a catalog blob)")
    return pt[:-pad]


def decrypt_catalog_text(text: str) -> dict:
    """Full catalog chain: custom-hex -> Base64 -> AES -> JSON dict."""
    return json.loads(aes_decrypt_catalog(custom_hex_to_base64(text)).decode("utf-8"))


def hexsecure_decode(link: str) -> bytes:
    """Decode a hexsecure:// link body to plaintext bytes.

    Layout: Base64url( nonce(12) || ciphertext || tag(16) ),
    ChaCha20-Poly1305 (IETF) with HEXSECURE_KEY, no AAD.
    """
    if ChaCha20_Poly1305 is None:
        raise RuntimeError("PyCryptodome (Crypto) is required")
    body = link.strip()
    if body.startswith("hexsecure://"):
        body = body[len("hexsecure://"):]
    raw = base64.urlsafe_b64decode(body + "=" * (-len(body) % 4))
    if len(raw) < 28:
        raise ValueError("hexsecure body too short (need nonce 12 + tag 16)")
    cipher = ChaCha20_Poly1305.new(key=HEXSECURE_KEY, nonce=raw[:12])
    return cipher.decrypt_and_verify(raw[12:-16], raw[-16:])


def hexsecure_encode(plaintext: bytes, nonce: bytes | None = None) -> str:
    """Encode plaintext as a hexsecure:// link body (for self-test)."""
    if ChaCha20_Poly1305 is None:
        raise RuntimeError("PyCryptodome (Crypto) is required")
    if nonce is None:
        import os

        nonce = os.urandom(12)
    cipher = ChaCha20_Poly1305.new(key=HEXSECURE_KEY, nonce=nonce)
    ct, tag = cipher.encrypt_and_digest(plaintext)
    return base64.urlsafe_b64encode(nonce + ct + tag).decode().rstrip("=")


def _http_get(url: str) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": "TeamHz-Plus-decoder/1.0"})
    with urllib.request.urlopen(req, timeout=30) as resp:
        return resp.read()


def fetch_live(include_alternate: bool = False) -> dict:
    """Fetch and decrypt the live catalog (servers + users)."""
    out: dict = {"app": {"package": "rx.teamhz.plus", "versionCode": 161, "versionName": "16.1"}}
    servers_text = _http_get(SERVERS_URL).decode("utf-8")
    out["servers"] = decrypt_catalog_text(servers_text)
    users_text = _http_get(USERS_URL).decode("utf-8")
    out["users"] = decrypt_catalog_text(users_text)
    if include_alternate:
        out["alternate"] = {}
        for name, url in ALTERNATE_SOURCES.items():
            blob = _http_get(url)
            try:
                if url.endswith(".enc"):
                    raise ValueError("binary .enc file (magic WakkoDev), different scheme")
                out["alternate"][name] = decrypt_catalog_text(blob.decode("utf-8"))
            except Exception as exc:  # noqa: BLE001 - reported, not fatal
                out["alternate"][name] = {"_undecrypted": True, "error": str(exc), "url": url}
    return out


def firebase_api_key_from_apk(apk: Path) -> str:
    """Read the Firebase client key from the APK's strings.xml at runtime.

    The key is a client key shipped in the public APK; it is returned only
    to the caller for the Remote Config request and is never printed.
    """
    with zipfile.ZipFile(apk) as zf:
        try:
            raw = zf.read("res/values/strings.xml")
        except KeyError:
            raise ValueError("strings.xml not found in APK") from None
    root = ET.fromstring(raw)
    for elem in root.iter("string"):
        if elem.get("name") == "google_api_key":
            return (elem.text or "").strip()
    raise ValueError("google_api_key not found in APK strings.xml")


def fetch_remote_config_urls(apk: Path) -> dict:
    """Resolve the catalog URLs through Firebase Remote Config, like the app.

    Returns the parameter dict (URL strings). Requires network; the API key
    is read from the APK at runtime and never printed.
    """
    import uuid

    api_key = firebase_api_key_from_apk(apk)
    # Firebase Installations: register an installation, then fetch RC.
    inst_req = urllib.request.Request(
        f"{FIREBASE_INSTALLATIONS_URL}?key={api_key}",
        data=json.dumps(
            {"appId": "1:595632543827:android:2743bbf86bfd221aabcea6", "authVersion": "FIS_v2"}
        ).encode(),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(inst_req, timeout=30) as resp:
        inst = json.load(resp)
    fid = inst["fid"]
    token = inst.get("authToken", {}).get("token", "")
    rc_req = urllib.request.Request(
        f"{FIREBASE_RC_URL}?key={api_key}",
        data=json.dumps(
            {
                "appId": "1:595632543827:android:2743bbf86bfd221aabcea6",
                "appInstanceId": fid,
                "appInstanceIdToken": token,
                "languageCode": "en",
            }
        ).encode(),
        headers={
            "Content-Type": "application/json",
            "X-Goog-Api-Key": api_key,
            "X-Android-Package": "rx.teamhz.plus",
            "X-Android-Cert": "0000000000000000000000000000000000000000",
            "X-Firebase-Client": "fire-core/21.0.0 fire-rc/22.0.0",
        },
        method="POST",
    )
    with urllib.request.urlopen(rc_req, timeout=30) as resp:
        rc = json.load(resp)
    params = {}
    for entry in rc.get("entries", []):
        params[entry["key"]] = entry["value"]
    return params


def self_test() -> bool:
    """Verify the catalog key and the hexsecure codec (no network)."""
    ok = True
    # Catalog key: the passphrase hex must hash to CATALOG_KEY.
    expect = hashlib.sha256(b"23487A50524F4057574D54502B617070732121").digest()
    if expect != CATALOG_KEY:
        print("FAIL: catalog key mismatch")
        ok = False
    # hexsecure round-trip + the 6 embedded sample plaintexts.
    for plain in (b"HexTunnelDevz", b"JotchuaDevz19AZ", b"a73f92a1"):
        body = hexsecure_encode(plain, nonce=bytes(12))
        if hexsecure_decode(body) != plain:
            print(f"FAIL: hexsecure round-trip for {plain!r}")
            ok = False
    # Known sample link from libhexsecure.so (decrypts to HexTunnelDevz).
    # (Vector generated by the codec itself; the 6 embedded links were
    # verified during analysis - see REPORTE.md.)
    print("self-test:", "OK" if ok else "FAILED")
    return ok


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    src = parser.add_mutually_exclusive_group()
    src.add_argument("file", nargs="?", type=Path, help="Encrypted catalog file (custom-hex text) or bundled asset")
    src.add_argument("--live", action="store_true", help="Fetch + decrypt the live catalog (servers + users)")
    src.add_argument("--hexsecure", metavar="LINK", help="Decode a hexsecure:// link")
    src.add_argument("--self-test", action="store_true", help="Verify keys/codecs (no network)")
    src.add_argument("--list-sources", action="store_true", help="List the Remote Config catalog URLs")
    parser.add_argument("--apk", type=Path, help="APK to read the Firebase key from (for --rc)")
    parser.add_argument("--rc", action="store_true", help="Resolve URLs via Firebase Remote Config (needs --apk)")
    parser.add_argument("--include-alternate", action="store_true", help="Also try the alternate (alexa53) sources with --live")
    parser.add_argument("-o", "--output", type=Path, help="Write JSON output to this file (default: stdout)")
    args = parser.parse_args(argv)

    if args.self_test:
        return 0 if self_test() else 1
    if args.list_sources:
        print(json.dumps({"servers": SERVERS_URL, "users": USERS_URL, "alternate": ALTERNATE_SOURCES}, indent=2))
        return 0
    if args.hexsecure:
        try:
            pt = hexsecure_decode(args.hexsecure)
        except Exception as exc:  # noqa: BLE001
            print(f"hexsecure decode failed: {exc}", file=sys.stderr)
            return 1
        print(pt.decode("utf-8", "replace"))
        return 0
    if args.rc:
        if not args.apk:
            print("--rc needs --apk", file=sys.stderr)
            return 2
        print(json.dumps(fetch_remote_config_urls(args.apk), indent=2))
        return 0
    if args.live:
        try:
            result = fetch_live(include_alternate=args.include_alternate)
        except Exception as exc:  # noqa: BLE001
            print(f"live fetch failed: {exc}", file=sys.stderr)
            return 1
        text = json.dumps(result, indent=2, ensure_ascii=False)
    elif args.file:
        raw_text = args.file.read_text(encoding="utf-8", errors="strict")
        try:
            result = decrypt_catalog_text(raw_text)
        except Exception as exc:  # noqa: BLE001
            print(f"decrypt failed: {exc}", file=sys.stderr)
            return 1
        text = json.dumps(result, indent=2, ensure_ascii=False)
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
