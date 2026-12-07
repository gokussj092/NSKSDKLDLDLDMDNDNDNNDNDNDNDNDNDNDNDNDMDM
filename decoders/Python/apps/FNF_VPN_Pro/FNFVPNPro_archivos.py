#!/usr/bin/env python3
"""FNF VPN Pro .fnf config file decoder/encoder.

File format (manifest: com.noobdev.vpn.ui.ImportActivity, ACTION_VIEW
for file/content schemes with path *.fnf; ImportActivity forwards
the URI to FNFTunnelMain, which reads the whole file as text with
X(Uri) and parses it with L(Context, String)):

    <base64 of NoobCrypt mode-1-encrypted UTF-8 text>

  * Plaintext after the mode-1 decrypt is the app name followed by
    one JSON object:
        FNF PRO VPN{...profile JSON...}
    L() checks the text starts with the app name
    (R.string.app_name = "FNF PRO VPN"), strips it, and parses the
    rest as JSON (K(JSONObject) applies it as the current profile:
    expiry/root/installer checks first, then the settings are stored
    in SharedPreferences; a nested JSON string value is parsed by
    AbstractC0555Kn.k as the v2ray/tweak config).
  * Mode 1 = AES-256-CBC/PKCS7, key = fixed NoobCrypt key below,
    IV = first 16 bytes of the base64-decoded blob. The same key
    also decrypts mode-0 (AES-256-GCM) values: some profile JSON
    string values are themselves mode-0-encrypted, so this decoder
    recursively tries mode 0 then mode 1 on every string value and
    keeps the original when it does not open.
  * The mode-1 envelope and the mode-0 field cipher were verified
    against the native libovpn3.so with a Unicorn emulator oracle
    (encrypt and decrypt round-trip both ways).

Status: UNVERIFIED against a real exported .fnf file -- no exported
sample exists. What would confirm it: any real .fnf file exported
by the app (ExportActivity writes j().getBytes(), i.e. exactly this
envelope); decrypting it must yield "FNF PRO VPN" + JSON. The
encrypt/decrypt pair below is verified by round-trip on synthetic
configs built from real live-catalog profiles (see --selftest).

Usage:
    FNFVPNPro_archivos.py file.fnf [file2.fnf ...]
    FNFVPNPro_archivos.py --json file.fnf   # compact JSON to stdout
    FNFVPNPro_archivos.py --out dir file.fnf ...
    FNFVPNPro_archivos.py --encode config.json [-o file.fnf]
    FNFVPNPro_archivos.py --selftest
"""
from __future__ import annotations

import argparse
import base64
import json
import sys
from pathlib import Path

APP_NAME = "FNF PRO VPN"

# Fixed NoobCrypt key material (folded .rodata constants).
KEY_01 = bytes.fromhex(
    "0301a135f4185dbccdce3722222d7484d7f7106c9633cd1bb22d896a5efa3188")

from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad


class FNFError(Exception):
    pass


def noob_decrypt(blob_b64: str, mode: int) -> bytes:
    """NoobCrypt.b(blob, mode, false). Mode 0 = AES-256-GCM
    (IV = data[0:12], ct = data[12:-16], tag = data[-16:]);
    mode 1 = AES-256-CBC/PKCS7 (IV = data[0:16], ct = data[16:]).
    Returns b'' when the value is not valid base64 or the
    authentication/padding check fails."""
    try:
        data = base64.b64decode(blob_b64, validate=False)
    except Exception:
        return b""
    if mode == 0:
        if len(data) < 28:
            return b""
        iv, ct, tag = data[:12], data[12:-16], data[-16:]
        try:
            c = AES.new(KEY_01, AES.MODE_GCM, nonce=iv)
            return c.decrypt_and_verify(ct, tag)
        except ValueError:
            return b""
    if mode == 1:
        if len(data) < 32:
            return b""
        iv, ct = data[:16], data[16:]
        try:
            c = AES.new(KEY_01, AES.MODE_CBC, iv=iv)
            return unpad(c.decrypt(ct), 16)
        except ValueError:
            return b""
    raise FNFError("unknown mode %d" % mode)


def noob_encrypt(data: bytes, mode: int, iv: bytes | None = None) -> str:
    """NoobCrypt.a(data, mode, false) -> base64 string."""
    import os
    if mode == 0:
        iv = iv or os.urandom(12)
        c = AES.new(KEY_01, AES.MODE_GCM, nonce=iv)
        ct, tag = c.encrypt_and_digest(data)
        return base64.b64encode(iv + ct + tag).decode()
    if mode == 1:
        iv = iv or os.urandom(16)
        c = AES.new(KEY_01, AES.MODE_CBC, iv=iv)
        return base64.b64encode(iv + c.encrypt(pad(data, 16))).decode()
    raise FNFError("unknown mode %d" % mode)


def _printable(s: str) -> bool:
    return all(c.isprintable() or c in "\n\r\t" for c in s)


def decrypt_fields(node):
    """Recursively try mode 0 then mode 1 on every string value;
    keep the original when it does not open."""
    if isinstance(node, dict):
        return {k: decrypt_fields(v) for k, v in node.items()}
    if isinstance(node, list):
        return [decrypt_fields(v) for v in node]
    if isinstance(node, str) and node:
        for mode in (0, 1):
            out = noob_decrypt(node, mode)
            if out:
                try:
                    text = out.decode("utf-8")
                except UnicodeDecodeError:
                    continue
                if _printable(text):
                    return text
        return node
    return node


def decode_fnf(text: str) -> dict:
    """Decode one .fnf file's text -> the clear profile JSON dict."""
    plain = noob_decrypt(text.strip(), 1)
    if not plain:
        raise FNFError("mode-1 envelope decrypt returned empty")
    try:
        text = plain.decode("utf-8")
    except UnicodeDecodeError as e:
        raise FNFError("decrypted .fnf is not UTF-8: %s" % e)
    if not text.startswith(APP_NAME):
        raise FNFError(
            "decrypted .fnf does not start with %r (got %r)"
            % (APP_NAME, text[:40]))
    body = text[len(APP_NAME):]
    try:
        profile = json.loads(body)
    except json.JSONDecodeError as e:
        raise FNFError("decrypted .fnf body is not JSON: %s" % e)
    return decrypt_fields(profile)


def encode_fnf(profile: dict) -> str:
    """Build a .fnf file's text from a profile dict."""
    body = APP_NAME + json.dumps(profile, ensure_ascii=False,
                                 separators=(",", ":"))
    return noob_encrypt(body.encode("utf-8"), 1)


def decode(raw) -> dict:
    """Supplied-bridge adapter (CAT 110, same pattern as
    EdozInjector_archivos.decode): decode one `.fnf` file (bytes/str)
    to the clear profile JSON dict. Raises ValueError on an
    undecodable file. UNVERIFIED against a real exported .fnf file
    (round-trip on synthetic configs only)."""
    if isinstance(raw, (bytes, bytearray)):
        if not raw or len(raw) > 4 * 1024 * 1024:
            raise ValueError("archivo .fnf vacio o demasiado grande")
        try:
            text = bytes(raw).decode("utf-8-sig")
        except UnicodeDecodeError as e:
            raise ValueError("archivo .fnf no es texto UTF-8") from e
    elif isinstance(raw, str):
        text = raw
    else:
        raise ValueError("tipo de entrada no valido")
    try:
        return decode_fnf(text)
    except FNFError as e:
        raise ValueError(str(e)) from None


def _selftest() -> int:
    # Synthetic profile (ALL values fictitious). The batch-33 script
    # built this self-test from a real live-catalog server (real
    # host/user/password); those values were sanitized here per repo
    # policy §3 — no real credentials in Git. The round-trip logic
    # is unchanged.
    profile = {
        "Name": "SYNTHETIC SERVER (TEST-01)",
        "ServerIPHost": "test.invalid",
        "Username": "synthetic-user",
        "Password": "synthetic-pass",
        "TCPPort": "1194",
        "Note": "synthetic round-trip test",
    }
    blob = encode_fnf(profile)
    back = decode_fnf(blob)
    assert back == profile, (back, profile)
    # A mode-0-encrypted inner value must also round-trip.
    profile2 = dict(profile)
    profile2["Password"] = noob_encrypt(b"synthetic-pass", 0)
    blob2 = encode_fnf(profile2)
    back2 = decode_fnf(blob2)
    assert back2 == profile, (back2, profile)
    print("selftest OK: encode/decode round-trip 2/2")
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser(
        description="FNF VPN Pro .fnf config file decoder/encoder.")
    ap.add_argument("files", nargs="*", help=".fnf files to decode")
    ap.add_argument("--json", action="store_true",
                    help="print compact JSON to stdout")
    ap.add_argument("--out", metavar="DIR",
                    help="write decoded <name>.json files here")
    ap.add_argument("--encode", metavar="JSON",
                    help="encode a profile JSON file into .fnf text")
    ap.add_argument("-o", "--output", metavar="FILE",
                    help="output file for --encode")
    ap.add_argument("--selftest", action="store_true",
                    help="run the synthetic round-trip test")
    args = ap.parse_args(argv)

    if args.selftest:
        return _selftest()
    if args.encode:
        with open(args.encode, "r", encoding="utf-8") as f:
            profile = json.load(f)
        blob = encode_fnf(profile)
        if args.output:
            with open(args.output, "w", encoding="utf-8") as f:
                f.write(blob)
        else:
            print(blob)
        return 0
    if not args.files:
        ap.error("nothing to do: give .fnf files, --encode or --selftest")

    outdir = Path(args.out) if args.out else None
    if outdir is not None:
        outdir.mkdir(parents=True, exist_ok=True)
    rc = 0
    for path in args.files:
        try:
            text = Path(path).read_text(encoding="utf-8")
            profile = decode_fnf(text)
        except (OSError, FNFError) as e:
            print("%s: ERROR: %s" % (path, e), file=sys.stderr)
            rc = 1
            continue
        if args.json:
            print(json.dumps(profile, ensure_ascii=False))
        elif outdir is not None:
            dest = outdir / (Path(path).stem + ".json")
            dest.write_text(json.dumps(profile, ensure_ascii=False,
                                       indent=2) + "\n", encoding="utf-8")
            print("%s -> %s" % (path, dest))
        else:
            print(json.dumps(profile, ensure_ascii=False, indent=2))
    return rc


if __name__ == "__main__":
    sys.exit(main())
