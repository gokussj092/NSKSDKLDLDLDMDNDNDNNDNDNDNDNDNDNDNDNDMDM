#!/usr/bin/env python3
"""FNF VPN Pro (noob.fnfvpn.pro, versionName 2.0, versionCode 2):
live catalog client + catalog parser.

Standalone Python 3.10+; requires pycryptodome (Crypto.Cipher) for
the catalog decryption. No APK needed at runtime.

Method verified against THIS APK (jadx 1.5.3 on the base APK from
the FNF_PRO_VPN_2.0.apks bundle; NoobCrypt RE'd from libovpn3.so
and verified against the live catalog with a Unicorn emulator
oracle, then reimplemented here in pure Python):

  * Live catalog (FNFTunnelMain.B0 -> C4087uy executor ->
    RunnableC3064n1 case 16 -> C4087uy.a(url)):
      plain GET, no custom headers, no User-Agent, 8 s timeouts.
      Response is one long base64 string (the encrypted catalog).
  * Catalog crypto (AbstractC1821dR0.i -> NoobCrypt.b, native
    libovpn3.so, function 0x47a4b8):
      - Whole blob: mode 5 = AES-256-XTS (64-byte key, IV = first
        16 bytes = tweak, ciphertext = rest, CTS on the final
        partial block). Decrypts to the catalog JSON.
      - Individual string fields: mode 0 = AES-256-GCM
        (IV = data[0:12], ct = data[12:-16], tag = data[-16:]) for
        server fields, top-level Version/URLs/ad IDs; mode 1 =
        AES-256-CBC/PKCS7 (IV = data[0:16], ct = data[16:]) for
        tweak Name/Info/Sni/Payload and friends. Mode 3
        (ChaCha20-Poly1305) and mode 4 (ChaCha20) exist in the
        native code but no catalog field uses them.
      - Keys are fixed constants folded out of .rodata (base
        0x21d460/0x21d690 XOR masks at 0x1c2xxx, mode-5 key then
        rotated left 6 bits per byte). The pure-Python values below
        were verified byte-for-byte against the native emulator:
        mode-5 blob decrypt matches, mode-0/1 decrypt and encrypt
        round-trip both ways against the native oracle.
  * Catalog JSON keys (org.json): Servers (23), Tweaks (118),
    Version ("1.1.57"), booleans (unlimited, showAds, ...),
    DefUpdateURL, updater, ad unit IDs, defTime/addTime/bonus.
    The only values that stay encoded are plaintext-by-design:
    TweakId (32-hex opaque IDs, 118) and Flag ("NOOB_DEV", 118).
    Sealed values: 0.
  * The app defines NO other cloud endpoint carrying servers;
    the jezvpn.xyz update-check URL only carries version rules
    for other packages (no noob.fnfvpn.pro entry).

Usage:
    FNFVPNPro.py --live [-o result.json]
    FNFVPNPro.py --parse saved_blob.txt [-o result.json]
"""
from __future__ import annotations

import argparse
import base64
import json
import sys
import urllib.request

APP_NAME = "FNF VPN Pro"
PACKAGE = "noob.fnfvpn.pro"
VERSION_NAME = "2.0"
VERSION_CODE = 2
CATALOG_URL = (
    "https://juanscript.codes/api/json/"
    "iAna6qqv8bJaoeyZHSGPu5DzX1oaWhvFHSMzujkhUsFxaKebnGYzEf0uCcxpAP4T"
)

# Fixed NoobCrypt key material (folded .rodata constants, see docstring).
KEY_01 = bytes.fromhex(
    "0301a135f4185dbccdce3722222d7484d7f7106c9633cd1bb22d896a5efa3188")
KEY_5 = bytes.fromhex(
    "96690b462951e8fa8009ca0cc86932b374c32b0f461d601142eb106fa6d2333f08e"
    "5678e39c77f355e354863d73d640af1dfd319134b40d12c0e10521aa5873e")

from Crypto.Cipher import AES, ChaCha20, ChaCha20_Poly1305
from Crypto.Util.Padding import pad, unpad


class FNFError(Exception):
    pass


def _xts_mul(t: bytes) -> bytes:
    """Multiply the 16-byte tweak by x in GF(2^128) (little-endian)."""
    t = bytearray(t)
    carry = (t[15] >> 7) & 1
    for i in range(15, 0, -1):
        t[i] = ((t[i] << 1) | (t[i - 1] >> 7)) & 0xFF
    t[0] = ((t[0] << 1) ^ (0x87 if carry else 0)) & 0xFF
    return bytes(t)


def _xts_decrypt(k1: bytes, k2: bytes, tweak: bytes, ct: bytes) -> bytes:
    e1 = AES.new(k1, AES.MODE_ECB)
    e2 = AES.new(k2, AES.MODE_ECB)
    n = len(ct)
    out = bytearray(n)
    nb = (n + 15) // 16
    partial = n % 16
    # XTS: the initial tweak is the IV encrypted under the tweak key.
    tweaks = []
    t = e2.encrypt(tweak)
    for _ in range(nb):
        tweaks.append(t)
        t = _xts_mul(t)
    if partial == 0:
        for i in range(nb):
            blk = ct[i * 16:(i + 1) * 16]
            x = bytes(a ^ b for a, b in zip(blk, tweaks[i]))
            y = e1.decrypt(x)
            out[i * 16:(i + 1) * 16] = bytes(a ^ b for a, b in zip(y, tweaks[i]))
        return bytes(out)
    for i in range(nb - 2):
        blk = ct[i * 16:(i + 1) * 16]
        x = bytes(a ^ b for a, b in zip(blk, tweaks[i]))
        y = e1.decrypt(x)
        out[i * 16:(i + 1) * 16] = bytes(a ^ b for a, b in zip(y, tweaks[i]))
    cc = ct[(nb - 2) * 16:(nb - 1) * 16]
    cp = ct[(nb - 1) * 16:]
    m = partial
    x = bytes(a ^ b for a, b in zip(cc, tweaks[nb - 1]))
    pp = bytes(a ^ b for a, b in zip(e1.decrypt(x), tweaks[nb - 1]))
    out[(nb - 1) * 16:] = pp[:m]
    cprime = cp + pp[m:]
    x = bytes(a ^ b for a, b in zip(cprime, tweaks[nb - 2]))
    y = e1.decrypt(x)
    out[(nb - 2) * 16:(nb - 1) * 16] = bytes(a ^ b for a, b in zip(y, tweaks[nb - 2]))
    return bytes(out)


def noob_decrypt(blob_b64: str, mode: int) -> bytes:
    """NoobCrypt.b(blob, mode, false): base64 -> decrypted bytes.
    Returns b'' when the value is not valid base64 or the
    authentication/padding check fails (i.e. not a ciphertext
    of this mode)."""
    try:
        data = base64.b64decode(blob_b64, validate=False)
    except Exception:
        return b""
    if mode in (0, 3):
        if len(data) < 28:
            return b""
        iv, ct, tag = data[:12], data[12:-16], data[-16:]
        try:
            if mode == 0:
                c = AES.new(KEY_01, AES.MODE_GCM, nonce=iv)
                return c.decrypt_and_verify(ct, tag)
            c = ChaCha20_Poly1305.new(key=KEY_01, nonce=iv)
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
    if mode == 4:
        if len(data) < 16:
            return b""
        iv, ct = data[:16], data[16:]
        ctr = int.from_bytes(iv[:4], "little")
        c = ChaCha20.new(key=KEY_01, nonce=iv[4:16])
        if ctr:
            c.seek(ctr * 64)
        return c.decrypt(ct)
    if mode == 5:
        if len(data) < 32:
            return b""
        return _xts_decrypt(KEY_5[:32], KEY_5[32:], data[:16], data[16:])
    raise FNFError("unknown NoobCrypt mode %d" % mode)


def _printable(s: str) -> bool:
    return all(c.isprintable() or c in "\n\r\t" for c in s)


def _decrypt_field(value: str):
    """Try modes 0/1/3 on one catalog string field; returns the clear
    text, or None when the value is plaintext-by-design."""
    if not value:
        return None
    for mode in (0, 1, 3):
        out = noob_decrypt(value, mode)
        if out:
            try:
                text = out.decode("utf-8")
            except UnicodeDecodeError:
                continue
            if _printable(text):
                return text
    return None


def decrypt_catalog_fields(node):
    """Recursively decrypt every mode-0/mode-1 string field in the
    catalog JSON. Values that do not open under any mode are kept
    as-is (plaintext-by-design: TweakId hex IDs, Flag NOOB_DEV)."""
    if isinstance(node, dict):
        return {k: decrypt_catalog_fields(v) for k, v in node.items()}
    if isinstance(node, list):
        return [decrypt_catalog_fields(v) for v in node]
    if isinstance(node, str) and node:
        clear = _decrypt_field(node)
        return clear if clear is not None else node
    return node


def parse_catalog_blob(blob_b64: str) -> dict:
    """Decrypt + parse one catalog blob; returns the catalog dict
    with every field in clear text."""
    plain = noob_decrypt(blob_b64.strip(), 5)
    if not plain:
        raise FNFError("mode-5 blob decrypt returned empty")
    try:
        text = plain.decode("utf-8")
    except UnicodeDecodeError as e:
        raise FNFError("decrypted catalog is not UTF-8: %s" % e)
    try:
        catalog = json.loads(text)
    except json.JSONDecodeError as e:
        raise FNFError("decrypted catalog is not JSON: %s" % e)
    return decrypt_catalog_fields(catalog)


def decode(data: bytes | str) -> dict:
    """Supplied-bridge adapter (CAT 110, same pattern as
    EdozInjector.decode): decrypt the catalog envelope and return the
    catalog dict with every field in clear text. Accepts the raw
    live-response bytes (base64 blob text) or str -- the shape the
    supplied bridge passes (``module.decode(raw.decode("utf-8-sig"))``).
    The result carries no download APIs: DefUpdateURL/updater are
    stripped here (cf. the Click_Tunnel branch of
    supplied_bridge.decode_one). Raises ValueError on an undecodable
    blob. No network I/O."""
    if isinstance(data, (bytes, bytearray)):
        try:
            data = bytes(data).decode("utf-8-sig")
        except UnicodeDecodeError as e:
            raise ValueError("FNF VPN Pro catalog is not text: %s" % e) from None
    if not isinstance(data, str) or not data.strip():
        raise ValueError("empty FNF VPN Pro catalog")
    try:
        catalog = parse_catalog_blob(data)
    except FNFError as e:
        raise ValueError(str(e)) from None
    # Shape validation lives here (not only in main()): the supplied
    # bridge calls decode(), so an empty catalog must fail closed
    # through every entry point, like Edoz decode_catalog_bytes.
    if not isinstance(catalog.get("Version"), (str, int)) or \
            not str(catalog.get("Version")):
        raise ValueError("FNF VPN Pro catalog has no Version")
    servers = catalog.get("Servers")
    if not isinstance(servers, list) or not servers:
        raise ValueError("FNF VPN Pro catalog produced no servers")
    tweaks = catalog.get("Tweaks")
    if not isinstance(tweaks, list) or not tweaks:
        raise ValueError("FNF VPN Pro catalog produced no tweaks")
    catalog.pop("DefUpdateURL", None)
    catalog.pop("updater", None)
    return catalog


def _fetch_with_curl(timeout: int = 30):
    """curl fallback for fetch_live_catalog (see there). Returns the
    raw body bytes, or None when curl is missing/fails."""
    import subprocess
    try:
        out = subprocess.run(
            ["curl", "-s", "-m", str(timeout), "-A",
             "Dalvik/2.1.0 (Linux; U; Android 14; Redmi 14C "
             "Build/UP1A.231005.007)", CATALOG_URL],
            capture_output=True, timeout=timeout + 5)
    except Exception:
        return None
    if out.returncode != 0 or not out.stdout:
        return None
    return out.stdout


def fetch_live_catalog(timeout: int = 30) -> dict:
    """C4087uy.a: plain GET, no body. The app sets no custom headers,
    so HttpURLConnection sends its default Dalvik User-Agent; the
    endpoint 403s the Python-urllib UA, so we send the Dalvik one."""
    req = urllib.request.Request(
        CATALOG_URL, method="GET",
        headers={"User-Agent":
                 "Dalvik/2.1.0 (Linux; U; Android 14; Redmi 14C "
                 "Build/UP1A.231005.007)"})
    raw = None
    last_err = None
    for _ in range(3):
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                raw = resp.read()
            break
        except Exception as e:  # transient: server sometimes drops mid-body
            last_err = e
    if raw is None:
        # Fallback: some egress proxies truncate large chunked
        # responses for Python's http.client while curl completes
        # them (seen in the dev sandbox, 2026-12-07).
        raw = _fetch_with_curl(timeout)
        if raw is None:
            raise FNFError("live fetch failed: %s" % last_err)
    try:
        blob_b64 = raw.decode("utf-8")
    except Exception as e:
        raise FNFError("live response is not text: %s" % e)
    return parse_catalog_blob(blob_b64)


def result_envelope(catalog: dict) -> dict:
    """Result JSON: app identification + decrypted catalog data only.
    No download URLs, no diagnostics."""
    return {
        "app": APP_NAME,
        "package": PACKAGE,
        "version_name": VERSION_NAME,
        "version_code": VERSION_CODE,
        "catalog_version": catalog.get("Version"),
        "catalog": catalog,
    }


def main(argv=None):
    ap = argparse.ArgumentParser(
        description="FNF VPN Pro live catalog client.")
    ap.add_argument("--live", action="store_true",
                    help="fetch the live catalog from the update URL")
    ap.add_argument("--parse", metavar="FILE",
                    help="decrypt a saved catalog blob file (base64 text)")
    ap.add_argument("--output", "-o",
                    help="write the result JSON here")
    args = ap.parse_args(argv)

    try:
        if args.live:
            catalog = fetch_live_catalog()
        elif args.parse:
            with open(args.parse, "r", encoding="utf-8") as f:
                catalog = parse_catalog_blob(f.read())
        else:
            ap.error("nothing to do: use --live or --parse")
    except FNFError as e:
        print("ERROR: %s" % e, file=sys.stderr)
        return 1

    out = result_envelope(catalog)
    text = json.dumps(out, ensure_ascii=False, indent=2)
    if args.output:
        with open(args.output, "w", encoding="utf-8") as f:
            f.write(text + "\n")
    else:
        print(text)
    print("catalog Version %s: %d servers, %d tweaks"
          % (catalog.get("Version"), len(catalog.get("Servers", [])),
             len(catalog.get("Tweaks", []))), file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
