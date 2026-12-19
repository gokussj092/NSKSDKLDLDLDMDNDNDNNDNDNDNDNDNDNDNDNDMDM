#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""RA Tunnel Lite (org.ratunnellite.xyz) 1.4 / build 14 — catalog decoder
for SP-DECODE.

Catalog
-------
URL (live, verified 2026-12-18; rotated from the 1.3 host)::
    https://raw.githubusercontent.com/rajon-apps-2026/RA-Tunnel-Lite-Updater/refs/heads/main/update.js

The app fetches it with a plain Volley GET (no custom headers, no body).
Volley's default User-Agent is ``Dalvik/2.1.0 (Linux; U; Android <ver>)``;
the host sits behind Cloudflare and answers 403 to a generic curl UA, so
the Dalvik UA is required. The response body is a single line of Base64.

Cipher (RENZ family, recovered from libovpn3.so — see README.md)
---------------------------------------------------------------
Body = Base64( AES-128-CBC( XXTEA( JSON ) ) )

* AES key  = SHA-256(SIGN_KEY)[:16] with
  SIGN_KEY = b"T}wcex;{(*~$4M5XZtd!zK" (22 chars, recovered from the
  obfuscated TLS string in libovpn3.so; it is the app's fixed key seed,
  NOT the APK signing certificate).
* AES IV   = 16 zero bytes, PKCS#7 padding.
* XXTEA    = standard XXTEA, delta 0x9E3779B9, rounds = 6 + 52//n,
  key = the same 16-byte key (truncated at the first NUL byte, like the
  native code does), last word = plaintext length.  There is NO "-2 per
  byte" post-step for this app (unlike most RENZ profiles).
* Every string field inside the JSON (server names, hosts, ports,
  network names, payloads, SNI, TLS version, top-level Username /
  Password) is itself encrypted the same way:
  Base64( AES-128-CBC( XXTEA( plaintext ) ) ) with the same key/IV.

Live catalog (2026-12-18): Version 460, 13 servers, 182 networks
(payload configs), 0 SSL networks; generic recursive scan opens
1,092/1,092 field envelopes (2,870 leaf fields), 0 sealed.
See README.md for the full breakdown.

File route: the app imports a catalog-update file ending in .js/.rj
(same RENZ envelope as the live catalog; synthetic verified with the
live body).  .js/.rj are generic suffixes shared by other RENZ apps, so
there is no registrable own suffix and no RA_Tunnel_archivos.py; a real
user-supplied .js/.rj sample is still missing.  RenzUtils declares only
decrypt/encrypt/initializeApp/etc. (readServer/writeServer/
readPayload/writePayload natives exist in libovpn3.so but are not
declared or used).  No own URI scheme in the manifest and no cloud
config route; generic .ovpn/.conf import and standard vless:// /
vmess:// links are already covered by SP-DECODE.

Pure Python standard library only.
"""

import argparse
import base64
import hashlib
import json
import struct
import sys
import urllib.request

CATALOG_URL = "https://raw.githubusercontent.com/rajon-apps-2026/RA-Tunnel-Lite-Updater/refs/heads/main/update.js"
# Volley (Android) default User-Agent — Cloudflare 403s a generic UA.
USER_AGENT = "Dalvik/2.1.0 (Linux; U; Android 14; Redmi 14C Build/UP1A.231005.007)"

SIGN_KEY = b"T}wcex;{(*~$4M5XZtd!zK"
AES_KEY = hashlib.sha256(SIGN_KEY).digest()[:16]
AES_IV = b"\x00" * 16

XXTEA_DELTA = 0x9E3779B9
_M32 = 0xFFFFFFFF


# ---------------------------------------------------------------- AES-128
# S-box generated from the AES spec (inverse in GF(2^8) mod x^8+x^4+x^3+x+1
# followed by the affine transform), so no 256-entry table is typed by hand.

def _gf_mul(a, b):
    r = 0
    while b:
        if b & 1:
            r ^= a
        a = ((a << 1) ^ (0x1B if a & 0x80 else 0)) & 0xFF
        b >>= 1
    return r


def _gf_inv(a):
    if a == 0:
        return 0
    for x in range(1, 256):
        if _gf_mul(a, x) == 1:
            return x
    raise ValueError("no inverse")


def _make_sbox():
    sbox = []
    for i in range(256):
        inv = _gf_inv(i)
        s = inv
        for shift in (1, 2, 3, 4):
            s ^= ((inv << shift) | (inv >> (8 - shift))) & 0xFF
        s ^= 0x63
        sbox.append(s & 0xFF)
    return sbox


_SBOX = _make_sbox()
_INV_SBOX = [0] * 256
for _i, _v in enumerate(_SBOX):
    _INV_SBOX[_v] = _i

_RCON = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36]


def _aes_key_expand(key):
    """AES-128 key expansion -> 44 32-bit round-key words."""
    w = list(struct.unpack(">4I", key))
    for i in range(4, 44):
        temp = w[i - 1]
        if i % 4 == 0:
            rot = ((temp << 8) | (temp >> 24)) & _M32
            sub = (_SBOX[(rot >> 24) & 0xFF] << 24) | (_SBOX[(rot >> 16) & 0xFF] << 16) \
                | (_SBOX[(rot >> 8) & 0xFF] << 8) | _SBOX[rot & 0xFF]
            temp = sub ^ (_RCON[i // 4 - 1] << 24)
        w.append((w[i - 4] ^ temp) & _M32)
    return w


def _aes_decrypt_block(rk, block):
    """Decrypt one 16-byte AES-128 block (state kept as 16 bytes,
    column-major like the AES spec)."""
    s = bytearray(block)
    for c in range(4):
        for r in range(4):
            s[4 * c + r] ^= (rk[40 + c] >> (24 - 8 * r)) & 0xFF
    for rnd in range(9, 0, -1):
        # InvShiftRows + InvSubBytes
        t = bytearray(16)
        for r in range(4):
            for c in range(4):
                t[4 * c + r] = _INV_SBOX[s[4 * ((c - r) % 4) + r]]
        s = t
        # AddRoundKey
        for c in range(4):
            for r in range(4):
                s[4 * c + r] ^= (rk[4 * rnd + c] >> (24 - 8 * r)) & 0xFF
        # InvMixColumns
        t = bytearray(16)
        for c in range(4):
            a0, a1, a2, a3 = s[4 * c], s[4 * c + 1], s[4 * c + 2], s[4 * c + 3]
            t[4 * c] = _gf_mul(a0, 14) ^ _gf_mul(a1, 11) ^ _gf_mul(a2, 13) ^ _gf_mul(a3, 9)
            t[4 * c + 1] = _gf_mul(a0, 9) ^ _gf_mul(a1, 14) ^ _gf_mul(a2, 11) ^ _gf_mul(a3, 13)
            t[4 * c + 2] = _gf_mul(a0, 13) ^ _gf_mul(a1, 9) ^ _gf_mul(a2, 14) ^ _gf_mul(a3, 11)
            t[4 * c + 3] = _gf_mul(a0, 11) ^ _gf_mul(a1, 13) ^ _gf_mul(a2, 9) ^ _gf_mul(a3, 14)
        s = t
    # final round: InvShiftRows + InvSubBytes + AddRoundKey
    t = bytearray(16)
    for r in range(4):
        for c in range(4):
            t[4 * c + r] = _INV_SBOX[s[4 * ((c - r) % 4) + r]]
    s = t
    for c in range(4):
        for r in range(4):
            s[4 * c + r] ^= (rk[c] >> (24 - 8 * r)) & 0xFF
    return bytes(s)


def _aes128_cbc_decrypt(data, key=AES_KEY, iv=AES_IV):
    """AES-128-CBC decrypt with PKCS#7 unpadding. Returns b"" on bad input."""
    if not data or len(data) % 16 != 0:
        return b""
    rk = _aes_key_expand(key)
    out = bytearray()
    prev = iv
    for off in range(0, len(data), 16):
        block = data[off:off + 16]
        dec = _aes_decrypt_block(rk, block)
        out.extend(bytes(a ^ b for a, b in zip(dec, prev)))
        prev = block
    if not out:
        return b""
    pad = out[-1]
    if pad < 1 or pad > 16 or out[-pad:] != bytes([pad]) * pad:
        return b""
    return bytes(out[:-pad])


# ------------------------------------------------------------------ XXTEA

def _prepare_xxtea_key(key16):
    """Native code truncates the key at the first NUL byte."""
    k = bytearray(key16[:16].ljust(16, b"\x00"))
    for i in range(15):
        if k[i] == 0:
            for j in range(i + 1, 16):
                k[j] = 0
            break
    return list(struct.unpack("<4I", bytes(k)))


def _xxtea_decrypt(data, key16=AES_KEY):
    """Native xxtea_decrypt: delta 0x9E3779B9, rounds = 6 + 52//n,
    last word = plaintext length. Returns (plaintext, length)."""
    n = (len(data) + 3) // 4
    if n < 2 or not data:
        return b"", 0
    buf = bytearray(n * 4)
    buf[:len(data)] = data
    v = list(struct.unpack("<%dI" % n, buf))
    k = _prepare_xxtea_key(key16)
    rounds = 6 + 52 // n
    total = (rounds * XXTEA_DELTA) & _M32
    while total:
        e = (total >> 2) & 3
        y = v[0]
        for p in range(n - 1, 0, -1):
            z = v[p - 1]
            mx = ((((z >> 5) ^ ((y << 2) & _M32)) + ((y >> 3) ^ ((z << 4) & _M32)))
                  ^ ((total ^ y) + (k[(p & 3) ^ e] ^ z))) & _M32
            v[p] = (v[p] - mx) & _M32
            y = v[p]
        z = v[n - 1]
        mx = ((((z >> 5) ^ ((y << 2) & _M32)) + ((y >> 3) ^ ((z << 4) & _M32)))
              ^ ((total ^ y) + (k[e] ^ z))) & _M32
        v[0] = (v[0] - mx) & _M32
        total = (total - XXTEA_DELTA) & _M32
    total_bytes = n * 4
    last = v[-1]
    if total_bytes - 7 <= last <= total_bytes - 4:
        return struct.pack("<%dI" % n, *v)[:last], last
    return b"", 0


# ------------------------------------------------------- field / catalog

def _b64_clean(text):
    if isinstance(text, bytes):
        text = text.decode("utf-8", "ignore")
    text = "".join(text.split())
    text += "=" * (-len(text) % 4)
    return text


def decrypt_field(value):
    """Decrypt one Base64 string field of the catalog (AES then XXTEA).
    Returns the plaintext string, or the original value if it is not an
    encrypted field."""
    if not value or not isinstance(value, str):
        return value
    try:
        raw = base64.b64decode(_b64_clean(value), validate=False)
    except Exception:
        return value
    if len(raw) < 16 or len(raw) % 16 != 0:
        return value
    aes_plain = _aes128_cbc_decrypt(raw)
    if not aes_plain:
        return value
    plain, _ = _xxtea_decrypt(aes_plain)
    if not plain:
        return value
    return plain.decode("utf-8", "replace")


_ENVELOPE_RE = None


def _is_envelope_shape(value):
    """True for a Base64 string with AES-block geometry (a field
    envelope candidate), used only to report sealed fields."""
    global _ENVELOPE_RE
    if _ENVELOPE_RE is None:
        import re
        _ENVELOPE_RE = re.compile(r"[A-Za-z0-9+/]+={0,2}\Z")
    text = "".join(value.split())
    if len(text) < 24 or not _ENVELOPE_RE.match(text):
        return False
    try:
        raw = base64.b64decode(_b64_clean(text), validate=True)
    except Exception:
        return False
    return len(raw) >= 16 and len(raw) % 16 == 0


def _decrypt_generic(value, path, stats):
    """Recursively decrypt every string leaf (no field whitelist):
    Servers/Networks nested V2Ray, SlowDNS and ProxySettings included.
    Envelope-shaped values that do not open are kept as-is and reported
    in stats["failed_fields"] instead of being hidden."""
    if isinstance(value, dict):
        return {key: _decrypt_generic(val, "%s.%s" % (path, key), stats)
                for key, val in value.items()}
    if isinstance(value, list):
        return [_decrypt_generic(val, "%s[%d]" % (path, i), stats)
                for i, val in enumerate(value)]
    stats["leaves"] += 1
    if isinstance(value, str):
        stats["strings"] += 1
        plain = decrypt_field(value)
        if plain != value:
            stats["opened"] += 1
            # A second hidden layer inside an opened field counts as
            # sealed until it opens too.
            plain2 = decrypt_field(plain)
            if plain2 != plain:
                stats["failed"] += 1
                stats["failed_fields"].append(path)
            return plain
        if _is_envelope_shape(value):
            stats["failed"] += 1
            stats["failed_fields"].append(path)
    return value


def decode(data):
    """Decode a raw catalog body (Base64 text/bytes) into a dict with all
    string fields decrypted (generic recursive scan).  Raises ValueError
    on undecryptable input.  Sealed fields, if any, are reported via
    decryptionStatus; the result carries only decrypted catalog data."""
    if isinstance(data, bytes):
        text = data.decode("utf-8", "ignore")
    else:
        text = data
    try:
        raw = base64.b64decode(_b64_clean(text), validate=False)
    except Exception as exc:
        raise ValueError("catalog body is not Base64: %s" % exc)
    aes_plain = _aes128_cbc_decrypt(raw)
    if not aes_plain:
        raise ValueError("AES layer failed (bad key/padding or bad body)")
    plain, _ = _xxtea_decrypt(aes_plain)
    if not plain:
        raise ValueError("XXTEA layer failed (bad key or bad body)")
    try:
        catalog = json.loads(plain.decode("utf-8"))
    except Exception as exc:
        raise ValueError("decrypted body is not JSON: %s" % exc)
    stats = {"leaves": 0, "strings": 0, "opened": 0,
             "failed": 0, "failed_fields": []}
    catalog = _decrypt_generic(catalog, "$", stats)
    if stats["failed"]:
        catalog["decryptionStatus"] = {
            "complete": False,
            "unresolvedFields": stats["failed"],
            "locations": stats["failed_fields"],
        }
    return catalog


def fetch(url=CATALOG_URL, timeout=30):
    """Fetch the catalog exactly like the app does: plain GET, no custom
    headers, Volley/Dalvik User-Agent."""
    req = urllib.request.Request(url, method="GET",
                                 headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read()


def run(url=CATALOG_URL):
    """Fetch + decode the live catalog. Returns the catalog dict."""
    return decode(fetch(url))


# ------------------------------------------------------------- self-test
# Small known-answer vector: the JSON below, encrypted with the same
# pipeline (AES-128-CBC + native XXTEA) and the same key/IV.
_SELFTEST_JSON = b'{"Version":"1","Servers":[],"Networks":[],"SSLNetworks":[],"Username":"","Password":"","Notes":"self-test"}'
_SELFTEST_B64 = (
    "tMPOHR4jdE1gTnZb50vrAPrCugatM1L7oQetauhR842bTeTm7hyh0waYx/0yR7DCSu3za"
    "0SYrM7fOCOk5L8apEyIkBXmguMA9LcLuxwDn8pYhCqx573daRmd3sFUGtHpoS1Z1S/Jkg"
    "Pgh1+zleCuYEBP50kQ1B0Q5qr+6WB30Rs="
)


def _self_test():
    # 1) AES-128 known-answer test (FIPS-197, key 000102...0f).
    rk = _aes_key_expand(bytes(range(16)))
    ct = _aes_decrypt_block(rk, bytes.fromhex("69c4e0d86a7b0430d8cdb78070b4c55a"))
    assert ct == bytes.fromhex("00112233445566778899aabbccddeeff"), \
        "AES-128 decrypt KAT failed: %s" % ct.hex()
    # 2) XXTEA round-trip sanity on the embedded vector is covered by (3).
    # 3) Full pipeline on the embedded known-answer vector.
    cat = decode(_SELFTEST_B64)
    assert cat["Version"] == "1", cat
    assert cat["Notes"] == "self-test", cat
    assert cat["Servers"] == [] and cat["Networks"] == [], cat
    # 4) Field decrypt known answer (Name of server 1 of the live catalog).
    assert decrypt_field(
        "DSxdLHZQ43JDffh4pdyCZ621u8wcBJR4hIST+triAHpjNzKHbWKYAYrR4qnfC3Dx"
    ) == "CLOUDFLARE OVPN SERVER (01)"
    print("self-test OK: AES-128 KAT + full pipeline + field decrypt")
    return True


def main(argv=None):
    ap = argparse.ArgumentParser(
        description="RA Tunnel Lite (org.ratunnellite.xyz) catalog decoder")
    ap.add_argument("--url", default=CATALOG_URL,
                    help="catalog URL (default: live RA Tunnel URL)")
    ap.add_argument("--file", help="decode a saved catalog body instead of fetching")
    ap.add_argument("--self-test", action="store_true",
                    help="run the built-in known-answer tests")
    ap.add_argument("--out", help="write the decoded JSON to this file")
    ap.add_argument("--json", action="store_true",
                    help="print the decoded catalog as JSON")
    args = ap.parse_args(argv)

    if args.self_test:
        _self_test()
        return 0

    if args.file:
        with open(args.file, "rb") as fh:
            catalog = decode(fh.read())
    else:
        catalog = run(args.url)

    servers = catalog.get("Servers", [])
    networks = catalog.get("Networks", [])
    payloads = sum(1 for n in networks if n.get("Payload"))
    print("RA Tunnel Lite — catalog v%s" % catalog.get("Version"))
    print("Servidores: %d" % len(servers))
    print("Networks (configs): %d" % len(networks))
    print("Networks con Payload: %d" % payloads)
    print("SSLNetworks: %d" % len(catalog.get("SSLNetworks", [])))
    print("Notes: %s" % catalog.get("Notes"))
    for s in servers:
        print("  - %s | %s | proto %s | TCP %s SSL %s | %s"
              % (s.get("Name"), s.get("ServerIPHost"), s.get("Protocol"),
                 s.get("OpenVPNTCPPort"), s.get("OpenVPNSSLPort"),
                 s.get("Subname", "").strip()))
    if args.out:
        with open(args.out, "w", encoding="utf-8") as fh:
            json.dump(catalog, fh, indent=1, ensure_ascii=False)
        print("Guardado en %s" % args.out)
    if args.json:
        print(json.dumps(catalog, indent=1, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
