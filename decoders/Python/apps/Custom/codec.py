#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Custom v1.4 (xyz.arjienx.custom, versionCode 455) -- catalog + file codec.

App-dir codec for SP-DECODE (decoders/Python/apps/Custom/codec.py).
Adapted from the batch-21 research decoder (custom.py, verified live
2026-11-28); the algorithms below are UNCHANGED -- the ChaCha-like
master-secret derivation, the AES-256-GCM .cst envelope and the
proprietary link obfuscation are byte-for-byte the same code. Only
adapters were added for the engine contract:

  - decrypt_cst_bytes(data): bytes variant of decrypt_cst(path);
    decrypt_cst() now delegates to it (same checks, same errors).
  - decode_catalog_bytes(data): parse broker-downloaded catalog bytes
    into catalog_result(); fetch_catalog() now fetches and delegates
    to it (same UA, same parsing).
  - MAX_BYTES / CATALOG_MAX_BYTES: the engine size limits.

App: "Custom" by Arjienx, a VPN client (OpenVPN 3 / Xray / SSH / DNSTT /
Slipstream backends). Single APK (52 MB), no splits. Java/Kotlin obfuscated
with R8 (package `o/`); native libs libcustom.so and libnettool.so are
UPX-packed and were NOT unpacked (anti-analysis; see the dossier).
Anti-tamper screen: MainActivity.G1() -- "This copy has been modified".

Catalog (live, "Arjienx Imports", MainActivity.B + o/z90.java + o/u90.java):
  GET https://cdn.jsdelivr.net/gh/arjienx/imports@main/custom
  Headers (exact): User-Agent: Mozilla/5.0   (no other header, no auth)
  Connect/read timeout 10 s, redirects followed manually (max 6),
  HTTPS only, body truncated to 1 MiB, read as UTF-8.
  Response is PLAIN TEXT: one proprietary link per line (blank lines
  between them). No version field, no server list: the file holds
  config templates + real profiles, and changes when the GitHub repo
  arjienx/imports (branch main, path `custom`) changes.
  Live 2026-11-28: 7 links -- 6 backend templates (custom/dnstt/slipstream
  x gtm/pisowifi) + 1 real OVPN profile ("[JP] TNT No Load").
  FEED MIGRATED (CAT 110, verified 2026-12-07): the links are now
  `arjienx://C1...` (CST1 envelopes, build 475; see cst1_decoder.py):
  12 lines, 11 decode, 1 sealed (line 8, HMAC tag mismatch with every
  known cert -- excluded from the result, never investigated further).
  Old `arjienx://z<nivel>...` links still decode. The feed rotates
  (re-checked 2026-12-07 ~02:20: 13 lines, none opening with the
  release cert); undecodable lines are skipped, never fatal.
  NOTE: on SSLException the importer retries with TLS verification DISABLED
  (trust-all TrustManager + permissive HostnameVerifier, o/vb.java case 3).
  The decoder below does NOT do that; it fails closed on TLS errors.

Proprietary link format (o/wb0.java s()/h()/D()/p()):
  arjienx:// | custom:// | dnstt:// | slipstream:// + payload, where payload is:
    z<1-6><base64url> : base64url -> XOR each byte with the level digit
                        -> raw-inflate (zlib wbits=-15) -> JSON
    <1-6><base64url>  : base64url -> XOR with the level digit -> JSON (no inflate)
    <base64url>       : base64url -> JSON
  JSON v4: {"v":4,"r":remarks,"l":locked,"b":backend,"a":[args],"s":{tunnel}}
  with b in {"libcustom.so","libdnstt.so","libslipstream.so"} and the tunnel
  object using short keys (e=enabled, t=type, ub=useBackend, h=host,
  p=port, ph=proxyHost, pp=proxyPort, s=sni, u=user, pw=pass,
  pl=payload, pm=proxyMode, o=ovpnConfig, x=xrayConfig, ...).
  Legacy {"r","b","a"} (no "v") and a generic form
  {"t"/"type", "n"/"remarks", "p"/"port", "r"/"resolver", "d"/"domain",
  "m"/"mode", "c"/"congestion", "k"/"keepalive", "u"/"pubkey"} also exist.

.cst file format (o/wb.java) -- VERIFIED with the real sample
  __OVPN_STS_NoLoad_0_q450.cst (1,473 B, SHA-256 eea88e26...):
    offset  0: magic 4 B  = CC 5A E1 07
    offset  4: version 1 B = 01
    offset  5: salt 32 B (random per file)
    offset 37: nonce 12 B (random per file)
    offset 49: ciphertext AES-256-GCM (tag 16 B), AAD = the 49 header bytes
  Plaintext before encryption: uint32 BE length + raw-DEFLATE (level 9) of
  the UTF-8 text, padded with random bytes to a multiple of 64.
  The plaintext is the text to import (typically one arjienx:// link).
  Plain-text files are also accepted on import (wb.f() falls back to text).
  Import is truncated to 4 MiB. Export writes <remarks>.cst, one file per
  config ("SEPARATE .CST FILES") or one file for several ("ONE .CST FILE").

  CST1 (build 475, CAT 110 -- see cst1_decoder.py; decoded by
  decrypt_cst_bytes()/decode_link() below alongside the old format):
    magic ASCII "CST1", salt 16 B + IV 16 B (36 B header), AES-256-CTR
    (no padding) + HMAC-SHA256 tag (last 32 B), minimum length 68 B,
    no padding to a multiple of 64. Plaintext is the import text as-is
    (no length prefix, no DEFLATE). A .cst holds one CST1 envelope whose
    text is usually one arjienx://C1... link; the link is itself a CST1
    envelope whose text is the JSON v5 profile. The 475 APK no longer
    reads the old format, but this decoder keeps it: old .cst files
    still open.
  Master key: STATIC and embedded in the code (no device salt, no user
  password) -- any .cst decrypts with the derivation below:
    1. Three 1,024 B streams from wb.d() -- a ChaCha-like generator
       (quarter-round in wb.e(): a+=b; d^=a rotl16; c+=d; b^=c rotl12;
       a+=b; d^=a rotl8; c+=d; b^=c rotl7; 10 double rounds per 32 B block,
       no addition of the initial state) with fixed seeds:
         {1905185780, -1145475193, -1521486534}
         {-1651474642, rotl(528734635, 7), 873193962}
         {-1150833019, 856920864, rotl(-1640531527, 13)}
    2. Combine: m[i] = s1[i] ^ s2[1023-i] ^ ((s3[(i*37)&1023] + i) & 0xFF)
    3. SHA-256(m), then 2,048 iterations of SHA-256(digest || m[(i*13)&1023])
       -> master secret d (32 B, cached in wb.d).
    4. Manual HKDF: PRK = HmacSHA256(key=salt, msg=d);
       info = wb.d({795549075, 1371596708}, 16);
       key = HmacSHA256(key=PRK, msg=info || 0x01)[0..32].
  Verified: the real sample decrypts to an arjienx://z1 link whose JSON is
  the profile "OVPNxSTSxNoLoad" (host smtn.surf2sawa.org, DIRECT_PAYLOAD,
  OpenVPN config with CA FBC-2.0). Encrypt->decrypt round-trip verified.

Other formats the app uses:
  .ovpn  -- plain OpenVPN profile text (field "o"/ovpnConfig of the JSON).
  .json  -- Xray JSON config (outbounds) or the arjienx JSON itself.
  .txt   -- plain text with links (SEND/VIEW).
  entries.json (internal storage, NOT exportable): "AX1:" + Base64(IV[12] ||
  AES-256-GCM(...)) with an AndroidKeyStore key (alias arjienx_entries_v1)
  -- per-device, NOT recoverable from the APK. This decoder does not touch it.

Text schemes (ImportActivity intent-filters):
  arjienx, custom, dnstt, slipstream (proprietary, decoded here);
  vless, vmess, trojan, ss, shadowsocks, socks, hysteria2, hy2 (Xray --
  standard forms, parsed by o/y51.java into Xray JSON; SP-DECODE generics
  already cover them, so this script only identifies them).
  WireGuard blocks ([Interface]...[Peer]) and Xray JSON are also imported.
  No http(s):// config links, no ssh:// links.

Usage (local verification CLI only; the engine uses file_decoder.py,
text_decoder.py and server_catalog_decoder.py):
  python3 codec.py                         fetch live catalog, print stats
  python3 codec.py catalog [out.json]      fetch live catalog, write result JSON
  python3 codec.py cst <file.cst> [out]    decrypt a .cst file (prints link + JSON)
  python3 codec.py cst-encode <text> <out.cst>
                                            build a .cst file (round-trip test)
  python3 codec.py link <arjienx://...>    decode one proprietary link
  python3 codec.py text <file.txt>         decode every link in a text file
  python3 codec.py selftest                decrypt sample + live catalog + round-trips

Requires: Python 3 stdlib + `cryptography` (AESGCM), with a PyCryptodome
fallback. No other dependencies.
"""

import base64
import binascii
import json
import os
import re
import struct
import sys
import zlib

# CST1 (build 475) lives in the sibling cst1_decoder.py, delivered
# verbatim (batch 31). Imported relatively when this module loads as
# part of the package, plainly when it runs standalone / from the
# script dir (engine adapters, CLI). No import cycle: cst1_decoder
# imports nothing from this module.
try:
    from .cst1_decoder import decode_link as _decode_c1_link
    from .cst1_decoder import decrypt_cst_bytes as _decrypt_cst1_bytes
    from .cst1_decoder import CST1_MAGIC as _CST1_MAGIC
    from .cst1_decoder import CST1_MIN_LEN as _CST1_MIN_LEN
except ImportError:  # standalone: no parent package
    from cst1_decoder import decode_link as _decode_c1_link
    from cst1_decoder import decrypt_cst_bytes as _decrypt_cst1_bytes
    from cst1_decoder import CST1_MAGIC as _CST1_MAGIC
    from cst1_decoder import CST1_MIN_LEN as _CST1_MIN_LEN

# ---------------------------------------------------------------- constants

APP = "Custom"
PACKAGE = "xyz.arjienx.custom"
VERSION_NAME = "1.4"
VERSION_CODE = 525

CATALOG_URL = "https://cdn.jsdelivr.net/gh/arjienx/imports@main/custom"
CATALOG_UA = "Mozilla/5.0"

# Engine size limits: .cst import is truncated to 4 MiB by the app
# (o/wb.java f()); the catalog body is truncated to 1 MiB.
MAX_BYTES = 4 * 1024 * 1024
CATALOG_MAX_BYTES = 1 * 1024 * 1024

CST_MAGIC = bytes.fromhex("cc5ae107")
CST_VERSION = 1

PROPRIETARY_SCHEMES = ("arjienx", "custom", "dnstt", "slipstream")
XRAY_SCHEMES = ("vless", "vmess", "trojan", "ss", "shadowsocks", "socks",
                "hysteria2", "hy2")

# ---------------------------------------------------------------- ChaCha-like stream (o/wb.java d/e)


def _rotl32(x, n):
    x &= 0xFFFFFFFF
    return ((x << n) | (x >> (32 - n))) & 0xFFFFFFFF


def _to_s32(x):
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x >= 0x80000000 else x


def _qr(state, a, b, c, d):
    state[a] = (state[a] + state[b]) & 0xFFFFFFFF
    state[d] = _rotl32(state[d] ^ state[a], 16)
    state[c] = (state[c] + state[d]) & 0xFFFFFFFF
    state[b] = _rotl32(state[b] ^ state[c], 12)
    state[a] = (state[a] + state[b]) & 0xFFFFFFFF
    state[d] = _rotl32(state[d] ^ state[a], 8)
    state[c] = (state[c] + state[d]) & 0xFFFFFFFF
    state[b] = _rotl32(state[b] ^ state[c], 7)


def _wb_d(seed, n):
    """o/wb.java d(int[], int): ChaCha-like stream of n bytes."""
    s = [0] * 8
    for i in range(8):
        s[i] = (seed[i % len(seed)] ^ ((2146121005 * (i + 1)) & 0xFFFFFFFF)) & 0xFFFFFFFF
    out = bytearray()
    ctr = 0
    while len(out) < n:
        s[7] ^= ctr
        for _ in range(10):
            _qr(s, 0, 2, 4, 6)
            _qr(s, 1, 3, 5, 7)
            _qr(s, 0, 3, 4, 7)
            _qr(s, 1, 2, 5, 6)
        for w in s:
            for k in range(4):
                if len(out) < n:
                    out.append((w >> (k * 8)) & 0xFF)
        ctr += 1
    return bytes(out)


def _master_secret():
    """o/wb.java b(): static master secret d (32 B), device-independent."""
    import hashlib
    import hmac as hmac_mod
    s1 = _wb_d([1905185780, -1145475193, -1521486534], 1024)
    s2 = _wb_d([-1651474642, _rotl32(528734635, 7), 873193962], 1024)
    s3 = _wb_d([-1150833019, 856920864, _rotl32(_to_s32(-1640531527), 13)], 1024)
    b3 = bytearray(1024)
    for i in range(1024):
        b3[i] = (s1[i] ^ s2[1023 - i] ^ ((s3[(i * 37) & 1023] + i) & 0xFF)) & 0xFF
    d = hashlib.sha256(bytes(b3)).digest()
    for i in range(2048):
        h = hashlib.sha256()
        h.update(d)
        h.update(bytes([b3[(i * 13) & 1023]]))
        d = h.digest()
    return d


def _derive_key(salt):
    """o/wb.java b(salt): manual HKDF -> AES-256 key for one .cst file."""
    import hashlib
    import hmac as hmac_mod
    d = _master_secret()
    prk = hmac_mod.new(salt, d, hashlib.sha256).digest()
    info = _wb_d([795549075, 1371596708], 16)
    return hmac_mod.new(prk, info + b"\x01", hashlib.sha256).digest()[:32]


# ---------------------------------------------------------------- AES-256-GCM (cryptography, PyCryptodome fallback)

def _aesgcm_decrypt(key, nonce, data, aad):
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        return AESGCM(key).decrypt(nonce, data, aad)
    except ImportError:
        from Crypto.Cipher import AES
        ct, tag = data[:-16], data[-16:]
        c = AES.new(key, AES.MODE_GCM, nonce=nonce)
        c.update(aad)
        return c.decrypt_and_verify(ct, tag)


def _aesgcm_encrypt(key, nonce, data, aad):
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        return AESGCM(key).encrypt(nonce, data, aad)
    except ImportError:
        from Crypto.Cipher import AES
        c = AES.new(key, AES.MODE_GCM, nonce=nonce)
        c.update(aad)
        ct, tag = c.encrypt_and_digest(data)
        return ct + tag


# ---------------------------------------------------------------- .cst files


def decrypt_cst_bytes(data):
    """Decrypt .cst bytes -> the imported text (usually an arjienx:// link).

    Bytes variant of decrypt_cst() for the engine adapter (the engine
    hands the file decoder bytes, not a path). Same checks, same errors.
    CST1 envelopes (build 475, magic "CST1", >= 68 bytes) dispatch to
    cst1_decoder; the old CC 5A E1 07 format (build 455) is unchanged
    below. A short file starting with the letters "CST1" is not an
    envelope and keeps the plain-text fallback.
    """
    if len(data) >= _CST1_MIN_LEN and data[:4] == _CST1_MAGIC:
        return _decrypt_cst1_bytes(data)
    if len(data) < 49 + 16 or data[:4] != CST_MAGIC:
        # Plain-text fallback (o/wb.java f()): a non-.cst file is read as text.
        return data.decode("utf-8", "replace")
    version = data[4]
    if version != CST_VERSION:
        raise ValueError("unsupported .cst version: %d" % version)
    salt, nonce = data[5:37], data[37:49]
    key = _derive_key(salt)
    pt = _aesgcm_decrypt(key, nonce, data[49:], data[:49])
    if len(pt) < 4 or len(pt) % 64 != 0:
        raise ValueError("bad .cst plaintext length: %d" % len(pt))
    dlen = struct.unpack(">I", pt[:4])[0]
    if dlen > len(pt) - 4:
        raise ValueError("bad .cst deflate length: %d" % dlen)
    return zlib.decompress(pt[4:4 + dlen], -15).decode("utf-8")


def decrypt_cst(path):
    """Decrypt a .cst file -> the imported text (usually an arjienx:// link)."""
    with open(path, "rb") as f:
        return decrypt_cst_bytes(f.read())


def encrypt_cst(text, path=None):
    """Build a .cst file from import text (o/wb.java a()). Returns bytes."""
    raw = text.encode("utf-8")
    comp = zlib.compressobj(9, zlib.DEFLATED, -15)
    d = comp.compress(raw) + comp.flush()
    pad_len = (-(4 + len(d))) % 64
    pt = struct.pack(">I", len(d)) + d + os.urandom(pad_len)
    salt, nonce = os.urandom(32), os.urandom(12)
    key = _derive_key(salt)
    hdr = CST_MAGIC + bytes([CST_VERSION]) + salt + nonce
    blob = hdr + _aesgcm_encrypt(key, nonce, pt, hdr)
    if path:
        with open(path, "wb") as f:
            f.write(blob)
    return blob


# ---------------------------------------------------------------- proprietary links


def _b64url_dec(s):
    s = s.strip().rstrip("=")
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def decode_link(link):
    """Decode an arjienx:// / custom:// / dnstt:// / slipstream:// link -> dict.

    CST1 links (build 475) carry the envelope magic inside their
    base64url: base64("CST1...") always starts "Q1NUM", so the
    discriminator is the literal prefix "C1Q1NUM" -- an old bare-base64
    payload can never match it (old JSON starts with "{"), and a
    "C1..." payload that is not a CST1 envelope falls through to the
    old forms below instead of raising.
    """
    link = link.strip()
    m = re.match(r"(?i)(arjienx|custom|dnstt|slipstream)://(.*)$", link, re.S)
    if not m:
        raise ValueError("not a proprietary Custom link: %s" % link[:40])
    payload = m.group(2).strip()
    if payload.startswith("C1Q1NUM"):
        return _decode_c1_link(link)
    if payload.startswith("z") and len(payload) > 1 and payload[1].isdigit():
        level = int(payload[1])
        raw = bytes(b ^ level for b in _b64url_dec(payload[2:]))
        text = zlib.decompress(raw, -15).decode("utf-8")
    elif payload[:1].isdigit():
        level = int(payload[0])
        raw = bytes(b ^ level for b in _b64url_dec(payload[1:]))
        text = raw.decode("utf-8")
    else:
        text = _b64url_dec(payload).decode("utf-8")
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        return {"_raw_text": text}


def encode_link(obj, scheme="arjienx", level=1):
    """Encode a config dict -> arjienx://z<level><base64url> link (round-trip)."""
    raw = json.dumps(obj, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    comp = zlib.compressobj(9, zlib.DEFLATED, -15)
    d = comp.compress(raw) + comp.flush()
    enc = base64.urlsafe_b64encode(bytes(b ^ level for b in d)).decode().rstrip("=")
    return "%s://z%d%s" % (scheme, level, enc)


def classify_link(token):
    """Identify one :// token the way MainActivity.F()/wb0.t() does."""
    low = token.lower()
    for sch in PROPRIETARY_SCHEMES:
        if low.startswith(sch + "://"):
            return "proprietary"
    for sch in XRAY_SCHEMES:
        if low.startswith(sch + "://"):
            return "xray"
    return "unknown"


# ---------------------------------------------------------------- live catalog


def decode_catalog_bytes(data):
    """Parse broker-downloaded catalog bytes -> (links, profiles).

    Same parsing as the live fetch, without network: the catalog is
    plain text, one proprietary link per line. Raises ValueError on
    empty/oversize input or undecodable text. A link that does not
    open (sealed line: HMAC tag mismatch, unknown cert, corrupt
    envelope) is SKIPPED and counted in "unresolved" instead of
    aborting the whole catalog -- the feed rotates and carries sealed
    lines (CAT 110: line 8 sealed on 2026-12-07); the result holds
    only the profiles that opened. Callers that need at least one
    profile raise on an empty "profiles" (see server_catalog_decoder).
    """
    if not isinstance(data, (bytes, bytearray)) or not data:
        raise ValueError("empty Custom catalog")
    if len(data) > CATALOG_MAX_BYTES:
        raise ValueError("Custom catalog exceeds 1 MiB")
    body = bytes(data).decode("utf-8", "replace")
    links = re.findall(r"(?:arjienx|custom|dnstt|slipstream)://\S+", body)
    profiles = []
    unresolved = 0
    for link in links:
        try:
            profiles.append(decode_link(link))
        except (ValueError, UnicodeError):
            unresolved += 1
    return {"raw_text": body, "links": links, "profiles": profiles,
            "unresolved": unresolved}


def fetch_catalog(url=CATALOG_URL):
    """GET the live import source exactly as the app does (UA Mozilla/5.0)."""
    import urllib.request
    req = urllib.request.Request(url, headers={"User-Agent": CATALOG_UA}, method="GET")
    with urllib.request.urlopen(req, timeout=15) as r:
        body = r.read(CATALOG_MAX_BYTES).decode("utf-8", "replace")
    return decode_catalog_bytes(body.encode("utf-8"))


def catalog_result(profiles, unresolved=0, links=None):
    """Result JSON: app identification + decrypted catalog data ONLY.
    CAT 127: sealed lines that do not open are counted visibly in
    decryptionStatus instead of being silently excluded."""
    doc = {
        "app": APP,
        "package": PACKAGE,
        "versionName": VERSION_NAME,
        "versionCode": VERSION_CODE,
        "profiles": profiles,
    }
    if unresolved:
        doc["decryptionStatus"] = {"complete": False,
                                   "unresolvedFields": unresolved}
    return doc


# ---------------------------------------------------------------- CLI


def _print_profile(p, idx=None):
    tag = "[%d] " % idx if idx else ""
    s = p.get("s", {}) if isinstance(p, dict) else {}
    print("%sr=%r backend=%s remarks-host=%s tunnel=%s user=%s" % (
        tag, p.get("r"), p.get("b"), s.get("h"), s.get("t"), s.get("u")))


def main(argv):
    if len(argv) < 2 or argv[1] in ("catalog",):
        out = argv[2] if len(argv) > 2 else None
        cat = fetch_catalog()
        print("live catalog: %d links, %d profiles decoded" % (
            len(cat["links"]), len(cat["profiles"])))
        for i, p in enumerate(cat["profiles"], 1):
            _print_profile(p, i)
        if out:
            with open(out, "w", encoding="utf-8") as f:
                json.dump(catalog_result(cat["profiles"]), f, indent=1,
                          ensure_ascii=False)
            print("wrote %s" % out)
        return 0

    if argv[1] == "cst":
        text = decrypt_cst(argv[2])
        print(text)
        if text.strip().startswith(("arjienx://", "custom://", "dnstt://",
                                     "slipstream://")):
            inner = decode_link(text.strip().split()[0])
            print(json.dumps(inner, indent=1, ensure_ascii=False))
            if len(argv) > 3:
                with open(argv[3], "w", encoding="utf-8") as f:
                    json.dump(inner, f, indent=1, ensure_ascii=False)
        return 0

    if argv[1] == "cst-encode":
        with open(argv[2], encoding="utf-8") as f:
            text = f.read()
        encrypt_cst(text, argv[3])
        print("wrote %s (%d B)" % (argv[3], os.path.getsize(argv[3])))
        return 0

    if argv[1] == "link":
        print(json.dumps(decode_link(argv[2]), indent=1, ensure_ascii=False))
        return 0

    if argv[1] == "text":
        with open(argv[2], encoding="utf-8") as f:
            body = f.read()
        tokens = re.findall(r"\S+://\S+", body)
        for t in tokens:
            kind = classify_link(t)
            print("%s -> %s" % (t[:60], kind))
            if kind == "proprietary":
                _print_profile(decode_link(t))
        return 0

    if argv[1] == "selftest":
        ok = True
        # 1. .cst round-trip on the real sample, if present
        sample = os.path.expanduser(
            "~/workspace/user/files/__OVPN_STS_NoLoad_0_q450.cst")
        if not os.path.exists(sample):
            sample = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                  "__OVPN_STS_NoLoad_0_q450.cst")
        if os.path.exists(sample):
            text = decrypt_cst(sample)
            inner = decode_link(text.strip().split()[0])
            assert inner["r"] == "🇮🇩OVPN×STS×NoLoad", inner.get("r")
            assert inner["s"]["h"] == "smtn.surf2sawa.org"
            blob = encrypt_cst(text)
            with open("/tmp/custom-selftest.cst", "wb") as f:
                f.write(blob)
            assert decrypt_cst("/tmp/custom-selftest.cst") == text
            print("selftest .cst sample: OK (decrypt + re-encrypt round-trip)")
        else:
            print("selftest .cst sample: SKIPPED (no sample at %s)" % sample)
        # 2. link round-trip
        probe = {"v": 4, "r": "selftest", "s": {"e": True, "t": "OVPN",
                                                "h": "127.0.0.1"}}
        assert decode_link(encode_link(probe)) == probe
        print("selftest link round-trip: OK")
        # 3. live catalog
        cat = fetch_catalog()
        assert cat["profiles"] and len(cat["profiles"]) <= len(cat["links"])
        print("selftest live catalog: OK (%d profiles, %d unresolved of %d links)"
              % (len(cat["profiles"]), cat["unresolved"], len(cat["links"])))
        print("selftest: ALL OK" if ok else "selftest: FAILED")
        return 0 if ok else 1

    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
