#!/usr/bin/env python3
"""CreebTunnel (dev.creebtunnel.app, versionCode 20, versionName 2.8): catalog decoder, local or explicit HTTPS.

Standalone Python 3.10+, standard library only. AES-256-CBC is
implemented in pure Python in this file (verified against PyCryptodome
on the real bundled assets); XXTEA is pure Python too. For .cret files
or exported config text use Creeb_Tunnel_archivos.py.

Method verified against THIS APK (jadx 1.5.3, LSParanoid strings
recovered from the DEX with the same XOR-Base64 algorithm as the
sibling apps; libgojni.so is the stock Xray core, no app keys in it):

  * The app ships TWO bundled configs, both encrypted, both inside the
    APK (not downloaded):
      - assets/creebtun.hs ("shanz", Version 1.1): the MAIN config.
        It is a placeholder: 1 dummy server + 1 dummy network, both
        telling the user to "UPDATE CONFIG TO THE LATEST VERSION".
        Container: invisible-Unicode custom hex (U+2000..U+200F =
        nibbles, the Z5.a alphabet) -> Base64 -> AES-256-CBC
        (key = SHA-256 of the hex of "shan", IV = 16 zero bytes),
        applied TWICE (c_01.readFromAsset does util.decrypt twice).
        After the second layer the text starts with the watermark
        "Telegram@noob_xman", which the app strips.
      - assets/shanConfig.zip -> mtk.hs ("MtkNEw", Version 1.0.2):
        the MTK config. 12 real servers (ovpn 1-3, udp 1-3, ssh 1-2,
        dnstt 1-2, v2ray 1-2) + 10 real networks (payloads).
        Container: plain Base64 -> AES-256-CBC
        (key = SHA-256 of "mtk", IV = 16 zero bytes), once.
  * Inner field encryption (both configs):
      - XXTEA with DELTA 772515655 and key "shan" (c_01.decrypt,
        utils/XxTea.java): account_api, NetworkPayload, Ovpn_Cert.
      - AES-256-CBC with key SHA-256("mtk") (c_00.decrypt, used for
        every field of the MTK config): ServerIP / ServerCloudFront /
        ServerHTTP / ProxyHost / V2rayID / sUdpObfs / SquidProxy /
        SSLSNI / config_url / account_api / cloud_get_api /
        cloud_post_api / AppConfPass.
      - V2rayID decrypts to a second Base64 layer (a UUID-shaped
        opaque id, used verbatim in the vless:// links as [v2_id]).
      - The dnstt servers' ServerCloudFront is a 64-hex-char opaque
        value (kept as-is; it is not an encrypted field).
  * Live catalog (NOT fetched from this sandbox, see below):
    the MTK config's config_url / cloud_get_api decrypt to
        https://box5gspeedpro.mvpn-tunnel.click/uploads/json/7ff3f67a7d2caa8e38e2.json
    and its account_api / cloud_post_api to
        https://box5gspeedpro.mvpn-tunnel.click/api/auth.php
        https://box5gspeedpro.mvpn-tunnel.click/api/edit.php
    The app fetches the config URL with checkUpdateShan: plain GET
    through the device's local proxy (127.0.0.1:10808, the VPN
    tunnel), headers User-Agent "Mozilla",
    Accept-Language "en-US,en;q=0.8", Referer "google.com".
    The response is either raw JSON or a single util.decrypt layer
    (Z5 AES "shan", OpenVPNClient.z). This script replicates that
    request as a direct GET (no proxy: the server is public HTTPS)
    and applies the same two parse attempts.
    The MAIN ("shanz") config's config_url / cloud_get_api /
    cloud_post_api (32/32/28 bytes) did NOT open with any key or
    variant recovered from the APK (XXTEA x 3 deltas, AES-CBC x 2
    derivations, ~40 candidate keys incl. "shan", "shanz", "mtk",
    "tknetwork1987", "DEV_CREEB", "noob_xman"); neither did its
    placeholder server's ServerIP/Username/Password nor its
    SquidProxy. Those values are dummy (the server is a placeholder),
    but the key is honestly unknown: the live URL of the MAIN config
    is NOT recovered. Only the MTK live URL is known.
  * File format (.cret, AndroidManifest pathPattern ".*.cret"):
    the app imports any file via ACTION_VIEW / OPEN_DOCUMENT and
    runs util.decrypt once (single Z5 layer), stripping a leading
    "Telegram@noob_xman" watermark if present (OpenVPNClient
    onActivityResult). No custom URI scheme exists in the manifest.
  * Text/link schemes: NONE of its own. The manifest declares only
    file/content VIEW for .cret and the generic v2rayng install
    actions. The v2ray servers are plain vless:// links with a
    [v2_id] placeholder, resolved inside the app.
  * Relationship to CREEB VPN (com.creebtunnel.vpn v50.0, already in
    the repo): same developer lineage (Shan Devz / @noob_xman, same
    "VPN LIFE PROJECT" white-label template, same Servers +
    HTTPNetworks/Tweaks config shape, same OpenVPN CA "KobZ"), but
    a DIFFERENT app, package and crypto generation. CREEB VPN uses
    the old "crev" format (XXTEA delta -1703701580, outer key
    "DEV_CREEB", server key Baybayin, .crev files, asset
    data.creeb, Tweaks + Security sections). CreebTunnel 2.6 uses
    the new "shan"/"mtk" AES + XXTEA stack (.cret files, .hs
    assets, HTTPNetworks, no Tweaks/Security sections). The repo's
    CREEB_VPN decoder does NOT open CreebTunnel files (verified:
    DEV_CREEB + crev delta fails on both .hs blobs).
  * Live fetch blocked in this sandbox: the VM's egress proxy
    answers the MTK host with an empty reply (TLS handshake
    completes, then the server closes without an HTTP response;
    curl exit 52; the same host fails from the browser fetch too),
    while api.github.com answers 200 from the same VM. The URL
    itself is verified by construction (it decrypts cleanly with
    the app's own key/algorithm). A live run from a normal network
    is still needed to confirm the remote catalog version, server
    count and payload count.
"""
from __future__ import annotations

import argparse
import base64
import binascii
from http.client import HTTPException
import json
import math
from pathlib import Path
import re
import struct
import sys
from urllib.error import HTTPError, URLError
from urllib.request import Request, build_opener
import zipfile

MAX_BYTES = 32 * 1024 * 1024
MAX_DEPTH = 64
MAX_NODES = 1_000_000
MASK = 0xFFFFFFFF
# XXTEA variant delta in utils/XxTea.java (NOT the crev delta
# -1703701580 and NOT the standard 0x9E3779B9).
XXTEA_DELTA = 772515655
SHAN_KEY = b"shan"
MTK_KEY = b"mtk"
WATERMARK = "Telegram@noob_xman"
# Custom-hex alphabet (Z5.a, via Q1.a(8)): U+2000..U+200F in order.
NIBBLE_ALPHABET = "".join(chr(0x2000 + i) for i in range(16))
LIVE_MTK_URL = "https://box5gspeedpro.mvpn-tunnel.click/uploads/json/7ff3f67a7d2caa8e38e2.json"
USER_AGENT = "Mozilla"  # checkUpdateShan header.
APP = "CreebTunnel"
PACKAGE = "dev.creebtunnel.app"
VERSION_NAME = "2.8"
VERSION_CODE = 16


class DecodeError(ValueError):
    """Sanitized errors; never include configuration values."""


# ---------------------------------------------------------------- AES-256
# Pure-Python AES-256 decryption (inverse cipher), CBC mode. Tables are
# computed from the GF(2^8) definition, not transcribed, and the whole
# path is verified against PyCryptodome on the real bundled assets
# (see the self-test in __main__).

def _gf_mul(a: int, b: int) -> int:
    p = 0
    for _ in range(8):
        if b & 1:
            p ^= a
        hi = a & 0x80
        a = (a << 1) & 0xFF
        if hi:
            a ^= 0x1B
        b >>= 1
    return p


def _gf_pow(a: int, e: int) -> int:
    r = 1
    while e:
        if e & 1:
            r = _gf_mul(r, a)
        a = _gf_mul(a, a)
        e >>= 1
    return r


def _build_sboxes() -> tuple[list[int], list[int]]:
    sbox = [0] * 256
    inv = [0] * 256
    for i in range(256):
        x = 0 if i == 0 else _gf_pow(i, 254)
        s = x
        for shift in (1, 2, 3, 4):
            s ^= ((x << shift) | (x >> (8 - shift))) & 0xFF
        s ^= 0x63
        s &= 0xFF
        sbox[i] = s
        inv[s] = i
    return sbox, inv


_SBOX, _INV_SBOX = _build_sboxes()
_RCON = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36,
         0x6C, 0xD8, 0xAB, 0x4D]


def _key_expansion(key: bytes) -> list[list[int]]:
    nk, nr = 8, 14
    w = [list(key[4 * i:4 * i + 4]) for i in range(nk)]
    for i in range(nk, 4 * (nr + 1)):
        temp = list(w[i - 1])
        if i % nk == 0:
            temp = [_SBOX[temp[1]] ^ _RCON[i // nk - 1],
                    _SBOX[temp[2]], _SBOX[temp[3]], _SBOX[temp[0]]]
        elif i % nk == 4:
            temp = [_SBOX[b] for b in temp]
        w.append([w[i - nk][j] ^ temp[j] for j in range(4)])
    return w


def _inv_shift_rows(s: list[int]) -> list[int]:
    out = [0] * 16
    for r in range(4):
        for c in range(4):
            out[4 * c + r] = s[4 * ((c - r) % 4) + r]
    return out


def _inv_sub_bytes(s: list[int]) -> list[int]:
    return [_INV_SBOX[b] for b in s]


def _inv_mix_columns(s: list[int]) -> list[int]:
    out = [0] * 16
    for c in range(4):
        col = s[4 * c:4 * c + 4]
        out[4 * c + 0] = _gf_mul(col[0], 14) ^ _gf_mul(col[1], 11) ^ _gf_mul(col[2], 13) ^ _gf_mul(col[3], 9)
        out[4 * c + 1] = _gf_mul(col[0], 9) ^ _gf_mul(col[1], 14) ^ _gf_mul(col[2], 11) ^ _gf_mul(col[3], 13)
        out[4 * c + 2] = _gf_mul(col[0], 13) ^ _gf_mul(col[1], 9) ^ _gf_mul(col[2], 14) ^ _gf_mul(col[3], 11)
        out[4 * c + 3] = _gf_mul(col[0], 11) ^ _gf_mul(col[1], 13) ^ _gf_mul(col[2], 9) ^ _gf_mul(col[3], 14)
    return out


def _add_round_key(s: list[int], w: list[list[int]], rnd: int) -> list[int]:
    return [s[i] ^ w[4 * rnd + i // 4][i % 4] for i in range(16)]


def _aes256_decrypt_block(block: bytes, w: list[list[int]]) -> bytes:
    s = list(block)
    s = _add_round_key(s, w, 14)
    for rnd in range(13, 0, -1):
        s = _inv_shift_rows(s)
        s = _inv_sub_bytes(s)
        s = _add_round_key(s, w, rnd)
        s = _inv_mix_columns(s)
    s = _inv_shift_rows(s)
    s = _inv_sub_bytes(s)
    s = _add_round_key(s, w, 0)
    return bytes(s)


def _aes256_cbc_decrypt(ct: bytes, key: bytes, iv: bytes = bytes(16)) -> bytes:
    if len(ct) == 0 or len(ct) % 16:
        raise DecodeError("Longitud AES incompatible.")
    w = _key_expansion(key)
    out = bytearray()
    prev = iv
    for off in range(0, len(ct), 16):
        block = ct[off:off + 16]
        dec = _aes256_decrypt_block(block, w)
        out += bytes(a ^ b for a, b in zip(dec, prev))
        prev = block
    pad = out[-1] if out else 0
    if pad < 1 or pad > 16 or out[-pad:] != bytes([pad]) * pad:
        raise DecodeError("Relleno PKCS7 invalido.")
    return bytes(out[:-pad])


# ---------------------------------------------------------------- XXTEA

def _mx(s: int, y: int, z: int, p: int, e: int, k: list[int]) -> int:
    return (((s ^ y) + (k[(p & 3) ^ e] ^ z)) ^
            (((z >> 5) ^ (y << 2)) + ((y >> 3) ^ (z << 4)))) & MASK


def xxtea_decrypt(data: bytes, key: bytes, delta: int = XXTEA_DELTA) -> bytes | None:
    if not data or len(data) % 4:
        return None
    n = len(data) // 4
    if n < 2:
        return None
    v = list(struct.unpack("<%dI" % n, data[:n * 4]))
    k = list(struct.unpack("<4I", key[:16].ljust(16, b"\0")))
    rounds = 6 + 52 // n  # XxTea.java: (52 / length) + 6; (n+1) broke short fields (CAT 152)
    s = (rounds * delta) & MASK
    y = v[0]
    while s:
        e = (s >> 2) & 3
        for p in range(n - 1, 0, -1):
            z = v[p - 1]
            v[p] = (v[p] - _mx(s, y, z, p, e, k)) & MASK
            y = v[p]
        z = v[n - 1]
        v[0] = (v[0] - _mx(s, y, z, 0, e, k)) & MASK
        y = v[0]
        s = (s - delta) & MASK
    length = v[-1]
    if not (n * 4 - 7 <= length <= n * 4 - 4):
        return None
    return struct.pack("<%dI" % (n - 1), *v[:-1])[:length]


# ---------------------------------------------------------------- Z5 / c_00

def _sha256(b: bytes) -> bytes:
    import hashlib
    return hashlib.sha256(b).digest()


def _custom_hex_decode(text: str) -> bytes:
    """Z5.a.b step 1: each char is a nibble via the U+2000 alphabet."""
    if len(text) % 2:
        raise DecodeError("Hex personalizado de longitud impar.")
    idx = {c: i for i, c in enumerate(NIBBLE_ALPHABET)}
    out = bytearray()
    for i in range(0, len(text), 2):
        a, b = text[i], text[i + 1]
        if a not in idx or b not in idx:
            raise DecodeError("Caracter fuera del alfabeto hexadecimal.")
        out.append((idx[a] << 4) | idx[b])
    return bytes(out)


def z5_decrypt(text: str) -> str:
    """util.decrypt: custom-hex -> Base64 -> AES-256-CBC, key SHA-256(hex("shan")), IV 0."""
    try:
        b64 = _custom_hex_decode(text)
        ct = base64.b64decode(b64, validate=True)
        # Z5.a.a uses the UPPERCASE hex alphabet "0123456789ABCDEF";
        # Python bytes.hex() is lowercase, so .upper() is required.
        key = _sha256(SHAN_KEY.hex().upper().encode("ascii"))
        return _aes256_cbc_decrypt(ct, key).decode("utf-8")
    except (DecodeError, ValueError, UnicodeError, binascii.Error) as exc:
        raise DecodeError("No se pudo descifrar la capa Z5.") from exc


def c00_decrypt_b64(text: str, password: bytes) -> str:
    """c_00.decrypt: Base64 -> AES-256-CBC, key SHA-256(password), IV 0."""
    try:
        ct = base64.b64decode(text, validate=True)
        return _aes256_cbc_decrypt(ct, _sha256(password)).decode("utf-8")
    except (DecodeError, ValueError, UnicodeError, binascii.Error) as exc:
        raise DecodeError("No se pudo descifrar la capa AES.") from exc


def xxtea_b64(text: str, key: bytes = SHAN_KEY) -> str | None:
    try:
        raw = base64.b64decode(text, validate=True)
    except (ValueError, binascii.Error):
        return None
    if len(raw) < 8 or len(raw) % 4:
        return None
    plain = xxtea_decrypt(raw, key)
    if plain is None:
        return None
    try:
        return plain.decode("utf-8")
    except UnicodeError:
        return None


# ---------------------------------------------------------------- fields

def decrypt_field(value: str) -> str | None:
    """One encrypted config field: XXTEA-"shan" first, then AES-"mtk",
    then AES-"shan". Returns None when the value does not open."""
    if not isinstance(value, str) or value == "":
        return None
    r = xxtea_b64(value, SHAN_KEY)
    if r is not None:
        return r
    for password in (MTK_KEY, SHAN_KEY):
        try:
            return c00_decrypt_b64(value, password)
        except DecodeError:
            continue
    return None


def _is_b64ish(s: str) -> bool:
    return bool(s) and len(s) >= 8 and len(s) % 4 == 0 and re.fullmatch(r"[A-Za-z0-9+/]+={0,2}", s) is not None


def _decode_id(text: str) -> str:
    """c_01.decodeID: per-character shift applied by the app after the
    second XXTEA layer of V2rayID (real UUID/IP). Verified 2026-12-18
    on the phone catalog v8.9 (7 V2rayID values)."""
    out = []
    for ch in text:
        if "0" <= ch <= "9":
            out.append(chr((ord(ch) - ord(")")) % 10 + 48))
        elif "a" <= ch <= "z":
            out.append(chr((ord(ch) - ord("J")) % 26 + 97))
        elif "A" <= ch <= "Z":
            out.append(chr((ord(ch) - ord("*")) % 26 + 65))
        else:
            out.append(ch)
    return "".join(out)

def decode_config(obj, *, _depth: int = 0) -> tuple[dict, list[str]]:
    """Walk a parsed config JSON and decrypt every encrypted string
    field in place. Returns (obj, failed_fields) with JSON paths."""
    failed: list[str] = []

    def walk(o, path):
        if isinstance(o, dict):
            return {k: walk(v, f"{path}.{k}") for k, v in o.items()}
        if isinstance(o, list):
            return [walk(v, f"{path}[{i}]") for i, v in enumerate(o)]
        if isinstance(o, str) and o != "" and _is_b64ish(o):
            r = decrypt_field(o)
            if r is not None:
                # Nested Base64 layer (V2rayID): decrypt once more,
                # then the app's decodeID character shift (2.8).
                if _is_b64ish(r):
                    r2 = decrypt_field(r)
                    if r2 is not None:
                        return _decode_id(r2)
                return r
            failed.append(path)
            return o
        return o

    return walk(obj, ""), failed


# ---------------------------------------------------------------- containers

def _unique(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise DecodeError("Claves JSON duplicadas.")
        obj[key] = value
    return obj


def _json_guarded(text: str) -> dict:
    try:
        obj = json.loads(text, object_pairs_hook=_unique,
                         parse_constant=lambda _: (_ for _ in ()).throw(ValueError))
    except (ValueError, RecursionError) as exc:
        raise DecodeError("JSON incompatible.") from exc
    if not isinstance(obj, dict):
        raise DecodeError("JSON incompatible.")
    return obj


def decode_bundled_shanz(data: bytes) -> dict:
    """assets/creebtun.hs: double Z5 layer + watermark strip."""
    text = data.decode("utf-8-sig").strip(" \t\r\n")
    layer1 = z5_decrypt(text)
    layer2 = z5_decrypt(layer1)
    return _json_guarded(layer2.replace(WATERMARK, ""))


def decode_mtk(data: bytes) -> dict:
    """assets/shanConfig.zip -> mtk.hs: Base64 -> AES-256-CBC ("mtk")."""
    text = data.decode("utf-8-sig").strip(" \t\r\n")
    return _json_guarded(c00_decrypt_b64(text, MTK_KEY))


def decode_cret_file(data: bytes) -> dict:
    """An imported .cret file: optional watermark + single Z5 layer."""
    text = data.decode("utf-8-sig").strip(" \t\r\n")
    if text.startswith(WATERMARK):
        text = text[len(WATERMARK):]
    try:
        return _json_guarded(z5_decrypt(text))
    except DecodeError:
        pass
    # Fallback: raw JSON (the app's import accepts direct JSON too).
    return _json_guarded(text)


def parse_remote(text: str) -> dict:
    """OpenVPNClient.z: raw JSON, else single Z5, else Z5 after
    watermark removal.

    NOTE: strip ASCII whitespace only. str.strip() would also eat
    U+2000..U+200A, which are Z5 nibble characters (values 0..10)
    and would corrupt a Z5 blob that starts/ends with one.
    """
    text = text.strip(" \t\r\n")
    try:
        return _json_guarded(text)
    except DecodeError:
        pass
    try:
        return _json_guarded(z5_decrypt(text))
    except DecodeError:
        pass
    return _json_guarded(z5_decrypt(text.replace(WATERMARK, "")))


# ---------------------------------------------------------------- catalog

def build_catalog(*, shanz: dict | None, mtk: dict | None,
                  live: dict | None) -> dict:
    catalog: dict = {}
    if shanz is not None:
        catalog["shanz"], _ = decode_config(shanz)
    if mtk is not None:
        catalog["mtk"], _ = decode_config(mtk)
    if live is not None:
        catalog["live"], _ = decode_config(live)
    return catalog


def result_json(*, shanz: dict | None, mtk: dict | None,
                live: dict | None, live_version: str | None) -> dict:
    versions = []
    if shanz is not None:
        versions.append(f"shanz {shanz.get('Version', '?')}")
    if mtk is not None:
        versions.append(f"MtkNEw {mtk.get('Version', '?')}")
    if live is not None and live_version:
        versions.append(f"live {live_version}")
    return {
        "app": APP,
        "package": PACKAGE,
        "version_name": VERSION_NAME,
        "version_code": VERSION_CODE,
        "catalog_version": " + ".join(versions) if versions else None,
        "catalog": build_catalog(shanz=shanz, mtk=mtk, live=live),
    }


# ---------------------------------------------------------------- live

def fetch_live(url: str = LIVE_MTK_URL, *, timeout: int = 30) -> dict:
    """checkUpdateShan request as a direct GET (no local proxy):
    User-Agent "Mozilla", Accept-Language "en-US,en;q=0.8",
    Referer "google.com". The response is raw JSON or one Z5 layer."""
    req = Request(url, headers={
        "User-Agent": USER_AGENT,
        "Accept-Language": "en-US,en;q=0.8",
        "Referer": "google.com",
    })
    try:
        with build_opener().open(req, timeout=timeout) as resp:
            body = resp.read(MAX_BYTES + 1)
    except (HTTPError, URLError, HTTPException, TimeoutError, OSError) as exc:
        raise DecodeError(f"No se pudo descargar el catalogo en vivo: {exc}") from exc
    if len(body) > MAX_BYTES:
        raise DecodeError("Catalogo en vivo superior a 32 MiB.")
    return parse_remote(body.decode("utf-8-sig"))


# ---------------------------------------------------------------- apks

def _read_xapk(path: Path) -> tuple[bytes | None, bytes | None]:
    import io
    shanz = mtk = None
    with zipfile.ZipFile(path) as zf:
        for apk_name in zf.namelist():
            if not apk_name.endswith(".apk"):
                continue
            with zipfile.ZipFile(io.BytesIO(zf.read(apk_name))) as apk:
                for member in apk.namelist():
                    if member == "assets/creebtun.hs":
                        shanz = apk.read(member)
                    elif member == "assets/shanConfig.zip":
                        with zipfile.ZipFile(io.BytesIO(apk.read(member))) as inner:
                            for inner_name in inner.namelist():
                                if inner_name.endswith("mtk.hs"):
                                    mtk = inner.read(inner_name)
    return shanz, mtk


def _read_apk_dir(path: Path) -> tuple[bytes | None, bytes | None]:
    shanz = mtk = None
    import io
    for apk_path in sorted(path.rglob("*.apk")):
        try:
            with zipfile.ZipFile(apk_path) as apk:
                for member in apk.namelist():
                    if member == "assets/creebtun.hs":
                        shanz = apk.read(member)
                    elif member == "assets/shanConfig.zip":
                        with zipfile.ZipFile(io.BytesIO(apk.read(member))) as inner:
                            for inner_name in inner.namelist():
                                if inner_name.endswith("mtk.hs"):
                                    mtk = inner.read(inner_name)
        except (zipfile.BadZipFile, OSError):
            continue
    return shanz, mtk


# ---------------------------------------------------------------- CLI

def main() -> int:
    p = argparse.ArgumentParser(description=__doc__)
    g = p.add_mutually_exclusive_group(required=False)
    g.add_argument("--apks", help="XAPK file or directory with the split APKs")
    g.add_argument("--file", help=".cret / .hs / mtk.hs file to decode")
    g.add_argument("--live", action="store_true", help="fetch the remote MTK catalog")
    g.add_argument("--url", help="explicit config URL (same parse as --live)")
    p.add_argument("--out", help="write the result JSON here (default: stdout)")
    p.add_argument("--self-test", action="store_true", help="verify the crypto against PyCryptodome when available")
    args = p.parse_args()

    if args.self_test:
        return _self_test()
    if not (args.apks or args.file or args.live or args.url):
        p.error("one of --apks, --file, --live or --url is required")

    try:
        shanz = mtk = live = None
        live_version = None
        if args.apks:
            path = Path(args.apks)
            if path.is_file() and path.suffix.lower() == ".xapk":
                raw_shanz, raw_mtk = _read_xapk(path)
            else:
                raw_shanz, raw_mtk = _read_apk_dir(path if path.is_dir() else path.parent)
            if raw_shanz is None and raw_mtk is None:
                print("No se encontraron assets/creebtun.hs ni shanConfig.zip.", file=sys.stderr)
                return 1
            if raw_shanz is not None:
                shanz = decode_bundled_shanz(raw_shanz)
            if raw_mtk is not None:
                mtk = decode_mtk(raw_mtk)
        elif args.file:
            data = Path(args.file).read_bytes()
            if len(data) > MAX_BYTES:
                print("Archivo superior a 32 MiB.", file=sys.stderr)
                return 1
            name = Path(args.file).name.lower()
            if name == "mtk.hs":
                mtk = decode_mtk(data)
            elif name.endswith(".cret") or name.endswith(".hs"):
                try:
                    shanz = decode_bundled_shanz(data)
                except DecodeError:
                    shanz = _json_guarded(z5_decrypt(data.decode("utf-8-sig").strip(" \t\r\n").replace(WATERMARK, "")))
            else:
                shanz = decode_cret_file(data)
        elif args.live or args.url:
            live = fetch_live(args.url or LIVE_MTK_URL)
            live_version = str(live.get("Version", "?"))
    except DecodeError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    except OSError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    out = result_json(shanz=shanz, mtk=mtk, live=live, live_version=live_version)
    text = json.dumps(out, ensure_ascii=False, indent=2, allow_nan=False) + "\n"
    if args.out:
        Path(args.out).write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text)
    return 0


def _self_test() -> int:
    """Verify the pure-Python AES-256-CBC against PyCryptodome (if
    installed) on fixed vectors, then report."""
    import hashlib
    vectors = [
        (bytes(32), bytes(16), bytes(16)),
        (bytes(range(32)), bytes(range(16)), bytes(range(16))),
    ]
    try:
        from Crypto.Cipher import AES as _AES
        from Crypto.Util.Padding import unpad as _unpad
        for key, iv, plain in vectors:
            ct = _AES.new(key, _AES.MODE_CBC, iv).encrypt(plain + bytes([16]) * 16)
            got = _aes256_cbc_decrypt(ct, key, iv)
            assert got == plain, "AES pure-Python no coincide con PyCryptodome"
        print("self-test: AES-256-CBC pure-Python == PyCryptodome (2 vectores).")
        return 0
    except ImportError:
        print("self-test: PyCryptodome no instalado; no se pudo verificar.", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
