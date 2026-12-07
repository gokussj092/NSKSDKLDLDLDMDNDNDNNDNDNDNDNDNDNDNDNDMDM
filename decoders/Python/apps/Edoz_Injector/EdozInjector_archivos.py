#!/usr/bin/env python3
"""Edoz Injector / Chizzytribe VPN `.zoba` config files.

Worker adapter over the verified XXTEA file format (see README.md
and the batch 32 dossier).

File format (MainActivity onActivityResult requestCode 1, O0.j.i
export, SplashActivity.t import; manifest: ACTION_VIEW for
file/content schemes with path *.zoba):

    <base64 of XXTEA-encrypted UTF-8 JSON>

  * XXTEA (J3.l m/r, with the hand-rolled base64 in A2.b.z for
    decode and the inline alphabet in J3.l.s for encode). The delta
    is NOT the textbook 0x9E3779B9: the dex bytecode (classes.dex,
    LJ3/l; methods m/r, verified with androguard) uses the literal
    const -1704280 (0xFFE5FEA8 as unsigned 32-bit). Rounds are the
    standard 6 + 52/n. Key bytes are the UTF-8 of "technore_008515",
    zero-padded/truncated to 16 bytes (J3.l m/r key handling).
  * Plaintext is JSON, e.g. (export builds exactly this shape):
        {"Direct": false, "Websocket": false, "Bug": "", "OVPN": false,
         "Trojan": false, "V2Ray": false, "Vless": false, "WS": false,
         "DNS": false, "DNSAddress": "", "SSL": false,
         "Payload": "GET / HTTP/1.1[crlf]Host: [ws][crlf]...",
         "CPort": "80", "Name": "Custom", "CustomProxy": false,
         "ProxyHost": "", "ProxyPort": "",
         "Server": {"Name": "Custom", "Type": 0, "SSHHost": "",
                    "SSHPort": "", "DropBear": "", "SSLPort": "",
                    "ProxyPort": "", "Username": "", "Password": ""},
         "ExpireDate": 0, "HWID": "", "MobileData": false,
         "BlockRoot": false, "Note": ""}
    On import the app rejects the file when HWID is set and differs
    from the device fingerprint (AbstractC0733b.B: MD5 of
    Build.SERIAL + board/brand/device/manufacturer/model/product
    length residues + HARDWARE), when ExpireDate is past, or when
    BlockRoot is set and the device is rooted.
  * The app defines NO .ezi handling in this version and NO custom
    URI scheme, so there is no other file decoder to build.

Status: UNVERIFIED against a real .zoba file -- no exported sample
exists. What would confirm it: any real .zoba file exported by the
app (or received from another user / the t.me/chizzytribe group);
decrypting it must yield the JSON above. The encrypt/decrypt pair
below is verified by round-trip on synthetic configs only.

Input forms: the app exports base64 text, but the decoder also
accepts raw XXTEA bytes (same as the frozen C0 route
decoders/Python/zoba.py, which tries Base64 first and falls back to
raw bytes). Supplied file routes have no C0 fallback retry, so this
decoder must be at least as capable as zoba.py for real .zoba files.

This module exposes the three contracts the repo uses:

* ``decode(raw) -> dict`` — decode .zoba bytes/str to the inner JSON
  object, never any download API.
* ``run(data) -> str`` — the file-decoder subprocess route
  (``engine.py`` runs this file with the input file as argv); a JSON
  document string.
* ``main()`` — CLI: ``EdozInjector_archivos.py <file.zoba>`` or stdin.

Pure stdlib (no pycryptodome, no argon2): XXTEA is hand-rolled.
"""
from __future__ import annotations

import argparse
import base64
import json
import sys
from pathlib import Path

# STATIC compiled-in app secret (see module docstring): the XXTEA key
# the app passes to J3.l.m/r. It is NOT connection authentication and
# NOT a per-user or per-device secret; anyone with the app can produce
# a valid .zoba file.
KEY = "technore_008515"
MASK = 0xFFFFFFFF

# LJ3/l; m/r const: -1704280 (NOT the textbook XXTEA delta).
DELTA = (-1704280) & MASK

MAX_BYTES = 4 * 1024 * 1024


class EdozDecodeError(ValueError):
    """Decode failure with a worker ``code`` (``DECODE_FAILED``)."""

    def __init__(self, message: str, code: str = "DECODE_FAILED") -> None:
        super().__init__(message)
        self.code = code


def _mx(sum_, y, z, p, e, k):
    """J3.l.c: the XXTEA MX round function, 32-bit wraparound."""
    return (
        ((sum_ ^ y) + (k[(p & 3) ^ e] ^ z))
        ^ (((z >> 5) ^ ((y << 2) & MASK)) + ((y >> 3) ^ ((z << 4) & MASK)))
    ) & MASK


def _to_ints(data: bytes, include_length: bool) -> list[int]:
    """J3.l.f0: little-endian bytes -> uint32 array."""
    n = (len(data) + 3) // 4
    out = [0] * (n + 1) if include_length else [0] * n
    for i, b in enumerate(data):
        out[i >> 2] |= b << ((i & 3) << 3)
    if include_length:
        out[n] = len(data)
    return out


def _to_bytes(v: list[int], include_length: bool) -> bytes | None:
    """J3.l.e0: uint32 array -> little-endian bytes."""
    n = len(v) << 2
    if include_length:
        m = v[-1]
        if m < n - 7 or m > n - 4:
            return None
        n = m
    out = bytearray(n)
    for i in range(n):
        out[i] = (v[i >> 2] >> ((i & 3) << 3)) & 0xFF
    return bytes(out)


def _xxtea_encrypt(data: bytes, key: bytes) -> bytes:
    """J3.l.r."""
    if not data:
        return data
    v = _to_ints(data, True)
    k = _to_ints(key[:16].ljust(16, b"\x00"), False)
    n = len(v)
    rounds = 6 + 52 // n
    sum_ = 0
    z = v[n - 1]
    for _ in range(rounds):
        sum_ = (sum_ + DELTA) & MASK
        e = (sum_ >> 2) & 3
        for p in range(n - 1):
            y = v[p + 1]
            z = (v[p] + _mx(sum_, y, z, p, e, k)) & MASK
            v[p] = z
        y = v[0]
        z = (v[n - 1] + _mx(sum_, y, z, n - 1, e, k)) & MASK
        v[n - 1] = z
    return _to_bytes(v, False)


def _xxtea_decrypt(data: bytes, key: bytes) -> bytes | None:
    """J3.l.m."""
    if not data:
        return data
    v = _to_ints(data, False)
    k = _to_ints(key[:16].ljust(16, b"\x00"), False)
    n = len(v)
    if n < 2:
        return None
    rounds = 6 + 52 // n
    sum_ = (rounds * DELTA) & MASK
    y = v[0]
    while sum_ != 0:
        e = (sum_ >> 2) & 3
        for p in range(n - 1, 0, -1):
            z = v[p - 1]
            y = (v[p] - _mx(sum_, y, z, p, e, k)) & MASK
            v[p] = y
        z = v[n - 1]
        y = (v[0] - _mx(sum_, y, z, 0, e, k)) & MASK
        v[0] = y
        sum_ = (sum_ - DELTA) & MASK
    return _to_bytes(v, True)


def zoba_decrypt_text(blob: str, key: str = KEY) -> str:
    """J3.l.n: base64 -> XXTEA-decrypt -> UTF-8 string."""
    raw = base64.b64decode(blob.strip())
    plain = _xxtea_decrypt(raw, key.encode("utf-8"))
    if plain is None:
        raise ValueError("XXTEA decrypt failed (bad length/padding)")
    return plain.decode("utf-8")


def zoba_encrypt_text(text: str, key: str = KEY) -> str:
    """J3.l.s: UTF-8 -> XXTEA-encrypt -> base64."""
    raw = _xxtea_encrypt(text.encode("utf-8"), key.encode("utf-8"))
    return base64.b64encode(raw).decode("ascii")


def _parse_profile_json(plain: str) -> dict:
    """Decrypted UTF-8 text -> profile dict (raises EdozDecodeError)."""
    try:
        data = json.loads(plain)
    except json.JSONDecodeError as exc:
        raise EdozDecodeError(
            "contenido .zoba descifrado no es JSON") from exc
    if not isinstance(data, dict):
        raise EdozDecodeError("contenido .zoba descifrado no es un objeto")
    return data


def decode(raw) -> dict:
    """Decode a `.zoba` file (bytes/str) to the inner JSON object.

    Accepts base64 text (the app's export form) and raw XXTEA bytes
    (same fallback as the frozen C0 route decoders/Python/zoba.py).
    Raises :class:`EdozDecodeError`. UNVERIFIED against a real .zoba
    file (round-trip on synthetic configs only).
    """
    if isinstance(raw, (bytes, bytearray)):
        if not raw or len(raw) > MAX_BYTES:
            raise EdozDecodeError("archivo .zoba vacio o demasiado grande")
        data = bytes(raw)
        # Base64 text first (the app's export form).
        try:
            text = data.decode("utf-8-sig").strip()
        except UnicodeDecodeError:
            text = ""
        if text:
            try:
                return _parse_profile_json(zoba_decrypt_text(text))
            except EdozDecodeError:
                pass  # fall through to the raw-bytes form below
        # Raw XXTEA bytes fallback (same as the C0 zoba.py route:
        # Base64 first, raw bytes second). Supplied file routes have
        # no C0 fallback retry, so this decoder must accept both.
        try:
            plain_bytes = _xxtea_decrypt(data, KEY.encode("utf-8"))
        except Exception:
            plain_bytes = None
        if plain_bytes is None:
            raise EdozDecodeError("no es un archivo .zoba valido")
        try:
            plain = plain_bytes.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise EdozDecodeError(
                "contenido .zoba descifrado no es UTF-8") from exc
        return _parse_profile_json(plain)
    if isinstance(raw, str):
        text = raw.strip()
        if not text:
            raise EdozDecodeError("archivo .zoba vacio")
        try:
            plain = zoba_decrypt_text(text)
        except Exception as exc:
            raise EdozDecodeError(
                "no es un archivo .zoba valido (%s)" % exc) from None
        return _parse_profile_json(plain)
    raise EdozDecodeError("tipo de entrada no valido")


def run(data: bytes) -> str:
    """Decrypt file bytes -> JSON document string."""
    return json.dumps(decode(data), ensure_ascii=False, indent=2)


def main() -> int:
    parser = argparse.ArgumentParser(description="Edoz Injector .zoba decoder")
    parser.add_argument("file", nargs="?", type=Path)
    args = parser.parse_args()
    try:
        if args.file:
            with args.file.open("rb") as stream:
                data = stream.read(MAX_BYTES + 1)
            # The engine contract sends credentials as JSON on stdin;
            # Edoz .zoba has no password layer, so drain and ignore
            # them. Never read a tty.
            if not sys.stdin.isatty():
                sys.stdin.buffer.read(8193)
            sys.stdout.write(run(data))
        else:
            data = sys.stdin.buffer.read(MAX_BYTES + 1)
            sys.stdout.write(run(data))
        return 0
    except EdozDecodeError as exc:
        if exc.code in ("PASSWORD_REQUIRED", "AUTH_FAILED"):
            sys.stdout.write(json.dumps({"workerError": exc.code}))
            return 3
        print("No se pudo leer el perfil Edoz Injector.", file=sys.stderr)
        return 1
    except (ValueError, OSError):
        print("No se pudo leer el perfil Edoz Injector.", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
