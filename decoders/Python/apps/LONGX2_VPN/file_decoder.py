#!/usr/bin/env python3
"""LONGX2 VPN 4.1 `.fj` files and `longx2://` / FUJI CONFIG text links.

Worker adapter over the verified envelope core in ``fuji_envelope.py``.
LONGX2 ships one share family ("Fuji") with three descriptors over an
identical construction (iterated SHA-256 KDF, encrypt-then-MAC with a
SHA-256 keyed tag verified before decryption, a SHA-256 counter
keystream, optional raw-zlib DEFLATE):

* ``FJC1`` — clipboard / ``longx2://`` text share (VERIFIED_REAL).
* ``FJF1`` — ``.fj`` file share (VERIFIED_REAL 2026-12-06: three real
  ``.fj`` files from the public catalog repo history decode, MACs verify).
* ``FUJI`` — app / "FUJI CONFIG" catalog share (OBSERVED_FROM_CODE).

This module exposes the three contracts the repo uses:

* ``decode(raw) -> dict | list`` — the generic supplied-bridge route; the
  decrypted configuration object, never any download API.
* ``run(data) -> str`` — the file-decoder subprocess route (``engine.py``
  runs this file with the input file as argv); a JSON document string.
* ``decode_text(text) -> str | None`` — the text-bridge route; ``None``
  when the text is not a LONGX2 share, never a fallback to another format.

There is NO password layer on these shares: the MAC key is a STATIC,
compiled-in app secret, so the MAC proves tamper-evidence only and is NOT
connection authentication (see the HMAC audit in the expediente). A
tampered or corrupt share surfaces as ``AUTH_FAILED``.

The GitHub-hosted server catalog (``hahacrunchyrollls/fujivpn``, FUJI
envelope) is NOT wired to the network here: no real catalog sample has
been supplied, so the route stays offline and PENDING. ``catalog.py``
documents the observed endpoints and can decode a catalog blob that is
supplied out of band, without ever fetching it.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

if __package__:
    from . import fuji_envelope as fuji
else:  # direct-script / subprocess invocation
    import fuji_envelope as fuji

MAX_BYTES = fuji.MAX_BYTES
SCHEME = fuji.TEXT_SCHEME


class Longx2DecodeError(ValueError):
    """Decode failure with a worker ``code`` (``AUTH_FAILED`` or
    ``DECODE_FAILED``)."""

    def __init__(self, message: str, code: str = "DECODE_FAILED") -> None:
        super().__init__(message)
        self.code = code


def _parse_config(plaintext: bytes):
    try:
        obj = json.loads(plaintext.decode("utf-8"))
    except (ValueError, UnicodeError):
        raise Longx2DecodeError("perfil LONGX2 descifrado no es JSON") from None
    if not isinstance(obj, (dict, list)) or (isinstance(obj, (dict, list)) and not obj):
        raise Longx2DecodeError("perfil LONGX2 vacio")
    return obj


def decode(raw):
    """Decode a `.fj` file, a `longx2://` link, a FUJI CONFIG armored
    block or a bare Fuji envelope (bytes/str) to its config object.

    Raises :class:`Longx2DecodeError` with ``code`` ``AUTH_FAILED`` (the
    MAC did not verify) or ``DECODE_FAILED``.
    """
    if isinstance(raw, (bytes, bytearray)):
        if not raw or len(raw) > MAX_BYTES:
            raise Longx2DecodeError("archivo .fj vacio o demasiado grande")
        # A .fj file holds either the raw binary envelope or the same
        # text share body (prefix / armor / Base64) as a link.
        try:
            text = bytes(raw).decode("utf-8-sig").strip()
        except UnicodeDecodeError:
            text = None
        if text is not None and (fuji.is_text_share(text) or _looks_base64(text)):
            return _decode_from_text(text)
        return _parse_config(fuji.decode_envelope(bytes(raw)))
    if isinstance(raw, str):
        return _decode_from_text(raw)
    raise Longx2DecodeError("tipo de entrada no valido")


def _looks_base64(text: str) -> bool:
    stripped = "".join(text.split())
    if len(stripped) < fuji.HEADER_LEN:
        return False
    allowed = set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/-_=")
    return bool(stripped) and set(stripped) <= allowed


def _decode_from_text(text: str):
    try:
        _descriptor, plaintext = fuji.decode_text_blob(text)
    except fuji.FujiError as exc:
        if exc.code == "AUTH_FAILED":
            raise Longx2DecodeError(str(exc), code="AUTH_FAILED") from None
        raise Longx2DecodeError(str(exc)) from None
    return _parse_config(plaintext)


def run(data: bytes) -> str:
    """Decrypt file/link bytes -> JSON document string."""
    return json.dumps(decode(data), ensure_ascii=False, indent=2)


def decode_text(text: str, password=None) -> str | None:
    """Decode a `longx2://` link or a FUJI CONFIG armored block.

    Returns the JSON document, or ``None`` when the text is not a LONGX2
    share. ``password`` is accepted for the text-bridge calling contract
    but is unused: LONGX2 shares have no password layer.
    """
    if not isinstance(text, str):
        return None
    if not fuji.is_text_share(text):
        return None
    try:
        return json.dumps(decode(text), ensure_ascii=False, indent=2)
    except Longx2DecodeError:
        # Tampered envelope (MAC failure) or undecodable share: not a
        # LONGX2 link the bridge can serve. The text-bridge contract
        # is None on failure, never an exception (other schemes behave
        # the same way). The file path (decode()/run()) still raises.
        return None


def main() -> int:
    parser = argparse.ArgumentParser(description="LONGX2 VPN 4.1 decoder")
    parser.add_argument("file", nargs="?", type=Path)
    args = parser.parse_args()
    try:
        if args.file:
            with args.file.open("rb") as stream:
                data = stream.read(MAX_BYTES + 1)
            # The engine contract sends credentials as JSON on stdin; LONGX2
            # has no password layer, so drain and ignore them. Never read a tty.
            if not sys.stdin.isatty():
                sys.stdin.buffer.read(8193)
            sys.stdout.write(run(data))
        else:
            data = sys.stdin.buffer.read(MAX_BYTES + 1)
            sys.stdout.write(run(data))
        return 0
    except Longx2DecodeError as exc:
        if exc.code in ("PASSWORD_REQUIRED", "AUTH_FAILED"):
            sys.stdout.write(json.dumps({"workerError": exc.code}))
            return 3
        print("No se pudo leer el perfil LONGX2 VPN.", file=sys.stderr)
        return 1
    except (ValueError, OSError):
        print("No se pudo leer el perfil LONGX2 VPN.", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
