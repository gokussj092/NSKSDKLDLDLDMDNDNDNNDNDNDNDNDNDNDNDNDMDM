#!/usr/bin/env python3
"""Amber V2Ray 1.8.0-autoupdate (versionCode 28) `.amberv2ray` files.

Worker adapter over the verified locked-profile format (see README.md
and the dossier in ``analysis/v2ray.noel120.dpdns.org/28/``).

Locked file (JSON)::

    {"amberv2ray_locked": 1, "iv": "<base64, 12 bytes>", "data": "<base64>"}

Crypto (recovered from the app, class NI / C0994mG case 3):
AES-256-GCM, NoPadding. 12-byte IV from ``iv``; ``data`` is
ciphertext || 16-byte GCM tag (the tag is verified on decrypt, so a
tampered file surfaces as ``AUTH_FAILED``). The key is a STATIC,
compiled-in app secret: SHA-256 of a fixed material string (see
``KEY_MATERIAL`` below). It is NOT connection authentication and NOT
a per-user or per-device secret; anyone with the app can produce a
valid locked file. An already-unlocked (plain) export is accepted
as-is.

This module exposes the three contracts the repo uses:

* ``decode(raw) -> dict`` — decode locked or plain bytes/str to the
  inner JSON object (``{"amberv2ray": 1, "type": "xray",
  "profile": {...}}``), never any download API.
* ``run(data) -> str`` — the file-decoder subprocess route
  (``engine.py`` runs this file with the input file as argv); a JSON
  document string.
* ``main()`` — CLI: ``file_decoder.py <file.amberv2ray>`` or stdin.
  Exit 3 with ``{"workerError": "AUTH_FAILED"}`` on GCM tag failure,
  exit 1 on any other decode failure (the engine reports
  DECODE_FAILED).

There is NO password layer and NO text scheme: the app imports text
only as ``vless://`` / ``vmess://`` / ``trojan://`` links (handled by
the generic decoders) and has no ``amberv2ray://`` scheme. There is
NO live server catalog: the GitHub repo the app polls
(``noelrubio143/ambernew``) returned 404/403 when checked live on
2026-12-06, so no broker entry, no bridge entry and no catalog card
are registered.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import sys
from pathlib import Path

# STATIC compiled-in app secret (see module docstring and the dossier).
# The key is SHA-256 of this material; the app hard-codes the same
# derivation, so every locked export from every user shares it.
KEY_MATERIAL = "AMBER\u00b7V2RAY\u00b7cfg\u00b7lock\u00b7k3y\u00b7v1#23063"

MAX_BYTES = 4 * 1024 * 1024


class AmberDecodeError(ValueError):
    """Decode failure with a worker ``code`` (``AUTH_FAILED`` or
    ``DECODE_FAILED``)."""

    def __init__(self, message: str, code: str = "DECODE_FAILED") -> None:
        super().__init__(message)
        self.code = code


def derive_key() -> bytes:
    return hashlib.sha256(KEY_MATERIAL.encode("utf-8")).digest()


def _aes_gcm_decrypt(key: bytes, iv: bytes, blob: bytes) -> bytes:
    """AES-256-GCM decrypt-and-verify; ``blob`` is ct || 16-byte tag."""
    try:
        from Crypto.Cipher import AES

        cipher = AES.new(key, AES.MODE_GCM, nonce=iv)
        return cipher.decrypt_and_verify(blob[:-16], blob[-16:])
    except ImportError:
        from cryptography.exceptions import InvalidTag
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM

        try:
            return AESGCM(key).decrypt(iv, blob, None)
        except InvalidTag as exc:
            raise AmberDecodeError("GCM tag verification failed",
                                   code="AUTH_FAILED") from exc


def decrypt_locked(payload: dict) -> dict:
    """Decrypt one parsed locked ``.amberv2ray`` JSON object."""
    if payload.get("amberv2ray_locked") != 1:
        raise AmberDecodeError("not a locked .amberv2ray file "
                               "(amberv2ray_locked != 1)")
    try:
        iv = base64.b64decode(payload["iv"])
        blob = base64.b64decode(payload["data"])
    except (KeyError, ValueError, TypeError) as exc:
        raise AmberDecodeError("invalid base64 in locked file") from exc
    if len(iv) != 12:
        raise AmberDecodeError(
            f"unexpected IV length: {len(iv)} (expected 12)")
    if len(blob) < 17:
        raise AmberDecodeError("data too short for AES-GCM ciphertext+tag")
    try:
        plaintext = _aes_gcm_decrypt(derive_key(), iv, blob)
    except AmberDecodeError:
        raise
    except Exception as exc:
        # pycryptodome raises ValueError ("MAC check failed") on a bad tag.
        if "MAC check failed" in str(exc) or "mac check failed" in str(exc).lower():
            raise AmberDecodeError("GCM tag verification failed",
                                   code="AUTH_FAILED") from exc
        raise AmberDecodeError(f"AES-GCM decrypt failed: {exc}") from exc
    try:
        inner = json.loads(plaintext.decode("utf-8"))
    except (ValueError, UnicodeError) as exc:
        raise AmberDecodeError("decrypted profile is not JSON") from exc
    if not isinstance(inner, dict) or "amberv2ray" not in inner:
        raise AmberDecodeError("decrypted profile is not an Amber document")
    return inner


def decode(raw) -> dict:
    """Decode ``.amberv2ray`` bytes/str to the inner JSON object.

    Accepts locked files (``amberv2ray_locked``) and already-unlocked
    plain exports (``amberv2ray``). Raises :class:`AmberDecodeError`.
    """
    if isinstance(raw, (bytes, bytearray)):
        if not raw or len(raw) > MAX_BYTES:
            raise AmberDecodeError("archivo .amberv2ray vacio o demasiado grande")
        try:
            text = bytes(raw).decode("utf-8-sig").strip()
        except UnicodeDecodeError as exc:
            raise AmberDecodeError("archivo .amberv2ray no es JSON UTF-8") from exc
    elif isinstance(raw, str):
        text = raw.strip()
    else:
        raise AmberDecodeError("tipo de entrada no valido")
    try:
        payload = json.loads(text)
    except ValueError as exc:
        raise AmberDecodeError("archivo .amberv2ray no es JSON") from exc
    if not isinstance(payload, dict):
        raise AmberDecodeError("archivo .amberv2ray no es un objeto JSON")
    if "amberv2ray_locked" in payload:
        return decrypt_locked(payload)
    if "amberv2ray" in payload:
        return payload
    raise AmberDecodeError("contenido .amberv2ray no reconocido")


def run(data: bytes) -> str:
    """Decrypt file bytes -> JSON document string."""
    return json.dumps(decode(data), ensure_ascii=False, indent=2)


def main() -> int:
    parser = argparse.ArgumentParser(description="Amber V2Ray 1.8.0 .amberv2ray decoder")
    parser.add_argument("file", nargs="?", type=Path)
    args = parser.parse_args()
    try:
        if args.file:
            with args.file.open("rb") as stream:
                data = stream.read(MAX_BYTES + 1)
            # The engine contract sends credentials as JSON on stdin;
            # Amber V2Ray has no password layer, so drain and ignore
            # them. Never read a tty.
            if not sys.stdin.isatty():
                sys.stdin.buffer.read(8193)
            sys.stdout.write(run(data))
        else:
            data = sys.stdin.buffer.read(MAX_BYTES + 1)
            sys.stdout.write(run(data))
        return 0
    except AmberDecodeError as exc:
        if exc.code in ("PASSWORD_REQUIRED", "AUTH_FAILED"):
            sys.stdout.write(json.dumps({"workerError": exc.code}))
            return 3
        print("No se pudo leer el perfil Amber V2Ray.", file=sys.stderr)
        return 1
    except (ValueError, OSError):
        print("No se pudo leer el perfil Amber V2Ray.", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
