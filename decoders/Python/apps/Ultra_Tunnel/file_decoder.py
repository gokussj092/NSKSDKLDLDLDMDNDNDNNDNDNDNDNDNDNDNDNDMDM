#!/usr/bin/env python3
"""SP-DECODE standalone decoder: Ultra Tunnel 1.0.8.8 (.ultra/.ut/.ultratunnel).

Exported profile files use the same Argon2id(t=3, m=8192 KiB, p=1,
len=32) + AES-256-GCM envelope as the live catalog
(blob = base64(salt16 || nonce12 || ciphertext+tag), AAD = salt):

  - exported file : remote password, one random letter inserted at
                    index 3 of the Base64 (removed before decoding)
  - internal file : embedded password, no marker letter
  - plain JSON    : accepted as-is (app import also accepts clear JSON)

Inside the profile, per-field blobs (Payload, SNI, V2rayConfig,
ServerIPHost, OVPNUser/Pass, SlowDNSHost/Key, ...) use the embedded
password. EVERY candidate field is opened: known protected fields are
fail-closed (an invalid tag rejects the whole file), and any other
string that authenticates as an Ultra field blob is also decrypted, so
no field is left encrypted and none is removed. Plaintext values that
do not authenticate are preserved verbatim.

Verified 2026-12-16 against the embedded catalog (v3.95, 56 servers,
859 networks, 4,513 fields, 0 failures) and the live remote catalog
(v5.53, 42 servers, 900 networks, 4,882 fields, 0 failures) with the
same two-layer scheme; no real exported .ultra sample was available,
so the export framing is implemented from the app code and covered by
synthetic round-trip tests, pending a real sample.

Interface:
    run(data: bytes) -> str
        Complete decoded JSON (every field, original key order,
        ensure_ascii=False, indent=2). Raises DecodeError on any
        invalid input; the message is generic and carries no input.
"""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

if __package__:
    from .codec import (
        MAX_BYTES,
        MAX_FIELDS,
        NETWORK_FIELDS,
        SERVER_FIELDS,
        TOP_FIELDS,
        DecodeError,
        open_envelope,
        render,
        shared,
    )
else:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from codec import (  # noqa: E402
        MAX_BYTES,
        MAX_FIELDS,
        NETWORK_FIELDS,
        SERVER_FIELDS,
        TOP_FIELDS,
        DecodeError,
        open_envelope,
        render,
        shared,
    )

__all__ = ["run", "DecodeError", "MAX_BYTES"]

_ERROR = "Archivo Ultra Tunnel inválido o incompatible."
# Exactly the catalog codec contexts: these fields are fail-closed.
# Any other field is decrypted when it authenticates, preserved otherwise.
_KNOWN_FIELDS = frozenset(TOP_FIELDS + SERVER_FIELDS + NETWORK_FIELDS)
_CANDIDATE_RE = re.compile(r"[A-Za-z0-9+/]+={0,2}")


def _is_candidate(value) -> bool:
    if not isinstance(value, str):
        return False
    packed = value.replace("\r", "").replace("\n", "").strip()
    return len(packed) >= 60 and _CANDIDATE_RE.fullmatch(packed) is not None


def _decrypt_all_fields(obj):
    """Decrypt every Ultra field blob anywhere in the document."""
    cache: dict[str, str | None] = {}

    def decrypt(value: str, *, required: bool):
        packed = value.replace("\r", "").replace("\n", "").strip()
        if packed not in cache:
            if len(cache) >= MAX_FIELDS:
                raise DecodeError(_ERROR)
            try:
                cache[packed] = open_envelope(packed)
            except DecodeError:
                cache[packed] = None
        plain = cache[packed]
        if plain is None:
            if required:
                raise DecodeError(_ERROR)
            return value
        return plain

    def walk(node, field=""):
        if isinstance(node, dict):
            return {key: walk(value, key) for key, value in node.items()}
        if isinstance(node, list):
            return [walk(value, field) for value in node]
        if _is_candidate(node):
            return decrypt(node, required=field in _KNOWN_FIELDS)
        return node

    return walk(obj)


def run(data: bytes) -> str:
    """Decode .ultra/.ut/.ultratunnel bytes to complete JSON. Fail-closed."""
    try:
        text = shared._bounded(data).decode("utf-8-sig").strip()
        if not text:
            raise DecodeError(_ERROR)
        if not text.startswith("{"):
            compact = "".join(text.split())
            # Exported framing carries one marker letter at index 3, which
            # makes the length % 4 == 1; the internal framing has none.
            # The framing is selected before GCM, never retried on failure.
            remote = len(compact) % 4 == 1
            text = open_envelope(compact, remote=remote)
        obj = json.loads(
            text, object_pairs_hook=shared._unique, parse_constant=shared._constant
        )
        shared._validate(obj)
        if not isinstance(obj, dict) or not obj:
            raise DecodeError(_ERROR)
        result = _decrypt_all_fields(obj)
        shared._validate(result)
        return render(result)
    except DecodeError:
        raise
    except (ValueError, UnicodeError, TypeError, RecursionError) as error:
        raise DecodeError(_ERROR) from error


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("Uso: file_decoder.py archivo.ultra", file=sys.stderr)
        raise SystemExit(2)
    try:
        print(run(Path(sys.argv[1]).read_bytes()))
    except (OSError, DecodeError):
        print(_ERROR, file=sys.stderr)
        raise SystemExit(1) from None
