#!/usr/bin/env python3
"""Fat Tunnel Lite .fat file decoder (vpn.jx.strongudp, Fat V1.12).

Format verified in the APK (manifest: ConfigFileParser, mimeType
application/x-fat / application/octet-stream, scheme content,
pathPattern .*\\.fat): one line of Base64 -> salt[16] || nonce[12] ||
ciphertext || tag[16] -> Argon2id (t=3, m=8192 KiB, p=1, 32 B) ->
AES-256-GCM (AAD = salt) -> JSON UTF-8 of one Networks profile.
Export uses the current format password; import tries current first and
falls back to the legacy password (older files). Inner field envelopes
inside the profile (same layout, legacy password) are opened too, so the
returned JSON is complete and clear; every key is preserved. Plain-JSON
profiles are accepted as a fallback. No exporter password, HWID or
operator lock exists in this format.

No real exported .fat sample was available on 2026-12-18: both passwords
and the layout are verified against real app payloads in the same format
(live catalog + bundled asset + 702/702 inner field envelopes), and the
synthetic round-trip in test_fat_tunnel_lite.py seals with the real
method. realFileSampleVerified stays false in manifest.json.
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from Fat_Tunnel_Lite import (  # noqa: E402
    CATALOG_PASSWORD, BUNDLED_PASSWORD, DecodeError, MAX_BYTES,
    _encrypt_blob, _text, count_fields, decode_fields, open_envelope_text,
)

__all__ = ["decode", "decode_with_stats", "run", "DecodeError",
           "CATALOG_PASSWORD", "BUNDLED_PASSWORD", "_encrypt_blob"]


def decode_with_stats(data, *, fields: bool = True):
    """Complete clear profile dict + inner-field stats."""
    text = _text(data)
    if text.startswith("{"):
        try:
            doc = json.loads(text)
        except ValueError as exc:
            raise DecodeError("FORMAT_ERROR", "El perfil no es JSON válido.") from exc
        source = "plain"
    else:
        # Current password first (export), legacy fallback (older files):
        # open_envelope_text tries them in this order.
        plaintext = open_envelope_text(
            text, passwords=(CATALOG_PASSWORD, BUNDLED_PASSWORD))
        try:
            doc = json.loads(plaintext.decode("utf-8"))
        except (UnicodeError, ValueError) as exc:
            raise DecodeError("FORMAT_ERROR",
                              "El perfil descifrado no es JSON UTF-8.") from exc
        source = "envelope"
    if not isinstance(doc, dict) or not doc:
        raise DecodeError("FORMAT_ERROR", "Se esperaba un perfil JSON (objeto).")
    if fields:
        doc, stats = decode_fields(doc)
    else:
        stats = {"field_candidates": 0, "field_opened": 0,
                 "field_sealed": 0, "field_unique": 0, "fields_skipped": True}
    stats["source"] = source
    return doc, stats


def decode(data, *, fields: bool = True) -> dict:
    return decode_with_stats(data, fields=fields)[0]


def summary(doc: dict, stats: dict | None = None) -> dict:
    result = {"keys": list(doc.keys()),
              "field_occurrences": count_fields(doc)}
    if stats is not None:
        result["fields"] = stats
    return result


def run(data) -> str | None:
    """Worker contract: complete JSON text, or None if not a .fat profile."""
    try:
        doc = decode(data)
    except Exception:
        return None
    return json.dumps(doc, ensure_ascii=False, allow_nan=False)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("file", nargs="?", type=Path, help="Archivo .fat")
    source.add_argument("--stdin", action="store_true")
    parser.add_argument("--summary", action="store_true",
                        help="Solo claves y recuentos, sin valores")
    parser.add_argument("--no-fields", action="store_true")
    parser.add_argument("-o", "--output", type=Path,
                        help="Guardar JSON completo; no sobrescribe")
    args = parser.parse_args(argv)
    try:
        raw = sys.stdin.buffer.read(MAX_BYTES + 1) if args.stdin \
            else args.file.read_bytes()
        doc, stats = decode_with_stats(raw, fields=not args.no_fields)
        rendered = json.dumps(summary(doc, stats) if args.summary else doc,
                              ensure_ascii=False, indent=2,
                              allow_nan=False) + "\n"
        if args.output:
            with open(args.output, "x", encoding="utf-8") as handle:
                handle.write(rendered)
            os.chmod(args.output, 0o600)
        else:
            sys.stdout.write(rendered)
        return 0
    except DecodeError as exc:
        print(json.dumps({"error": exc.code, "message": str(exc)},
                         ensure_ascii=False), file=sys.stderr)
        return 1
    except OSError:
        print(json.dumps({"error": "IO_ERROR",
                          "message": "No se pudo leer o escribir el archivo."}),
              file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
