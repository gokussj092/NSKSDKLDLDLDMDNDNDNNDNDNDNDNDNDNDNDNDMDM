#!/usr/bin/env python3
"""SP-DECODE standalone decoder: MD PROXY VPN v1.0.8.8 (.mdproxy).

The app declares VIEW content ``.*\\.mdproxy``
(``application/x-mdproxy``). Its export framing and per-field
envelope are the same authenticated Ultra/Sandok scheme already
verified for the live catalog (build 29, base.apk byte-identical
to the integrated sample): exported framing carries one marker
letter at index 3, internal framing has none, plain JSON is
accepted, and EVERY field blob is opened fail-closed with no
field removed and no synthetic field added. This replaces the
frozen C0 ``ultra.py`` route for this suffix only (same precedent
as .ultra/.ut/.ultratunnel in CAT 116); the C0 matrix itself is
not modified. No real exported .mdproxy sample yet: synthetic
golden round-trip only, pending a real sample.

Interface: run(data: bytes) -> str (complete decoded JSON).
"""
from __future__ import annotations

import sys
from pathlib import Path

if __package__:
    from ..Ultra_Tunnel.file_decoder import DecodeError, MAX_BYTES, run
else:
    sys.path.insert(0, str(Path(__file__).resolve().parents[4]))
    from decoders.Python.apps.Ultra_Tunnel.file_decoder import (  # noqa: E402
        DecodeError, MAX_BYTES, run)

__all__ = ["run", "DecodeError", "MAX_BYTES"]

if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("Uso: file_decoder.py archivo.mdproxy", file=sys.stderr)
        raise SystemExit(2)
    try:
        print(run(Path(sys.argv[1]).read_bytes()))
    except (OSError, DecodeError):
        print("Archivo MD PROXY VPN inválido o incompatible.", file=sys.stderr)
        raise SystemExit(1) from None
