#!/usr/bin/env python3
"""NUR encrypted server-catalog parser. Processes provided bytes only.

The future remote fetcher/SSRF policy is NOT part of this worker (C3).
Uses the exact authenticated envelope and nested-field method of .solid.
CAT 164 (v1.0.8.8/code 138 revalidation): fields open in parallel
(workers=4, strict=False, same as the supplied StrongTeam-family
catalogs); the live Version 5.54 catalog (40 servers / 900 networks,
4,862 field envelopes) and the bundled Version 3.95 asset (56/859,
4,513 envelopes) both open complete with 0 sealed. A future sealed
field is reported through decryptionStatus (honest partial, labelled
"(Parcial)") instead of failing the whole catalog.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

from decoders.Python.nur_tunnel_solid import _open, _text, decode_fields, DecodeError

def decode_catalog(payload: bytes) -> dict:
    clear, _ = _open(_text(payload))
    try:
        obj = json.loads(clear)
    except (ValueError, RecursionError):
        raise DecodeError("INVALID_JSON", "Invalid authenticated catalog.") from None
    if (not isinstance(obj, dict)
        or not isinstance(obj.get("Version"), str)
        or not isinstance(obj.get("Servers"), list)
        or not isinstance(obj.get("Networks"), list)
        or not all(isinstance(entry, dict) for entry in obj["Servers"] + obj["Networks"])):
        raise DecodeError("WRONG_DOCUMENT", "Expected NUR server catalog.")
    result, stats = decode_fields(obj, workers=4, strict=False)
    if stats["failed"]:
        result = dict(result)
        result["decryptionStatus"] = {
            "complete": False,
            "unresolvedFields": stats["failed"],
            "locations": stats["failed_fields"],
        }
    return result

def main() -> int:
    if len(sys.argv) != 2:
        return 2
    try:
        data = Path(sys.argv[1]).read_bytes()
        clear = decode_catalog(data)
    except (DecodeError, OSError):
        return 1
    sys.stdout.write(json.dumps(clear, indent=2, ensure_ascii=False) + "\n")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
