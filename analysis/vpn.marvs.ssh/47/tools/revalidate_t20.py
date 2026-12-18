#!/usr/bin/env python3
"""Revalidate Marvs SSH / T20-VPN (vpn.marvs.ssh code 47) counts only.

Fetches the live catalog through the app decoder, opens every field
envelope with the generic recursive scan, and prints counts/hashes
only -- never credential values, never the decoded document.
Requires argon2-cffi + PyCryptodome (fast path).
"""
import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[4]
sys.path.insert(0, str(ROOT / "decoders/Python/apps/Marvs_SSH"))
import Marvs_SSH as module  # noqa: E402


def main() -> int:
    raw = module.fetch_catalog()
    doc, key = module.decode_with_key(raw)
    decoded, stats = module.decode_fields(doc, workers=4, strict=False)
    print(json.dumps({
        "raw_bytes": len(raw),
        "raw_sha256": hashlib.sha256(raw).hexdigest(),
        "envelope_key": key,
        "catalog_version": decoded.get("Version"),
        "servers": len(decoded.get("Servers", [])),
        "networks": len(decoded.get("Networks", [])),
        "field_stats": stats,
    }, ensure_ascii=False))
    return 0 if stats["failed"] == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
