#!/usr/bin/env python3
"""OpenTunnel 1.1.1/code 61 synthetic tests (revalidation 2026-12-18).

No network, no real credentials: the generate fixtures mirror the live
shapes observed 2026-12-18 (created vs internal_error) with fake pairs.
"""
import base64
import json
import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import file_codec

PUBLIC = {"status": 200, "count": 2, "servers": [
    {"serverName": "DE 1", "premium": 0, "hostname": "ssh-de-1.optnl.com",
     "dnstt": "00", "country": "Germany", "countryCode": "DE",
     "city": "Hesse", "status": 1},
    {"serverName": "US 1", "premium": 0, "hostname": "ssh-us-1.optnl.com",
     "dnstt": "00", "country": "United States", "countryCode": "US",
     "city": "Las Vegas", "status": 1},
]}


def _legacy_seal(plain: bytes, nonce: int = 0x11223344) -> str:
    """Inverse of file_codec.legacy (pf.n framing), for round-trip only."""
    seed = bytes(x ^ 63 for x in [7, 6, 11, 12, 122, 7, 125, 7, 123, 123,
                                  122, 13, 9, 9, 11, 9, 8, 121, 124, 13,
                                  125, 121, 10, 9, 14, 8, 13, 6, 9, 15])
    key = bytearray((i * 29) % 255 + 1 for i in range(32))
    for i, c in enumerate(seed):
        k = key[i % 32]
        key[i % 32] = ((((k >> 5) | (k << 3)) ^ ((i + 7) * c))
                       ^ ((i * 13) % 255)) & 255
    for _ in range(3):
        for i in range(31):
            key[i] = (key[i] ^ ((key[i] % 7) + key[i + 1])) & 255
    body = bytearray()
    for i, p in enumerate(plain):
        x = ((p ^ key[i % 32] ^ ((nonce >> ((i % 4) * 8)) & 255)) & 255)
        x = ((x >> 5) | (x << 3)) & 255
        body.append(x ^ ((i * 7 + 13) & 255))
    raw = struct.pack(">II", nonce, len(plain)) + bytes(body)
    return base64.b64encode(raw).decode()


def test_legacy_roundtrip():
    doc = json.dumps(PUBLIC).encode()
    assert file_codec.legacy(_legacy_seal(doc)) == doc


def test_public_catalog_shape():
    assert PUBLIC["count"] == len(PUBLIC["servers"]) == 2
    assert all("sshUser" not in s and "sshPass" not in s
               for s in PUBLIC["servers"])


def _merge(doc, generate, creds):
    """Python mirror of the staging mergeOpentunnelGenerateResult guard."""
    by_host = {}
    for entry in generate.get("requests", []):
        if isinstance(entry, dict) and entry.get("hostname") \
                and entry["hostname"] not in by_host:
            by_host[entry["hostname"]] = entry
    out = []
    for server in doc["servers"]:
        entry = by_host.get(server["hostname"])
        result = entry.get("result") if entry else None
        if not entry or (isinstance(result, dict) and result.get("error")):
            out.append({**server, "credentialsMissing": True})
        else:
            out.append({**server,
                        "sshUser": entry.get("username") or creds[0],
                        "sshPass": creds[1]})
    return out


def test_merge_created_vs_internal_error():
    creds = ("spdecode-aaaaaa", "spdecode-bbbbbb")
    created = {"requests": [
        {"hostname": s["hostname"], "username": creds[0],
         "result": {"status": "created"}} for s in PUBLIC["servers"]]}
    merged = _merge(PUBLIC, created, creds)
    assert all(s["sshUser"] == creds[0] and s["sshPass"] == creds[1]
               for s in merged)
    # Live 2026-12-18: repeat generate -> internal_error, username echoed.
    repeat = {"requests": [
        {"hostname": s["hostname"], "username": creds[0],
         "result": {"error": "internal_error"}} for s in PUBLIC["servers"]]}
    merged = _merge(PUBLIC, repeat, creds)
    assert all(s.get("credentialsMissing") is True and "sshPass" not in s
               for s in merged)


if __name__ == "__main__":
    test_legacy_roundtrip()
    test_public_catalog_shape()
    test_merge_created_vs_internal_error()
    print("3/3 ok")
