#!/usr/bin/env python3
"""Synthetic tests for Big Boss VPN "BigBoss_3" (code 32) (no network, no real sample).

Run: python3 -m pytest test_big_boss_vpn.py  (or plain python3: the
__main__ runner executes every test_* and prints OK).
Envelope tests need the fast path (argon2-cffi + PyCryptodome,
Argon2id m=65536 KiB p=4); without it they are skipped, never faked.
"""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import Big_Boss_VPN as cat
import Big_Boss_VPN_archivos as fil

PROFILE = {"Name": "Test", "TunnelType": "SSH",
           "Payload": "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n",
           "SNI": "example.com"}


def _seal(doc, password):
    return fil._encrypt_blob(json.dumps(doc).encode("utf-8"), password,
                             os.urandom(16), os.urandom(12))


def test_file_export_roundtrip():
    if not fil._FAST_CRYPTO:
        return
    doc, key = fil.decode_with_key(_seal(PROFILE, fil.KEY))
    assert key == "FILE" and doc == PROFILE


def test_file_marker_tolerated():
    if not fil._FAST_CRYPTO:
        return
    blob = _seal(PROFILE, fil.KEY)
    doc, key = fil.decode_with_key(blob[:3] + "Q" + blob[3:])
    assert key == "FILE" and doc == PROFILE


def test_plain_json():
    doc, key = fil.decode_with_key(json.dumps(PROFILE))
    assert key == "plain" and doc == PROFILE


def test_catalog_envelope_roundtrip():
    if not cat._FAST_CRYPTO:
        return
    catalog = {"Version": "9.99", "Servers": [{"Name": "s"}], "Networks": []}
    doc, key, _fd, _stats = cat.decode_with_key(_seal(catalog, cat.KEY))
    assert key == "FILE" and doc == catalog


def test_inner_field_decoded_in_file():
    if not fil._FAST_CRYPTO:
        return
    inner = fil._encrypt_blob(b"example.com", fil.KEY,
                              os.urandom(16), os.urandom(12))
    doc = fil.decode(_seal({"Name": "T", "SNI": inner}, fil.KEY))
    assert doc == {"Name": "T", "SNI": "example.com"}


def test_generic_scan_counts_sealed():
    if not cat._FAST_CRYPTO:
        return
    good = cat._encrypt_blob(b"host.example", cat.KEY,
                             os.urandom(16), os.urandom(12))
    sealed = cat._encrypt_blob(b"host.example", b"not-the-app-key",
                               os.urandom(16), os.urandom(12))
    doc = {"Version": "1", "Servers": [{"ServerIPHost": good, "NewField": sealed}],
           "Networks": []}
    out, stats = cat.decode_fields(doc, strict=False)
    assert out["Servers"][0]["ServerIPHost"] == "host.example"
    assert out["Servers"][0]["NewField"] == sealed  # kept verbatim
    assert stats["decoded"] == 1 and stats["failed"] == 1
    assert stats["failed_fields"] == ["Servers[0].NewField"]


def test_empty_field_envelope_scanned():
    if not cat._FAST_CRYPTO:
        return
    # Real asset has 104-char field envelopes (empty plaintext: salt16 +
    # nonce12 + tag16 + HMAC32 = 76 raw bytes); no length exclusion.
    inner = cat._encrypt_blob(b"", cat.KEY, os.urandom(16), os.urandom(12))
    assert len(inner) == 104
    doc = {"Version": "1", "Servers": [{"V2rayUUID": inner}], "Networks": []}
    out, stats = cat.decode_fields(doc, strict=False)
    assert out["Servers"][0]["V2rayUUID"] == ""
    assert stats["decoded"] == 1 and stats["failed"] == 0


def test_asset_self_test_counts():
    if not cat._FAST_CRYPTO:
        return
    asset = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                         "configfile.json")
    with open(asset, "rb") as fh:
        doc, key, _fd, _stats = cat.decode_with_key(fh.read())
    assert key == "FILE" and doc["Version"] == "1.26"
    assert len(doc["Servers"]) == 1 and len(doc["Networks"]) == 9


if __name__ == "__main__":
    for name, fn in sorted(list(globals().items())):
        if name.startswith("test_"):
            fn()
            print(name, "OK")
    print("ALL OK")
