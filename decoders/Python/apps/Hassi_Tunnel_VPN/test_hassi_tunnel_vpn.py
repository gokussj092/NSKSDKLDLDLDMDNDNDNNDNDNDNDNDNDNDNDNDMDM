#!/usr/bin/env python3
"""Synthetic tests for Hassi Tunnel VPN "Hassi v4" (code 34) (no network, no real sample).

Run: python3 -m pytest test_hassi_tunnel_vpn.py  (or plain python3: the
__main__ runner executes every test_* and prints OK).
Field-envelope tests need the fast path (argon2-cffi + PyCryptodome);
without it they are skipped, never faked.
"""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import Hassi_Tunnel_VPN as cat
import Hassi_Tunnel_VPN_archivos as fil

PROFILE = {"Name": "Test", "TunnelType": "SSH",
           "Payload": "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n",
           "SNI": "example.com"}


def _seal(doc, password):
    return fil._encrypt_blob(json.dumps(doc).encode("utf-8"), password,
                             os.urandom(16), os.urandom(12))


def test_file_export_roundtrip():
    doc, key = fil.decode_with_key(_seal(PROFILE, fil.KEY_LIVE))
    assert key == "FILE" and doc == PROFILE


def test_file_marker_export():
    blob = _seal(PROFILE, fil.KEY_LIVE)
    doc, key = fil.decode_with_key(blob[:3] + "Q" + blob[3:])
    assert key == "FILE" and doc == PROFILE


def test_file_field_fallback_and_plain_json():
    doc, key = fil.decode_with_key(_seal(PROFILE, fil.KEY_FIELD))
    assert key == "FIELD" and doc == PROFILE
    doc, key = fil.decode_with_key(json.dumps(PROFILE))
    assert key == "plain" and doc == PROFILE


def test_catalog_envelope_roundtrip():
    catalog = {"Version": "9.99", "Servers": [{"Name": "s"}], "Networks": []}
    doc, key, _fd, _stats = cat.decode_with_key(_seal(catalog, cat.KEY_LIVE))
    assert key == "FILE" and doc == catalog
    doc, key, _fd, _stats = cat.decode_with_key(_seal(catalog, cat.KEY_FIELD))
    assert key == "FIELD" and doc == catalog


def test_inner_field_decoded_in_file():
    if not fil._FAST_CRYPTO:
        return
    inner = fil._encrypt_blob(b"example.com", fil.KEY_FIELD,
                              os.urandom(16), os.urandom(12))
    doc = fil.decode(_seal({"Name": "T", "SNI": inner}, fil.KEY_LIVE))
    assert doc == {"Name": "T", "SNI": "example.com"}


def test_generic_scan_counts_sealed():
    if not cat._FAST_CRYPTO:
        return
    good = cat._encrypt_blob(b"host.example", cat.KEY_FIELD,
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


def test_short_v2rayuuid_envelope_scanned():
    if not cat._FAST_CRYPTO:
        return
    # Real live catalog has 95 short 60-char field envelopes; no length exclusion beyond the 60-char envelope floor.
    inner = cat._encrypt_blob(b"x", cat.KEY_FIELD,
                              os.urandom(16), os.urandom(12))
    assert len(inner) == 60
    doc = {"Version": "1", "Servers": [{"V2rayUUID": inner}], "Networks": []}
    out, stats = cat.decode_fields(doc, strict=False)
    assert out["Servers"][0]["V2rayUUID"] == "x"
    assert stats["decoded"] == 1 and stats["failed"] == 0


def test_asset_self_test_counts():
    asset = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                         "configfile.json")
    with open(asset, "rb") as fh:
        doc, key, _fd, _stats = cat.decode_with_key(fh.read())
    assert key == "FIELD" and doc["Version"] == "1.01"
    assert len(doc["Servers"]) == 1 and len(doc["Networks"]) == 66


if __name__ == "__main__":
    for name, fn in sorted(list(globals().items())):
        if name.startswith("test_"):
            fn()
            print(name, "OK")
    print("ALL OK")
