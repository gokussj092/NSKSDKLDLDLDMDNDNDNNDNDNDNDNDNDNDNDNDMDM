"""Synthetic tests for the Katiba VPN decoder (no live network,
no real catalog values). Run with argon2-cffi + pycryptodome.

CAT 135 revalidation (2026-12-18, same v1.11.06.1/code 14 build):
live v1.13, 95 servers/236 networks, 1,240/1,261 blob fields open,
same 21 sealed values in 15 networks - partial honest. The field
scan is generic recursive (no field-name whitelist); sealed values
are kept verbatim and reported by location only.
"""
import json
import os
import sys

sys.path.insert(0, os.path.join(
    os.path.dirname(__file__), "..", "decoders", "Python", "apps",
    "KatibaVPN"))

import katiba  # noqa: E402


def test_file_envelope_round_trip():
    sample = json.dumps({"Name": "synthetic", "TunnelType": "V2ray"})
    blob = katiba._encrypt_raw(sample.encode(), katiba.FILE_PASSWORD)
    assert katiba.decrypt_file(blob).decode() == sample


def test_catalog_envelope_inserted_letter():
    sample = b'{"Version":"test","Servers":[],"Networks":[]}'
    blob = katiba._encrypt_raw(sample, katiba.CATALOG_PASSWORD)
    inserted = blob[:3] + "X" + blob[3:]
    assert katiba.decrypt_catalog(inserted) == sample


def test_catalog_full_counts_sealed_honestly():
    field = katiba._encrypt_raw(b"example.invalid", katiba.FILE_PASSWORD)
    catalog, failures = katiba.decrypt_catalog_full({
        "Version": "test",
        "Servers": [{"ServerIPHost": field, "Name": "plain-name"}],
        "Networks": [{"CustomProxy": "x" * 40, "SNI": "plain.example"}],
    })
    assert catalog["Servers"][0]["ServerIPHost"] == "example.invalid"
    assert catalog["Servers"][0]["Name"] == "plain-name"
    assert catalog["Networks"][0]["SNI"] == "plain.example"
    assert catalog["Networks"][0]["CustomProxy"] == "x" * 40
    assert [loc for loc, _raw in failures] == ["Networks[0].CustomProxy"]


def test_catalog_full_generic_scan_unknown_fields():
    # No whitelist: a field name the decoder has never seen still opens.
    field = katiba._encrypt_raw(b"generic.invalid", katiba.FILE_PASSWORD)
    catalog, failures = katiba.decrypt_catalog_full({
        "Servers": [{"BrandNewField": field}],
        "Networks": [{"Nested": {"DeepField": field}}],
    })
    assert catalog["Servers"][0]["BrandNewField"] == "generic.invalid"
    assert catalog["Networks"][0]["Nested"]["DeepField"] == "generic.invalid"
    assert failures == []


def test_short_blob_is_sealed_not_crash():
    # 28 raw bytes (salt+nonce only) cannot fit the envelope layout;
    # such values exist verbatim in the live catalog.
    import base64
    blob = base64.b64encode(b"\x00" * 28).decode()
    _catalog, failures = katiba.decrypt_catalog_full(
        {"Networks": [{"CustomProxy": blob}]})
    assert [loc for loc, _raw in failures] == ["Networks[0].CustomProxy"]
