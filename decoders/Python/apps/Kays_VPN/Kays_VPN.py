"""Kays VPN 0.1.67/code167 live catalog decoder (offline).

The broker (cloud/web/lib/kays-protocol.mjs) performs every RPC:
boot keys, catalog and one sealed payload2 per plug/server, then
packs {kind:"spdecode-kays-catalog-v1", catalog, payloads, missing,
bootKeys}. This module only turns that bundle into the decrypted,
data-only result document. Requestable entries are never requested
by the broker (not assigned to a fresh device) and stay explicit
payloadMissing with decryptionStatus.complete=false.
"""
from __future__ import annotations

from codec import decode_catalog_bundle


def decode_catalog(raw):
    """Return (document, stats) for the supplied bridge contract."""
    return decode_catalog_bundle(raw)


def decode(raw):
    document, _stats = decode_catalog_bundle(raw)
    return document
