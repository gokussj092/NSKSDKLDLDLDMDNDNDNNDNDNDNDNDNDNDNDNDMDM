"""Kays VPN 0.1.67/code167 .kvpn file and kvpn1: text decoder.

Opens v2 (local epoch-0 and server boot-epoch keys), legacy v1 and
KVP3 passphrase exports offline. Local/boot secrets arrive only via
protected server env (see codec.py); device-locked files return an
explicit partial document because the online unlock step cannot run
in the offline worker. KVP3 without/with a wrong passphrase raises
the PASSWORD_REQUIRED / AUTH_FAILED contract via KaysError.code.
"""
from __future__ import annotations

from codec import KaysError, decode_bytes, decode_text as _decode_text


def decode(raw, password=None):
    """Return (document, stats) for the supplied bridge contract.

    Accepts raw .kvpn bytes or kvpn1: sealed text bytes.
    """
    if isinstance(raw, (bytes, bytearray)):
        text = bytes(raw).decode("utf-8-sig", errors="ignore").strip()
        if text.lower().startswith("kvpn1:"):
            return _decode_text(text, password=password)
    return decode_bytes(raw, password=password)


__all__ = ["decode", "KaysError"]
