#!/usr/bin/env python3
"""SSH T PROJECT / ZR CONECTA VPN shared vt:// text route (CAT 164).

Supplied fileModule for the ssh-t-project entry: TEXT_ROUTES matches
vt:// and vtunnel:// here; codec.decode_text tries the SSH T PROJECT
env key first, then the ZR CONECTA app-embedded key, so one registered
prefix serves both apps without duplication.
"""
from __future__ import annotations

if __package__:
    from .codec import decode_text
else:
    from codec import decode_text

__all__ = ["decode_text"]
