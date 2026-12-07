#!/usr/bin/env python3
"""TeamHz Plus 16.1 (rx.teamhz.plus) - hexsecure:// text decoder.

Text-bridge adapter over TeamHz_Plus.hexsecure_decode: ChaCha20-
Poly1305 (IETF, nonce 12 + tag 16, Base64url body), key = 32-byte blob
at libhexsecure.so file offset 0x17e5e. Verified against all 6
embedded sample links in libhexsecure.so (plaintexts HexTunnelDevz,
JotchuaDevz19AZ, 9fa7da745d3cec207c43eea95fbc5a3ec82d43b7f0baa4c59edc6730cd19a957
x2, a73f92a1 x2). No real link sample from the app exists yet, so the
end-to-end flow (paste inside the app - the manifest has no
hexsecure:// intent filter and ServersActivity has no file/clipboard
import) is unverified; the codec itself is verified against the
embedded samples.

The plaintext of a hexsecure:// link is an opaque payload (the
embedded samples are short tags/keys, not a JSON profile), so this
adapter returns it verbatim as {"plaintext": ...} (UTF-8 when
possible, Base64 otherwise). Returns None when the text is not a
hexsecure:// link, never a fallback to another format.
"""
from __future__ import annotations

import base64
import json

if __package__:
    from .TeamHz_Plus import hexsecure_decode
else:
    from TeamHz_Plus import hexsecure_decode


def decode_text(text: str, password=None) -> str | None:
    """Decode a hexsecure:// link -> JSON string, else None."""
    if not isinstance(text, str):
        return None
    value = text.strip()
    if not value.lower().startswith("hexsecure://"):
        return None
    try:
        raw = hexsecure_decode(value)
    except (ValueError, RuntimeError):
        return None
    try:
        plaintext = raw.decode("utf-8")
        payload = {"scheme": "hexsecure", "plaintext": plaintext}
    except UnicodeError:
        payload = {"scheme": "hexsecure",
                   "plaintextBase64": base64.b64encode(raw).decode()}
    return json.dumps(payload, ensure_ascii=False, indent=2)


def main() -> int:
    """Local verification CLI only: decode one hexsecure:// link."""
    import sys

    if len(sys.argv) != 2:
        print("usage: text_decoder.py <hexsecure://...>",
              file=sys.stderr)
        return 2
    out = decode_text(sys.argv[1])
    if out is None:
        print("error: not a decodable hexsecure:// link", file=sys.stderr)
        return 1
    print(out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
