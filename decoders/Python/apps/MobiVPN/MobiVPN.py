#!/usr/bin/env python3
"""MobiVPN 0.0.157 (code 157) — codes.juanscript.vpn.

Text route only: mobi:// v1/v2/v3, decoded by the shared JuanScript
codec (decoders/Python/juanscript.py, extended in CAT 168 for v3
device-lock password suffix and v1 legacy double-base64/SHA-512).
Synthetic round-trips verified; real mobi:// sample still missing.

Live catalog is sealed by a Play Integrity session plus RSA
sealed_connection records (AndroidKeyStore key pair): no bypass,
no fabricated attestation. Catalog state PLAY_INTEGRITY_REQUIRED;
the card stays pending (catalog-provider-policy) until Pedro sends
the catalog from the phone via channel.
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))
from juanscript import run  # noqa: E402,F401


def self_test() -> int:
    import base64
    import gzip
    import hashlib
    import json
    import struct

    from Crypto.Cipher import AES

    import juanscript

    doc = {"server": "mobi.example", "port": 443}

    def container(plain, password):
        salt, nonce = bytes(range(16)), bytes(range(12))
        key = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 120000, dklen=32)
        ct, tag = AES.new(key, AES.MODE_GCM, nonce=nonce).encrypt_and_digest(plain)
        return struct.pack(">I", 16) + salt + struct.pack(">I", 12) + nonce + ct + tag

    def b64u(raw):
        return base64.urlsafe_b64encode(raw).decode().rstrip("=")

    cases = []
    for version, password in (
        (2, juanscript.DEFAULT_PASSWORD),
        (3, juanscript.DEFAULT_PASSWORD + "|device-lock-v3"),
    ):
        payload = b64u(container(gzip.compress(json.dumps(doc).encode()), password))
        cases.append(
            f"mobi://{version}:{payload}."
            + hashlib.sha256(payload.encode()).hexdigest()[:16]
        )
    inner = base64.b64encode(
        container(json.dumps(doc).encode(), juanscript.DEFAULT_PASSWORD)
    ).decode()
    payload = b64u(inner.encode())
    cases.append(f"mobi://{payload}." + hashlib.sha512(payload.encode()).hexdigest())
    ok = all(json.loads(run(case.encode())) == doc for case in cases)
    print("MobiVPN self-test:", "OK 3/3" if ok else "FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    if "--self-test" in sys.argv:
        sys.exit(self_test())
    data = open(sys.argv[1], "rb").read() if len(sys.argv) > 1 else sys.stdin.buffer.read()
    print(run(data))
