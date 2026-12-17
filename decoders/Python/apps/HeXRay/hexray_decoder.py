#!/usr/bin/env python3
"""SP-DECODE standalone decoder: HeXRay HXRV v3 (.hexray).

Format (reversed from libhexvault.so; verified against a real sample):
  header  : "HXRV\\x03" | salt 24B | masked_params 4B |
            nonce_outer 24B (XChaCha20-Poly1305) | nonce_inner 12B (AES-256-GCM)
  body    : Fisher-Yates-permuted outer ciphertext (incl. 16B Poly1305 tag)
  trailer : HMAC-SHA512 truncated to 32B over everything before it
  params  : masked XOR SHA256(salt)[:4]; high half must be 0x0003,
            low byte = flags (bit0 has_password, bit1 locked)
  keys    : Argon2id(t=2, m=4096 KiB, p=1, len=96) over
            pepper + (":" + password if set), where
            pepper = BLAKE2b-512(embedded_pieces + cert_sha256)[:32]
            and cert_sha256 is the HeXRay APK signing-cert SHA-256.
            Split: AES key | XChaCha key | HMAC key (32B each).
            KDF parameters are fixed by the format, NOT read from the
            file, so a hostile file cannot inflate Argon2 cost.
  plain   : pad_len 1B | pad | gzip_len 4B BE | gzip(JSON) | random tail
            (trailing padding after the gzip stream is part of the
            format in the verified sample and is ignored)

Authentication is real (HMAC + two AEAD tags, constant-time HMAC
compare). Any failure -- wrong magic/version, unknown flags, HMAC or
AEAD mismatch, password-protected file without/with wrong password,
truncation, oversize, non-JSON plaintext -- raises DecodeError with a
generic message and produces no partial output (fail-closed). The
error never says which check failed and never carries input data.

Interface:
    run(data: bytes, password: str = "") -> str
        Complete decoded JSON (every field, original key order,
        ensure_ascii=False, indent=2), including the top-level
        {"v", "createdAt", "profile": {...}} envelope. String fields
        that contain JSON (e.g. profile.rawJson) are preserved
        verbatim, not re-parsed. Raises DecodeError on invalid input.

Dependencies (both already pinned in the SP-DECODE server
requirements.txt; `cryptography` is NOT needed):
    argon2-cffi==25.1.0, pycryptodome==3.23.0
Imported lazily so a missing dependency cannot break module import
for other decoders; it raises RuntimeError naming the package.
"""
from __future__ import annotations

import gzip
import hashlib
import hmac
import io
import json
import struct
from array import array

__all__ = ["run", "DecodeError", "MAX_INPUT_BYTES", "MAX_PLAIN_BYTES"]


class DecodeError(ValueError):
    """Invalid .hexray input. Message is generic: never carries input data."""


MAX_INPUT_BYTES = 8 * 1024 * 1024    # real sample is 943 B
MAX_PLAIN_BYTES = 16 * 1024 * 1024   # cap on gunzipped JSON (zip-bomb guard)
_MIN_INPUT_BYTES = 133               # 69 header + 32 trailer + 2x16 AEAD tags
_HEADER_LEN = 69
_TRAILER_LEN = 32

_CERT_SHA256 = bytes.fromhex(
    "249e5332296b3a7fa0db17f3d28d28c178b881c4accc12e2f539bd6ba807ec91"
)
# Deobfuscated embedded pepper pieces (see hexray-v3 analysis report).
_PEPPER_PIECES = (
    bytes.fromhex("c6418f1952b70e94")
    + bytes.fromhex("73da206be4115c82")
    + bytes.fromhex("39f562ac174d88e0")
    + bytes.fromhex("a40bd35e912f76c8")
    + b"hexray-v3-sig-bind"
)
_ERROR = "Archivo .hexray inválido."


def _unpermute(body: bytearray, seed_hash: bytes) -> None:
    """Reverse the Fisher-Yates shuffle (xorshift64* seeded from header)."""
    state = struct.unpack(">Q", seed_hash[:8])[0]
    mask = (1 << 64) - 1
    targets = array("I", bytes(4 * len(body)))  # compact: 4 B/entry
    for i in range(len(body) - 1, 0, -1):
        state ^= state >> 12
        state ^= (state << 25) & mask
        state ^= state >> 27
        state &= mask
        rand = ((state * 0x2545F4914F6CDD1D) & mask) >> 1
        targets[i] = rand % (i + 1)
    for i in range(1, len(body)):
        j = targets[i]
        body[i], body[j] = body[j], body[i]


def _unique_object(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise DecodeError(_ERROR)
        obj[key] = value
    return obj


def _reject_constant(_value):
    raise DecodeError(_ERROR)


def run(data: bytes, password: str = "") -> str:
    """Decode .hexray file bytes to complete JSON. Fail-closed."""
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise DecodeError(_ERROR)
    if not isinstance(password, str):
        raise DecodeError(_ERROR)
    d = bytes(data)
    if (
        len(d) < _MIN_INPUT_BYTES
        or len(d) > MAX_INPUT_BYTES
        or d[:5] != b"HXRV\x03"
    ):
        raise DecodeError(_ERROR)

    salt, masked = d[5:29], d[29:33]
    nonce_outer, nonce_inner = d[33:57], d[57:69]
    body, trailer = bytearray(d[_HEADER_LEN:-_TRAILER_LEN]), d[-_TRAILER_LEN:]

    params = struct.unpack(">I", masked)[0] ^ struct.unpack(
        ">I", hashlib.sha256(salt).digest()[:4]
    )[0]
    flags = params & 0xFF
    # Version must be 3; only flag bits 0 (has_password) and 1 (locked)
    # are known. Unknown bits mean a format we do not understand.
    if params & 0xFFFF0000 != 0x00030000 or flags & ~0x03:
        raise DecodeError(_ERROR)
    if flags & 0x01 and not password:
        raise DecodeError(_ERROR)  # password-protected; none supplied

    try:
        from argon2.low_level import Type, hash_secret_raw
        from Crypto.Cipher import AES, ChaCha20_Poly1305
    except ImportError as exc:  # deployment error, not a bad file
        raise RuntimeError(
            "Falta una dependencia del decoder .hexray "
            "(argon2-cffi / pycryptodome)."
        ) from exc

    pepper = hashlib.blake2b(_PEPPER_PIECES + _CERT_SHA256, digest_size=64).digest()[:32]
    material = pepper + (b":" + password.encode("utf-8") if password else b"")
    keys = hash_secret_raw(
        secret=material, salt=salt, time_cost=2, memory_cost=4096,
        parallelism=1, hash_len=96, type=Type.ID, version=19,
    )
    k_aes, k_xchacha, k_hmac = keys[:32], keys[32:64], keys[64:]

    expected = hmac.new(k_hmac, d[:-_TRAILER_LEN], hashlib.sha512).digest()[:32]
    if not hmac.compare_digest(expected, trailer):
        raise DecodeError(_ERROR)

    seed = hashlib.blake2b(salt + nonce_outer + k_hmac, digest_size=64).digest()[:32]
    _unpermute(body, seed)
    try:
        outer = ChaCha20_Poly1305.new(key=k_xchacha, nonce=nonce_outer)
        outer.update(d[:5] + salt + masked)            # AAD outer, 33 B
        inner = outer.decrypt_and_verify(bytes(body[:-16]), bytes(body[-16:]))
        if len(inner) < 32:
            raise DecodeError(_ERROR)
        aes = AES.new(k_aes, AES.MODE_GCM, nonce=nonce_inner)
        aes.update(d[:5] + bytes([flags]) + salt)      # AAD inner, 30 B
        plain = aes.decrypt_and_verify(inner[:-16], inner[-16:])
    except DecodeError:
        raise
    except Exception:  # AEAD tag mismatch etc. -- no detail leaks
        raise DecodeError(_ERROR) from None

    if len(plain) < 5:
        raise DecodeError(_ERROR)
    pad = plain[0]
    if 5 + pad > len(plain):
        raise DecodeError(_ERROR)
    gzip_len = struct.unpack(">I", plain[1 + pad:5 + pad])[0]
    gzip_blob = plain[5 + pad:5 + pad + gzip_len]
    if len(gzip_blob) != gzip_len:
        raise DecodeError(_ERROR)
    try:
        with gzip.GzipFile(fileobj=io.BytesIO(gzip_blob)) as gz:
            json_bytes = gz.read(MAX_PLAIN_BYTES + 1)
    except Exception:
        raise DecodeError(_ERROR) from None
    if len(json_bytes) > MAX_PLAIN_BYTES:
        raise DecodeError(_ERROR)

    try:
        obj = json.loads(
            json_bytes.decode("utf-8"),  # strict
            object_pairs_hook=_unique_object,
            parse_constant=_reject_constant,
        )
    except DecodeError:
        raise
    except (UnicodeDecodeError, ValueError, RecursionError):
        raise DecodeError(_ERROR) from None

    if (
        not isinstance(obj, dict)
        or obj.get("v") != 3
        or not isinstance(obj.get("profile"), dict)
        or not obj["profile"]
    ):
        raise DecodeError(_ERROR)

    return json.dumps(obj, ensure_ascii=False, indent=2)


if __name__ == "__main__":
    import sys
    from pathlib import Path

    if len(sys.argv) not in (2, 3):
        print("Uso: hexray_decoder.py archivo.hexray [contraseña]", file=sys.stderr)
        raise SystemExit(2)
    try:
        print(run(Path(sys.argv[1]).read_bytes(),
                  sys.argv[2] if len(sys.argv) == 3 else ""))
    except (OSError, DecodeError) as exc:
        print(str(exc), file=sys.stderr)
        raise SystemExit(1) from None
