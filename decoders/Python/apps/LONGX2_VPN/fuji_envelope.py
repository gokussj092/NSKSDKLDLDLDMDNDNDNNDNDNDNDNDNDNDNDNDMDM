#!/usr/bin/env python3
"""LONGX2 VPN 4.1 "Fuji" share envelope (package ``com.long2x.vpn``,
versionCode 25).

Reverse-engineered from the authorized APK (see the expediente at
``analysis/com.long2x.vpn/25/``). The app ships one envelope family with
three descriptors that differ only in constants; the cryptographic
construction is identical for all three:

    KDF       key   = SHA-256(secret ∥ keyInfo ∥ salt), then SHA-256
                      iterated ``iters - 1`` more times.
    MAC       tag   = SHA-256(key ∥ tagInfo ∥ salt ∥ ciphertext)[:tagLen]
                      (encrypt-then-MAC; verified BEFORE decryption).
    keystream block = SHA-256(key ∥ ksInfo ∥ [salt] ∥ counter) per 32-byte
                      block, XORed with the ciphertext. ``counter`` is a
                      4-byte big-endian or little-endian block index.
    envelope        = magic(4) ∥ version(1) ∥ flags(1) ∥ salt ∥ tag ∥ ct
                      flags bit0 set => the plaintext is raw-zlib DEFLATE.

The three descriptors (verbatim from the app's ``Lol`` / ``Lnl`` classes):

    FJC1  clipboard / ``longx2://`` text share   salt 12  tag 12  iters 16000
    FJF1  ``.fj`` file share                     salt 24  tag 32  iters 24000
    FUJI  app / catalog ("FUJI CONFIG") share    salt 16  tag 16  iters 10000

IMPORTANT (evidence policy): the embedded ``secret`` strings are STATIC,
compiled-in keys. The MAC therefore provides integrity / tamper-evidence
of the share only. It is NOT connection authentication and NOT a
per-user or per-device secret; anyone with the app can forge a valid
envelope. See the HMAC audit in the expediente.

Verification status:
  * FJC1  VERIFIED_REAL     — a real ``longx2://`` link supplied by the
                              owner decodes and its MAC verifies.
  * FJF1  VERIFIED_REAL     — three real ``.fj`` files from the public
                              catalog repo history (trojan/vmess/wireguard
                              SG, 2026-12-06) decode and their MACs verify.
  * FUJI  OBSERVED_FROM_CODE — constants read from the APK; validated by
                              synthetic encode→decode round-trip only
                              (no real catalog / FUJI CONFIG sample).

Pure standard library (hashlib, zlib, base64, hmac, struct). No network.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import struct
import zlib
from dataclasses import dataclass

# ---------------------------------------------------------------------------
# Limits
# ---------------------------------------------------------------------------

MAX_BYTES = 8 * 1024 * 1024          # cap on any envelope / armored blob
MAX_PLAINTEXT = 16 * 1024 * 1024     # cap on the inflated plaintext

TEXT_SCHEME = "longx2://"
ARMOR_BEGIN = "-----BEGIN FUJI CONFIG-----"
ARMOR_END = "-----END FUJI CONFIG-----"


class FujiError(ValueError):
    """Envelope decode failure. ``code`` is a stable worker code:

    ``NOT_FUJI`` (no descriptor matched the magic / length),
    ``AUTH_FAILED`` (the MAC did not verify — tampered or corrupt),
    ``DECODE_FAILED`` (structurally valid but the plaintext is broken).
    """

    def __init__(self, message: str, code: str = "DECODE_FAILED") -> None:
        super().__init__(message)
        self.code = code


@dataclass(frozen=True)
class Descriptor:
    magic: bytes          # 4-byte header magic (f)
    salt_len: int         # a
    tag_len: int          # b
    iters: int            # c
    counter_le: bool      # d  (False => big-endian counter, True => little)
    salt_in_ks: bool      # e  (salt folded into the keystream hash)
    secret: bytes         # g  (STATIC embedded key)
    key_info: bytes       # h
    ks_info: bytes        # i
    tag_info: bytes       # j
    versions: tuple[int, ...]


# Exact constants from Lol.<clinit> in the authorized APK. secret/key_info/
# ks_info/tag_info are UTF-8 (da.a); the magic is the file charset (da.b),
# ASCII here. Do not change these: they are the app's compiled-in values.
FJC1 = Descriptor(
    magic=b"FJC1", salt_len=12, tag_len=12, iters=16000,
    counter_le=False, salt_in_ks=False,
    secret=b"fuji-share-clipboard-key-v1-do-not-change",
    key_info=b"fuji-clip-key-v1", ks_info=b"fuji-clip-ks-v1",
    tag_info=b"fuji-clip-tag-v1", versions=(1,),
)
FJF1 = Descriptor(
    magic=b"FJF1", salt_len=24, tag_len=32, iters=24000,
    counter_le=True, salt_in_ks=True,
    secret=b"fuji-share-file-key-v1-do-not-change",
    key_info=b"fuji-file-key-v1", ks_info=b"fuji-file-ks-v1",
    tag_info=b"fuji-file-tag-v1", versions=(1,),
)
FUJI = Descriptor(
    magic=b"FUJI", salt_len=16, tag_len=16, iters=10000,
    counter_le=False, salt_in_ks=False,
    secret=b"fuji-vpn-shared-app-key-v1-do-not-change",
    key_info=b"fuji-key-v1", ks_info=b"fuji-ks-v1",
    tag_info=b"fuji-tag-v1", versions=(1, 2),
)

# Same order the app's Lol.c() scans: FJC1, FJF1, FUJI.
DESCRIPTORS = (FJC1, FJF1, FUJI)
BY_MAGIC = {d.magic: d for d in DESCRIPTORS}
HEADER_LEN = 6  # magic(4) + version(1) + flags(1)


# ---------------------------------------------------------------------------
# Primitives (Lol.b / Lol.a / Lol.d)
# ---------------------------------------------------------------------------

def derive_key(d: Descriptor, salt: bytes) -> bytes:
    """KDF (Lol.b): SHA-256(secret ∥ keyInfo ∥ salt) iterated ``iters``."""
    value = hashlib.sha256(d.secret + d.key_info + salt).digest()
    for _ in range(d.iters - 1):
        value = hashlib.sha256(value).digest()
    return value


def compute_tag(d: Descriptor, key: bytes, salt: bytes, ciphertext: bytes) -> bytes:
    """MAC (Lol.a): SHA-256(key ∥ tagInfo ∥ salt ∥ ct)[:tagLen].

    The app extends the digest by re-hashing only when ``tagLen`` > 32;
    none of the three descriptors reach that branch (max tag is 32).
    """
    digest = hashlib.sha256(key + d.tag_info + salt + ciphertext).digest()
    while len(digest) < d.tag_len:
        digest = digest + hashlib.sha256(digest + d.tag_info).digest()
    return digest[: d.tag_len]


def keystream_xor(d: Descriptor, key: bytes, salt: bytes, data: bytes) -> bytes:
    """Stream cipher (Lol.d): XOR ``data`` with a SHA-256 counter stream."""
    out = bytearray(len(data))
    offset = 0
    index = 0
    while offset < len(data):
        h = hashlib.sha256()
        h.update(key)
        h.update(d.ks_info)
        if d.salt_in_ks:
            h.update(salt)
        if d.counter_le:
            h.update(struct.pack("<I", index & 0xFFFFFFFF))
        else:
            h.update(struct.pack(">I", index & 0xFFFFFFFF))
        block = h.digest()
        chunk = min(32, len(data) - offset)
        for k in range(chunk):
            out[offset + k] = data[offset + k] ^ block[k]
        offset += chunk
        index += 1
    return bytes(out)


# ---------------------------------------------------------------------------
# Envelope decode / encode
# ---------------------------------------------------------------------------

def match_descriptor(blob: bytes) -> Descriptor | None:
    """Find the descriptor whose magic / version / length fits ``blob``
    (Lol.c). Returns None when none matches."""
    for d in DESCRIPTORS:
        if len(blob) >= HEADER_LEN + d.salt_len + d.tag_len and blob[:4] == d.magic:
            if blob[4] in d.versions:
                return d
    return None


def decode_envelope(blob: bytes) -> bytes:
    """Decode one binary Fuji envelope to its plaintext bytes.

    Raises :class:`FujiError` (``NOT_FUJI`` / ``AUTH_FAILED`` /
    ``DECODE_FAILED``). The MAC is always verified before decryption.
    """
    if not isinstance(blob, (bytes, bytearray)):
        raise FujiError("envelope must be bytes", code="NOT_FUJI")
    if not blob or len(blob) > MAX_BYTES:
        raise FujiError("empty or oversize envelope", code="NOT_FUJI")
    d = match_descriptor(blob)
    if d is None:
        raise FujiError("not a Fuji envelope", code="NOT_FUJI")
    flags = blob[5]
    start = HEADER_LEN
    salt = blob[start: start + d.salt_len]
    tag = blob[start + d.salt_len: start + d.salt_len + d.tag_len]
    ciphertext = blob[start + d.salt_len + d.tag_len:]
    key = derive_key(d, salt)
    if not hmac.compare_digest(compute_tag(d, key, salt, ciphertext), tag):
        raise FujiError("Fuji envelope MAC did not verify", code="AUTH_FAILED")
    plaintext = keystream_xor(d, key, salt, ciphertext)
    if flags & 1:
        try:
            plaintext = zlib.decompressobj().decompress(plaintext, MAX_PLAINTEXT + 1)
        except zlib.error as exc:
            raise FujiError(f"Fuji inflate failed: {exc}") from None
        if len(plaintext) > MAX_PLAINTEXT:
            raise FujiError("Fuji plaintext exceeds size limit")
    return plaintext


def encode_envelope(d: Descriptor, plaintext: bytes, *, salt: bytes,
                    version: int = 1, deflate: bool | None = None) -> bytes:
    """Build one Fuji envelope (inverse of :func:`decode_envelope`).

    Used only to generate synthetic round-trip fixtures/tests; the app
    itself encodes FJC1 (text) and FJF1 (file) shares. ``deflate=None``
    mirrors the app heuristic (compress only when the input is >= 96
    bytes and the compressed form is smaller).
    """
    if len(salt) != d.salt_len:
        raise ValueError(f"{d.magic!r} needs a {d.salt_len}-byte salt")
    if version not in d.versions:
        raise ValueError(f"{d.magic!r} version must be one of {d.versions}")
    body = plaintext
    flags = 0
    if deflate is None:
        if len(plaintext) >= 96:
            packed = zlib.compress(plaintext, 9)
            if len(packed) < len(plaintext):
                body, flags = packed, 1
    elif deflate:
        body, flags = zlib.compress(plaintext, 9), 1
    key = derive_key(d, salt)
    ciphertext = keystream_xor(d, key, salt, body)
    tag = compute_tag(d, key, salt, ciphertext)
    return d.magic + bytes((version, flags)) + salt + tag + ciphertext


# ---------------------------------------------------------------------------
# Text transport (Se.j): base64, longx2:// prefix, FUJI CONFIG armor
# ---------------------------------------------------------------------------

def _b64_any(text: str) -> bytes:
    """Android ``Base64.decode(flag 11)`` (URL_SAFE|NO_WRAP|NO_PADDING)
    first, then ``flag 3`` (standard, NO_WRAP|NO_PADDING) as the app does."""
    cleaned = "".join(text.split())
    padded = cleaned + "=" * (-len(cleaned) % 4)
    try:
        return base64.urlsafe_b64decode(padded)
    except Exception:  # noqa: BLE001 - mirror the app's flag-11 -> flag-3 fallback
        return base64.b64decode(padded)


def unwrap_text(text: str) -> bytes:
    """Turn any of the app's text share forms into the raw envelope bytes.

    Accepts ``longx2://<b64>``, a ``-----BEGIN FUJI CONFIG-----`` armored
    block, or a bare Base64 envelope. Raises :class:`FujiError`
    (``NOT_FUJI``) when the text is not a recognizable Fuji share.
    """
    if not isinstance(text, str):
        raise FujiError("text share must be a string", code="NOT_FUJI")
    value = text.strip()
    if not value:
        raise FujiError("empty text share", code="NOT_FUJI")
    lowered = value.lower()
    if lowered.startswith(TEXT_SCHEME):
        return _b64_any(value[len(TEXT_SCHEME):])
    if ARMOR_BEGIN in value and ARMOR_END in value:
        inner = value[value.index(ARMOR_BEGIN) + len(ARMOR_BEGIN): value.index(ARMOR_END)]
        return _b64_any(inner)
    # Bare Base64 envelope (e.g. a catalog blob fetched out of band).
    try:
        return _b64_any(value)
    except Exception:  # noqa: BLE001
        raise FujiError("not a Fuji text share", code="NOT_FUJI") from None


def is_text_share(text: str) -> bool:
    """True when ``text`` looks like a LONGX2 text share (prefix/armor)."""
    if not isinstance(text, str):
        return False
    value = text.strip()
    return value.lower().startswith(TEXT_SCHEME) or (
        ARMOR_BEGIN in value and ARMOR_END in value
    )


def decode_text_blob(text: str) -> tuple[Descriptor, bytes]:
    """Decode a text share to ``(descriptor, plaintext)``."""
    blob = unwrap_text(text)
    d = match_descriptor(blob)
    if d is None:
        raise FujiError("not a Fuji text share", code="NOT_FUJI")
    return d, decode_envelope(blob)
