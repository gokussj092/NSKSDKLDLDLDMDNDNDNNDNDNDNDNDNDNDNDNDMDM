#!/usr/bin/env python3
"""SSH Tunnel 4.7 (.sshtun file) decoder.

com.coldplay.sshtunnel has no server catalog: profiles are created by
the user and shared as an encrypted file or a one-time cloud link, so
this is a file-only decoder (no catalog card).

  File envelope (C1994ue.h in the APK, export "Encrypted file,
  protected by a passphrase"; the passphrase is chosen by the exporter
  and sent separately from the file, minimum 12 characters, 16 when
  locked):

      "SSHT" | version(1)=2 | kdf(1)=1 | memory KiB(4, BE)=65536
             | iterations(1)=6 | parallelism(1)=2
             | salt(16) | nonce(12)
             | AES-256-GCM ciphertext+tag, AAD = the 40-byte header
      key = Argon2id(passphrase UTF-8, salt, t, m, p, 32, v=19)
      plaintext = JSON {"v":2,"name":...,"locked":bool,
      "expires":epoch ms,"created":epoch ms,"fields":{...}}
      space-padded to a multiple of 1024 bytes. Returned whole,
      no field removed or left encrypted.

  Device-bound variant: an optional outer "SSHD" wrap (AbstractC0197Hi)
  encrypts the SSHT envelope for one recipient device (RSA-wrapped
  random AES key, private key in that phone's KeyStore). Those files
  cannot be opened here and return an honest unsupported-variant
  result; they are never guessed at.

  Cloud links (https://vpn.playsmarty.uk/c/<token>#<key>, CAT 176)
  are claimed by the server/bot broker, never here: claim reserves
  the SSHT envelope, this decoder opens it with the fragment key as
  the passphrase, and only a successful decode completes (burns)
  the one-time link; failures cancel the reservation. Device-bound
  links (hardware attestation / SSHD wrap) stay UNSUPPORTED_VARIANT.
  No network in this decoder.

Dependencies (already in the worker requirements, same as HeXRay):
argon2-cffi, pycryptodome (cryptography accepted as fallback).
"""
import json
import struct

MAX_INPUT_BYTES = 131072 + 291  # app cap: SSHT <= 131072, SSHD wrap +291
_HEADER_LEN = 40
_TAG_LEN = 16


class DecodeError(ValueError):
    pass


class PasswordRequired(DecodeError):
    pass


class UnsupportedVariant(DecodeError):
    """Device-bound (SSHD) file: sealed to one phone's KeyStore key."""


def _derive_key(passphrase, salt, memory_kib, iterations, parallelism):
    try:
        from argon2.low_level import Type, hash_secret_raw
    except ImportError as exc:
        raise RuntimeError("argon2-cffi is required for .sshtun") from exc
    return hash_secret_raw(
        passphrase.encode("utf-8"), salt,
        time_cost=iterations, memory_cost=memory_kib,
        parallelism=parallelism, hash_len=32, type=Type.ID, version=19,
    )


def _aes_gcm_decrypt(key, nonce, aad, ct_and_tag):
    try:
        from Crypto.Cipher import AES
        cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
        cipher.update(aad)
        return cipher.decrypt_and_verify(ct_and_tag[:-_TAG_LEN],
                                         ct_and_tag[-_TAG_LEN:])
    except ImportError:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        return AESGCM(key).decrypt(nonce, ct_and_tag, aad)


def decode(data, password=None):
    """Return the complete exported document as a dict."""
    if not isinstance(data, (bytes, bytearray)):
        raise DecodeError("invalid input")
    data = bytes(data)
    if len(data) > MAX_INPUT_BYTES:
        raise DecodeError("file too large")
    if data[:4] == b"SSHD":
        raise UnsupportedVariant("device-bound .sshtun")
    if len(data) < _HEADER_LEN + _TAG_LEN + 1024 or data[:4] != b"SSHT":
        raise DecodeError("not an SSH Tunnel .sshtun file")
    version, kdf = data[4], data[5]
    if version != 2 or kdf != 1:
        raise DecodeError("unsupported .sshtun version")
    memory_kib = struct.unpack(">I", data[6:10])[0]
    iterations, parallelism = data[10], data[11]
    # The app writes fixed parameters (65536/6/2); accept a bounded
    # range so a hostile header cannot force a huge Argon2 run.
    if not (8192 <= memory_kib <= 262144 and 1 <= iterations <= 10
            and 1 <= parallelism <= 4):
        raise DecodeError("unsupported .sshtun KDF parameters")
    if not password:
        raise PasswordRequired("passphrase required")
    header, salt, nonce = data[:_HEADER_LEN], data[12:28], data[28:40]
    key = _derive_key(password, salt, memory_kib, iterations, parallelism)
    try:
        plain = _aes_gcm_decrypt(key, nonce, header, data[_HEADER_LEN:])
    except Exception as exc:
        raise DecodeError("authentication failed") from exc
    if len(plain) % 1024 != 0:
        raise DecodeError("damaged .sshtun plaintext")
    try:
        document = json.loads(plain.rstrip(b" ").decode("utf-8"))
    except (ValueError, UnicodeError) as exc:
        raise DecodeError("damaged .sshtun plaintext") from exc
    if (not isinstance(document, dict) or document.get("v") != 2
            or not isinstance(document.get("fields"), dict)):
        raise DecodeError("unsupported .sshtun document")
    return document


def run(data, password=None):
    """Worker contract: complete JSON string, nothing removed."""
    return json.dumps(decode(data, password), ensure_ascii=False, indent=2)
