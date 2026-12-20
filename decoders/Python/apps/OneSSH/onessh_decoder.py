#!/usr/bin/env python3
"""OneSSH 3.1.31 (.onessh file, onessh:// / onex:// / onessh-lock://) decoder.

net.onessh.app has no server catalog: profiles are created/imported by
the user, so this is a file/text-only decoder (no catalog card).

  Open link : onessh://<base64url-no-pad(JSON profile)>   (also onex://)
  Locked    : onessh-lock://<base64url-no-pad(blob)>
              blob = "OSX1" | flags(1) | salt(16) | nonce(12)
                     | ct_len(4, BE) | AES-256-GCM ciphertext+tag
                     | [sig_len(2, BE) | ECDSA P-256 DER signature]
              flags: bit0 = signed (cloud export), bit1 = password
              AAD = first 33 bytes (magic..nonce)
              key = HKDF-HMAC-SHA256(salt=salt,
                      ikm=master32 [|| PBKDF2-HMAC-SHA256(password, salt,
                      100000, 32)], info="onessh-lock-v1", 32)
              master32 is embedded in the APK, XOR-split in two classes,
              so a locked config without an exporter password opens
              offline complete. Plaintext JSON:
              {"v":2,"mode":"locked|unlocked","cfg":{22 fields},
               "lock":{...},"made":epoch} -- returned whole, no field
              removed or left encrypted.

OSX2 (3.1.31, fmt=2 exports): "OSX2" | flags(1) | key_id(8) |
nonce(12) | ct_len(4, BE) | AES-256-GCM ciphertext+tag |
wrapped_count(1) | [name_len(1) | HWID | wrap_len(2, BE) | RSA-OAEP
wrap]... | sig_len(2, BE) | ECDSA P-256 DER signature over everything
before it. The content key is NOT in the APK anymore: it is wrapped
to the registered device RSA key (AndroidKeyStore, optional hardware
attestation at /api/device) or fetched from /api/wrap/<key_id> for a
registered HWID. Without that device key the config cannot open
offline, so OSX2 returns an honest partial result (signature
verified, every cfg field sealed) instead of pretending to decode.
Optional exporter password wraps the content key further
(HKDF info "onessh-lock-v2-pw").

Cloud codes/links (cloud.onessh.net/c/<code>) are deliberately NOT
fetched here: they may be one-import-only and fetching would burn the
user's config. No network in this decoder.
"""
import base64
import hashlib
import hmac
import json
import struct

# XOR shares from the two APK classes holding the embedded master32.
_E = [20, 50, -76, 30, 99, 127, -7, 117, -25, -26, -96, -41, 97, 21,
      -43, 29, -99, -98, -120, 108, -126, -121, -62, -53, 20, -119,
      -97, 102, 92, -65, 7, -80]
_I = [31, 73, 88, -64, 61, 51, -60, 125, -65, 91, 34, -98, -26, 16,
      -30, 56, 45, -32, 32, -66, 53, -26, -62, 80, -10, 35, 88, 85,
      87, -54, -96, 106]
_MASTER = bytes((a ^ b) & 0xFF for a, b in zip(_E, _I))
_PUBKEY_B64 = ("MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEgqWdnXhtOSARxTt4r8blq5O"
               "IIgzEj3jDHYIKehZN78Mib5esWkmY8FZNerzMZY6mL3QqyNmOWIIwhazgGfgl8w==")
MAX_INPUT_BYTES = 8 * 1024 * 1024


class DecodeError(ValueError):
    pass


class PasswordRequired(DecodeError):
    pass


def _b64url_decode(text):
    s = text.strip().rstrip("/")
    s += "=" * (-len(s) % 4)
    try:
        return base64.urlsafe_b64decode(s.encode("ascii"))
    except Exception as exc:
        raise DecodeError("invalid base64url") from exc


def _derive_key(salt, password=None):
    ikm = _MASTER
    if password:
        ikm += hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"),
                                   salt, 100000, 32)
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    return hmac.new(prk, b"onessh-lock-v1\x01", hashlib.sha256).digest()


def _aes_gcm_decrypt(key, nonce, aad, ct):
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        return AESGCM(key).decrypt(nonce, ct, aad)
    except ImportError:
        from Crypto.Cipher import AES
        cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
        cipher.update(aad)
        return cipher.decrypt_and_verify(ct[:-16], ct[-16:])


def _verify_signature(data, sig):
    try:
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.exceptions import InvalidSignature
    except ImportError:
        return None
    pub = serialization.load_der_public_key(base64.b64decode(_PUBKEY_B64))
    try:
        pub.verify(sig, data, ec.ECDSA(hashes.SHA256()))
        return True
    except InvalidSignature:
        return False


def _decode_locked_osx2(blob, password=None):
    """OSX2 (3.1.31): content key wrapped to a registered device.

    The signature is verified and the envelope is parsed, but the
    AES-GCM content key only exists wrapped to the importing phone's
    AndroidKeyStore RSA key (or behind /api/wrap for a registered
    HWID), so every cfg field stays sealed here: honest partial.
    """
    if len(blob) < 30:
        raise DecodeError("damaged config")
    flags = blob[4]
    has_pw = bool(flags & 2)
    ct_len = struct.unpack(">I", blob[25:29])[0]
    end = 29 + ct_len
    if ct_len < 16 or end >= len(blob):
        raise DecodeError("damaged config")
    wrapped = blob[end]
    off = end + 1
    for _ in range(wrapped):
        if off >= len(blob):
            raise DecodeError("damaged config")
        name_len = blob[off]
        if off + 3 + name_len > len(blob):
            raise DecodeError("damaged config")
        wrap_len = struct.unpack(
            ">H", blob[off + 1 + name_len:off + 3 + name_len])[0]
        off += 3 + name_len + wrap_len
        if off > len(blob):
            raise DecodeError("damaged config")
    if off + 2 > len(blob):
        raise DecodeError("damaged config")
    sig_len = struct.unpack(">H", blob[off:off + 2])[0]
    sig = blob[off + 2:off + 2 + sig_len]
    if len(sig) != sig_len or off + 2 + sig_len != len(blob):
        raise DecodeError("damaged config")
    sig_ok = _verify_signature(blob[:off], sig)
    if sig_ok is False:
        raise DecodeError("config signature is not valid")
    if has_pw and not password:
        raise PasswordRequired("password required")
    return {
        "isPartial": True,
        "warnings": ["ENCRYPTED_FIELDS_PENDING"],
        "decryptionStatus": {
            "complete": False,
            "sealedFields": None,
            "reason": "OSX2 content key is wrapped to the registered "
                      "device key; it is not in the APK and cannot be "
                      "opened offline",
        },
        "_meta": {"format": "onessh-lock-osx2", "flags": flags,
                  "signed": True, "signature_valid": sig_ok,
                  "password_protected": has_pw,
                  "wrapped_key_entries": wrapped,
                  "complete": False},
    }


def _decode_locked(text, password=None):
    s = text.strip()
    if s.lower().startswith("onessh-lock://"):
        s = s[len("onessh-lock://"):]
    blob = _b64url_decode(s)
    if blob[:4] == b"OSX2":
        return _decode_locked_osx2(blob, password)
    if len(blob) < 37 or blob[:4] != b"OSX1":
        raise DecodeError("not a OneSSH locked config")
    flags = blob[4]
    salt, nonce, aad = blob[5:21], blob[21:33], blob[:33]
    ct_len = struct.unpack(">I", blob[33:37])[0]
    end = 37 + ct_len
    if ct_len < 16 or end > len(blob):
        raise DecodeError("damaged config")
    signed = bool(flags & 1)
    has_pw = bool(flags & 2)
    sig_ok = None
    if signed:
        if end + 2 > len(blob):
            raise DecodeError("damaged config")
        sig_len = struct.unpack(">H", blob[end:end + 2])[0]
        sig = blob[end + 2:end + 2 + sig_len]
        if len(sig) != sig_len:
            raise DecodeError("damaged config")
        sig_ok = _verify_signature(blob[:end], sig)
        if sig_ok is False:
            raise DecodeError("config signature is not valid")
    if has_pw and not password:
        raise PasswordRequired("password required")
    key = _derive_key(salt, password if has_pw else None)
    try:
        pt = _aes_gcm_decrypt(key, nonce, aad, blob[37:end])
    except Exception as exc:
        raise DecodeError("wrong password" if has_pw
                          else "config is damaged") from exc
    try:
        out = json.loads(pt.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise DecodeError("config is damaged") from exc
    if not isinstance(out, dict):
        raise DecodeError("config is damaged")
    out["_meta"] = {"format": "onessh-lock", "flags": flags,
                    "signed": signed, "signature_valid": sig_ok,
                    "password_protected": has_pw}
    return out


def _decode_open(text):
    s = text.strip()
    for prefix in ("onessh://", "onex://"):
        if s.lower().startswith(prefix):
            s = s[len(prefix):]
            break
    try:
        out = json.loads(_b64url_decode(s).decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise DecodeError("invalid open config") from exc
    if not isinstance(out, dict):
        raise DecodeError("invalid open config")
    return {"cfg": out, "_meta": {"format": "onessh-open"}}


def decode_value(text, password=None):
    """Decode an onessh://, onex:// or onessh-lock:// value to a dict."""
    if not isinstance(text, str) or not text.strip():
        raise DecodeError("empty input")
    s = text.strip()
    low = s.lower()
    if "onessh-lock://" in low:
        return _decode_locked(s[low.index("onessh-lock://"):], password)
    if low.startswith(("onessh://", "onex://")):
        return _decode_open(s)
    raise DecodeError("unrecognized OneSSH input")


def run(data, password=None):
    """File entry point: .onessh file bytes -> complete JSON string.

    The .onessh file is text holding one open or locked link.
    """
    if not isinstance(data, (bytes, bytearray)) or not data:
        raise DecodeError("empty input")
    if len(data) > MAX_INPUT_BYTES:
        raise DecodeError("input too large")
    try:
        text = bytes(data).decode("utf-8")
    except UnicodeDecodeError as exc:
        raise DecodeError("not a OneSSH text config") from exc
    result = decode_value(text, password)
    return json.dumps(result, ensure_ascii=False, indent=2)


def decode_text(value, password=None):
    """Text entry point for onessh://, onex:// and onessh-lock://."""
    if not isinstance(value, str):
        return None
    low = value.strip().lower()
    if not low.startswith(("onessh://", "onex://", "onessh-lock://")):
        return None
    result = decode_value(value, password)
    return json.dumps(result, ensure_ascii=False, indent=2)


if __name__ == "__main__":
    import sys
    from pathlib import Path
    if len(sys.argv) != 2:
        print("Uso: onessh_decoder.py archivo.onessh", file=sys.stderr)
        raise SystemExit(2)
    try:
        print(run(Path(sys.argv[1]).read_bytes()))
    except (OSError, DecodeError) as exc:
        print(f"Archivo .onessh inválido: {exc}", file=sys.stderr)
        raise SystemExit(1)
