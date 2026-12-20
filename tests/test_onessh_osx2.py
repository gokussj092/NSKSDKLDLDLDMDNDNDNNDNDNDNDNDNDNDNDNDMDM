"""OneSSH 3.1.31 OSX2 envelope: honest partial, signature verified.

Synthetic vectors only; no real credentials. The signing key here is
a throwaway test key, so signature_valid is checked through the
decoder's own public key path by monkeypatching it to the test key.
"""
import base64
import importlib.util
import json
import struct
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location(
    "onessh_decoder",
    ROOT / "decoders/Python/apps/OneSSH/onessh_decoder.py")
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)


def _osx2_blob(flags=0, wrapped=()):
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives import hashes, serialization
    key = ec.generate_private_key(ec.SECP256R1())
    pub_b64 = base64.b64encode(key.public_key().public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo)).decode()
    mod._PUBKEY_B64 = pub_b64
    ct = b"\x00" * 64
    blob = b"OSX2" + bytes([flags]) + b"\x01" * 8 + b"\x02" * 12
    blob += struct.pack(">I", len(ct)) + ct
    blob += bytes([len(wrapped)])
    for name, wrap in wrapped:
        blob += bytes([len(name)]) + name + struct.pack(">H", len(wrap)) + wrap
    sig = key.sign(blob, ec.ECDSA(hashes.SHA256()))
    return blob + struct.pack(">H", len(sig)) + sig


def _link(blob):
    return "onessh-lock://" + base64.urlsafe_b64encode(blob).decode().rstrip("=")


def test_osx2_partial_no_wrapped_entries():
    out = mod.decode_value(_link(_osx2_blob()))
    assert out["isPartial"] is True
    assert out["warnings"] == ["ENCRYPTED_FIELDS_PENDING"]
    assert out["_meta"]["format"] == "onessh-lock-osx2"
    assert out["_meta"]["signature_valid"] is True
    assert out["_meta"]["wrapped_key_entries"] == 0
    assert out["decryptionStatus"]["complete"] is False


def test_osx2_partial_with_wrapped_entry():
    out = mod.decode_value(_link(_osx2_blob(
        wrapped=[(b"AAAA-BBBB-CCCC-DDDD", b"\x03" * 256)])))
    assert out["_meta"]["wrapped_key_entries"] == 1
    assert out["isPartial"] is True


def test_osx2_password_required():
    try:
        mod.decode_value(_link(_osx2_blob(flags=2)))
    except mod.PasswordRequired:
        return
    raise AssertionError("expected PasswordRequired")


def test_osx2_bad_signature_rejected():
    blob = bytearray(_osx2_blob())
    blob[-1] ^= 1
    try:
        mod.decode_value(_link(bytes(blob)))
    except mod.DecodeError:
        return
    raise AssertionError("expected DecodeError")


def test_open_link_still_complete():
    cfg = {"protocol": "ssh", "name": "t", "sshhost": "h", "sshport": 22}
    link = "onessh://" + base64.urlsafe_b64encode(
        json.dumps(cfg).encode()).decode().rstrip("=")
    out = mod.decode_value(link)
    assert out["cfg"] == cfg


if __name__ == "__main__":
    for name, fn in sorted(globals().items()):
        if name.startswith("test_"):
            fn()
            print(name, "ok")
