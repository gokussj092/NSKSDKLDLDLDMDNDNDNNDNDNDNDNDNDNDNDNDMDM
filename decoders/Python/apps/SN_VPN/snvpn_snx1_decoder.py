#!/usr/bin/env python3
"""SN VPN (.sn / SNX1) decoder.

Decodes SN VPN config files and its live catalog (SNX1 envelope, v1).

Input forms for a .sn file:
  * whitespace-encoded text (chars U+2000..U+200F = nibbles -> base64 -> SNX1)
  * "SNX1:" + base64
  * raw base64 of the SNX1 envelope

Crypto (recovered from libsnshield.so, verified against a real .sn sample):
  SNX1 layout: magic "SNX1" | ver(1) | aead(1: 1=AES-256-GCM, 2=XChaCha20-Poly1305)
    | flags(1: 1=WRAP, 2=PASSWORD, 4=DEVICE) | 18 zero bytes (created/expires u64)
    | nonce16(16) | nonce24(24) | meta_len u16 BE | meta | wrapped_len u16 BE
    | wrapped CK (80 B crypto_box_seal, only if flags&WRAP) | ct_len u32 BE
    | ciphertext (+16 B AEAD tag) | 64 B Ed25519 trailer signature over buf[0:ct_end]
  AAD = first 64 bytes + meta. AEAD nonce = buf[40:64] (first 12 bytes for AES-GCM).
  .sn files: Ed25519 verify with the SN public key, then offline CK derivation:
    S = password + 0x1f + device   (UTF-8; empty when no password/device flag)
    argon = Argon2id(S, salt=nonce16, time_cost=3, memory_cost=256 MiB, out=32)
    CK = BLAKE2b-256(key=offline_secret, "SNVPN-OFFLINE-CK-v3" || nonce16 || argon)
  Live catalog: Ed25519 verify with the catalog public key, then the wrapped CK
    is exchanged through the authority worker (POST /v1/ck with a fresh X25519
    ephemeral keypair; response sealed_ck is crypto_box_seal_opened with the
    ephemeral secret), giving the CK for AES-256-GCM.

Requires: PyNaCl, argon2-cffi.  Usage:
  python3 snvpn_snx1_decoder.py <archivo.sn> [--password P] [--device D]
  python3 snvpn_snx1_decoder.py --catalog [online_v2.json|base64|url]
  python3 snvpn_snx1_decoder.py --catalog --out catalog.json
"""
import base64
import hashlib
import json
import os
import struct
import sys
import urllib.request

import nacl.bindings as nb
from nacl.public import PrivateKey, SealedBox
from nacl.signing import VerifyKey
from argon2.low_level import hash_secret_raw, Type

OFFLINE_SECRET = bytes.fromhex(
    "84ce3af387dd965277cb1b65e3e139e9fc4275149a368c767c644ea222e2caa0")
SIGN_PK_SN = base64.b64decode("6GFEmSnOtv4wO4yYp9MDZUwE8mt2K7mJnd4RbzfY7Co=")
SIGN_PK_CAT = base64.b64decode("MwgXgHkdnOhEIgCewQI1giHUiTbi3OgRaulyx9rWGH4=")
CATALOG_URL = ("https://raw.githubusercontent.com/SINNOMBRE22/Fallas/main/"
               "online_v2.json")
WORKER_URL = ("https://sn-authority.clouflare-sinnombre-dev5.workers.dev"
              "/v1/ck")

FLAG_WRAP = 1
FLAG_PASSWORD = 2
FLAG_DEVICE = 4


def ws_decode(text):
    """U+2000..U+200F nibbles -> bytes -> base64 -> raw SNX1 envelope."""
    nib = [ord(c) - 0x2000 for c in text if 0x2000 <= ord(c) <= 0x200F]
    b = bytes((nib[i] << 4) | nib[i + 1] for i in range(0, len(nib) - 1, 2))
    return base64.b64decode(b)


def load_envelope(data):
    """Accept whitespace text, 'SNX1:'+base64, raw base64, or raw SNX1 bytes."""
    if isinstance(data, bytes):
        if data[:4] == b"SNX1":
            return data
        data = data.decode("utf-8", "replace")
    # NOTE: do NOT str.strip() here: U+2000..U+200F are Unicode whitespace
    # and stripping them would drop leading nibbles and break pairing.
    text = data.lstrip(" \t\r\n")
    if text.startswith("SNX1:"):
        return base64.b64decode(text[5:].strip())
    if any(0x2000 <= ord(c) <= 0x200F for c in text):
        return ws_decode(text)
    return base64.b64decode(text.strip())


def parse(buf):
    if buf[:4] != b"SNX1":
        raise ValueError("bad magic (not SNX1)")
    ver, aead, flags = buf[4], buf[5], buf[6]
    created, expires = struct.unpack(">QQ", buf[8:24])
    nonce16 = buf[24:40]
    nonce24 = buf[40:64]
    off = 64
    meta_len = struct.unpack(">H", buf[off:off + 2])[0]
    off += 2
    meta = buf[off:off + meta_len]
    off += meta_len
    sig_len = struct.unpack(">H", buf[off:off + 2])[0]
    off += 2
    wrapped = buf[off:off + sig_len]
    off += sig_len
    ct_len = struct.unpack(">I", buf[off:off + 4])[0]
    off += 4
    ct = buf[off:off + ct_len]
    off += ct_len
    trailer = buf[off:off + 64]
    return dict(ver=ver, aead=aead, flags=flags, created=created,
                expires=expires, nonce16=nonce16, nonce24=nonce24,
                meta=meta, wrapped=wrapped, ct=ct, trailer=trailer,
                ct_end=off, aad=buf[:64] + meta)


def verify_sig(buf, parsed, pk):
    """Ed25519 trailer signature over buf[0:ct_end]. Returns True/False."""
    if len(parsed["trailer"]) != 64:
        return False
    try:
        VerifyKey(pk).verify(buf[:parsed["ct_end"]], parsed["trailer"])
        return True
    except Exception:
        return False


def derive_offline_ck(password, device, salt16):
    """Offline content key: Argon2id + keyed BLAKE2b (see module docstring)."""
    s = password.encode("utf-8") + b"\x1f" + device.encode("utf-8")
    argon = hash_secret_raw(s, salt16, time_cost=3,
                            memory_cost=0x10000000 // 1024,
                            parallelism=1, hash_len=32, type=Type.ID)
    h = hashlib.blake2b(b"SNVPN-OFFLINE-CK-v3" + salt16 + argon,
                        digest_size=32, key=OFFLINE_SECRET)
    return h.digest()


def aead_decrypt(parsed, ck):
    if parsed["aead"] == 1:
        return nb.crypto_aead_aes256gcm_decrypt(
            parsed["ct"], parsed["aad"], parsed["nonce24"][:12], ck)
    if parsed["aead"] == 2:
        return nb.crypto_aead_xchacha20poly1305_ietf_decrypt(
            parsed["ct"], parsed["aad"], parsed["nonce24"], ck)
    raise ValueError("unsupported aead %d" % parsed["aead"])


def open_offline(buf, password="", device=""):
    """Verify + decrypt a .sn (offline) envelope. Returns plaintext bytes."""
    p = parse(buf)
    if not verify_sig(buf, p, SIGN_PK_SN):
        raise ValueError("signature verification failed (SN key)")
    pw = password if p["flags"] & FLAG_PASSWORD else ""
    dv = device if p["flags"] & FLAG_DEVICE else ""
    ck = derive_offline_ck(pw, dv, p["nonce16"])
    return aead_decrypt(p, ck)


def fetch_catalog_bytes(source=None):
    """Return the raw SNX1 catalog bytes from a URL, a file, or base64 text."""
    if source is None:
        source = CATALOG_URL
    if source.startswith("http://") or source.startswith("https://"):
        req = urllib.request.Request(source, headers={"User-Agent": "SN-VPN"})
        with urllib.request.urlopen(req, timeout=30) as r:
            body = r.read()
        try:
            return base64.b64decode(body)
        except Exception:
            return body
    with open(source, "rb") as f:
        data = f.read()
    if data[:4] == b"SNX1":
        return data
    try:
        return base64.b64decode(data)
    except Exception:
        return data


def open_catalog(buf):
    """Verify + decrypt the live catalog via the authority worker."""
    p = parse(buf)
    if not verify_sig(buf, p, SIGN_PK_CAT):
        raise ValueError("signature verification failed (catalog key)")
    if not (p["flags"] & FLAG_WRAP) or len(p["wrapped"]) != 80:
        raise ValueError("catalog has no wrapped content key")
    eph = PrivateKey.generate()
    body = json.dumps({
        "v": 1,
        "wrapped_ck": base64.b64encode(p["wrapped"]).decode(),
        "eph_pk": base64.b64encode(bytes(eph.public_key)).decode(),
        "challenge": base64.b64encode(os.urandom(16)).decode(),
        "attestation": [],
    }).encode()
    req = urllib.request.Request(
        WORKER_URL, data=body,
        headers={"Content-Type": "application/json", "User-Agent": "SN-VPN"})
    with urllib.request.urlopen(req, timeout=30) as r:
        resp = json.loads(r.read().decode())
    if not resp.get("ok"):
        raise ValueError("authority worker refused: %s" % (resp,))
    sealed_ck = base64.b64decode(resp["sealed_ck"])
    ck = SealedBox(eph).decrypt(sealed_ck)
    return aead_decrypt(p, ck)


def main(argv):
    args = argv[1:]
    out = None
    password = ""
    device = ""
    catalog = False
    source = None
    i = 0
    positional = []
    while i < len(args):
        a = args[i]
        if a == "--catalog":
            catalog = True
        elif a == "--out" and i + 1 < len(args):
            out = args[i + 1]
            i += 1
        elif a == "--password" and i + 1 < len(args):
            password = args[i + 1]
            i += 1
        elif a == "--device" and i + 1 < len(args):
            device = args[i + 1]
            i += 1
        else:
            positional.append(a)
        i += 1
    if catalog:
        if positional:
            source = positional[0]
        buf = fetch_catalog_bytes(source)
        pt = open_catalog(buf)
    else:
        if not positional:
            print(__doc__)
            return 2
        with open(positional[0], "rb") as f:
            raw = f.read()
        buf = load_envelope(raw)
        pt = open_offline(buf, password, device)
    if out:
        with open(out, "wb") as f:
            f.write(pt)
        print("wrote %s (%d bytes)" % (out, len(pt)))
    else:
        sys.stdout.write(pt.decode("utf-8", "replace"))
        if not pt.endswith(b"\n"):
            sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
