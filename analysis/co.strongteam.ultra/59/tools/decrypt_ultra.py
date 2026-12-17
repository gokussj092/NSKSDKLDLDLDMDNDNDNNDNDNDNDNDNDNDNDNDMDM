#!/usr/bin/env python3
"""Ultra Tunnel (co.strongteam.ultra) FULL catalog decryptor.

Two layers, both Argon2id(t=3, m=8192 KiB, p=1, len=32) + AES-256-GCM,
blob = base64( salt16 || nonce12 || ciphertext+tag ), AAD = salt:

1. Outer catalog blob:
   - assets/configfile.json : password b"NurChickenPowder"
   - remote ultrav3.txt     : password b"/4ssU0OjjtKH8AheiAxnc3DwSGDzsy+8"
                              and 1 random letter inserted at index 3
                              of the base64 (remove s[3] before decoding)
2. Per-field blobs inside the catalog (ServerIPHost, OVPNUser/Pass,
   UDP_obfs/user, CustomCertificate, SlowDNSHost/Key, V2rayUUID, H2pass,
   Payload, SNI, V2rayConfig, V2rayAddress/Host/SNI, BugDNS, ...):
   password b"NurChickenPowder" in BOTH embedded and remote catalogs.
   Plaintext networks/fields are left untouched; a string is only
   replaced when it decrypts and authenticates successfully.

Usage:
  decrypt_ultra.py <configfile.json>          # embedded catalog
  decrypt_ultra.py <ultrav3.txt> remote       # remote catalog
Writes <input>.full_decrypted.json with NO field left encrypted.
Requires: pip install argon2-cffi cryptography
"""
import base64, collections, json, re, sys
from concurrent.futures import ThreadPoolExecutor

from argon2.low_level import hash_secret_raw, Type
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

FIELD_PASSWORD = b"NurChickenPowder"
REMOTE_PASSWORD = b"/4ssU0OjjtKH8AheiAxnc3DwSGDzsy+8"
B64_RE = re.compile(r"[A-Za-z0-9+/]+={0,2}")


def decrypt_blob(s: str, password: bytes) -> bytes:
    raw = base64.b64decode(s.strip())
    salt, nonce, ct = raw[:16], raw[16:28], raw[28:]
    key = hash_secret_raw(password, salt, time_cost=3, memory_cost=8192,
                          parallelism=1, hash_len=32, type=Type.ID, version=19)
    return AESGCM(key).decrypt(nonce, ct, salt)


def is_candidate(s) -> bool:
    if not isinstance(s, str):
        return False
    s = s.strip()
    if len(s) < 60 or not B64_RE.fullmatch(s):
        return False
    try:
        return len(base64.b64decode(s, validate=True)) >= 44  # salt+nonce+tag
    except Exception:
        return False


def decrypt_fields(cfg):
    """Decrypt every per-field blob in place; return (replaced, by_field)."""
    candidates = set()

    def collect(o):
        if isinstance(o, dict):
            for v in o.values():
                collect(v)
        elif isinstance(o, list):
            for v in o:
                collect(v)
        elif is_candidate(o):
            candidates.add(o.strip())

    collect(cfg)

    def try_decrypt(s):
        try:
            return s, decrypt_blob(s, FIELD_PASSWORD).decode("utf-8")
        except Exception:
            return s, None

    with ThreadPoolExecutor(max_workers=8) as ex:
        plain = dict(ex.map(try_decrypt, candidates))
    plain = {k: v for k, v in plain.items() if v is not None}

    stats = collections.Counter()

    def transform(o, field=""):
        if isinstance(o, dict):
            return {k: transform(v, k) for k, v in o.items()}
        if isinstance(o, list):
            return [transform(v, field) for v in o]
        if isinstance(o, str) and o.strip() in plain:
            stats[field] += 1
            return plain[o.strip()]
        return o

    return transform(cfg), stats


def decrypt_catalog(data: str, remote: bool = False) -> dict:
    data = data.strip()
    if remote:
        cfg = json.loads(decrypt_blob(data[:3] + data[4:], REMOTE_PASSWORD))
    else:
        cfg = json.loads(decrypt_blob(data, FIELD_PASSWORD))
    cfg, stats = decrypt_fields(cfg)
    print("per-field blobs decrypted:", sum(stats.values()), dict(stats))
    return cfg


if __name__ == "__main__":
    data = open(sys.argv[1]).read()
    cfg = decrypt_catalog(data, remote=len(sys.argv) > 2 and sys.argv[2] == "remote")
    print("Version", cfg.get("Version"), "Servers", len(cfg.get("Servers", [])),
          "Networks", len(cfg.get("Networks", [])))
    out = sys.argv[1] + ".full_decrypted.json"
    json.dump(cfg, open(out, "w"), ensure_ascii=False, indent=2)
    print("wrote", out)
