"""Kays VPN 0.1.67/code167 offline codec: .kvpn file, kvpn1: text and
the broker-packed live catalog bundle. No network, ever.

Containers (same .kvpn suffix, plus kvpn1: = Base64 of the bytes):
- v2 (current export): salt32 | envNonce12 | envCt48 | p2Nonce12 |
  outer AES-256-GCM | HMAC32. The env plaintext is
  [2, lock, epoch, fileId16, random]; root = HMAC(salt, secret[+extra])
  with xp(root,label) = HMAC(root, label||0x01) subkeys kv2/env,
  kv2/p1, kv2/p2, kv2/mac. Interior is padded128(lenBE32||metaJSON).
- v1 (legacy, read-only in the app): 600000..6000000 decoy bytes,
  salt32 first, env/index hidden at HMAC-derived offsets, chunked
  double AES-256-GCM (kvpn/p1+p2), PBKDF2-HMAC-SHA256 30000 keys.
- KVP3 passphrase export: magic KVP3, scrypt(NFKC passphrase),
  AES-256-GCM of padded256(lenBE32||metaJSON), header36 as AAD.

Secrets never live in git. The local-export secret and the boot
(server epoch) keys reach this offline worker only through protected
server env, forwarded by the engine for this app alone (the Halcon
precedent):
  SPDECODE_KAYS_LOCAL_SECRET  64 hex, epoch-0 local exports
  SPDECODE_KAYS_BOOT_KEYS     JSON [{"epoch":1,"k":"<base64 32B>"}]
                              copied from the app boot reply; rotate
                              it when the server epoch rotates. The
                              live catalog bundle carries fresh boot
                              keys fetched by the broker instead.
A device-locked file (lock=1) needs the online unlock RPC with the
exporting device's integrity data; this offline worker never calls
it, so locked files return an explicit partial document instead of
inventing the extra key. KVP3 needs the user's passphrase
(PASSWORD_REQUIRED / AUTH_FAILED contract).
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import os
import re
import struct
import unicodedata
import urllib.parse

MAX_BYTES = 8 * 1024 * 1024
LOCAL_SECRET_ENV = "SPDECODE_KAYS_LOCAL_SECRET"
BOOT_KEYS_ENV = "SPDECODE_KAYS_BOOT_KEYS"
_ZERO32 = bytes(32)


class KaysError(ValueError):
    def __init__(self, code):
        super().__init__(code)
        self.code = code


def _gcm_decrypt(key, nonce, ciphertext, aad):
    try:
        from Crypto.Cipher import AES
    except ImportError:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        return AESGCM(key).decrypt(nonce, ciphertext, aad)
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    cipher.update(aad)
    return cipher.decrypt_and_verify(ciphertext[:-16], ciphertext[-16:])


def _mac(key, message):
    return hmac.new(key, message, hashlib.sha256).digest()


def _xp(root, label):
    return _mac(root, label.encode() + b"\x01")


def _uid(raw):
    h = raw.hex()
    return f"{h[:8]}-{h[8:12]}-{h[12:16]}-{h[16:20]}-{h[20:32]}"


def _candidates(boot_keys=None):
    """(epoch, secret) pairs from env plus broker-supplied boot keys."""
    out = []
    local = os.environ.get(LOCAL_SECRET_ENV, "")
    if re.fullmatch(r"[0-9a-f]{64}", local or ""):
        out.append((0, bytes.fromhex(local)))
    keys = list(boot_keys or [])
    raw = os.environ.get(BOOT_KEYS_ENV, "")
    if raw:
        try:
            parsed = json.loads(raw)
        except ValueError:
            parsed = []
        if isinstance(parsed, list):
            keys.extend(parsed)
    seen = set()
    for key in keys:
        if not isinstance(key, dict):
            continue
        epoch, value = key.get("epoch"), key.get("k")
        if not isinstance(epoch, int) or not 0 <= epoch <= 255:
            continue
        if not isinstance(value, str) or (epoch, value) in seen:
            continue
        seen.add((epoch, value))
        try:
            secret = base64.b64decode(value, validate=True)
        except (ValueError, binascii.Error):
            continue
        if len(secret) == 32:
            out.append((epoch, secret))
    return out


def _meta_document(meta, container, extra=None):
    if not isinstance(meta, dict) or not meta:
        raise KaysError("DECODE_FAILED")
    doc = {"format": container, "meta": meta}
    if extra:
        doc.update(extra)
    config = meta.get("cf")
    if isinstance(config, str) and config.strip():
        parsed, _sealed = parse_payload(config)
        doc["config"] = parsed
    elif isinstance(config, dict):
        doc["config"] = config
    return doc


def _partial(container, reason, **fields):
    doc = {"format": container, **fields,
           "decryptionStatus": {"complete": False, "reason": reason}}
    return doc, {"sealed": 1, "complete": False}


# --- v2 -----------------------------------------------------------------

def _peek_v2(data, candidates):
    salt = data[:32]
    for epoch, secret in candidates:
        try:
            env = _gcm_decrypt(_xp(_mac(salt, secret), "kv2/env"),
                               data[32:44], data[44:92], salt + b"kv2")
        except Exception:
            continue
        if len(env) == 32 and env[0] == 2:
            return {"lock": env[1] == 1, "epoch": env[2],
                    "fileId": _uid(env[3:19]), "secret": secret,
                    "salt": salt}
    return None


def _open_v2(data, peek):
    root = _mac(peek["salt"], peek["secret"])
    body, tag = data[:-32], data[-32:]
    if not hmac.compare_digest(_mac(_xp(root, "kv2/mac"), body), tag):
        raise KaysError("DECODE_FAILED")
    header = data[:92]
    try:
        inner = _gcm_decrypt(_xp(root, "kv2/p2"), data[92:104],
                             data[104:-32], header)
        padded = _gcm_decrypt(_xp(root, "kv2/p1"), inner[:12],
                              inner[12:], header)
    except Exception as exc:
        raise KaysError("DECODE_FAILED") from exc
    return _unpadded_json(padded)


# --- v1 -----------------------------------------------------------------

def _hk(key, label):
    return _mac(_mac(_ZERO32, key), label.encode() + b"\x01")


def _pbkdf(password, salt):
    return hashlib.pbkdf2_hmac("sha256", password, salt, 30000, 32)


def _loc(key, label, total, blob):
    value = struct.unpack(">I", _hk(key, label)[:4])[0]
    return value % ((total - 32 - 16 - blob) + 1) + 32


def _peek_v1(data, candidates):
    salt = data[:32]
    for epoch, secret in candidates:
        master = _pbkdf(secret + _ZERO32, salt)
        offset = _loc(master, "kvpn/locA", len(data), 92)
        try:
            env = _gcm_decrypt(_hk(master, "kvpn/env"),
                               data[offset:offset + 12],
                               data[offset + 12:offset + 92], salt)
        except Exception:
            continue
        if len(env) == 64 and env[0] == 1:
            return {"lock": env[1] == 1, "epoch": env[2],
                    "fileId": _uid(env[3:19]), "secret": secret,
                    "master": master, "salt": salt, "total": len(data)}
    return None


def _open_v1(data, peek):
    key = peek["master"]
    offset = _loc(key, "kvpn/locI", peek["total"], 668)
    try:
        index = _gcm_decrypt(_hk(key, "kvpn/idx"),
                             data[offset:offset + 12],
                             data[offset + 12:offset + 668], peek["salt"])
    except Exception as exc:
        raise KaysError("DECODE_FAILED") from exc
    if len(index) != 640:
        raise KaysError("DECODE_FAILED")
    chunks = index[1]
    total = struct.unpack(">I", index[2:6])[0]
    if not 1 <= chunks <= 76 or not 0 < total <= 1024 * 1024:
        raise KaysError("DECODE_FAILED")
    blob = bytearray()
    for i in range(chunks):
        start, length = struct.unpack(">II", index[30 + i * 8:38 + i * 8])
        if start + length > len(data):
            raise KaysError("DECODE_FAILED")
        blob += data[start:start + length]
    if len(blob) != total:
        raise KaysError("DECODE_FAILED")
    try:
        inner = _gcm_decrypt(_hk(key, "kvpn/p2"), index[18:30],
                             bytes(blob), peek["salt"])
        padded = _gcm_decrypt(_hk(key, "kvpn/p1"), index[6:18],
                              inner, peek["salt"])
    except Exception as exc:
        raise KaysError("DECODE_FAILED") from exc
    return _unpadded_json(padded)


# --- KVP3 ---------------------------------------------------------------

def _open_kvp3(data, password):
    if not password:
        raise KaysError("PASSWORD_REQUIRED")
    if len(data) < 36 + 16 or data[4] != 3:
        raise KaysError("UNSUPPORTED_VERSION")
    log_n, r, p = data[5], data[6], data[7]
    if not 14 <= log_n <= 16 or r != 8 or p != 1:
        raise KaysError("UNSUPPORTED_VERSION")
    salt, nonce = data[8:24], data[24:36]
    key = hashlib.scrypt(
        unicodedata.normalize("NFKC", password).encode(),
        salt=salt, n=1 << log_n, r=r, p=p, dklen=32,
        maxmem=64 * 1024 * 1024)
    try:
        padded = _gcm_decrypt(key, nonce, data[36:], data[:36])
    except Exception as exc:
        raise KaysError("AUTH_FAILED") from exc
    return _unpadded_json(padded)


def _unpadded_json(padded):
    if len(padded) < 4:
        raise KaysError("DECODE_FAILED")
    length = struct.unpack(">I", padded[:4])[0]
    if not 0 < length <= len(padded) - 4:
        raise KaysError("DECODE_FAILED")
    try:
        meta = json.loads(padded[4:4 + length].decode("utf-8"))
    except (ValueError, UnicodeError) as exc:
        raise KaysError("DECODE_FAILED") from exc
    if not isinstance(meta, dict):
        raise KaysError("DECODE_FAILED")
    return meta


# --- payload / link parsing ----------------------------------------------

def parse_payload(text, boot_keys=None, password=None):
    """Parse one decrypted payload. Returns (value, sealed_count)."""
    if not isinstance(text, str):
        return {"payload": text}, 1
    value = text.strip()
    if value.lower().startswith("kvpn1:"):
        document, stats = decode_text(value, password=password,
                                      boot_keys=boot_keys)
        return document, stats["sealed"]
    if value.startswith("{"):
        try:
            return json.loads(value), 0
        except ValueError:
            return {"payload": text}, 0
    match = re.match(r"(vless|vmess|trojan|ss|ssh)://", value, re.I)
    if not match:
        return {"payload": text}, 0
    scheme = match.group(1).lower()
    if scheme == "vmess":
        token = value[len("vmess://"):]
        try:
            doc = json.loads(base64.urlsafe_b64decode(
                token + "=" * (-len(token) % 4)).decode("utf-8"))
            if isinstance(doc, dict):
                return {"protocol": "vmess", "payload": text, **doc}, 0
        except (ValueError, UnicodeError, binascii.Error):
            pass
        return {"protocol": "vmess", "payload": text}, 0
    try:
        parsed = urllib.parse.urlparse(value)
        port = parsed.port
    except ValueError:
        return {"protocol": scheme, "payload": text}, 0
    doc = {
        "protocol": scheme,
        "payload": text,
        "uuid": urllib.parse.unquote(parsed.username or ""),
        "address": parsed.hostname or "",
        "port": port,
        "params": dict(urllib.parse.parse_qsl(parsed.query)),
        "name": urllib.parse.unquote(parsed.fragment or ""),
    }
    if parsed.password:
        doc["password"] = urllib.parse.unquote(parsed.password)
    return doc, 0


# --- entry points ---------------------------------------------------------

def decode_bytes(raw, password=None, boot_keys=None):
    """Decode .kvpn bytes. Returns (document, stats)."""
    if not isinstance(raw, (bytes, bytearray)) or not raw \
            or len(raw) > MAX_BYTES:
        raise KaysError("DECODE_FAILED")
    data = bytes(raw)
    if data[:4] == b"KVP3":
        meta = _open_kvp3(data, password)
        return _meta_document(meta, "kvpn-kvp3"), \
            {"sealed": 0, "complete": True}
    candidates = _candidates(boot_keys)
    if 196 <= len(data) <= 200000:
        peek = _peek_v2(data, candidates)
        if peek is None:
            return _partial(
                "kvpn-v2",
                "no configured Kays local/boot key opened this file "
                "(key epoch may have rotated)")
        if peek["lock"]:
            return _partial(
                "kvpn-v2",
                "device-locked .kvpn: the online unlock step cannot "
                "run in the offline worker",
                lock=True, epoch=peek["epoch"], fileId=peek["fileId"])
        meta = _open_v2(data, peek)
        return _meta_document(meta, "kvpn-v2",
                              {"epoch": peek["epoch"],
                               "fileId": peek["fileId"]}), \
            {"sealed": 0, "complete": True}
    if 600000 <= len(data) <= 6000000:
        peek = _peek_v1(data, candidates)
        if peek is None:
            return _partial(
                "kvpn-v1",
                "no configured Kays local/boot key opened this file "
                "(key epoch may have rotated)")
        if peek["lock"]:
            return _partial(
                "kvpn-v1",
                "device-locked .kvpn: the online unlock step cannot "
                "run in the offline worker",
                lock=True, epoch=peek["epoch"], fileId=peek["fileId"])
        meta = _open_v1(data, peek)
        return _meta_document(meta, "kvpn-v1",
                              {"epoch": peek["epoch"],
                               "fileId": peek["fileId"]}), \
            {"sealed": 0, "complete": True}
    raise KaysError("DECODE_FAILED")


def decode_text(text, password=None, boot_keys=None):
    """Decode kvpn1: sealed text. Returns (document, stats)."""
    value = text.strip() if isinstance(text, str) else ""
    if not value.lower().startswith("kvpn1:"):
        raise KaysError("DECODE_FAILED")
    token = "".join(value[6:].split())
    try:
        raw = base64.b64decode(token, validate=True)
    except (ValueError, binascii.Error) as exc:
        raise KaysError("DECODE_FAILED") from exc
    return decode_bytes(raw, password=password, boot_keys=boot_keys)


def decode_catalog_bundle(raw):
    """Decode the broker bundle. Returns (document, stats).

    Result is decrypted data only: no RPC URLs, no apikey/app key, no
    ad IDs, no device profile identity. Requestable entries and any
    payload the broker could not open stay explicit payloadMissing /
    sealed with decryptionStatus.complete=false.
    """
    try:
        bundle = json.loads(bytes(raw).decode("utf-8"))
    except (ValueError, UnicodeError) as exc:
        raise KaysError("DECODE_FAILED") from exc
    if not isinstance(bundle, dict) \
            or bundle.get("kind") != "spdecode-kays-catalog-v1" \
            or not isinstance(bundle.get("catalog"), dict):
        raise KaysError("DECODE_FAILED")
    catalog = bundle["catalog"]
    payloads = bundle.get("payloads") or {}
    missing = bundle.get("missing") or {}
    boot_keys = bundle.get("bootKeys") or []
    if not isinstance(payloads, dict) or not isinstance(missing, dict):
        raise KaysError("DECODE_FAILED")
    sealed = 0
    doc = {}
    for kind in ("plugs", "servers", "requestable"):
        entries = catalog.get(kind) or []
        if not isinstance(entries, list):
            raise KaysError("DECODE_FAILED")
        out = []
        for entry in entries:
            if not isinstance(entry, dict):
                raise KaysError("DECODE_FAILED")
            item = dict(entry)
            entry_id = item.get("id")
            if kind == "requestable":
                item["payloadMissing"] = True
                item["payloadMissingReason"] = \
                    "requestable entry not assigned to the server device"
                sealed += 1
            elif entry_id in payloads:
                value, count = parse_payload(payloads[entry_id],
                                             boot_keys=boot_keys)
                item["payload"] = value
                sealed += count
                if count:
                    item["payloadSealed"] = True
            else:
                item["payloadMissing"] = True
                item["payloadMissingReason"] = str(
                    missing.get(entry_id) or "payload unavailable")
                sealed += 1
            out.append(item)
        doc[kind] = out
    profile = catalog.get("profile")
    if isinstance(profile, dict):
        doc["profile"] = {k: v for k, v in profile.items()
                          if k not in ("deviceId", "updateUrl",
                                       "username", "nickname")}
    doc["counts"] = {
        "plugs": len(doc["plugs"]),
        "servers": len(doc["servers"]),
        "requestable": len(doc["requestable"]),
        "payloadsOpened": sum(
            1 for kind in ("plugs", "servers") for item in doc[kind]
            if "payload" in item and not item.get("payloadSealed")),
        "sealed": sealed,
    }
    if sealed:
        doc["decryptionStatus"] = {"complete": False, "sealed": sealed}
    return doc, {"sealed": sealed, "complete": sealed == 0}
