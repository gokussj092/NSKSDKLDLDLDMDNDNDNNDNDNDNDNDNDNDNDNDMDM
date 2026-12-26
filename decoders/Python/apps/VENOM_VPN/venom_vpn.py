#!/usr/bin/env python3
"""
VENOM VPN 1.1 (com.danaelh444.vpn) decoder for SP-DECODE CAT174.

Pure Python stdlib (no cryptography): AES-CBC/GCM implemented below.

Routes covered (verified against the APK + live server, 2026-12-25):
  * Live catalog: GET zh4x.fun .../servers -> AES-256-CBC master
    envelope (IV16 prepended) -> JSON regions[].servers[]; each
    credentials_payload is Base64 IV16 || AES-256-CBC(field_key)
    -> {host, auth_user, auth_pass, v2ray_config}. The field key is
    derived from the v2ray_secret carried inside the catalog JSON.
  * File .h4x v1 ("Maxima Compatibilidad / Cifrado Offline"):
        0x01 || IV16 || AES-256-CBC/PKCS5(master_key, XML-Properties)
  * File .h4x legacy (no header): IV16 || AES-256-CBC(master_key, XML)
    (the app itself now refuses legacy imports; the format still opens)
  * File .h4x v2 (default export, online dynamic key):
        0x02 || uint32BE(yyyyMMdd) || IV16 || AES-256-CBC(dynamic_key, XML)
    dynamic_key (32 raw bytes) is fetched per date from POST .../key,
    delivered AES-CBC-encrypted under the master key as {"key": hex}.
    NOTE: on 2026-12-25 the server answered 403 for this build's
    signature, so v2 files cannot fetch a fresh key right now; a cached
    or externally supplied dynamic key still decrypts them.
  * Sensitive XML fields are encryptField() values:
        Base64( IV16 || AES-256-CBC(field_key, plaintext) )
    decrypt_field also accepts Base64( IV12 || AES-256-GCM(field_key) ),
    the form other H4X-template builds use for credentials_payload.

Key derivation (native libshare_net.so):
  master_key = SHA256^1000(MASTER_SEED || cert_sha256_bytes)
  field_key  = SHA256^1000((v2ray_secret or FALLBACK_SECRET) || cert_bytes)
FALLBACK_SECRET matches the live v2ray_secret at analysis time; the
catalog route always prefers the fresh secret inside the catalog JSON.

No text scheme and no cloud-by-ID config route exist in this app.

Bridge API:
  decode(raw)         -> .h4x dict {version, date, properties, fields,
                         sealed_fields}
  decode_catalog(raw) -> (doc, stats) with stats["sealed"] counting
                         servers whose credentials did not open.

Selftest:   python3 venom_decoder.py --selftest
Live check (counts only, no credentials printed):
            python3 venom_decoder.py --live-check
"""
import base64
import functools
import hashlib
import json
import os
import struct
import sys
import time
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET

# --- App constants extracted from the APK (keep in code, not in reports) ---
MASTER_SEED = b"f328fef1b1b6502be697ed0dc4d2303b"
FALLBACK_SECRET = b"351c4b4dacd0ed9bdcf8500d89b46714"
CERT_SHA256 = bytes.fromhex(
    "a9d49a280f4e8f8de3628e9293380bbe2e74ee0ad4263a6ed770f6742d30a5c5"
)
API_BASE = "https://zh4x.fun/api/v1/users/usr_c0931f50"

SENSITIVE_FIELDS = (
    "sshServer", "sshUser", "sshPass", "v2rayjson", "proxyPayload",
    "chaveKey", "serverNameKey", "customSNI", "psiphonProtocol",
    "psiphonAuthorizations", "psiphonTargetServerEntry",
)

# ---------------------------------------------------------------------------
# Pure-python AES (encrypt + decrypt block) and GCM. Stdlib only.
# ---------------------------------------------------------------------------

def _gf_mul(a, b):
    p = 0
    for _ in range(8):
        if b & 1:
            p ^= a
        hi = a & 0x80
        a = (a << 1) & 0xFF
        if hi:
            a ^= 0x1B
        b >>= 1
    return p


def _build_sboxes():
    sbox = [0] * 256
    inv = [0] * 256
    # multiplicative inverse via log/exp tables (generator 3)
    exp = [0] * 512
    log = [0] * 256
    x = 1
    for i in range(255):
        exp[i] = x
        log[x] = i
        x ^= _gf_mul(x, 2)
    for i in range(255, 512):
        exp[i] = exp[i - 255]
    for i in range(256):
        inv_i = 0 if i == 0 else exp[255 - log[i]]
        s = inv_i
        for rot in (1, 2, 3, 4):
            s ^= ((inv_i << rot) | (inv_i >> (8 - rot))) & 0xFF
        s ^= 0x63
        sbox[i] = s & 0xFF
        inv[sbox[i]] = i
    return sbox, inv


_SBOX, _INV_SBOX = _build_sboxes()
_MUL = {c: [_gf_mul(i, c) for i in range(256)] for c in (2, 3, 9, 11, 13, 14)}
_RCON = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36,
         0x6C, 0xD8, 0xAB, 0x4D]


class _AES:
    def __init__(self, key):
        if len(key) not in (16, 24, 32):
            raise ValueError("AES key must be 16/24/32 bytes")
        nk = len(key) // 4
        self.nr = nk + 6
        w = [list(key[i:i + 4]) for i in range(0, len(key), 4)]
        for i in range(nk, 4 * (self.nr + 1)):
            temp = list(w[i - 1])
            if i % nk == 0:
                temp = [_SBOX[temp[1]], _SBOX[temp[2]],
                        _SBOX[temp[3]], _SBOX[temp[0]]]
                temp[0] ^= _RCON[i // nk - 1]
            elif nk > 6 and i % nk == 4:
                temp = [_SBOX[b] for b in temp]
            w.append([w[i - nk][j] ^ temp[j] for j in range(4)])
        self._rk = w

    def _add_rk(self, s, rnd):
        for c in range(4):
            for r in range(4):
                s[r + 4 * c] ^= self._rk[rnd * 4 + c][r]

    def encrypt_block(self, block):
        s = list(block)
        self._add_rk(s, 0)
        for rnd in range(1, self.nr + 1):
            s = _shift_rows([_SBOX[b] for b in s])
            if rnd < self.nr:
                s = _mix_columns(s)
            self._add_rk(s, rnd)
        return bytes(s)

    def decrypt_block(self, block):
        s = list(block)
        self._add_rk(s, self.nr)
        for rnd in range(self.nr - 1, -1, -1):
            s = _inv_shift_rows(s)
            s = [_INV_SBOX[b] for b in s]
            self._add_rk(s, rnd)
            if rnd > 0:
                s = _inv_mix_columns(s)
        return bytes(s)


def _shift_rows(s):
    # s index = r + 4*c; row r rotates left by r
    return [s[(i % 4) + 4 * ((i // 4 + i % 4) % 4)] for i in range(16)]


def _inv_shift_rows(s):
    return [s[(i % 4) + 4 * ((i // 4 - i % 4) % 4)] for i in range(16)]


def _mix_columns(s):
    out = [0] * 16
    for c in range(4):
        a = s[4 * c:4 * c + 4]
        out[4 * c + 0] = _MUL[2][a[0]] ^ _MUL[3][a[1]] ^ a[2] ^ a[3]
        out[4 * c + 1] = a[0] ^ _MUL[2][a[1]] ^ _MUL[3][a[2]] ^ a[3]
        out[4 * c + 2] = a[0] ^ a[1] ^ _MUL[2][a[2]] ^ _MUL[3][a[3]]
        out[4 * c + 3] = _MUL[3][a[0]] ^ a[1] ^ a[2] ^ _MUL[2][a[3]]
    return out


def _inv_mix_columns(s):
    out = [0] * 16
    for c in range(4):
        a = s[4 * c:4 * c + 4]
        out[4 * c + 0] = (_MUL[14][a[0]] ^ _MUL[11][a[1]]
                          ^ _MUL[13][a[2]] ^ _MUL[9][a[3]])
        out[4 * c + 1] = (_MUL[9][a[0]] ^ _MUL[14][a[1]]
                          ^ _MUL[11][a[2]] ^ _MUL[13][a[3]])
        out[4 * c + 2] = (_MUL[13][a[0]] ^ _MUL[9][a[1]]
                          ^ _MUL[14][a[2]] ^ _MUL[11][a[3]])
        out[4 * c + 3] = (_MUL[11][a[0]] ^ _MUL[13][a[1]]
                          ^ _MUL[9][a[2]] ^ _MUL[14][a[3]])
    return out


def _cbc_encrypt(key, plaintext, iv=None):
    iv = iv or os.urandom(16)
    pad = 16 - (len(plaintext) % 16)
    data = plaintext + bytes([pad]) * pad
    aes = _AES(key)
    out, prev = bytearray(iv), iv
    for i in range(0, len(data), 16):
        block = bytes(a ^ b for a, b in zip(data[i:i + 16], prev))
        prev = aes.encrypt_block(block)
        out += prev
    return bytes(out)


def _cbc_decrypt(key, blob):
    if len(blob) < 32 or (len(blob) - 16) % 16:
        raise ValueError("invalid CBC envelope length")
    aes = _AES(key)
    out, prev = bytearray(), blob[:16]
    for i in range(16, len(blob), 16):
        block = blob[i:i + 16]
        out += bytes(a ^ b for a, b in zip(aes.decrypt_block(block), prev))
        prev = block
    pad = out[-1]
    if not 1 <= pad <= 16 or bytes(out[-pad:]) != bytes([pad]) * pad:
        raise ValueError("invalid PKCS5 padding")
    return bytes(out[:-pad])


def _ghash(h, data):
    # GHASH over data (already padded to 16-byte multiples by caller chunks)
    def mul(x, y):
        z, v = 0, y
        for i in range(128):
            if (x >> (127 - i)) & 1:
                z ^= v
            if v & 1:
                v = (v >> 1) ^ (0xE1 << 120)
            else:
                v >>= 1
        return z
    y = 0
    for i in range(0, len(data), 16):
        y = mul(y ^ int.from_bytes(data[i:i + 16].ljust(16, b"\0"), "big"), h)
    return y


def _gcm_crypt(key, nonce, data):
    aes = _AES(key)
    if len(nonce) == 12:
        j0 = nonce + b"\x00\x00\x00\x01"
    else:
        h = int.from_bytes(aes.encrypt_block(b"\0" * 16), "big")
        padded = nonce + b"\0" * ((16 - len(nonce) % 16) % 16)
        lens = struct.pack(">QQ", 0, len(nonce) * 8)
        j0 = _ghash(h, padded + lens).to_bytes(16, "big")
    out = bytearray()
    counter = int.from_bytes(j0, "big")
    for i in range(0, len(data), 16):
        counter = (counter & ~0xFFFFFFFF) | ((counter + 1) & 0xFFFFFFFF)
        stream = aes.encrypt_block(counter.to_bytes(16, "big"))
        out += bytes(a ^ b for a, b in zip(data[i:i + 16], stream))
    return bytes(out), j0


def _gcm_encrypt(key, nonce, plaintext):
    aes = _AES(key)
    h = int.from_bytes(aes.encrypt_block(b"\0" * 16), "big")
    ct, j0 = _gcm_crypt(key, nonce, plaintext)
    padded = ct + b"\0" * ((16 - len(ct) % 16) % 16)
    lens = struct.pack(">QQ", 0, len(ct) * 8)
    s = _ghash(h, padded + lens)
    tag = bytes(a ^ b for a, b in
                zip(aes.encrypt_block(j0), s.to_bytes(16, "big")))
    return ct + tag


def _gcm_decrypt(key, nonce, blob):
    if len(blob) < 16:
        raise ValueError("invalid GCM envelope length")
    ct, tag = blob[:-16], blob[-16:]
    aes = _AES(key)
    h = int.from_bytes(aes.encrypt_block(b"\0" * 16), "big")
    pt, j0 = _gcm_crypt(key, nonce, ct)
    padded = ct + b"\0" * ((16 - len(ct) % 16) % 16)
    lens = struct.pack(">QQ", 0, len(ct) * 8)
    s = _ghash(h, padded + lens)
    expect = bytes(a ^ b for a, b in
                   zip(aes.encrypt_block(j0), s.to_bytes(16, "big")))
    if expect != tag:
        raise ValueError("GCM tag mismatch")
    return pt


# ---------------------------------------------------------------------------
# App key derivation and field crypto
# ---------------------------------------------------------------------------

@functools.lru_cache(maxsize=8)
def _derive(material):
    x = material
    for _ in range(1000):
        x = hashlib.sha256(x).digest()
    return x


def master_key():
    return _derive(MASTER_SEED + CERT_SHA256)


def field_key(v2ray_secret=None):
    if v2ray_secret:
        secret = (v2ray_secret.encode()
                  if isinstance(v2ray_secret, str) else v2ray_secret)
    else:
        secret = FALLBACK_SECRET
    return _derive(secret + CERT_SHA256)


def decrypt_master_bytes(blob):
    """decryptBytes(): IV16 || AES-256-CBC(master_key)."""
    return _cbc_decrypt(master_key(), blob)


def encrypt_master_bytes(plaintext):
    return _cbc_encrypt(master_key(), plaintext)


def decrypt_field(value, v2ray_secret=None):
    """decryptField(): Base64 CBC(IV16) first (this build's form),
    GCM(IV12) fallback. Tries the supplied secret, then the fallback."""
    if not value:
        return ""
    raw = base64.b64decode(value)
    secrets = [v2ray_secret] if v2ray_secret else []
    secrets.append(None)  # fallback secret
    last = None
    for secret in secrets:
        key = field_key(secret)
        for attempt in (lambda: _cbc_decrypt(key, raw),
                        lambda: _gcm_decrypt(key, raw[:12], raw[12:])):
            try:
                return attempt().decode("utf-8")
            except Exception as e:  # sealed under this key/form
                last = e
    raise ValueError(f"field did not open: {last}")


def encrypt_field(plaintext, v2ray_secret=None):
    """encryptField(): Base64( IV16 || AES-256-CBC(field_key) )."""
    if not plaintext:
        return ""
    return base64.b64encode(
        _cbc_encrypt(field_key(v2ray_secret), plaintext.encode("utf-8"))
    ).decode()


# ---------------------------------------------------------------------------
# Dynamic key (v2), .h4x file, live catalog
# ---------------------------------------------------------------------------

def fetch_dynamic_key(date_yyyymmdd):
    """POST .../key exactly like Cripto.syncDynamicKey(). Returns 32 bytes.

    Raises RuntimeError with the server error body on non-200 (on
    2026-12-25 the server answered 403 for this build's signature).
    """
    req = json.dumps({
        "client_time": int(time.time()),
        "signature_sha256": CERT_SHA256.hex(),
        "requested_date": date_yyyymmdd,
    }).encode()
    blob = encrypt_master_bytes(req)
    body = json.dumps(
        {"iv": blob[:16].hex(), "ciphertext": blob[16:].hex()}).encode()
    request = urllib.request.Request(
        API_BASE + "/key", data=body, method="POST",
        headers={"Content-Type": "application/json",
                 "X-Client-Signature": CERT_SHA256.hex()},
    )
    try:
        with urllib.request.urlopen(request, timeout=20) as resp:
            payload = json.loads(resp.read())
    except urllib.error.HTTPError as e:
        raise RuntimeError(
            f"key endpoint HTTP {e.code}: "
            f"{e.read().decode(errors='replace')}") from e
    plain = _cbc_decrypt(
        master_key(),
        bytes.fromhex(payload["iv"]) + bytes.fromhex(payload["ciphertext"]),
    )
    key = bytes.fromhex(json.loads(plain)["key"])
    if len(key) != 32:
        raise ValueError("dynamic key is not 32 bytes")
    return key


def parse_properties_xml(xml_bytes):
    root = ET.fromstring(xml_bytes.decode("utf-8"))
    out = {}
    for entry in root.iter("entry"):
        out[entry.get("key")] = entry.text or ""
    return out


def decode_h4x(data, dynamic_key=None, v2ray_secret=None, fetch_key=False):
    """Decode a .h4x file. Returns {version, date, properties, fields,
    sealed_fields}; a sensitive field that fails stays sealed and is
    listed in `sealed_fields`."""
    if not data:
        raise ValueError("empty file")
    version, date = "legacy", None
    if data[0] == 1:
        version, xml = "v1-offline", decrypt_master_bytes(data[1:])
    elif data[0] == 2:
        if len(data) < 5:
            raise ValueError("corrupt v2 file")
        version = "v2-dynamic"
        date = str(struct.unpack(">I", data[1:5])[0])
        key = dynamic_key
        if key is None and fetch_key:
            key = fetch_dynamic_key(date)
        if key is None:
            raise ValueError(f"dynamic key required for date {date} (v2 file)")
        xml = _cbc_decrypt(key, data[5:])
    else:
        xml = decrypt_master_bytes(data)
    props = parse_properties_xml(xml)
    fields, sealed = {}, []
    for name, value in props.items():
        if name in SENSITIVE_FIELDS and value:
            try:
                fields[name] = decrypt_field(value, v2ray_secret)
            except Exception:
                fields[name] = value
                sealed.append(name)
        else:
            fields[name] = value
    return {"version": version, "date": date, "properties": props,
            "fields": fields, "sealed_fields": sealed}



class DecodeError(ValueError):
    def __init__(self, code):
        super().__init__(code); self.code = code
_APP = {"package": "com.danaelh444.vpn", "version_name": "1.1",
        "version_code": 2, "name": "VENOM VPN"}
def decode(raw, credentials=None):
    """File contract: .h4x bytes -> complete doc or honest partial."""
    if isinstance(raw, str):
        raw = raw.encode()
    try:
        doc = decode_h4x(bytes(raw))
    except ValueError as exc:
        if "dynamic key required" in str(exc):
            return {"app": _APP, "format": "h4x-v2-dynamic",
                    "status": "partial",
                    "decryptionStatus": {"complete": False,
                                         "unresolvedFields": 1,
                                         "locations": ["config"]},
                    "unresolvedFields": ["config"],
                    "note": "v2 dynamic key by date; server denied fresh "
                            "keys to this build (403), config sealed."}
        raise DecodeError("DECODE_FAILED") from exc
    doc = dict(doc); doc["app"] = _APP
    doc.pop("properties", None)  # raw encryptField copy; fields is decrypted
    sealed = doc.pop("sealed_fields", [])
    if sealed:
        doc["status"] = "partial"
        doc["decryptionStatus"] = {"complete": False,
                                   "unresolvedFields": len(sealed),
                                   "locations": sealed}
        doc["unresolvedFields"] = sealed
    return doc

def decode_catalog(raw):
    """Decode raw .../servers bytes -> (doc, stats).

    doc is the catalog JSON with a `credentials` object merged into
    each server (or `credentials_sealed: True` when it did not open).
    stats counts regions/servers/sealed/auth_user/auth_pass/v2ray_config.
    """
    doc = json.loads(decrypt_master_bytes(raw))
    # Result carries decrypted data only: the field secret and every
    # raw credentials_payload are consumed here, never emitted.
    secret = doc.pop("v2ray_secret", None)
    stats = {"regions": len(doc.get("regions", [])), "servers": 0,
             "sealed": 0, "auth_user": 0, "auth_pass": 0,
             "v2ray_config": 0}
    # regions is the main list; node_regions/method_regions repeat
    # servers with their own encrypted payloads, so open those too.
    for section in ("regions", "node_regions", "method_regions"):
        for region in doc.get(section, []) or []:
            if not isinstance(region, dict):
                continue
            for server in region.get("servers", []) or []:
                if not isinstance(server, dict):
                    continue
                main = section == "regions"
                if main:
                    stats["servers"] += 1
                payload = server.pop("credentials_payload", None) or ""
                try:
                    cred = json.loads(decrypt_field(payload, secret))
                    server["credentials"] = cred
                    if main:
                        stats["auth_user"] += bool(cred.get("auth_user"))
                        stats["auth_pass"] += bool(cred.get("auth_pass"))
                        stats["v2ray_config"] += bool(
                            cred.get("v2ray_config"))
                except Exception:
                    server["credentials_sealed"] = True
                    if main:
                        stats["sealed"] += 1
    return doc, stats


def _fetch_catalog_raw():
    request = urllib.request.Request(API_BASE + "/servers")
    with urllib.request.urlopen(request, timeout=30) as resp:
        return resp.read()


def fetch_live_catalog():
    """GET .../servers and return the decoded catalog doc (credentials
    merged per server; see decode_catalog for counts)."""
    doc, _stats = decode_catalog(_fetch_catalog_raw())
    return doc


# ---------------------------------------------------------------------------
# Selftest (synthetic only) and CLI
# ---------------------------------------------------------------------------

def _synthetic_xml():
    entries = {
        "file.appVersionCode": "2",
        "file.msg": "synthetic",
        "file.proteger": "1",
        "sshServer": encrypt_field("203.0.113.10"),
        "sshPort": "22",
        "sshUser": encrypt_field("synthetic-user"),
        "sshPass": encrypt_field("synthetic-pass"),
        "tunnelType": "1",
        "customSNI": encrypt_field("sni.example.com"),
        "proxyPayload": encrypt_field(
            "GET / HTTP/1.1[crlf]Host: x[crlf][crlf]"),
        "v2rayjson": "",
        "dnsKey": "",
    }
    body = "".join(f'<entry key="{k}">{v}</entry>' for k, v in entries.items())
    return (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<!DOCTYPE properties SYSTEM '
        '"http://java.sun.com/dtd/properties.dtd">'
        f"<properties><comment>Archivo de Configuracion</comment>"
        f"{body}</properties>"
    ).encode()


def selftest():
    # AES known-answer (FIPS-197, AES-256)
    key = bytes.fromhex(
        "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
    pt = bytes.fromhex("00112233445566778899aabbccddeeff")
    ct = _AES(key).encrypt_block(pt)
    assert ct.hex() == "8ea2b7ca516745bfeafc49904b496089", ct.hex()
    assert _AES(key).decrypt_block(ct) == pt
    # GCM known-answer (NIST, zero key/IV/plaintext block)
    gcm = _gcm_encrypt(b"\0" * 16, b"\0" * 12, b"\0" * 16)
    assert gcm.hex() == ("0388dace60b6a392f328c2b971b2fe78"
                         "ab6e47d42cec13bdf53a67b21257bddf"), gcm.hex()
    assert _gcm_decrypt(b"\0" * 16, b"\0" * 12, gcm) == b"\0" * 16

    xml = _synthetic_xml()
    # v1 offline (via bridge decode())
    out = decode(b"\x01" + encrypt_master_bytes(xml))
    assert out["version"] == "v1-offline" and "status" not in out, out
    assert out["fields"]["sshServer"] == "203.0.113.10"
    assert out["fields"]["sshUser"] == "synthetic-user"
    assert out["fields"]["sshPass"] == "synthetic-pass"
    assert out["fields"]["customSNI"] == "sni.example.com"
    # legacy, no header
    out = decode_h4x(encrypt_master_bytes(xml))
    assert out["version"] == "legacy"
    assert out["fields"]["sshPass"] == "synthetic-pass"
    # v2 dynamic with a synthetic key
    dyn = bytes(range(32))
    blob = b"\x02" + struct.pack(">I", 20261225) + _cbc_encrypt(dyn, xml)
    out = decode_h4x(blob, dynamic_key=dyn)
    assert out["version"] == "v2-dynamic" and out["date"] == "20261225"
    assert out["fields"]["sshServer"] == "203.0.113.10"
    # v2 without key must fail honestly
    try:
        decode_h4x(blob)
        raise AssertionError("v2 without key should fail")
    except ValueError as e:
        assert "dynamic key required" in str(e)
    # GCM field form (other H4X builds' credentials_payload style)
    nonce = os.urandom(12)
    gcm_field = base64.b64encode(
        nonce + _gcm_encrypt(field_key(), nonce, b'{"host":"h"}')).decode()
    assert decrypt_field(gcm_field) == '{"host":"h"}'
    # synthetic catalog through decode_catalog()
    secret = "synthetic-secret"
    cred = encrypt_field(
        json.dumps({"host": "h", "auth_user": "u", "auth_pass": "p",
                    "v2ray_config": ""}), secret)
    catalog = {"v2ray_secret": secret, "regions": [
        {"name": "R", "servers": [
            {"name": "S1", "credentials_payload": cred},
            {"name": "S2", "credentials_payload": "AAAA"}]}],
        "node_regions": [{"name": "R", "servers": [
            {"name": "S1", "credentials_payload": cred}]}],
        "method_regions": [{"name": "R", "servers": [
            {"name": "S1", "credentials_payload": cred}]}]}
    doc, stats = decode_catalog(
        encrypt_master_bytes(json.dumps(catalog).encode()))
    assert stats == {"regions": 1, "servers": 2, "sealed": 1,
                     "auth_user": 1, "auth_pass": 1, "v2ray_config": 0}, stats
    assert doc["regions"][0]["servers"][0]["credentials"]["host"] == "h"
    # decrypted data only: no raw payload/secret anywhere in the doc,
    # duplicate sections opened too
    dumped = json.dumps(doc)
    assert "credentials_payload" not in dumped, dumped
    assert "v2ray_secret" not in dumped, dumped
    assert doc["node_regions"][0]["servers"][0]["credentials"]["host"] == "h"
    assert doc["method_regions"][0]["servers"][0]["credentials"]["host"] == "h"
    print("selftest OK: AES/GCM KAT + v1 + legacy + v2(synthetic key) "
          "+ CBC/GCM fields + synthetic catalog (1 sealed)")


if __name__ == "__main__":
    if "--selftest" in sys.argv:
        selftest()
    elif "--live-check" in sys.argv:
        _doc, stats = decode_catalog(_fetch_catalog_raw())
        print(f"regions={stats['regions']} servers={stats['servers']} "
              f"sealed={stats['sealed']} auth_user={stats['auth_user']} "
              f"auth_pass={stats['auth_pass']} "
              f"v2ray_config={stats['v2ray_config']}")
    else:
        print(__doc__)
