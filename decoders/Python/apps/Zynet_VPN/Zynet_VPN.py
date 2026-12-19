#!/usr/bin/env python3
"""Zynet VPN 0.0.23 (code 23, codes.juanscript.zynet) decoder.

Text/file routes (verified in app code, synthetic round-trips; real
sample still missing):
  zynet-server://v1/<base64url(JSON)>            plain
  zynet-server://v2/<base64url(iv12||AES-256-GCM(JSON)+tag, AAD=prefix)>
  zynet-payload://v1/... and zynet-payload://v2/...  same envelope
  .zynet file = the zynet-server:// text written to shared_servers/
Cloud: 8-char code -> GET /api/transport/load (device identity sealed,
not connected; needs a real code). Live catalog: GET /api/catalog
sealed by Play Integrity session + device identity (HTTP 403
device_identity_required without it); decode_catalog fails closed.
Result JSON = decrypted data only (no catalog API URLs/keys).
"""
import base64
import json
import os
import re
import sys

APP_NAME = "Zynet VPN"
PACKAGE = "codes.juanscript.zynet"
VERSION_NAME = "0.0.23"
VERSION_CODE = 23
CATALOG_URL = "https://host.hmacreation.com/api/catalog?users=62,63"
PREFIXES = ("zynet-server://v2/", "zynet-server://v1/",
            "zynet-payload://v2/", "zynet-payload://v1/")
_KEY = base64.b64decode("d2wrJp6ThNHsYbhgwdV2fq9R6Z1cUZ1KQ6gcgRHuT+g=")


class ZynetError(ValueError):
    pass


def _make_sbox():
    p = q = 1
    sbox = [0] * 256
    while True:
        p = p ^ ((p << 1) & 0xFF) ^ (0x1B if p & 0x80 else 0)
        q ^= q << 1
        q ^= q << 2
        q ^= q << 4
        q &= 0xFF
        if q & 0x80:
            q ^= 0x09
        q &= 0xFF
        x = q
        s = q
        for _ in range(4):
            x = ((x << 1) | (x >> 7)) & 0xFF
            s ^= x
        sbox[p] = (s ^ 0x63) & 0xFF
        if p == 1:
            break
    sbox[0] = 0x63
    return sbox


_SBOX = _make_sbox()
_INV_SBOX = [0] * 256
for _i, _v in enumerate(_SBOX):
    _INV_SBOX[_v] = _i
_RCON = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40]


def _aes256_round_keys(key: bytes):
    nk, nr = 8, 14
    w = [list(key[i * 4:(i + 1) * 4]) for i in range(nk)]
    for i in range(nk, 4 * (nr + 1)):
        temp = list(w[i - 1])
        if i % nk == 0:
            temp = [_SBOX[temp[1]] ^ _RCON[i // nk - 1],
                    _SBOX[temp[2]], _SBOX[temp[3]], _SBOX[temp[0]]]
        elif i % nk == 4:
            temp = [_SBOX[b] for b in temp]
        w.append([w[i - nk][j] ^ temp[j] for j in range(4)])
    return w, nr


def _xtime(a):
    return ((a << 1) ^ (0x1B if a & 0x80 else 0)) & 0xFF


def _gmul(a, b):
    r = 0
    while b:
        if b & 1:
            r ^= a
        a = _xtime(a)
        b >>= 1
    return r


def _aes_encrypt_block(round_keys, nr, block: bytes) -> bytes:
    s = [[block[r + 4 * c] for c in range(4)] for r in range(4)]

    def add_round(rnd):
        for c in range(4):
            for r in range(4):
                s[r][c] ^= round_keys[rnd * 4 + c][r]

    add_round(0)
    for rnd in range(1, nr + 1):
        for r in range(4):
            for c in range(4):
                s[r][c] = _SBOX[s[r][c]]
        for r in range(4):
            s[r] = s[r][r:] + s[r][:r]
        if rnd < nr:
            for c in range(4):
                a = [s[r][c] for r in range(4)]
                s[0][c] = _xtime(a[0]) ^ (_xtime(a[1]) ^ a[1]) ^ a[2] ^ a[3]
                s[1][c] = a[0] ^ _xtime(a[1]) ^ (_xtime(a[2]) ^ a[2]) ^ a[3]
                s[2][c] = a[0] ^ a[1] ^ _xtime(a[2]) ^ (_xtime(a[3]) ^ a[3])
                s[3][c] = (_xtime(a[0]) ^ a[0]) ^ a[1] ^ a[2] ^ _xtime(a[3])
        add_round(rnd)
    return bytes(s[r][c] for c in range(4) for r in range(4))


def _aes_decrypt_block(round_keys, nr, block: bytes) -> bytes:
    s = [[block[r + 4 * c] for c in range(4)] for r in range(4)]

    def add_round(rnd):
        for c in range(4):
            for r in range(4):
                s[r][c] ^= round_keys[rnd * 4 + c][r]

    add_round(nr)
    for rnd in range(nr - 1, -1, -1):
        for r in range(4):  # InvShiftRows
            s[r] = s[r][-r:] + s[r][:-r] if r else s[r]
        for r in range(4):
            for c in range(4):
                s[r][c] = _INV_SBOX[s[r][c]]
        add_round(rnd)
        if rnd > 0:  # InvMixColumns
            for c in range(4):
                a = [s[r][c] for r in range(4)]
                s[0][c] = _gmul(a[0], 14) ^ _gmul(a[1], 11) ^ _gmul(a[2], 13) ^ _gmul(a[3], 9)
                s[1][c] = _gmul(a[0], 9) ^ _gmul(a[1], 14) ^ _gmul(a[2], 11) ^ _gmul(a[3], 13)
                s[2][c] = _gmul(a[0], 13) ^ _gmul(a[1], 9) ^ _gmul(a[2], 14) ^ _gmul(a[3], 11)
                s[3][c] = _gmul(a[0], 11) ^ _gmul(a[1], 13) ^ _gmul(a[2], 9) ^ _gmul(a[3], 14)
    return bytes(s[r][c] for c in range(4) for r in range(4))


# ---------------------------------------------------------------- GCM
def _gf_mul(x: int, y: int) -> int:
    z = 0
    v = y
    for i in range(128):
        if (x >> (127 - i)) & 1:
            z ^= v
        v = (v >> 1) ^ (0xE1000000000000000000000000000000 if v & 1 else 0)
    return z


def _ghash(h: int, aad: bytes, cipher: bytes) -> int:
    def blocks(data):
        for i in range(0, len(data), 16):
            yield int.from_bytes(data[i:i + 16].ljust(16, b"\x00"), "big")

    y = 0
    for b in blocks(aad):
        y = _gf_mul(y ^ b, h)
    for b in blocks(cipher):
        y = _gf_mul(y ^ b, h)
    lens = (len(aad) * 8).to_bytes(8, "big") + (len(cipher) * 8).to_bytes(8, "big")
    return _gf_mul(y ^ int.from_bytes(lens, "big"), h)


def _gcm_crypt(key: bytes, nonce: bytes, data: bytes) -> bytes:
    round_keys, nr = _aes256_round_keys(key)
    counter = int.from_bytes(nonce + b"\x00\x00\x00\x01", "big")
    out = bytearray()
    for i in range(0, len(data), 16):
        counter = (counter & ~0xFFFFFFFF) | (((counter & 0xFFFFFFFF) + 1) & 0xFFFFFFFF)
        keystream = _aes_encrypt_block(round_keys, nr, counter.to_bytes(16, "big"))
        out.extend(a ^ b for a, b in zip(data[i:i + 16], keystream))
    return bytes(out)


def _gcm_tag(key: bytes, nonce: bytes, cipher: bytes, aad: bytes = b"") -> bytes:
    round_keys, nr = _aes256_round_keys(key)
    h = int.from_bytes(_aes_encrypt_block(round_keys, nr, b"\x00" * 16), "big")
    s = _ghash(h, aad, cipher)
    mask = int.from_bytes(_aes_encrypt_block(round_keys, nr, nonce + b"\x00\x00\x00\x01"), "big")
    return (s ^ mask).to_bytes(16, "big")


def _gcm_open(key: bytes, nonce: bytes, blob: bytes, aad: bytes = b"") -> bytes:
    if len(blob) < 16:
        raise ZynetError("GCM blob too short")
    cipher, tag = blob[:-16], blob[-16:]
    if _gcm_tag(key, nonce, cipher, aad) != tag:
        raise ZynetError("GCM tag invalid")
    return _gcm_crypt(key, nonce, cipher)


def _gcm_seal(key: bytes, nonce: bytes, plain: bytes, aad: bytes = b"") -> bytes:
    cipher = _gcm_crypt(key, nonce, plain)
    return cipher + _gcm_tag(key, nonce, cipher, aad)


def _b64url_decode(text):
    if not re.fullmatch(r"[A-Za-z0-9_-]+", text or ""):
        raise ZynetError("invalid base64url body")
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def _b64url_encode(data):
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def encode_link(doc, kind="server", version=2, nonce=None):
    prefix = "zynet-%s://v%d/" % (kind, version)
    raw = json.dumps(doc, ensure_ascii=False, separators=(",", ":")).encode()
    if version == 2:
        nonce = nonce or os.urandom(12)
        raw = nonce + _gcm_seal(_KEY, nonce, raw, prefix.encode())
    return prefix + _b64url_encode(raw)


def decode_link(text):
    text = (text or "").strip()
    for prefix in PREFIXES:
        if text.lower().startswith(prefix):
            version = 2 if "/v2/" in prefix else 1
            raw = _b64url_decode(text[len(prefix):].strip())
            if version == 2:
                if len(raw) <= 28:
                    raise ZynetError("v2 blob too short")
                raw = _gcm_open(_KEY, raw[:12], raw[12:], prefix.encode())
            doc = json.loads(raw.decode("utf-8"))
            if not isinstance(doc, dict) or doc.get("version") != version:
                raise ZynetError("version mismatch")
            return doc
    raise ZynetError("not a zynet-server/zynet-payload link")


def _scan(node, stats):
    if isinstance(node, dict):
        return {k: _scan(v, stats) for k, v in node.items()}
    if isinstance(node, list):
        return [_scan(v, stats) for v in node]
    if isinstance(node, str):
        s = node.strip()
        if s.lower().startswith(PREFIXES):
            try:
                out = decode_link(s)
                stats["opened"] += 1
                return _scan(out, stats)
            except Exception:
                stats["sealed"] += 1
                return node
        if s.startswith("{") and s.endswith("}"):
            try:
                out = json.loads(s)
            except Exception:
                return node
            if isinstance(out, (dict, list)):
                stats["opened"] += 1
                return _scan(out, stats)
    return node


def _leaf_count(node):
    if isinstance(node, dict):
        return sum(_leaf_count(v) for v in node.values()) or 0
    if isinstance(node, list):
        return sum(_leaf_count(v) for v in node)
    return 1


def decode_document_text(text):
    doc = decode_link(text)
    stats = {"opened": 0, "sealed": 0}
    doc = _scan(doc, stats)
    stats["fields"] = _leaf_count(doc)
    return doc, stats


def decode_blob_bytes(data):
    return decode_document_text(data.decode("utf-8", "replace"))


def decode_catalog(raw=None):
    raise ZynetError(
        "PLAY_INTEGRITY_REQUIRED: live catalog sealed by Play Integrity "
        "session + device identity (HTTP 403 device_identity_required)")


def run(data: bytes) -> str:
    doc, stats = decode_blob_bytes(data)
    doc = dict(doc)
    doc["decryptionStatus"] = {"opened": stats["opened"],
                               "sealed": stats["sealed"],
                               "fields": stats["fields"]}
    return json.dumps(doc, ensure_ascii=False, indent=2)


def self_test():
    checks = []
    def check(name, cond):
        checks.append((name, bool(cond)))
    server = {"version": 1, "locked": False, "name": "t", "host": "h",
              "port": 443, "payload": "GET / HTTP/1.1"}
    for version in (1, 2):
        doc = dict(server, version=version, locked=(version == 2))
        link = encode_link(doc, "server", version, nonce=b"\x01" * 12)
        check("server v%d round-trip" % version, decode_link(link) == doc)
    payload = {"version": 2, "locked": True, "name": "p", "service": "SSH",
               "mode": "WS", "sni": "s", "proxy": "x", "port": 80,
               "payload": "GET"}
    link = encode_link(payload, "payload", 2, nonce=b"\x02" * 12)
    check("payload v2 round-trip", decode_link(link) == payload)
    payload1 = dict(payload, version=1)
    check("payload v1 round-trip",
          decode_link(encode_link(payload1, "payload", 1)) == payload1)
    nested = dict(server, version=2, locked=True, inner=link)
    doc, stats = decode_document_text(
        encode_link(nested, "server", 2, nonce=b"\x03" * 12))
    check("nested link opened", stats["opened"] == 1 and stats["sealed"] == 0
          and doc["inner"]["name"] == "p")
    try:
        decode_link(link[:-4] + "AAAA")
        check("tamper rejected", False)
    except Exception:
        check("tamper rejected", True)
    try:
        decode_catalog(b"{}")
        check("catalog fails closed", False)
    except ZynetError:
        check("catalog fails closed", True)
    out = json.loads(run(encode_link(server, "server", 1).encode()))
    check("run() json", out["name"] == "t" and out["decryptionStatus"]["sealed"] == 0)
    failed = [n for n, ok in checks if not ok]
    print("self-test %d/%d" % (len(checks) - len(failed), len(checks)))
    if failed:
        print("FAILED:", failed)
        return 1
    return 0


if __name__ == "__main__":
    if "--self-test" in sys.argv:
        sys.exit(self_test())
    data = open(sys.argv[1], "rb").read() if len(sys.argv) > 1 else sys.stdin.buffer.read()
    print(run(data))
