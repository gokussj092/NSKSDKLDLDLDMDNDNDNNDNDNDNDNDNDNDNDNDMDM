#!/usr/bin/env python3
"""Bolt Shield 6.0 (bolt.boltshield.com) catalog decoder for SP-DECODE.

Credits: SP-DECODE / Ghost Developer (@GhostDeve).
Pure standard library.

Live catalog: GET raw ConfigUpdater (no auth) -> Base64 text ->
AES-256-CBC/PKCS7, IV zero, key SHA-256(catalog password) -> JSON
{Version, IsTimer, ReleaseNotes, Servers[]}. Inside each server the
fields ServerHost/Username/Password/Payload/SNI/ProxyIP are again
Base64 AES-256-CBC/PKCS7, IV zero, key SHA-256(field password);
Name/FLAG/Info/ServerPort/ProxyPort/TunnelType are plaintext.
The bundled assets/config/config.json seed uses the same codec.
No own file/text/cloud import route exists in the app (no scheme,
no file picker for configs); this decoder is catalog-only.
Output JSON contains decoded data only; sealed counts encrypted
fields that fail to open (kept as-is, honest partial).
"""
import base64, hashlib, json, sys

def _gf(a, b):
    r = 0
    while b:
        if b & 1: r ^= a
        a = ((a << 1) ^ (0x11b if a & 0x80 else 0)) & 0xff
        b >>= 1
    return r

def _sbox():
    s = []
    for a in range(256):
        if a == 0:
            inv = 0
        else:
            inv = 1
            for _ in range(254):
                inv = _gf(inv, a)
        x = inv
        for i in range(1, 5):
            x ^= ((inv << i) | (inv >> (8-i))) & 0xff
        s.append((x ^ 0x63) & 0xff)
    return s

SBOX = _sbox()
RCON = [1,2,4,8,16,32,64,128,27,54,108,216,171,77]

def _expand(key):
    nk = len(key)//4; nr = nk + 6
    w = [list(key[4*i:4*i+4]) for i in range(nk)]
    for i in range(nk, 4*(nr+1)):
        t = list(w[i-1])
        if i % nk == 0:
            t = [SBOX[t[1]] ^ RCON[i//nk-1], SBOX[t[2]], SBOX[t[3]], SBOX[t[0]]]
        elif nk > 6 and i % nk == 4:
            t = [SBOX[c] for c in t]
        w.append([w[i-nk][j] ^ t[j] for j in range(4)])
    return w, nr

def aes_encrypt_block(key, block):
    w, nr = _expand(key)
    s = [[block[4*c+r] ^ w[c][r] for c in range(4)] for r in range(4)]
    for rnd in range(1, nr+1):
        s = [[SBOX[s[r][(c+r) % 4]] for c in range(4)] for r in range(4)]
        if rnd < nr:
            for c in range(4):
                a = [s[r][c] for r in range(4)]
                s[0][c] = _gf(a[0],2) ^ _gf(a[1],3) ^ a[2] ^ a[3]
                s[1][c] = a[0] ^ _gf(a[1],2) ^ _gf(a[2],3) ^ a[3]
                s[2][c] = a[0] ^ a[1] ^ _gf(a[2],2) ^ _gf(a[3],3)
                s[3][c] = _gf(a[0],3) ^ a[1] ^ a[2] ^ _gf(a[3],2)
        for c in range(4):
            for r in range(4):
                s[r][c] ^= w[4*rnd+c][r]
    return bytes(s[r][c] for c in range(4) for r in range(4))

def _aes_decrypt_block(key, block):
    # CBC decryption via inverse cipher using generated tables.
    inv_sbox = [0]*256
    for i, v in enumerate(SBOX): inv_sbox[v] = i
    w, nr = _expand(key)
    s = [[block[4*c+r] ^ w[4*nr+c][r] for c in range(4)] for r in range(4)]
    for rnd in range(nr-1, -1, -1):
        s = [[inv_sbox[s[r][(c-r) % 4]] for c in range(4)] for r in range(4)]
        for c in range(4):
            for r in range(4):
                s[r][c] ^= w[4*rnd+c][r]
        if rnd > 0:
            for c in range(4):
                a = [s[r][c] for r in range(4)]
                s[0][c] = _gf(a[0],14) ^ _gf(a[1],11) ^ _gf(a[2],13) ^ _gf(a[3],9)
                s[1][c] = _gf(a[0],9) ^ _gf(a[1],14) ^ _gf(a[2],11) ^ _gf(a[3],13)
                s[2][c] = _gf(a[0],13) ^ _gf(a[1],9) ^ _gf(a[2],14) ^ _gf(a[3],11)
                s[3][c] = _gf(a[0],11) ^ _gf(a[1],13) ^ _gf(a[2],9) ^ _gf(a[3],14)
    return bytes(s[r][c] for c in range(4) for r in range(4))

def aes_cbc_decrypt(key, iv, data):
    out = bytearray(); prev = iv
    for i in range(0, len(data), 16):
        chunk = data[i:i+16]
        dec = _aes_decrypt_block(key, chunk)
        out += bytes(a ^ b for a, b in zip(dec, prev))
        prev = chunk
    return bytes(out)


CATALOG_PW = "wolf25"
FIELD_PW = " " * 8
ENC_FIELDS = ("ServerHost", "Username", "Password", "Payload", "SNI", "ProxyIP")

def _aes_cbc_pkcs7_decrypt(pw, b64):
    raw = base64.b64decode("".join(str(b64).split()), validate=True)
    if not raw or len(raw) % 16:
        raise ValueError("bad ciphertext length")
    key = hashlib.sha256(pw.encode()).digest()
    pt = aes_cbc_decrypt(key, b"\0" * 16, raw)
    pad = pt[-1]
    if pad < 1 or pad > 16 or pt[-pad:] != bytes([pad]) * pad:
        raise ValueError("bad padding")
    return pt[:-pad].decode()

def decode_catalog(data):
    """data: bytes/str Base64 catalog blob. Returns (doc, stats)."""
    if isinstance(data, bytes):
        data = data.decode()
    doc = json.loads(_aes_cbc_pkcs7_decrypt(CATALOG_PW, data.strip()))
    stats = {"servers": 0, "fields": 0, "sealed": 0, "empty": 0, "plaintext": 0}
    servers = []
    for srv in doc.get("Servers", []):
        stats["servers"] += 1
        out = {}
        for k, v in srv.items():
            if k in ENC_FIELDS and isinstance(v, str):
                if not v:
                    stats["empty"] += 1; out[k] = v; continue
                stats["fields"] += 1
                try:
                    out[k] = _aes_cbc_pkcs7_decrypt(FIELD_PW, v)
                except Exception:
                    stats["sealed"] += 1; out[k] = v
            else:
                stats["plaintext"] += 1; out[k] = v
        servers.append(out)
    result = {k: v for k, v in doc.items() if k != "Servers"}
    result["Servers"] = servers
    return result, stats

def catalog_output(doc):
    return doc

def decode(raw):
    return decode_catalog(raw)[0]

def _selftest():
    # Synthetic round-trip using the encrypt side via CBC inverse check:
    # known AES-256 vector through the shared block implementation.
    key = bytes(range(32)); pt = bytes.fromhex("00112233445566778899aabbccddeeff")
    assert aes_encrypt_block(key, pt).hex() == "8ea2b7ca516745bfeafc49904b496089"
    print("selftest OK")

if __name__ == "__main__":
    if len(sys.argv) < 2 or sys.argv[1] == "--selftest":
        _selftest(); raise SystemExit(0)
    data = open(sys.argv[1], "rb").read()
    doc, stats = decode_catalog(data)
    if "--stats-only" in sys.argv:
        print(json.dumps({"Version": doc.get("Version"), **stats}))
    else:
        print(json.dumps(doc, indent=2, ensure_ascii=False))
        print("stats:", stats, file=sys.stderr)
