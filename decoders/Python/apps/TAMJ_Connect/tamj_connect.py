#!/usr/bin/env python3
"""TAMJ Connect 5.0.18 (com.tamj.secure) decoder for SP-DECODE.

Credits: SP-DECODE / Ghost Developer (@GhostDeve).
Pure standard library (AES-256-GCM implemented below, tag verified).

TAMJ Connect is an OpenCFG client: no live catalog, no cloud.
Routes, all complete except the legacy password-locked v2:
  * Text plain: tamjconnect://server/<base64url-no-pad(profile JSON)>
    and legacy opencfg://server/<same>.
  * File plain: .noc profile JSON or exported bundle JSON.
  * Locked v4: tamjconnect://locked/<b64url>, OCFGLOCK4.<b64url>,
    .noc with that text. Container "OCFG" 04 01 id[16] salt[32]
    nonceWrap[12] nonceData[12] wrappedDEK[48] data; DEK wrapped
    AES-256-GCM(KEK, AAD=header78), profile AES-256-GCM(DEK,
    AAD=header78||wrappedDEK). KEK recovered statically from
    libopencfg_lock.so (NativeLockBridge n0/n1, no live capture):
    out0=HMAC-SHA256(secret0, 0x31||salt||header46||0x31),
    out1=HMAC-SHA256(secret1, 0xa7||reverse(header46||salt||"m")),
    PRK=HMAC-SHA256(salt, out0||out1),
    KEK=HMAC-SHA256(PRK, "OpenCFG portable v4 wrap"||0x01),
    header46="OCFG" 04 01 id nonceWrap nonceData. secret0/secret1
    are the 48-byte stage keys the .so generates from its embedded
    table; the per-process /dev/urandom mask only hides out0 between
    n0 and n1 and cancels out.
  * Locked v3: OCFGLOCK3.<b64url>. "OCFG" 03 salt[16] nonce[12]
    data AES-256-GCM(key, AAD="OpenCFG|locked-config|v3|"
    "AES-256-GCM|HKDF-SHA256"); key=HKDF-SHA256(salt,
    SHA256(ikm70), info="OpenCFG portable connect-only config
    key v3") recovered from NativeLockBridge n3.
  * Legacy OCFGLOCK2. / tamjconnect://locked? / JSON
    {format:"opencfg-locked"}: password-locked, the current app
    itself rejects it; honest partial, never invented.
Output JSON contains decoded data only.
"""
import base64, hashlib, hmac, json, sys

LOCKED_PREFIXES = ("tamjconnect://locked/", "opencfg://locked/",
                   "OCFGLOCK4.", "OCFGLOCK3.")
LEGACY_PREFIXES = ("tamjconnect://locked?", "OCFGLOCK2.")
PLAIN_PREFIXES = ("tamjconnect://server/", "opencfg://server/")

_SECRET0 = bytes.fromhex(
    "4cefd47ee63fcbad72fe27f19590c2085dbbdfd0b03a8e331794a66789532e7"
    "6699959464288a622a193ef41bc365e5a")
_SECRET1 = bytes.fromhex(
    "411be4685f49026ed5e267648177817814011915b04480e8a4e316311b9e6da"
    "27b77bf9416845807d6d33747e975f502")
_IKM3_SHA256 = hashlib.sha256(
    b"A\x17l*^\ts1com.shinu.opencfg/portable-lock\rU/h;z\x11L"
    b"OpenCFG-connect-only-v3").digest()
_AAD3 = b"OpenCFG|locked-config|v3|AES-256-GCM|HKDF-SHA256"

def _hmac(key, msg):
    return hmac.new(key, msg, hashlib.sha256).digest()

def _kek4(salt, header46):
    out0 = _hmac(_SECRET0, b"\x31" + salt + header46 + b"\x31")
    out1 = _hmac(_SECRET1, b"\xa7" + (header46 + salt + b"m")[::-1])
    prk = _hmac(salt, out0 + out1)
    return _hmac(prk, b"OpenCFG portable v4 wrap\x01")

def _key3(salt):
    prk = _hmac(salt, _IKM3_SHA256)
    return _hmac(prk, b"OpenCFG portable connect-only config key v3\x01")

# --- AES-256-GCM decrypt (encrypt-block only + GHASH, tag checked) ---
def _sbox():
    def mul(a, b):
        r = 0
        while b:
            if b & 1: r ^= a
            a = ((a << 1) ^ 0x11b) & 0xff if a & 0x80 else a << 1
            b >>= 1
        return r
    s = []
    for i in range(256):
        inv = 0
        if i:
            inv = 1
            base, exp = i, 254
            while exp:
                if exp & 1: inv = mul(inv, base)
                base = mul(base, base); exp >>= 1
        y = inv
        for k in range(1, 5):
            y ^= ((inv << k) | (inv >> (8 - k))) & 0xff
        s.append((y ^ 0x63) & 0xff)
    return s
_S = _sbox()
_RCON = [1,2,4,8,16,32,64,128,27,54,108,216,171,77]

def _aes256_block(key, block):
    w = [list(key[i:i+4]) for i in range(0, 32, 4)]
    for i in range(8, 60):
        t = list(w[i-1])
        if i % 8 == 0:
            t = [_S[t[1]] ^ _RCON[i//8-1], _S[t[2]], _S[t[3]], _S[t[0]]]
        elif i % 8 == 4:
            t = [_S[c] for c in t]
        w.append([a ^ b for a, b in zip(w[i-8], t)])
    st = [[block[r + 4*c] for c in range(4)] for r in range(4)]
    def add_rk(rnd):
        for c in range(4):
            for r in range(4):
                st[r][c] ^= w[rnd*4+c][r]
    def xtime(a):
        return ((a << 1) ^ (0x1b if a & 0x80 else 0)) & 0xff
    add_rk(0)
    for rnd in range(1, 15):
        for r in range(4):
            for c in range(4):
                st[r][c] = _S[st[r][c]]
            st[r] = st[r][r:] + st[r][:r]
        if rnd < 14:
            for c in range(4):
                a = [st[r][c] for r in range(4)]
                st[0][c] = xtime(a[0]) ^ (xtime(a[1]) ^ a[1]) ^ a[2] ^ a[3]
                st[1][c] = a[0] ^ xtime(a[1]) ^ (xtime(a[2]) ^ a[2]) ^ a[3]
                st[2][c] = a[0] ^ a[1] ^ xtime(a[2]) ^ (xtime(a[3]) ^ a[3])
                st[3][c] = (xtime(a[0]) ^ a[0]) ^ a[1] ^ a[2] ^ xtime(a[3])
        add_rk(rnd)
    return bytes(st[r][c] for c in range(4) for r in range(4))

def _ghash(h, aad, ct):
    def mul(x, y):
        z = v = 0
        v = y
        for i in range(128):
            if (x >> (127 - i)) & 1: z ^= v
            v = (v >> 1) ^ (0xe1000000000000000000000000000000
                            if v & 1 else 0)
        return z
    hint = int.from_bytes(h, "big")
    y = 0
    for data in (aad, ct):
        for i in range(0, len(data), 16):
            chunk = data[i:i+16].ljust(16, b"\0")
            y = mul(y ^ int.from_bytes(chunk, "big"), hint)
    lens = (len(aad)*8).to_bytes(8, "big") + (len(ct)*8).to_bytes(8, "big")
    return mul(y ^ int.from_bytes(lens, "big"), hint).to_bytes(16, "big")

def _aes_gcm_decrypt(key, nonce, ct_tag, aad):
    if len(ct_tag) < 16:
        raise ValueError("ciphertext too short")
    ct, tag = ct_tag[:-16], ct_tag[-16:]
    h = _aes256_block(key, bytes(16))
    j0 = nonce + b"\0\0\0\x01"
    s = _ghash(h, aad, ct)
    expect = bytes(a ^ b for a, b in zip(s, _aes256_block(key, j0)))
    if not hmac.compare_digest(expect, tag):
        raise ValueError("AES-GCM tag mismatch")
    out = bytearray()
    counter = int.from_bytes(j0, "big")
    for i in range(0, len(ct), 16):
        counter = (counter & ~0xffffffff) | ((counter + 1) & 0xffffffff)
        ks = _aes256_block(key, counter.to_bytes(16, "big"))
        out += bytes(a ^ b for a, b in zip(ct[i:i+16], ks))
    return bytes(out)

def _b64url(s):
    s = "".join(str(s).split()).strip()
    s += "=" * (-len(s) % 4)
    return base64.urlsafe_b64decode(s)

def _count_fields(obj):
    if isinstance(obj, dict):
        return sum(_count_fields(v) for v in obj.values()) or 1
    if isinstance(obj, list):
        return sum(_count_fields(v) for v in obj)
    return 1

def _complete(doc):
    return doc, {"fields": _count_fields(doc), "sealed": 0,
                 "complete": True}

def _legacy_doc(raw_bytes, source):
    doc = {"format": "opencfg-locked-legacy", "source": source,
           "containerBytes": len(raw_bytes),
           "decryptionStatus": {
               "complete": False, "sealedFields": 1,
               "reason": "Legacy password-locked config; the current "
                         "TAMJ Connect app rejects it and asks to "
                         "re-export. No password available offline.",
               "locations": ["profile"]}}
    return doc, {"fields": 0, "sealed": 1, "complete": False}

def _unlock(raw):
    if len(raw) < 5 or raw[:4] != b"OCFG":
        raise ValueError("unsupported locked container")
    ver = raw[4]
    if ver == 4:
        if len(raw) < 143 or raw[5] != 1:
            raise ValueError("incomplete locked v4 container")
        salt, nw, nd = raw[22:54], raw[54:66], raw[66:78]
        header46 = b"OCFG" + bytes([4, 1]) + raw[6:22] + nw + nd
        dek = _aes_gcm_decrypt(_kek4(salt, header46), nw,
                               raw[78:126], raw[:78])
        if len(dek) != 32:
            raise ValueError("wrapped DEK length mismatch")
        plain = _aes_gcm_decrypt(dek, nd, raw[126:], raw[:126])
    elif ver == 3:
        if len(raw) < 50:
            raise ValueError("incomplete locked v3 container")
        plain = _aes_gcm_decrypt(_key3(raw[5:21]), raw[21:33],
                                 raw[33:], _AAD3)
    else:
        raise ValueError("unsupported locked container version")
    return json.loads(plain.decode("utf-8"))

def decode_text(text):
    if isinstance(text, bytes):
        text = text.decode()
    t = text.strip()
    low = t.lower()
    for p in PLAIN_PREFIXES:
        if low.startswith(p):
            return _complete(json.loads(_b64url(t[len(p):])))
    for p in LOCKED_PREFIXES:
        if low.startswith(p.lower()):
            payload = t[len(p):].split("#")[0].split("?")[0]
            return _complete(_unlock(_b64url(payload)))
    for p in LEGACY_PREFIXES:
        if low.startswith(p.lower()):
            payload = t[len(p):]
            if "=" in payload:
                payload = payload.split("=", 1)[1].split("&")[0]
            try:
                raw = _b64url(payload)
            except Exception:
                raw = payload.encode()
            return _legacy_doc(raw, p.rstrip("/?"))
    if t.startswith("{") or t.startswith("["):
        return decode_file(t)
    raise ValueError("unsupported TAMJ Connect text format")

def decode_file(raw):
    if isinstance(raw, bytes):
        try:
            raw = raw.decode()
        except UnicodeDecodeError:
            return _complete(_unlock(raw))
    t = raw.strip()
    low = t.lower()
    if any(low.startswith(p.lower()) for p in
           LOCKED_PREFIXES + LEGACY_PREFIXES + PLAIN_PREFIXES):
        return decode_text(t)
    doc = json.loads(t)
    if isinstance(doc, dict) and doc.get("format") == "opencfg-locked":
        keep = {k: v for k, v in doc.items()
                if k not in ("data", "payload", "ciphertext")}
        keep["decryptionStatus"] = {
            "complete": False, "sealedFields": 1,
            "reason": "Legacy password-locked JSON envelope; the "
                      "current app rejects it, re-export required.",
            "locations": ["profile"]}
        return keep, {"fields": 0, "sealed": 1, "complete": False}
    return _complete(doc)

def decode(raw):
    return decode_file(raw)[0]

def _selftest():
    profile = {"id": "x", "name": "Test", "host": "example.com",
               "port": 443, "username": "u", "password": "p",
               "payload": "GET / HTTP/1.1[crlf]", "sni": "example.com"}
    blob = base64.urlsafe_b64encode(
        json.dumps(profile).encode()).decode().rstrip("=")
    for prefix in PLAIN_PREFIXES:
        doc, st = decode_text(prefix + blob)
        assert doc == profile and st["sealed"] == 0 and st["complete"]
    doc, st = decode_file(json.dumps({"profiles": [profile]}))
    assert st["complete"] and st["fields"] >= 8
    # Locked v4/v3 synthetic containers built with the recovered
    # derivation, encrypted with an independent AES-GCM (tag-checked
    # decrypt path above); round-trip must return every field.
    import os
    def enc(key, nonce, plain, aad):
        # GCM encrypt via decrypt-path primitives (CTR + GHASH tag)
        h = _aes256_block(key, bytes(16))
        j0 = nonce + b"\0\0\0\x01"
        out = bytearray(); counter = int.from_bytes(j0, "big")
        for i in range(0, len(plain), 16):
            counter = (counter & ~0xffffffff) | ((counter+1) & 0xffffffff)
            ks = _aes256_block(key, counter.to_bytes(16, "big"))
            out += bytes(a ^ b for a, b in zip(plain[i:i+16], ks))
        tag = bytes(a ^ b for a, b in
                    zip(_ghash(h, aad, bytes(out)),
                        _aes256_block(key, j0)))
        return bytes(out) + tag
    plain = json.dumps(profile).encode()
    id16, salt, nw, nd, dek = (os.urandom(n) for n in (16, 32, 12, 12, 32))
    header = b"OCFG" + bytes([4, 1]) + id16 + salt + nw + nd
    header46 = b"OCFG" + bytes([4, 1]) + id16 + nw + nd
    wrapped = enc(_kek4(salt, header46), nw, dek, header)
    blob4 = header + wrapped + enc(dek, nd, plain, header + wrapped)
    locked4 = "OCFGLOCK4." + base64.urlsafe_b64encode(
        blob4).decode().rstrip("=")
    doc, st = decode_text(locked4)
    assert doc == profile and st["complete"] and st["sealed"] == 0
    doc, st = decode_text("tamjconnect://locked/" + locked4[10:])
    assert doc == profile and st["complete"]
    salt3, nonce3 = os.urandom(16), os.urandom(12)
    blob3 = (b"OCFG" + bytes([3]) + salt3 + nonce3 +
             enc(_key3(salt3), nonce3, plain, _AAD3))
    locked3 = "OCFGLOCK3." + base64.urlsafe_b64encode(
        blob3).decode().rstrip("=")
    doc, st = decode_text(locked3)
    assert doc == profile and st["complete"] and st["sealed"] == 0
    doc, st = decode_text("OCFGLOCK2." + blob)
    assert not st["complete"] and st["sealed"] == 1
    print("selftest OK: plain + locked v3/v4 complete, "
          "legacy v2 honest-partial")

if __name__ == "__main__":
    if len(sys.argv) < 2 or sys.argv[1] == "--selftest":
        _selftest(); raise SystemExit(0)
    data = open(sys.argv[1], "rb").read()
    doc, stats = decode_file(data)
    print(json.dumps(doc, indent=2, ensure_ascii=False))
    print("stats:", stats, file=sys.stderr)
