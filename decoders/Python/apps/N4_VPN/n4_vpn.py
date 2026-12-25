#!/usr/bin/env python3
"""N4 VPN 1.0.11 (com.n4vpn.app) decoder for SP-DECODE.

Credits: SP-DECODE / Ghost Developer (@GhostDeve).
Pure standard library (AES-256-GCM implemented below, tag verified).

Container (file .n4 and text n4://, same JSON; n4:// is the JSON
Base64 URL-safe without padding, Android Base64 flags 10/8):
  {"v":1,"alg":"none","p":"<profile JSON>","expiry":<ms>,"hwid":"",
   "locked":false}
  {"v":1,"alg":"AES-256-GCM","salt":<b64 16>,"iv":<b64 12>,
   "ct":<b64 ciphertext+tag>,"expiry":<ms>,"hwid":"","locked":false}
The GCM key is PBKDF2-HmacSHA256(user password, salt, 120000, 32);
the plaintext is {"p":"<profile JSON>","expiry":..,"hwid":..,
"locked":..} and the app rejects it when inner/outer expiry, hwid
or locked differ (tamper check, mirrored here). The profile JSON
carries every field (name, sshHost/sshPort, username, password,
privateKeyPem, proxy/ssl/sni/payload, slowdns, protocol,
originalUri, ovpnConfig/ovpnUsername/ovpnPassword, group, isVip,
locked, ...); all of it is kept, plus the container expiry/hwid.

Expiry and HWID binding are surfaced, not enforced: this is a
decoder, so an expired or device-bound config still opens and shows
its expiry/hwid instead of being refused like the app does.
Without the user password an AES-256-GCM container is honestly
PASSWORD_REQUIRED; a wrong password is AUTH_FAILED (GCM tag).
"""
import base64, hashlib, hmac, json, sys

class DecodeError(ValueError):
    def __init__(self, code):
        super().__init__(code); self.code = code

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



def _b64decode(text):
    compact = "".join(str(text).split())
    compact += "=" * (-len(compact) % 4)
    return base64.urlsafe_b64decode(compact.encode())

def _profile(p, container):
    try:
        doc = json.loads(p) if isinstance(p, str) else p
    except Exception:
        raise DecodeError("DECODE_FAILED")
    if not isinstance(doc, dict) or not doc:
        raise DecodeError("DECODE_FAILED")
    doc = dict(doc)
    # Keep every container field visible next to the profile.
    doc.setdefault("expiry", container.get("expiry", 0))
    doc.setdefault("hwid", container.get("hwid", ""))
    if "locked" not in doc:
        doc["locked"] = bool(container.get("locked", False))
    return doc

def decode(raw, password=None):
    if isinstance(raw, bytes):
        raw = raw.decode("utf-8-sig")
    text = raw.strip(" \n\r\t\ufeff")
    if not text:
        raise DecodeError("DECODE_FAILED")
    if text.lower().startswith("n4://"):
        try:
            text = _b64decode(text[5:]).decode("utf-8")
        except Exception:
            raise DecodeError("DECODE_FAILED")
    try:
        container = json.loads(text)
    except Exception:
        raise DecodeError("DECODE_FAILED")
    if not isinstance(container, dict) or not container:
        raise DecodeError("DECODE_FAILED")
    alg = container.get("alg")
    if alg is None:
        # Bare profile JSON (no container): keep it whole.
        return container
    if alg == "none":
        if "p" not in container:
            raise DecodeError("DECODE_FAILED")
        return _profile(container["p"], container)
    if alg != "AES-256-GCM":
        raise DecodeError("UNSUPPORTED_VERSION")
    if not password:
        raise DecodeError("PASSWORD_REQUIRED")
    try:
        salt = _b64decode(container["salt"])
        iv = _b64decode(container["iv"])
        ct = _b64decode(container["ct"])
    except Exception:
        raise DecodeError("DECODE_FAILED")
    key = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"),
                               salt, 120000, 32)
    try:
        plain = _aes_gcm_decrypt(key, iv, ct, b"").decode("utf-8")
    except Exception:
        raise DecodeError("AUTH_FAILED")
    try:
        inner = json.loads(plain)
    except Exception:
        inner = None
    if not isinstance(inner, dict) or not all(
            k in inner for k in ("p", "expiry", "hwid", "locked")):
        # Legacy plaintext: the profile JSON itself.
        return _profile(plain, container)
    if (inner.get("expiry", 0) != container.get("expiry", 0)
            or str(inner.get("hwid", "")).lower()
               != str(container.get("hwid", "")).lower()
            or bool(inner.get("locked", False))
               != bool(container.get("locked", False))):
        raise DecodeError("DECODE_FAILED")  # tampered, like the app
    return _profile(inner["p"], container)

def _count_fields(obj):
    if isinstance(obj, dict):
        return sum(_count_fields(v) for v in obj.values()) or 1
    if isinstance(obj, list):
        return sum(_count_fields(v) for v in obj)
    return 1

def decode_file(raw, password=None):
    doc = decode(raw, password=password)
    return doc, {"fields": _count_fields(doc), "sealed": 0,
                 "complete": True}

def _selftest():
    import os
    profile = {"id": "synthetic", "name": "Test", "sshHost": "example.com",
               "sshPort": 443, "username": "u", "password": "p",
               "authType": "password", "privateKeyPem": "", "keyPassphrase": "",
               "connectionMode": "ssh", "proxyHost": "127.0.0.1",
               "proxyPort": 8080, "proxyUser": "", "proxyPass": "",
               "sslHost": "example.com", "sslPort": 443,
               "sniHost": "example.com", "payloadTemplate": "GET / HTTP/1.1[crlf]",
               "payloadProtocol": "http", "slowdnsServer": "", "slowdnsKey": "",
               "slowdnsNameserver": "", "slowdnsLocalPort": 0,
               "slowdnsFallback": False, "socksThreads": 4, "redirectUdp": False,
               "udpGateway": "", "forwardDns": True, "primaryDns": "8.8.8.8",
               "secondaryDns": "8.8.4.4", "autoPing": False, "pingServer": "",
               "autoReconnect": True, "socksEngine": "", "protocol": "ssh",
               "originalUri": "", "xrayFragment": "", "ovpnConfig": "",
               "ovpnMode": "", "ovpnUsername": "", "ovpnPassword": "",
               "ovpnAuthRequired": False, "group": "custom", "country": "",
               "groupId": "", "isVip": False, "locked": True}
    expiry, hwid = 4102444800000, "N4-AAAA-BBBB-CCCC"
    expect = dict(profile, expiry=expiry, hwid=hwid)
    # alg none, file + text
    none = {"v": 1, "alg": "none", "p": json.dumps(profile),
            "expiry": expiry, "hwid": hwid, "locked": True}
    assert decode(json.dumps(none)) == expect
    link = "n4://" + base64.urlsafe_b64encode(
        json.dumps(none).encode()).decode().rstrip("=")
    assert decode(link) == expect
    # AES-256-GCM with user password, file + text
    def enc_gcm(key, nonce, data):
        h = _aes256_block(key, bytes(16)); j0 = nonce + b"\0\0\0\x01"
        out = bytearray(); counter = int.from_bytes(j0, "big")
        for i in range(0, len(data), 16):
            counter = (counter & ~0xffffffff) | ((counter + 1) & 0xffffffff)
            ks = _aes256_block(key, counter.to_bytes(16, "big"))
            out += bytes(a ^ b for a, b in zip(data[i:i+16], ks))
        tag = bytes(a ^ b for a, b in zip(
            _ghash(h, b"", bytes(out)), _aes256_block(key, j0)))
        return bytes(out) + tag
    salt, iv = os.urandom(16), os.urandom(12)
    inner = {"p": json.dumps(profile), "expiry": expiry,
             "hwid": hwid, "locked": True}
    key = hashlib.pbkdf2_hmac("sha256", b"secret", salt, 120000, 32)
    ct = enc_gcm(key, iv, json.dumps(inner).encode())
    locked = {"v": 1, "alg": "AES-256-GCM",
              "salt": base64.b64encode(salt).decode(),
              "iv": base64.b64encode(iv).decode(),
              "ct": base64.b64encode(ct).decode(),
              "expiry": expiry, "hwid": hwid, "locked": True}
    assert decode(json.dumps(locked), password="secret") == expect
    link = "n4://" + base64.urlsafe_b64encode(
        json.dumps(locked).encode()).decode().rstrip("=")
    assert decode(link, password="secret") == expect
    for raw, pw, code in [(json.dumps(locked), None, "PASSWORD_REQUIRED"),
                          (link, None, "PASSWORD_REQUIRED"),
                          (json.dumps(locked), "wrong", "AUTH_FAILED")]:
        try:
            decode(raw, password=pw); raise AssertionError(code)
        except DecodeError as e:
            assert e.code == code, (e.code, code)
    print("selftest OK: n4 none + AES-256-GCM/PBKDF2 file/text complete, "
          "0 sealed, password-required honest")

if __name__ == "__main__":
    if len(sys.argv) < 2 or sys.argv[1] == "--selftest":
        _selftest(); raise SystemExit(0)
    data = open(sys.argv[1], "rb").read()
    doc, stats = decode_file(data)
    print(json.dumps(doc, indent=2, ensure_ascii=False))
    print("stats:", stats, file=sys.stderr)
