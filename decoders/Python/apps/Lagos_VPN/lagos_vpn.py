#!/usr/bin/env python3
"""LAGOS VPN 4.0 (com.logos.vpn) decoder for SP-DECODE CAT 167.

Credits: SP-DECODE / Ghost Developer (@GhostDeve).

Pure standard library. Decodes:
  * Live/seed catalog blob: Base64 -> XXTEA (non-standard delta)
    -> JSON; Servers/top-level strings AES-CFB128, Tweaks strings
    AES-CBC/PKCS7 (tweak Flag is plaintext in the app).
  * .sup file / cloud object body: Base64(nonce12 || AES-256-GCM
    ciphertext+tag) of "LAGOS VPN" + JSON. Key is the first 32
    bytes of the app's export key string, i.e. 32 space bytes.
  * sup://<20 lowercase alnum> is only a cloud key (Firebase
    Storage object "<key>.asrewfsf"), it carries no payload.

Output JSON contains decoded data only. Sealed = non-empty string
fields that could not be decrypted (plaintext tweak Flag excluded).
"""
import base64, hashlib, json, os, re, struct, sys

# ---------- AES (encrypt block only; CFB/CBC-dec/GCM need it) ----------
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

def aes_cfb128_decrypt(key, iv, data):
    out = bytearray(); prev = iv
    for i in range(0, len(data), 16):
        chunk = data[i:i+16]
        ks = aes_encrypt_block(key, prev)
        out += bytes(a ^ b for a, b in zip(chunk, ks))
        prev = chunk if len(chunk) == 16 else prev
    return bytes(out)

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

def _ghash(h, data):
    def mul(x, y):
        z = 0; v = y
        for i in range(128):
            if (x >> (127-i)) & 1: z ^= v
            v = (v >> 1) ^ (0xe1000000000000000000000000000000 if v & 1 else 0)
        return z
    hint = int.from_bytes(h, 'big'); y = 0
    for i in range(0, len(data), 16):
        blk = data[i:i+16].ljust(16, b'\0')
        y = mul(y ^ int.from_bytes(blk, 'big'), hint)
    return y

def aes_gcm_crypt(key, nonce, data):
    h = aes_encrypt_block(key, b'\0'*16)
    j0 = nonce + b'\0\0\0\x01'
    out = bytearray(); ctr = int.from_bytes(j0, 'big')
    for i in range(0, len(data), 16):
        ctr = (ctr & ~0xffffffff) | (((ctr & 0xffffffff) + 1) & 0xffffffff)
        ks = aes_encrypt_block(key, ctr.to_bytes(16, 'big'))
        out += bytes(a ^ b for a, b in zip(data[i:i+16], ks))
    return bytes(out), h, j0

def aes_gcm_tag(key, nonce, ciphertext):
    h = aes_encrypt_block(key, b'\0'*16)
    j0 = nonce + b'\0\0\0\x01'
    lens = struct.pack('>QQ', 0, len(ciphertext)*8)
    s = _ghash(h, ciphertext + b'\0'*((-len(ciphertext)) % 16) + lens)
    return bytes(a ^ b for a, b in zip(s.to_bytes(16, 'big'),
                                        aes_encrypt_block(key, j0)))

def aes_gcm_decrypt(key, nonce, ct_and_tag):
    if len(ct_and_tag) < 16: raise ValueError('GCM data too short')
    ct, tag = ct_and_tag[:-16], ct_and_tag[-16:]
    if aes_gcm_tag(key, nonce, ct) != tag:
        raise ValueError('GCM tag mismatch')
    pt, _, _ = aes_gcm_crypt(key, nonce, ct)
    return pt

def aes_gcm_encrypt(key, nonce, plaintext):
    ct, _, _ = aes_gcm_crypt(key, nonce, plaintext)
    return ct + aes_gcm_tag(key, nonce, ct)

# ---------- XXTEA variant (catalog outer layer) ----------
def _s32(x):
    x &= 0xffffffff
    return x - 0x100000000 if x >> 31 else x

def _mx(sum_, y, z, p, e, key):
    v0 = _s32((((z & 0xffffffff) >> 5) ^ _s32(y << 2)) +
              (((y & 0xffffffff) >> 3) ^ _s32(z << 4)))
    v3 = _s32((sum_ ^ y) + (key[((p & 3) ^ e)] ^ z))
    return _s32(v3 ^ v0)

def xxtea_decrypt(data, key):
    if not data: return data
    k = (key[:16] + b'\0'*16)[:16]
    key_ints = list(struct.unpack('<4i', k))
    n = (len(data) + 3)//4
    if n < 2: return None
    v = list(struct.unpack('<%di' % n, data + b'\0'*(n*4-len(data))))
    rounds = 6 + 52//n
    delta = -1703701580
    sum_ = _s32(rounds * delta); y = v[0]
    while sum_ != 0:
        e = ((sum_ & 0xffffffff) >> 2) & 3
        for p in range(n-1, 0, -1):
            z = v[p-1]
            y = _s32(v[p] - _mx(sum_, y, z, p, e, key_ints)); v[p] = y
        z = v[n-1]
        y = _s32(v[0] - _mx(sum_, y, z, 0, e, key_ints)); v[0] = y
        sum_ = _s32(sum_ - delta)
    out = struct.pack('<%di' % n, *v)
    length = v[-1]; total = n*4
    if total-7 <= length <= total-4:
        return out[:length]
    return None

# ---------- App codecs ----------
PW_M = " "*61 + "'" + " "*12 + "." + " "*8
K_M = hashlib.sha256(PW_M.encode()).digest()
IV_M = bytes.fromhex("4e6a2c8153d9b4a7903f685ca1ef2479")
PW_N = " "*29 + "." + " "*33
K_N = hashlib.md5(PW_N.encode()).hexdigest().encode()
IV_N = bytes.fromhex("3c7f1a9d55e3c0b28e216d4a97ff1362")
SUP_KEY = b" " * 32
SUP_PREFIX = "LAGOS VPN"
CLOUD_KEY_RE = re.compile(r"^sup://[0-9a-z]{20}$")

def _dec_m(s):
    try:
        raw = base64.b64decode(s)
        return aes_cfb128_decrypt(K_M, IV_M, raw).decode()
    except Exception:
        return None

def _dec_n(s):
    try:
        raw = base64.b64decode(s)
        if not raw or len(raw) % 16: return None
        pt = aes_cbc_decrypt(K_N, IV_N, raw)
        pad = pt[-1]
        if pad < 1 or pad > 16 or pt[-pad:] != bytes([pad])*pad:
            return None
        return pt[:-pad].decode()
    except Exception:
        return None

def decode_catalog(data):
    """data: bytes/str of the Base64 catalog blob. Returns (doc, stats)."""
    if isinstance(data, bytes): data = data.decode()
    raw = base64.b64decode("".join(data.split()))
    pt = xxtea_decrypt(raw, ("\u3164"*33).encode())
    if pt is None: raise ValueError("catalog XXTEA decrypt failed")
    doc = json.loads(pt)
    stats = {"fields": 0, "sealed": 0, "empty": 0, "plaintext": 0}
    def walk(obj, mode, key_name=None):
        if isinstance(obj, dict):
            return {k: walk(v, mode, k) for k, v in obj.items()}
        if isinstance(obj, list):
            return [walk(v, mode) for v in obj]
        if isinstance(obj, str):
            if not obj:
                stats["empty"] += 1; return obj
            if mode == "n" and key_name == "Flag":
                stats["plaintext"] += 1; return obj
            stats["fields"] += 1
            dec = _dec_m(obj) if mode == "m" else _dec_n(obj)
            if dec is None:
                stats["sealed"] += 1; return obj
            return dec
        return obj
    out = {}
    for k, v in doc.items():
        out[k] = walk(v, "n" if k == "Tweaks" else "m")
    return out, stats

def decode_sup(data):
    """data: bytes/str of a .sup file or cloud object body.
    Returns (doc, stats). All JSON fields are inside the GCM blob."""
    if isinstance(data, bytes): data = data.decode()
    raw = base64.b64decode("".join(data.split()))
    if len(raw) < 12 + 16: raise ValueError(".sup data too short")
    pt = aes_gcm_decrypt(SUP_KEY, raw[:12], raw[12:]).decode()
    if not pt.startswith(SUP_PREFIX):
        raise ValueError("invalid config: does not belong to this app")
    doc = json.loads(pt[len(SUP_PREFIX):])
    stats = {"fields": len(doc), "sealed": 0, "empty": 0}
    return doc, stats

def encode_sup_synthetic(doc):
    """Build a synthetic .sup exactly as ExportActivity.m() does."""
    pt = (SUP_PREFIX + json.dumps(doc, separators=(",", ":"))).encode()
    nonce = os.urandom(12)
    return base64.b64encode(nonce + aes_gcm_encrypt(SUP_KEY, nonce, pt)).decode()

def classify_text(text):
    text = text.strip()
    if CLOUD_KEY_RE.match(text):
        return {"type": "cloud_key", "key": text,
                "storage_object": text + ".asrewfsf"}
    return {"type": "sup_blob", "decoded": decode_sup(text)[0]}

def _selftest():
    # AES-256 known vector
    key = bytes(range(32)); pt = bytes.fromhex("00112233445566778899aabbccddeeff")
    assert aes_encrypt_block(key, pt).hex() == \
        "8ea2b7ca516745bfeafc49904b496089"
    doc = {"PSInstall": False, "DeviceID": "", "RootBlock": False,
           "MobileData": False, "ExpireDate": 0, "isMsg": False,
           "CFGMessage": "", "isPassON": False, "MyPass": "",
           "TunnelType": 0, "Payload": "GET / HTTP/1.1[crlf]Host: [host]",
           "SNIHost": "example.com", "ProxyHost": "proxy.example.com",
           "ProxyPort": "8080", "useCloudFront": False,
           "DNSHost": "", "v2rayConfig": "", "v2raySni": "",
           "isUri": False, "PreserveSNI": False, "TLS": True,
           "WireGuardConfig": "", "Server": "", "NoobDev": 4}
    blob = encode_sup_synthetic(doc)
    out, stats = decode_sup(blob)
    assert out == doc and stats["sealed"] == 0
    assert classify_text("sup://" + "a"*20)["storage_object"].endswith(".asrewfsf")
    print("selftest OK: synthetic .sup fields=%d sealed=0" % stats["fields"])

# Download APIs / ad IDs never reach the result JSON (catalog rule).
_STRIP = ("DefUpdateURL", "updater", "cardLink", "Banner_ID",
          "AppOpenAd", "Interstitial_ID", "RewardAd_ID",
          "RewardInter_ID")

def catalog_output(doc):
    out = dict(doc)
    for key in _STRIP:
        out.pop(key, None)
    return out

def decode_file(raw):
    """Bridge entry for .sup files / sup:// cloud object bodies."""
    doc, _stats = decode_sup(raw)
    return doc

def decode(raw):
    """Generic bridge fallback: .sup profile blob."""
    return decode_file(raw)


if __name__ == "__main__":
    if len(sys.argv) < 2 or sys.argv[1] == "--selftest":
        _selftest(); raise SystemExit(0)
    mode = sys.argv[1]
    data = open(sys.argv[2], "rb").read() if len(sys.argv) > 2 else sys.stdin.buffer.read()
    if mode == "catalog":
        doc, stats = decode_catalog(data)
    elif mode == "sup":
        doc, stats = decode_sup(data)
    else:
        raise SystemExit("usage: Lagos_VPN.py catalog|sup [file] | --selftest")
    print(json.dumps(doc, indent=2, ensure_ascii=False))
    print("stats:", stats, file=sys.stderr)
