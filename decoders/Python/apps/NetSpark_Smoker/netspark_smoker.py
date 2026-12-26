#!/usr/bin/env python3
"""Net Spark x Smoker / NetSpark-SocksIP 15.14.11/131
(com.newtoolsworks.sockstunnel) decoder, CAT 176. Stdlib only.
Distinct from Net Spark 1.0.28 (com.muslimtunnel.app, CAT 173).

File format (.spark / .sip), verified against v15.14.11 (131), both ABIs:
  Base64( AES-128-ECB/PKCS5-Encrypt( "VER8" || nonce12 ||
          AES-256-GCM-Seal(serialized SerSocksIP) ) )
  - Outer ECB key is the 16-byte constant in the JNI shim. The exported
    xyz symbol is a decoy (ECB only); SplashScreen calls nativo.iniciar,
    which RegisterNatives-replaces xyz with the real implementation that
    applies the Go transform (FUNC_0xf50x82 encrypt / FUNC_0x290xc8
    decrypt) around the same ECB layer.
  - GCM key is the XOR of two 32-byte globals in libgojni.so:
    b"cambia_esto_por_tu_llave_de_32_b".
  - Legacy "VER7" payloads route to decryptV7_Original (layered kcp-go
    block crypts) and are reported as unsupported here.

Live catalog (all on ONE keep-alive connection: proxy8/rec4 are bound to
the client IP embedded by ref8, so a changed egress IP yields
403 "BAD IP ADDRESS<epoch>"):
  GET  https://servers.newtoolsworks.com/ref8.php
       User-Agent: Go-http-client/2.0            -> JSON [[9 strings] x N]
  GET  https://servers.newtoolsworks.com/proxy8.php?i=QueryEscape(arr[1])
       (Go Client.Get, no custom headers)        -> expiration epoch text
  POST https://servers.newtoolsworks.com/rec4.php
       User-Agent: Go-http-client/2.0
       Content-Type: application/x-www-form-urlencoded
       body i=aes256(parts[1])&lk=aes256(parts[0]+"-"+parts[2])
       where parts = aes256-Decrypt(arr[3]).split("-")
                                                 -> aes256 JSON [server, password]
  aes256 = OpenSSL Salted__ AES-256-CBC, EVP_BytesToKey(MD5),
           password "6348597125469735".
"""
import base64
import gzip
import hashlib
import http.client
import json
import os
import secrets
import struct
import sys
import urllib.parse

ECB_KEY = bytes.fromhex("192e04080804040905592959385f5417")
GCM_KEY = b"cambia_esto_por_tu_llave_de_32_b"
AES256_PASSWORD = b"6348597125469735"
HOST = "servers.newtoolsworks.com"

class DecodeError(ValueError):
    """Contract error with a stable worker code."""
    def __init__(self, code):
        super().__init__(code)
        self.code = code

# ---------------------------------------------------------------- AES (pure)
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

def _gf_pow(a, e):
    r = 1
    while e:
        if e & 1:
            r = _gf_mul(r, a)
        a = _gf_mul(a, a)
        e >>= 1
    return r

def _build_sboxes():
    sbox, inv = [0] * 256, [0] * 256
    for i in range(256):
        x = 0 if i == 0 else _gf_pow(i, 254)
        s = x
        for shift in (1, 2, 3, 4):
            s ^= ((x << shift) | (x >> (8 - shift))) & 0xFF
        s = (s ^ 0x63) & 0xFF
        sbox[i] = s
        inv[s] = i
    return sbox, inv

_SBOX, _INV_SBOX = _build_sboxes()
_RCON = [1]
for _ in range(14):
    _RCON.append(_gf_mul(_RCON[-1], 2))

class AES:
    def __init__(self, key):
        if len(key) not in (16, 24, 32):
            raise ValueError("bad AES key length")
        nk = len(key) // 4
        self.rounds = nk + 6
        w = [list(key[i:i + 4]) for i in range(0, len(key), 4)]
        for i in range(nk, 4 * (self.rounds + 1)):
            t = list(w[i - 1])
            if i % nk == 0:
                t = [_SBOX[t[1]] ^ _RCON[i // nk - 1], _SBOX[t[2]],
                     _SBOX[t[3]], _SBOX[t[0]]]
            elif nk > 6 and i % nk == 4:
                t = [_SBOX[c] for c in t]
            w.append([w[i - nk][j] ^ t[j] for j in range(4)])
        self.w = w

    def _add_rk(self, s, rnd):
        for c in range(4):
            for r in range(4):
                s[c][r] ^= self.w[rnd * 4 + c][r]

    @staticmethod
    def _shift(s, inverse=False):
        for r in range(1, 4):
            row = [s[c][r] for c in range(4)]
            k = (4 - r) if inverse else r
            row = row[k:] + row[:k]
            for c in range(4):
                s[c][r] = row[c]

    @staticmethod
    def _mix(s, inverse=False):
        for c in range(4):
            a = s[c]
            if not inverse:
                s[c] = [
                    _gf_mul(a[0], 2) ^ _gf_mul(a[1], 3) ^ a[2] ^ a[3],
                    a[0] ^ _gf_mul(a[1], 2) ^ _gf_mul(a[2], 3) ^ a[3],
                    a[0] ^ a[1] ^ _gf_mul(a[2], 2) ^ _gf_mul(a[3], 3),
                    _gf_mul(a[0], 3) ^ a[1] ^ a[2] ^ _gf_mul(a[3], 2),
                ]
            else:
                s[c] = [
                    _gf_mul(a[0], 14) ^ _gf_mul(a[1], 11) ^ _gf_mul(a[2], 13) ^ _gf_mul(a[3], 9),
                    _gf_mul(a[0], 9) ^ _gf_mul(a[1], 14) ^ _gf_mul(a[2], 11) ^ _gf_mul(a[3], 13),
                    _gf_mul(a[0], 13) ^ _gf_mul(a[1], 9) ^ _gf_mul(a[2], 14) ^ _gf_mul(a[3], 11),
                    _gf_mul(a[0], 11) ^ _gf_mul(a[1], 13) ^ _gf_mul(a[2], 9) ^ _gf_mul(a[3], 14),
                ]

    def encrypt_block(self, block):
        s = [[block[c * 4 + r] for r in range(4)] for c in range(4)]
        self._add_rk(s, 0)
        for rnd in range(1, self.rounds):
            for c in range(4):
                for r in range(4):
                    s[c][r] = _SBOX[s[c][r]]
            self._shift(s)
            self._mix(s)
            self._add_rk(s, rnd)
        for c in range(4):
            for r in range(4):
                s[c][r] = _SBOX[s[c][r]]
        self._shift(s)
        self._add_rk(s, self.rounds)
        return bytes(s[c][r] for c in range(4) for r in range(4))

    def decrypt_block(self, block):
        s = [[block[c * 4 + r] for r in range(4)] for c in range(4)]
        self._add_rk(s, self.rounds)
        for rnd in range(self.rounds - 1, 0, -1):
            self._shift(s, inverse=True)
            for c in range(4):
                for r in range(4):
                    s[c][r] = _INV_SBOX[s[c][r]]
            self._add_rk(s, rnd)
            self._mix(s, inverse=True)
        self._shift(s, inverse=True)
        for c in range(4):
            for r in range(4):
                s[c][r] = _INV_SBOX[s[c][r]]
        self._add_rk(s, 0)
        return bytes(s[c][r] for c in range(4) for r in range(4))

def _pkcs7_pad(data):
    n = 16 - len(data) % 16
    return data + bytes([n]) * n

def _pkcs7_unpad(data):
    if not data or len(data) % 16:
        raise ValueError("bad padded length")
    n = data[-1]
    if n < 1 or n > 16 or data[-n:] != bytes([n]) * n:
        raise ValueError("bad PKCS7 padding")
    return data[:-n]

def aes_ecb_encrypt(key, data):
    aes = AES(key)
    data = _pkcs7_pad(data)
    return b"".join(aes.encrypt_block(data[i:i + 16])
                    for i in range(0, len(data), 16))

def aes_ecb_decrypt(key, data):
    if len(data) % 16:
        raise ValueError("ECB ciphertext not multiple of 16")
    aes = AES(key)
    return _pkcs7_unpad(b"".join(aes.decrypt_block(data[i:i + 16])
                                  for i in range(0, len(data), 16)))

def aes_cbc_encrypt(key, iv, data):
    aes = AES(key)
    data = _pkcs7_pad(data)
    out, prev = [], iv
    for i in range(0, len(data), 16):
        blk = bytes(a ^ b for a, b in zip(data[i:i + 16], prev))
        prev = aes.encrypt_block(blk)
        out.append(prev)
    return b"".join(out)

def aes_cbc_decrypt(key, iv, data):
    aes = AES(key)
    out, prev = [], iv
    for i in range(0, len(data), 16):
        blk = data[i:i + 16]
        out.append(bytes(a ^ b for a, b in zip(aes.decrypt_block(blk), prev)))
        prev = blk
    return _pkcs7_unpad(b"".join(out))

# ---------------------------------------------------------------- AES-GCM
def _ghash(h, data):
    def mul(x, y):
        z = 0
        v = y
        for i in range(128):
            if (x >> (127 - i)) & 1:
                z ^= v
            if v & 1:
                v = (v >> 1) ^ 0xE1000000000000000000000000000000
            else:
                v >>= 1
        return z
    hint = int.from_bytes(h, "big")
    y = 0
    for i in range(0, len(data), 16):
        blk = data[i:i + 16].ljust(16, b"\x00")
        y = mul(y ^ int.from_bytes(blk, "big"), hint)
    return y

def _gcm_crypt(key, nonce, data):
    aes = AES(key)
    j0 = nonce + b"\x00\x00\x00\x01"
    out = bytearray()
    counter = int.from_bytes(j0, "big")
    for i in range(0, len(data), 16):
        counter = (counter & ~0xFFFFFFFF) | (((counter & 0xFFFFFFFF) + 1) & 0xFFFFFFFF)
        ks = aes.encrypt_block(counter.to_bytes(16, "big"))
        chunk = data[i:i + 16]
        out += bytes(a ^ b for a, b in zip(chunk, ks))
    return bytes(out), aes, j0

def _gcm_tag(aes, j0, ciphertext):
    h = aes.encrypt_block(b"\x00" * 16)
    lens = struct.pack(">QQ", 0, len(ciphertext) * 8)
    s = _ghash(h, ciphertext + b"\x00" * ((-len(ciphertext)) % 16) + lens)
    mask = int.from_bytes(aes.encrypt_block(j0), "big")
    return (s ^ mask).to_bytes(16, "big")

def aes_gcm_encrypt(key, nonce, plaintext):
    ct, aes, j0 = _gcm_crypt(key, nonce, plaintext)
    return ct + _gcm_tag(aes, j0, ct)

def aes_gcm_decrypt(key, nonce, ct_and_tag):
    if len(ct_and_tag) < 16:
        raise ValueError("GCM data too short")
    ct, tag = ct_and_tag[:-16], ct_and_tag[-16:]
    pt, aes, j0 = _gcm_crypt(key, nonce, ct)
    if not secrets.compare_digest(_gcm_tag(aes, j0, ct), tag):
        raise ValueError("GCM tag mismatch")
    return pt

# ---------------------------------------------------------------- aes256 pkg
def _evp_key_iv(password, salt):
    out, prev = b"", b""
    while len(out) < 48:
        prev = hashlib.md5(prev + password + salt).digest()
        out += prev
    return out[:32], out[32:48]

def aes256_decrypt(text, password=AES256_PASSWORD):
    raw = base64.b64decode(text)
    if raw[:8] != b"Salted__":
        raise ValueError("aes256: missing Salted__ header")
    key, iv = _evp_key_iv(password, raw[8:16])
    return aes_cbc_decrypt(key, iv, raw[16:]).decode("utf-8")

def aes256_encrypt(text, password=AES256_PASSWORD):
    salt = secrets.token_bytes(8)
    key, iv = _evp_key_iv(password, salt)
    raw = b"Salted__" + salt + aes_cbc_encrypt(key, iv, text.encode("utf-8"))
    return base64.b64encode(raw).decode("ascii")

# ------------------------------------------------------- Java serialization
class JavaStream:
    """Minimal ObjectInputStream reader: classdesc fields, strings,
    references, boxed numbers. Enough for SerSocksIP (61 fields)."""
    def __init__(self, data):
        if data[:4] != b"\xac\xed\x00\x05":
            raise ValueError("not a Java serialization stream")
        self.d = data
        self.pos = 4
        self.handles = {}
        self.next_handle = 0x7E0000

    def _new_handle(self, obj):
        self.handles[self.next_handle] = obj
        self.next_handle += 1
        return obj

    def u8(self):
        v = self.d[self.pos]
        self.pos += 1
        return v

    def take(self, n):
        v = self.d[self.pos:self.pos + n]
        if len(v) != n:
            raise ValueError("truncated stream")
        self.pos += n
        return v

    def u16(self):
        return struct.unpack(">H", self.take(2))[0]

    def utf(self):
        return self.take(self.u16()).decode("utf-8", "replace")

    def read(self):
        tc = self.u8()
        if tc == 0x70:                      # TC_NULL
            return None
        if tc == 0x71:                      # TC_REFERENCE
            handle = struct.unpack(">I", self.take(4))[0]
            return self.handles[handle]
        if tc == 0x74:                      # TC_STRING
            return self._new_handle(self.utf())
        if tc == 0x7C:                      # TC_LONGSTRING
            n = struct.unpack(">Q", self.take(8))[0]
            return self._new_handle(self.take(n).decode("utf-8", "replace"))
        if tc == 0x73:                      # TC_OBJECT
            return self._read_object()
        if tc == 0x75:                      # TC_ARRAY
            desc = self._read_classdesc()
            n = struct.unpack(">i", self.take(4))[0]
            comp = desc["name"][1:] if desc["name"].startswith("[") else "L"
            arr = self._new_handle([])
            for _ in range(n):
                arr.append(self._read_value(comp if len(comp) == 1 else "L"))
            return arr
        if tc == 0x7E:                      # TC_ENUM
            self._read_classdesc()
            return self._new_handle(self.read())
        raise ValueError(f"unsupported type code {tc:#04x} at {self.pos - 1}")

    def _read_classdesc(self):
        tc = self.u8()
        if tc == 0x70:
            return None
        if tc == 0x71:
            handle = struct.unpack(">I", self.take(4))[0]
            return self.handles[handle]
        if tc != 0x72:                      # TC_CLASSDESC
            raise ValueError(f"expected classdesc, got {tc:#04x}")
        name = self.utf()
        suid = struct.unpack(">q", self.take(8))[0]
        desc = {"name": name, "serialVersionUID": suid, "fields": []}
        self._new_handle(desc)
        desc["flags"] = self.u8()
        for _ in range(self.u16()):
            ftype = chr(self.u8())
            fname = self.utf()
            fclass = self.read() if ftype in "L[" else None
            desc["fields"].append((fname, ftype, fclass))
        # class annotations until TC_ENDBLOCKDATA
        while True:
            tc = self.u8()
            if tc == 0x78:
                break
            if tc == 0x77:                  # TC_BLOCKDATA
                self.take(self.u8())
            elif tc == 0x7A:                # TC_BLOCKDATALONG
                self.take(struct.unpack(">I", self.take(4))[0])
            else:
                self.pos -= 1
                self.read()
        desc["super"] = self._read_classdesc()
        return desc

    def _read_value(self, ftype):
        if ftype == "Z":
            return bool(self.u8())
        if ftype == "B":
            return struct.unpack(">b", self.take(1))[0]
        if ftype == "C":
            return chr(self.u16())
        if ftype == "S":
            return struct.unpack(">h", self.take(2))[0]
        if ftype == "I":
            return struct.unpack(">i", self.take(4))[0]
        if ftype == "F":
            return struct.unpack(">f", self.take(4))[0]
        if ftype == "J":
            return struct.unpack(">q", self.take(8))[0]
        if ftype == "D":
            return struct.unpack(">d", self.take(8))[0]
        return self.read()                  # L / [

    def _read_object(self):
        desc = self._read_classdesc()
        obj = {}
        self._new_handle(obj)
        chain = []
        d = desc
        while d is not None:
            chain.append(d)
            d = d.get("super")
        for d in reversed(chain):           # superclass data first
            if d["flags"] & 0x02:           # SC_SERIALIZABLE
                for fname, ftype, _ in d["fields"]:
                    obj[fname] = self._read_value(ftype)
            if d["flags"] & 0x01:           # SC_WRITE_METHOD: annotations
                while True:
                    tc = self.u8()
                    if tc == 0x78:
                        break
                    if tc == 0x77:
                        self.take(self.u8())
                    elif tc == 0x7A:
                        self.take(struct.unpack(">I", self.take(4))[0])
                    else:
                        self.pos -= 1
                        self.read()
        # Unbox java.lang.Number/Boolean wrappers.
        if desc["name"] in ("java.lang.Long", "java.lang.Integer",
                            "java.lang.Short", "java.lang.Byte",
                            "java.lang.Double", "java.lang.Float",
                            "java.lang.Boolean", "java.lang.Character"):
            return obj.get("value")
        obj["__class__"] = desc["name"]
        return obj

def parse_serialized(data):
    stream = JavaStream(data)
    obj = stream.read()
    if stream.pos != len(data):
        raise ValueError(f"{len(data) - stream.pos} trailing bytes")
    return obj

# ---------------------------------------------------------------- .spark file
def decode_spark_bytes(ciphertext):
    """ciphertext = Base64-decoded file content. Returns SerSocksIP dict."""
    outer = aes_ecb_decrypt(ECB_KEY, ciphertext)
    if outer[:4] == b"VER7":
        raise DecodeError("UNSUPPORTED_VERSION")  # VER7 legacy, no sample
    if outer[:4] != b"VER8":
        raise DecodeError("DECODE_FAILED")
    serialized = aes_gcm_decrypt(GCM_KEY, outer[4:16], outer[16:])
    return parse_serialized(serialized), serialized, outer[4:16]

def decode_spark_text(text):
    ciphertext = base64.b64decode("".join(text.split()))
    return decode_spark_bytes(ciphertext)[0]

def encode_spark(serialized, nonce):
    inner = b"VER8" + nonce + aes_gcm_encrypt(GCM_KEY, nonce, serialized)
    return aes_ecb_encrypt(ECB_KEY, inner)

# ---------------------------------------------------------------- live catalog
def _connection():
    proxy = os.environ.get("https_proxy") or os.environ.get("HTTPS_PROXY")
    if proxy:
        p = urllib.parse.urlparse(proxy)
        conn = http.client.HTTPSConnection(p.hostname, p.port, timeout=15)
        headers = {}
        if p.username:
            cred = base64.b64encode(
                f"{urllib.parse.unquote(p.username)}:"
                f"{urllib.parse.unquote(p.password or '')}".encode()).decode()
            headers["Proxy-Authorization"] = f"Basic {cred}"
        conn.set_tunnel(HOST, 443, headers)
        return conn
    return http.client.HTTPSConnection(HOST, 443, timeout=15)

def _request(conn, method, path, body=None, headers=None):
    hdrs = {"User-Agent": "Go-http-client/2.0", "Accept-Encoding": "gzip"}
    if headers:
        hdrs.update(headers)
    conn.request(method, path, body=body, headers=hdrs)
    resp = conn.getresponse()
    data = resp.read()
    if resp.getheader("Content-Encoding") == "gzip":
        data = gzip.decompress(data)
    return resp.status, data

def fetch_catalog():
    """ref8 + proxy8 + rec4 on a single keep-alive connection (IP-bound)."""
    conn = _connection()
    try:
        status, body = _request(conn, "GET", "/ref8.php")
        if status != 200:
            raise ValueError(f"ref8.php HTTP {status}")
        rows = json.loads(body)
        servers = []
        for arr in rows:
            if len(arr) < 9:
                continue
            entry = {
                "location": arr[0],
                "ports_duration": arr[2],
                "flag": arr[4],
                "CDNHost": aes256_decrypt(arr[5]),
                "DNSKEY": arr[6],
                "Protocol": arr[7],
                "DNSServer": arr[8],
            }
            i = urllib.parse.quote_plus(arr[1], safe="")
            status, body = _request(conn, "GET", f"/proxy8.php?i={i}")
            if status == 200:
                entry["expiration"] = int(body.decode().strip())
            else:
                entry["proxy8_error"] = f"HTTP {status} {body[:40]!r}"
            parts = aes256_decrypt(arr[3]).split("-")
            if len(parts) >= 3:
                form = urllib.parse.urlencode({
                    "i": aes256_encrypt(parts[1]),
                    "lk": aes256_encrypt(parts[0] + "-" + parts[2]),
                }).encode()
                status, body = _request(
                    conn, "POST", "/rec4.php", body=form,
                    headers={"Content-Type":
                             "application/x-www-form-urlencoded"})
                if status == 200:
                    server, password = json.loads(
                        aes256_decrypt(body.decode().strip()))
                    entry["Fserver"] = server
                    entry["Fpassword"] = password
                else:
                    entry["rec4_error"] = f"HTTP {status} {body[:40]!r}"
            servers.append(entry)
        return servers
    finally:
        conn.close()

# ---------------------------------------------------------------- CLI
def main(argv):
    if len(argv) >= 2 and argv[1] == "catalog":
        print(json.dumps(fetch_catalog(), indent=2, ensure_ascii=False))
        return 0
    if len(argv) >= 2:
        with open(argv[1], "r", encoding="utf-8", errors="replace") as fh:
            print(json.dumps(decode(fh.read()), indent=2, ensure_ascii=False))
        return 0
    print(__doc__)
    print("usage: netspark_decode.py <file.spark|file.sip> | catalog")
    return 2

if __name__ == "__main__":
    sys.exit(main(sys.argv))


# ------------------------------------------------------- SP-DECODE contract
def clean_profile(obj):
    """Decrypted data only: no class marker, no raw encrypted fields.
    Fpassword is stored aes256-encrypted (Trickvpn.es, "$%23489/**");
    only its plaintext is exposed. If it ever fails to open, the raw
    value is dropped and the field is reported sealed, never shipped."""
    doc = {k: v for k, v in obj.items() if k != "__class__"}
    raw_password = doc.get("Fpassword")
    if isinstance(raw_password, str) and raw_password:
        try:
            doc["Fpassword"] = aes256_decrypt(raw_password, b"$%23489/**")
        except Exception:
            del doc["Fpassword"]
            doc["decryptionStatus"] = {"complete": False, "sealedFields": 1,
                                       "locations": ["Fpassword"]}
    return doc

def decode(raw):
    """File contract (.spark/.sip VER8): bytes or text -> clean dict."""
    if isinstance(raw, bytes):
        raw = raw.decode("utf-8-sig")
    try:
        return clean_profile(decode_spark_text(raw))
    except DecodeError:
        raise
    except Exception as exc:
        raise DecodeError("DECODE_FAILED") from exc

def decode_catalog(raw):
    """Live catalog contract: broker bundle -> (clean doc, stats).

    The Node broker performs ref8+proxy8+rec4 on ONE keep-alive pinned
    connection (proxy8/rec4 are bound to the client IP ref8 embedded)
    and packs {kind, rows, expirations, rec4}; this worker stays
    offline and opens every field. Result JSON carries decrypted data
    only: no catalog_url, no flag image URL, no raw encrypted arr
    fields (arr[1]/arr[3] never ship, arr[5] ships decrypted as
    CDNHost). A server whose expiration or credentials did not open
    stays explicit in the sealed count, never invented."""
    bundle = json.loads(raw.decode("utf-8") if isinstance(raw, bytes) else raw)
    if not isinstance(bundle, dict) or \
            bundle.get("kind") != "spdecode-netspark-smoker-v1":
        raise DecodeError("DECODE_FAILED")
    rows = bundle.get("rows") or []
    expirations = bundle.get("expirations") or []
    rec4 = bundle.get("rec4") or []
    if not rows or len(rows) > 64 or len(expirations) != len(rows) \
            or len(rec4) != len(rows):
        raise DecodeError("DECODE_FAILED")
    servers, sealed = [], 0
    for index, arr in enumerate(rows):
        if not isinstance(arr, list) or len(arr) < 9:
            raise DecodeError("DECODE_FAILED")
        entry = {"location": arr[0], "ports_duration": arr[2],
                 "DNSKEY": arr[6], "Protocol": arr[7], "DNSServer": arr[8]}
        try:
            entry["CDNHost"] = aes256_decrypt(arr[5])
        except Exception:
            sealed += 1
        if isinstance(expirations[index], int):
            entry["expiration"] = expirations[index]
        else:
            sealed += 1
        opened = False
        if isinstance(rec4[index], str) and rec4[index]:
            try:
                server, password = json.loads(
                    aes256_decrypt(rec4[index].strip()))
                entry["Fserver"] = server
                entry["Fpassword"] = password
                opened = True
            except Exception:
                opened = False
        if not opened:
            sealed += 1
        servers.append(entry)
    return {"servers": servers}, {"servers": len(servers), "sealed": sealed}

def selftest():
    """Synthetic round-trip + catalog bundle, no network, no secrets."""
    serialized = (b"\xac\xed\x00\x05" + bytes([0x73, 0x72])
                  + struct.pack(">H", 42)
                  + b"newtoolsworks.com.socksip.utils.SerSocksIP"
                  + struct.pack(">q", 1) + bytes([0x02])
                  + struct.pack(">H", 2)
                  + b"L" + struct.pack(">H", 9) + b"Fpassword"
                  + bytes([0x74]) + struct.pack(">H", 18)
                  + b"Ljava/lang/String;"
                  + b"L" + struct.pack(">H", 7) + b"Fserver"
                  + bytes([0x71]) + struct.pack(">I", 0x7E0001)
                  + bytes([0x78, 0x70])
                  + bytes([0x74]) + struct.pack(">H", 4) + b"pass"
                  + bytes([0x74]) + struct.pack(">H", 4) + b"host")
    # Fpassword slot carries the aes256 envelope of the plaintext; the
    # synthetic stream above only proves the Java reader shape, so the
    # clean-profile check uses a direct dict instead.
    obj = parse_serialized(serialized)
    assert obj["Fserver"] == "host" and obj["__class__"].endswith("SerSocksIP")
    nonce = bytes(range(12))
    assert decode_spark_bytes(encode_spark(serialized, nonce))[1] == serialized
    clean = clean_profile({"__class__": "x", "Fserver": "h",
                           "Fpassword": aes256_encrypt("pw", b"$%23489/**")})
    assert clean == {"Fserver": "h", "Fpassword": "pw"}, clean
    sealed_clean = clean_profile({"Fpassword": "not-an-envelope"})
    assert "Fpassword" not in sealed_clean
    assert sealed_clean["decryptionStatus"]["sealedFields"] == 1
    row = ["Location:Test", "x" * 128, "Port 443", "y" * 128,
           "https://servers.newtoolsworks.com/imgs/usa1.jpg",
           aes256_encrypt("cdn.example"), "ab" * 32,
           "TCP,WS,DNS,UDP R", "dns.example"]
    bundle = json.dumps({"kind": "spdecode-netspark-smoker-v1",
                         "rows": [row], "expirations": [1798302722],
                         "rec4": [aes256_encrypt(
                             json.dumps(["srv.example", "secret"]))]})
    doc, stats = decode_catalog(bundle.encode())
    assert stats == {"servers": 1, "sealed": 0}, stats
    server = doc["servers"][0]
    assert server["Fserver"] == "srv.example"
    assert server["Fpassword"] == "secret"
    assert server["CDNHost"] == "cdn.example"
    assert "flag" not in server and "catalog_url" not in json.dumps(doc)
    assert row[1] not in json.dumps(doc) and row[3] not in json.dumps(doc)
    try:
        decode_spark_bytes(aes_ecb_encrypt(ECB_KEY, b"VER7" + b"\x00" * 28))
        raise AssertionError("VER7 must be unsupported")
    except DecodeError as exc:
        assert exc.code == "UNSUPPORTED_VERSION"
    return True
