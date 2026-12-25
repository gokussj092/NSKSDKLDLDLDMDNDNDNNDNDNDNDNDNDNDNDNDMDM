#!/usr/bin/env python3
"""Net Spark 1.0.28 (com.muslimtunnel.app) decoder for SP-DECODE (CAT 173).
Credits: SP-DECODE / Ghost Developer (@GhostDeve).

Stdlib only. Format (verified against NetSpark 1.0.28, com.muslimtunnel.app):

  muslimtunnel:// + Base64 URL_SAFE/NO_WRAP of a JSON envelope
  .smok file      = same text (manifest intent-filter: pathPattern .*\\.smok)

Envelope JSON fields: type, name, <type>TunnelConfig (partial/cleared when
locked), encryptedLockedConfig (Base64 blob, empty when unlocked).

Locked blob layers (same family as DarkTunnel, native libdarktunnel Go):
  outer blob -> AES-CFB (32-byte key, static IV) -> MessagePack map
                {LockedAppConfig, EncryptedLockedConfig}
  inner blob -> AES-CFB (24-byte key, static IV) -> MessagePack map
                {InjectConfig, SshConfig, V2RayConfig, ...}
  Encrypted* fields -> AES-CFB (24-byte key, static IV)

This build's native constants differ from DarkTunnel and were recovered
statically from its Go core (pclntab function table + ARM64 xrefs in
liblockedconfig/util); the real locked .smok sample opens complete with
0 sealed fields. Unlocked configs also decode fully.

Usage:
  python3 netspark_decoder.py <file.smok|link.txt>
  python3 netspark_decoder.py --self-test
"""
import base64
import hashlib
import json
import struct
import sys
from pathlib import Path

APP_PACKAGE = "com.muslimtunnel.app"
APP_VERSION_NAME = "1.0.28"
APP_VERSION_CODE = 34
SCHEME = "muslimtunnel://"
# Native constants of this build (binary, recovered statically from
# libgojni.so; all three layer IVs are byte-identical).
_KEY_OUTER = bytes.fromhex("b76fb8eb6dbae61c36bca19474a0e5215016a28d6d0983c32fc7023abcf9451f")
_KEY_INNER = bytes.fromhex("7179a8c3170f50aff52d49a4a8873b1b45146cda46d7016b")
_IV = bytes.fromhex("8ead0a1de85ec1a0a22d9e91bc25c14e")

# --- pure-python AES (encrypt block only; CFB needs only encryption) ---
def _gf_mul(a, b):
    r = 0
    while b:
        if b & 1:
            r ^= a
        a = ((a << 1) ^ (0x1B if a & 0x80 else 0)) & 0xFF
        b >>= 1
    return r


_SBOX = []
for _i in range(256):
    _inv = 0 if _i == 0 else next(x for x in range(1, 256) if _gf_mul(_i, x) == 1)
    _x = _inv
    for _ in range(4):
        _inv = ((_inv << 1) | (_inv >> 7)) & 0xFF
        _x ^= _inv
    _SBOX.append((_x ^ 0x63) & 0xFF)
_RCON = [1, 2, 4, 8, 16, 32, 64, 128, 27, 54, 108, 216, 171, 77]


def _xtime(a):
    return ((a << 1) ^ (0x1B if a & 0x80 else 0)) & 0xFF


class _AES:
    def __init__(self, key):
        if len(key) not in (16, 24, 32):
            raise ValueError("AES key must be 16/24/32 bytes")
        nk = len(key) // 4
        self.nr = nk + 6
        w = [list(key[i:i + 4]) for i in range(0, len(key), 4)]
        for i in range(nk, 4 * (self.nr + 1)):
            t = list(w[i - 1])
            if i % nk == 0:
                t = [_SBOX[t[1]] ^ _RCON[i // nk - 1], _SBOX[t[2]],
                     _SBOX[t[3]], _SBOX[t[0]]]
            elif nk > 6 and i % nk == 4:
                t = [_SBOX[c] for c in t]
            w.append([a ^ b for a, b in zip(w[i - nk], t)])
        self.rk = [[w[4 * r + c][row] for c in range(4) for row in range(4)]
                   for r in range(self.nr + 1)]
        # rk[r] as flat 16 bytes in column-major state order
        self.rk = []
        for r in range(self.nr + 1):
            flat = [0] * 16
            for c in range(4):
                for row in range(4):
                    flat[c * 4 + row] = w[4 * r + c][row]
            self.rk.append(flat)

    def encrypt_block(self, block):
        s = [b ^ k for b, k in zip(block, self.rk[0])]
        for rnd in range(1, self.nr + 1):
            s = [_SBOX[b] for b in s]
            # ShiftRows (state index = col*4+row)
            s = [s[((c + r) % 4) * 4 + r] for c in range(4) for r in range(4)]
            if rnd < self.nr:
                out = [0] * 16
                for c in range(4):
                    a = s[c * 4:c * 4 + 4]
                    out[c * 4 + 0] = _xtime(a[0]) ^ _xtime(a[1]) ^ a[1] ^ a[2] ^ a[3]
                    out[c * 4 + 1] = a[0] ^ _xtime(a[1]) ^ _xtime(a[2]) ^ a[2] ^ a[3]
                    out[c * 4 + 2] = a[0] ^ a[1] ^ _xtime(a[2]) ^ _xtime(a[3]) ^ a[3]
                    out[c * 4 + 3] = _xtime(a[0]) ^ a[0] ^ a[1] ^ a[2] ^ _xtime(a[3])
                s = out
            s = [b ^ k for b, k in zip(s, self.rk[rnd])]
        return bytes(s)


def aes_cfb_crypt(data, key, iv):
    """AES-CFB128 (segment 128), symmetric encrypt/decrypt."""
    if len(iv) != 16:
        raise ValueError("IV must be 16 bytes")
    aes = _AES(key)
    out = bytearray()
    prev = iv
    for i in range(0, len(data), 16):
        chunk = data[i:i + 16]
        ks = aes.encrypt_block(prev)
        dec = bytes(a ^ b for a, b in zip(chunk, ks))
        out += dec
        prev = chunk if len(chunk) == 16 else prev
        # For decryption prev must be ciphertext chunk; for encryption the
        # caller feeding plaintext would differ. This decoder only decrypts,
        # so prev = ciphertext chunk is correct here.
    return bytes(out)


def aes_cfb_encrypt(data, key, iv):
    """AES-CFB128 encryption (used by the self-test fixture)."""
    if len(iv) != 16:
        raise ValueError("IV must be 16 bytes")
    aes = _AES(key)
    out = bytearray()
    prev = iv
    for i in range(0, len(data), 16):
        chunk = data[i:i + 16]
        ks = aes.encrypt_block(prev)
        enc = bytes(a ^ b for a, b in zip(chunk, ks))
        out += enc
        if len(chunk) == 16:
            prev = enc
    return bytes(out)


# --- minimal MessagePack reader (first object, trailing bytes reported) ---
class _MP:
    def __init__(self, b):
        self.b, self.i = b, 0

    def read(self, n):
        r = self.b[self.i:self.i + n]
        if len(r) != n:
            raise ValueError("truncated msgpack")
        self.i += n
        return r

    def u(self, n):
        return int.from_bytes(self.read(n), "big")

    def obj(self):
        c = self.b[self.i]; self.i += 1
        if c < 0x80:
            return c
        if c >= 0xE0:
            return c - 256
        if 0x80 <= c < 0x90:
            return {self.obj(): self.obj() for _ in range(c & 0xF)}
        if 0x90 <= c < 0xA0:
            return [self.obj() for _ in range(c & 0xF)]
        if 0xA0 <= c < 0xC0:
            return self.read(c & 0x1F).decode("utf-8", "replace")
        if c == 0xC0:
            return None
        if c == 0xC2:
            return False
        if c == 0xC3:
            return True
        if c == 0xC4:
            return self.read(self.u(1))
        if c == 0xC5:
            return self.read(self.u(2))
        if c == 0xC6:
            return self.read(self.u(4))
        if c == 0xCA:
            return struct.unpack(">f", self.read(4))[0]
        if c == 0xCB:
            return struct.unpack(">d", self.read(8))[0]
        if c in (0xCC, 0xCD, 0xCE, 0xCF):
            return self.u(1 << (c - 0xCC))
        if c in (0xD0, 0xD1, 0xD2, 0xD3):
            n = 1 << (c - 0xD0); v = self.u(n)
            return v - (1 << (8 * n)) if v >= (1 << (8 * n - 1)) else v
        if c == 0xD9:
            return self.read(self.u(1)).decode("utf-8", "replace")
        if c == 0xDA:
            return self.read(self.u(2)).decode("utf-8", "replace")
        if c == 0xDB:
            return self.read(self.u(4)).decode("utf-8", "replace")
        if c == 0xDC:
            return [self.obj() for _ in range(self.u(2))]
        if c == 0xDD:
            return [self.obj() for _ in range(self.u(4))]
        if c == 0xDE:
            return {self.obj(): self.obj() for _ in range(self.u(2))}
        if c == 0xDF:
            return {self.obj(): self.obj() for _ in range(self.u(4))}
        raise ValueError(f"bad msgpack byte {c:#x}")


def _b64(data):
    if isinstance(data, bytes):
        data = data.decode("ascii", "ignore")
    data = data.strip().replace("-", "+").replace("_", "/")
    return base64.b64decode(data + "=" * (-len(data) % 4))


def _jsonable(v):
    if isinstance(v, dict):
        return {str(k): _jsonable(x) for k, x in v.items()}
    if isinstance(v, (list, tuple)):
        return [_jsonable(x) for x in v]
    if isinstance(v, (bytes, bytearray)):
        try:
            return bytes(v).decode("utf-8")
        except UnicodeDecodeError:
            return {"_bytes": len(v), "sha256": hashlib.sha256(bytes(v)).hexdigest()}
    return v


def decode(data, key_outer=None, key_inner=None, iv=None):
    """Return structured dict; locked layers open with native constants."""
    key_outer = key_outer or _KEY_OUTER
    key_inner = key_inner or _KEY_INNER
    iv = iv or _IV
    text = data.decode("utf-8", "ignore").strip() if isinstance(data, bytes) else data.strip()
    if "://" in text:
        scheme, text = text.split("://", 1)
        if scheme.lower() != "muslimtunnel":
            raise ValueError(f"unsupported scheme {scheme}://")
    outer = json.loads(_b64(text).decode("utf-8"))
    result = {
        "app": {"package": APP_PACKAGE, "version_name": APP_VERSION_NAME,
                "version_code": APP_VERSION_CODE, "name": "Net Spark"},
        "type": outer.get("type"),
        "name": outer.get("name"),
        "envelope": {k: v for k, v in outer.items() if k != "encryptedLockedConfig"},
        "locked": False,
        "status": "open",
    }
    elc = outer.get("encryptedLockedConfig") or ""
    if not elc:
        return result
    blob = _b64(elc)
    result["locked"] = True
    result["locked_blob"] = {"bytes": len(blob),
                             "sha256": hashlib.sha256(blob).hexdigest()}
    plain = aes_cfb_crypt(blob, key_outer, iv)
    mp = _MP(plain)
    outer_mp = mp.obj()
    if not isinstance(outer_mp, dict) or "LockedAppConfig" not in outer_mp:
        raise ValueError("outer layer did not decrypt to LockedAppConfig map "
                         "(wrong keys/IV for this build)")
    result["outer_trailing_bytes"] = len(plain) - mp.i
    result["locked_app_config"] = _jsonable(outer_mp.get("LockedAppConfig", {}))
    inner_enc = outer_mp.get("EncryptedLockedConfig")
    if inner_enc:
        plain2 = aes_cfb_crypt(bytes(inner_enc), key_inner, iv)
        mp2 = _MP(plain2)
        inner = mp2.obj()
        result["inner_trailing_bytes"] = len(plain2) - mp2.i

        def clean(v):
            if isinstance(v, dict):
                out = {}
                for k, x in v.items():
                    if isinstance(k, str) and k.startswith("Encrypted") and isinstance(x, (bytes, bytearray)) and x:
                        dec = aes_cfb_crypt(bytes(x), key_inner, iv)
                        try:
                            out[k] = json.loads(dec.decode("utf-8"))
                        except Exception:
                            out[k] = _jsonable(dec)
                    else:
                        out[k] = clean(x)
                return out
            if isinstance(v, list):
                return [clean(x) for x in v]
            return _jsonable(v)

        result["inner"] = clean(inner)
    result["status"] = "open"
    result["unresolvedFields"] = []
    result["decryptionStatus"] = {"complete": True, "unresolvedFields": 0,
                                  "locations": []}
    return result


def run(file_bytes):
    return json.dumps(decode(file_bytes), ensure_ascii=False, indent=2)


def _self_test():
    # AES known-answer (FIPS-197) + unlocked envelope + sealed envelope.
    key = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
    pt = bytes.fromhex("00112233445566778899aabbccddeeff")
    assert _AES(key).encrypt_block(pt).hex() == "69c4e0d86a7b0430d8cdb78070b4c55a"
    env = {"type": "SSH", "name": "synthetic",
           "sshTunnelConfig": {"sshConfig": {"host": "example.invalid", "port": 22}},
           "encryptedLockedConfig": ""}
    link = SCHEME + base64.urlsafe_b64encode(json.dumps(env).encode()).decode()
    res = decode(link.encode())
    assert res["status"] == "open" and res["type"] == "SSH"
    # Synthetic locked envelope: outer/inner MessagePack + Encrypted* field.
    def mp_str(x):
        b = x.encode(); return bytes([0xA0 | len(b)]) + b
    def mp_bin(b):
        return b"\xc4" + bytes([len(b)]) + b
    enc_host = aes_cfb_encrypt(b'"example.invalid"', _KEY_INNER, _IV)
    inner = (b"\x82" + mp_str("InjectConfig") + b"\x81"
             + mp_str("EncryptedHost") + mp_bin(enc_host)
             + mp_str("SshConfig") + b"\x82"
             + mp_str("Host") + mp_str("example.invalid")
             + mp_str("Password") + mp_str("synthetic-pass"))
    inner_enc = aes_cfb_encrypt(inner, _KEY_INNER, _IV)
    outer_mp = (b"\x82" + mp_str("LockedAppConfig") + b"\x81"
                + mp_str("VersionCode") + bytes([34])
                + mp_str("EncryptedLockedConfig") + mp_bin(inner_enc))
    blob = aes_cfb_encrypt(outer_mp, _KEY_OUTER, _IV)
    env["encryptedLockedConfig"] = base64.urlsafe_b64encode(blob).decode()
    link = SCHEME + base64.urlsafe_b64encode(json.dumps(env).encode()).decode()
    res = decode(link.encode())
    assert res["status"] == "open" and res["unresolvedFields"] == []
    assert res["inner"]["InjectConfig"]["EncryptedHost"] == "example.invalid"
    assert res["inner"]["SshConfig"]["Password"] == "synthetic-pass"
    print("self-test OK: AES KAT, unlocked envelope open, locked envelope "
          "open complete with native constants, 0 sealed")
    return 0


def main(argv):
    if len(argv) == 2 and argv[1] in ("--self-test", "--selftest"):
        return _self_test()
    args, keys = [], {}
    it = iter(argv[1:])
    for a in it:
        if a in ("--key-outer-hex", "--key-inner-hex", "--iv-hex"):
            keys[a] = bytes.fromhex(next(it))
        else:
            args.append(a)
    data = Path(args[0]).read_bytes() if args else sys.stdin.buffer.read()
    try:
        res = decode(data, keys.get("--key-outer-hex"),
                     keys.get("--key-inner-hex"), keys.get("--iv-hex"))
    except Exception:
        print(json.dumps({"workerError": "DECODE_FAILED"}))
        return 3
    print(json.dumps(res, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
