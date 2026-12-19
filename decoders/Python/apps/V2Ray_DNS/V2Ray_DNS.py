#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
V2Ray DNS — decodificador de archivos .vdns para SP-DECODE.

App com.v2raydns.app 2.3.0 (versionCode 26). Solo archivo: sin
esquema de texto propio, sin nube de configuraciones y sin catalogo
de servidores (la unica URL remota es el manifiesto de actualizacion
de la propia app, update.json, que no lleva servidores).
Importacion por VIEW/SEND con patron .*.vdns y selector de archivos;
exportacion a cache/vdns/.

Formato .vdns (verificado en el DEX, clase ofuscada o/Jt + o/qE):
  magic(4) || salt(16) || iv(12) || AES-256-GCM(ciphertext||tag16)
  - VDN1: clave PBKDF2-HMAC-SHA256(password embebida ofuscada,
    salt, 100000, 32); AAD = b"VDN1".
  - VDN2: password = hex(SHA-256(secreto32 ofuscado ||
    SHA-256(certificado de firma) || package || salt));
    clave PBKDF2-HMAC-SHA256(password, salt, 150000, 32);
    AAD = b"VDN2" || salt.
  El texto plano es JSON: un ServerProfile o una lista de ellos,
  con todos los campos en claro (sin campos sellados anidados).
Muestra real VDN1 verificada 2026-12-19: 1 perfil, 24 campos hoja,
0 sellados. VDN2 verificado con round-trip sintetico (falta muestra
real VDN2). Solo stdlib (AES-GCM puro incluido).
Uso:
  python3 V2Ray_DNS.py archivo.vdns [-o salida.json]
  python3 V2Ray_DNS.py --self-test
"""
import hashlib
import json
import struct
import sys

# Material embebido tal como lo guarda la app (ofuscado); solo vive
# en este script operativo, nunca en resultados ni en el cliente.
_G = [12, 104, 8, 59, 35, 30, 20, 9, 119, 9, 63, 57, 40, 63, 46,
      119, 27, 31, 9, 104, 111, 108, 119, 104, 106, 104, 108, 123]
_PARTS = [
    [0x91, 0x4E, 0xC7, 0x2B, 0x88, 0xF3, 0x1A, 0x6D],
    [0xE2, 0x59, 0x04, 0xB6, 0x7F, 0x3C, 0xD8, 0x15],
    [0x4A, 0xC1, 0x9E, 0x27, 0x63, 0xAF, 0x08, 0xD4],
    [0x7B, 0x12, 0xE9, 0x50, 0xC6, 0x34, 0x8F, 0xA1],
]
_PACKAGE = b"com.v2raydns.app"
# SHA-256 del certificado de firma del APK 2.3.0/code 26 (publico).
_CERT_SHA256 = bytes.fromhex(
    "5bf6a7e8c5e70952e9f9955f06fddcd4f2ddd1d52e9df5c747b5b65cca932860")


def _password_v1() -> bytes:
    return bytes((x ^ 90) for x in _G)


def _secret32() -> bytes:
    out = bytearray()
    i = 0
    for part in _PARTS:
        for v in part:
            out.append(v ^ ((i * 37 + 163) & 0xFF))
            i += 1
    return bytes(out)


def _key(magic: bytes, salt: bytes) -> bytes:
    if magic == b"VDN1":
        return hashlib.pbkdf2_hmac("sha256", _password_v1(), salt,
                                   100000, 32)
    digest = hashlib.sha256(
        _secret32() + _CERT_SHA256 + _PACKAGE + salt).hexdigest()
    return hashlib.pbkdf2_hmac("sha256", digest.encode("ascii"), salt,
                               150000, 32)


# --- AES-256 puro (solo cifrado de bloque, para GCM) ---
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


def _sbox():
    box = []
    for x in range(256):
        inv = 0 if x == 0 else _gf_pow(x, 254)
        s = inv
        for shift in (1, 2, 3, 4):
            s ^= ((inv << shift) | (inv >> (8 - shift))) & 0xFF
        box.append((s ^ 0x63) & 0xFF)
    return box


_SBOX = _sbox()
_RCON = [1, 2, 4, 8, 16, 32, 64]


def _expand_key(key):
    words = [list(key[i:i + 4]) for i in range(0, 32, 4)]
    for i in range(8, 60):
        temp = list(words[i - 1])
        if i % 8 == 0:
            temp = [_SBOX[temp[1]] ^ _RCON[i // 8 - 1],
                    _SBOX[temp[2]], _SBOX[temp[3]], _SBOX[temp[0]]]
        elif i % 8 == 4:
            temp = [_SBOX[b] for b in temp]
        words.append([words[i - 8][j] ^ temp[j] for j in range(4)])
    return words


def _aes_block(words, block):
    state = [block[i] ^ words[i // 4][i % 4] for i in range(16)]
    for rnd in range(1, 15):
        state = [_SBOX[b] for b in state]
        # ShiftRows (state index = row + 4*col)
        state = [state[row + 4 * ((col + row) % 4)]
                 for col in range(4) for row in range(4)]
        if rnd < 14:
            mixed = [0] * 16
            for col in range(4):
                a = state[4 * col:4 * col + 4]
                mixed[4 * col + 0] = (_gf_mul(a[0], 2) ^ _gf_mul(a[1], 3)
                                      ^ a[2] ^ a[3])
                mixed[4 * col + 1] = (a[0] ^ _gf_mul(a[1], 2)
                                      ^ _gf_mul(a[2], 3) ^ a[3])
                mixed[4 * col + 2] = (a[0] ^ a[1] ^ _gf_mul(a[2], 2)
                                      ^ _gf_mul(a[3], 3))
                mixed[4 * col + 3] = (_gf_mul(a[0], 3) ^ a[1] ^ a[2]
                                      ^ _gf_mul(a[3], 2))
            state = mixed
        state = [state[i] ^ words[rnd * 4 + i // 4][i % 4]
                 for i in range(16)]
    return bytes(state)


def _ghash(h_int, aad, ct):
    def mul(x, y):
        z = 0
        v = y
        for i in range(128):
            if (x >> (127 - i)) & 1:
                z ^= v
            if v & 1:
                v = (v >> 1) ^ (0xE1 << 120)
            else:
                v >>= 1
        return z

    def blocks(data):
        for i in range(0, len(data), 16):
            chunk = data[i:i + 16]
            yield int.from_bytes(chunk.ljust(16, b"\0"), "big")

    y = 0
    for b in blocks(aad):
        y = mul(y ^ b, h_int)
    for b in blocks(ct):
        y = mul(y ^ b, h_int)
    lens = struct.pack(">QQ", len(aad) * 8, len(ct) * 8)
    return mul(y ^ int.from_bytes(lens, "big"), h_int)


def _gcm_crypt(key, iv, data):
    words = _expand_key(key)
    out = bytearray()
    counter = 2
    for i in range(0, len(data), 16):
        ctr = iv + struct.pack(">I", counter)
        stream = _aes_block(words, ctr)
        chunk = data[i:i + 16]
        out.extend(a ^ b for a, b in zip(chunk, stream))
        counter += 1
    return bytes(out)


def _gcm_tag(key, iv, aad, ct):
    words = _expand_key(key)
    h_int = int.from_bytes(_aes_block(words, b"\0" * 16), "big")
    s = _ghash(h_int, aad, ct)
    ej0 = int.from_bytes(_aes_block(words, iv + struct.pack(">I", 1)),
                         "big")
    return (s ^ ej0).to_bytes(16, "big")


def _encrypt(magic, salt, iv, plain):
    key = _key(magic, salt)
    aad = magic if magic == b"VDN1" else magic + salt
    ct = _gcm_crypt(key, iv, plain)
    return magic + salt + iv + ct + _gcm_tag(key, iv, aad, ct)


def _leaves(obj):
    if isinstance(obj, dict):
        return sum(_leaves(v) for v in obj.values())
    if isinstance(obj, list):
        return sum(_leaves(v) for v in obj)
    return 1


def decode_blob_bytes(raw):
    """Devuelve (documento, stats). Lanza ValueError si no abre."""
    if not isinstance(raw, (bytes, bytearray)):
        raise ValueError("VDNS_NOT_BYTES")
    raw = bytes(raw)
    if len(raw) <= 48:
        raise ValueError("VDNS_TOO_SHORT")
    magic, salt, iv, body = raw[:4], raw[4:20], raw[20:32], raw[32:]
    if magic not in (b"VDN1", b"VDN2"):
        raise ValueError("VDNS_UNSUPPORTED_MAGIC")
    ct, tag = body[:-16], body[-16:]
    key = _key(magic, salt)
    aad = magic if magic == b"VDN1" else magic + salt
    if _gcm_tag(key, iv, aad, ct) != tag:
        raise ValueError("VDNS_AUTH_FAILED")
    plain = _gcm_crypt(key, iv, ct)
    try:
        doc = json.loads(plain.decode("utf-8"))
    except (ValueError, UnicodeDecodeError) as exc:
        raise ValueError("VDNS_BAD_JSON") from exc
    if not isinstance(doc, (dict, list)) or not doc:
        raise ValueError("VDNS_EMPTY")
    profiles = doc if isinstance(doc, list) else [doc]
    stats = {"magic": magic.decode("ascii"), "profiles": len(profiles),
             "fields": _leaves(doc), "sealed": 0}
    return doc, stats


def decode(raw):
    """Contrato supplied_bridge: bytes -> documento completo."""
    doc, _stats = decode_blob_bytes(raw)
    return doc


def run(raw):
    return decode(raw)


def summarize(doc, stats):
    return ("V2Ray DNS .vdns %s: %d perfil(es), %d campos hoja, "
            "%d sellados" % (stats["magic"], stats["profiles"],
                             stats["fields"], stats["sealed"]))


def _self_test():
    profile = {"name": "synthetic", "protocol": "vless",
               "serverAddress": "example.invalid", "serverPort": 443,
               "dnsResolvers": ["1.1.1.1"], "locked": True}
    plain = json.dumps([profile]).encode("utf-8")
    salt, iv = bytes(range(16)), bytes(range(12))
    checks = 0
    for magic in (b"VDN1", b"VDN2"):
        blob = _encrypt(magic, salt, iv, plain)
        doc, stats = decode_blob_bytes(blob)
        assert doc == [profile] and stats["sealed"] == 0
        assert stats["fields"] == _leaves([profile])
        checks += 1
        bad = bytearray(blob)
        bad[-1] ^= 1
        try:
            decode_blob_bytes(bytes(bad))
            raise AssertionError("tamper accepted")
        except ValueError:
            checks += 1
    for bad in (b"", b"VDN1" + b"\0" * 40, b"XXXX" + b"\0" * 60):
        try:
            decode_blob_bytes(bad)
            raise AssertionError("bad input accepted")
        except ValueError:
            checks += 1
    print("self-test %d/%d OK" % (checks, checks))
    return 0


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv or argv[0] in ("-h", "--help"):
        print(__doc__)
        return 0 if argv else 2
    if argv[0] == "--self-test":
        return _self_test()
    with open(argv[0], "rb") as fh:
        doc, stats = decode_blob_bytes(fh.read())
    text = json.dumps(doc, ensure_ascii=False, indent=2)
    if "-o" in argv:
        with open(argv[argv.index("-o") + 1], "w",
                  encoding="utf-8") as fh:
            fh.write(text + "\n")
    else:
        print(text)
    print(summarize(doc, stats), file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
