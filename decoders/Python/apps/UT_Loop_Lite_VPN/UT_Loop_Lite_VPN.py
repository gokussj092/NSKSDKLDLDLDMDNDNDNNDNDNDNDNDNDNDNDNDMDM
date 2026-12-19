#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
UT Loop Lite VPN — decodificador de catalogo para SP-DECODE.
=============================================================
App:        loop.uchetechs.vpn 25.12.26 (versionCode 61), codigo
            com.utloop.sshtunnel. App NUEVA en CAT 151 (tarjeta
            supplied nueva; distinta de UT Loop Pro, desactivada por
            Play Integrity: esta Lite NO pide Play Integrity ni
            AppCheck, verificado en dex y manifest 2026-12-18).
Catalogo:   GET https://api.utloop.xyz/v1/ota/config?package=
            loop.uchetechs.vpn con header X-Api-Key cuyo valor vive
            dentro de la app (StringFog XOR). Ese valor NO va en
            git/chat: el broker lo inyecta desde el env del servidor
            SPDECODE_UTLOOPLITE_API_KEY (secretHeader en
            supplied-integrations.json, mismo patron Cloud
            Custom/NOYPI; Pedro lo integra manual al desplegar con
            el ZIP privado). Sin sesion ni atestacion: Pedro no
            tiene que descargar el catalogo por el canal.
            Verificado en vivo 2026-12-18: Version 77.5,
            MinVersion 61, 4 servidores + 1.031 tweaks,
            28 + 10.408 campos, 0 sellados (sin usuario/password
            en el catalogo). El blob incluido en el APK descifra a
            placeholder (1 servidor/1 tweak), no sirve de catalogo.

Esquema OTA: respuesta {v:1, data, sig}.
  sig  = SHA256withRSA (PKCS#1 v1.5) sobre el texto de `data`,
         clave publica de la app (verificada en vivo).
  data = Base64(iv12 || AES-256-GCM ciphertext+tag),
         clave = const32 XOR SHA256("uch3-l1te-0ta-scheme-v2").
El JSON descifrado trae Version/MinVersion/Servers/Tweaks mas
mensajes promo y URL de actualizacion: el resultado es solo datos
(Version/MinVersion/Servers/Tweaks y cualquier campo de datos
futuro), fuera Message*/Update*/ShowMessage/Time/PremiumRev.

Rutas: sin archivo (sin extension ni intent-filter propio), sin
texto (sin esquema propio; "share" comparte la app), sin nube
(sin codigo/link de config). No hay muestra real que pedir.

Solo stdlib (AES-256-GCM puro incluido). Uso:
  python3 UT_Loop_Lite_VPN.py <sobre-ota.json> [--out JSON]
  python3 UT_Loop_Lite_VPN.py --self-test
"""
from __future__ import annotations

import base64
import hashlib
import json
import sys

CATALOG_URL = "https://api.utloop.xyz/v1/ota/config?package=loop.uchetechs.vpn"
USER_AGENT = "okhttp/4.12.0"

_CONST32 = bytes((x & 0xFF) for x in (
    -77, 53, -99, 11, 17, -55, -74, 28, -127, 104, -42, -42, 30, -83,
    -9, -79, -13, 13, -84, 7, -19, -124, -24, -44, -56, 16, 120, 91,
    -23, 56, 77, 70))
_SCHEME = b"uch3-l1te-0ta-scheme-v2"

# Clave publica RSA de la app (SPKI Base64, la misma del staging
# verificado en vivo); solo verifica la firma, no es un secreto.
_PUBKEY_B64 = (
    "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAjyGJEwSrdUacirh+kV+1bYzPvlSKGEeeTwF362vx7Vz1S9jdMGqrUIBFnH9y+tfm3oX0GME23rvt4tA7bscFWGrl8ocqpccw957xxY718bYWmQSboIBGt+W0qAsJkz5YF2mk9ns20P7Zz28CAeXfSonzDHpivbK69m2ftvbHYMSdZo+WSxJoBDyoXNaYvXyY+lFYWtN2/t1WFL23yy3qYbr+QmKPEouYtkOjJKZekmjGu9x/dMhfMHY0FgbOdtgmp/tMEyv8hrSjd4d9KXxYsS6Lt3SiaBvWwTh2ffphZOUoYTQlTHeZ1lh4pdqupFZFMXnvAbF3qNAlO8+tptSf2wIDAQAB")

_DROP_KEYS = {"UpdateMode", "UpdateMessage", "UpdateUrl", "ShowMessage",
              "Time", "PremiumRev"}


class UtLoopLiteError(ValueError):
    pass


# ---------------------------------------------------------------- AES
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
        # affine transform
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


def _aes_encrypt_block(round_keys, nr, block: bytes) -> bytes:
    # state column-major: state[r][c] = block[r + 4c]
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
        for r in range(4):  # ShiftRows
            s[r] = s[r][r:] + s[r][:r]
        if rnd < nr:  # MixColumns
            for c in range(4):
                a = [s[r][c] for r in range(4)]
                s[0][c] = _xtime(a[0]) ^ (_xtime(a[1]) ^ a[1]) ^ a[2] ^ a[3]
                s[1][c] = a[0] ^ _xtime(a[1]) ^ (_xtime(a[2]) ^ a[2]) ^ a[3]
                s[2][c] = a[0] ^ a[1] ^ _xtime(a[2]) ^ (_xtime(a[3]) ^ a[3])
                s[3][c] = (_xtime(a[0]) ^ a[0]) ^ a[1] ^ a[2] ^ _xtime(a[3])
        add_round(rnd)
    return bytes(s[r][c] for c in range(4) for r in range(4))


# ---------------------------------------------------------------- GCM
def _gf_mul(x: int, y: int) -> int:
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


def _ghash(h: int, aad: bytes, cipher: bytes) -> int:
    def blocks(data):
        for i in range(0, len(data), 16):
            chunk = data[i:i + 16]
            yield int.from_bytes(chunk.ljust(16, b"\x00"), "big")

    y = 0
    for b in blocks(aad):
        y = _gf_mul(y ^ b, h)
    for b in blocks(cipher):
        y = _gf_mul(y ^ b, h)
    lens = (len(aad) * 8).to_bytes(8, "big") + (len(cipher) * 8).to_bytes(8, "big")
    return _gf_mul(y ^ int.from_bytes(lens, "big"), h)


def _gcm_crypt(key: bytes, nonce: bytes, data: bytes) -> bytes:
    round_keys, nr = _aes256_round_keys(key)
    j0 = nonce + b"\x00\x00\x00\x01"
    out = bytearray()
    counter = int.from_bytes(j0, "big")
    for i in range(0, len(data), 16):
        counter = (counter & ~0xFFFFFFFF) | (((counter & 0xFFFFFFFF) + 1) & 0xFFFFFFFF)
        keystream = _aes_encrypt_block(round_keys, nr, counter.to_bytes(16, "big"))
        chunk = data[i:i + 16]
        out.extend(a ^ b for a, b in zip(chunk, keystream))
    return bytes(out)


def _gcm_tag(key: bytes, nonce: bytes, cipher: bytes, aad: bytes = b"") -> bytes:
    round_keys, nr = _aes256_round_keys(key)
    h = int.from_bytes(_aes_encrypt_block(round_keys, nr, b"\x00" * 16), "big")
    s = _ghash(h, aad, cipher)
    j0 = nonce + b"\x00\x00\x00\x01"
    mask = int.from_bytes(_aes_encrypt_block(round_keys, nr, j0), "big")
    return (s ^ mask).to_bytes(16, "big")


def _gcm_open(key: bytes, nonce: bytes, blob: bytes, aad: bytes = b"") -> bytes:
    if len(blob) < 16:
        raise UtLoopLiteError("ota blob too short")
    cipher, tag = blob[:-16], blob[-16:]
    if _gcm_tag(key, nonce, cipher, aad) != tag:
        raise UtLoopLiteError("ota GCM tag invalid")
    return _gcm_crypt(key, nonce, cipher)


def _gcm_seal(key: bytes, nonce: bytes, plain: bytes, aad: bytes = b"") -> bytes:
    cipher = _gcm_crypt(key, nonce, plain)
    return cipher + _gcm_tag(key, nonce, cipher, aad)


# ---------------------------------------------------------------- OTA
def _ota_key() -> bytes:
    digest = hashlib.sha256(_SCHEME).digest()
    return bytes(c ^ d for c, d in zip(_CONST32, digest))


def _rsa_public_numbers():
    """Parse the SPKI DER minimally: modulus and exponent."""
    der = base64.b64decode(_PUBKEY_B64)

    def read_len(buf, pos):
        first = buf[pos]
        pos += 1
        if first < 0x80:
            return first, pos
        count = first & 0x7F
        return int.from_bytes(buf[pos:pos + count], "big"), pos + count

    def read_tlv(buf, pos):
        tag = buf[pos]
        length, pos = read_len(buf, pos + 1)
        return tag, buf[pos:pos + length], pos + length

    _, spki, _ = read_tlv(der, 0)
    _, _alg, pos = read_tlv(spki, 0)
    _, bitstring, _ = read_tlv(spki, pos)
    assert bitstring[0] == 0  # unused bits
    _, rsa_seq, _ = read_tlv(bitstring, 1)
    _, modulus, pos = read_tlv(rsa_seq, 0)
    _, exponent, _ = read_tlv(rsa_seq, pos)
    return int.from_bytes(modulus, "big"), int.from_bytes(exponent, "big")


def verify_signature(data_text: str, sig_b64: str) -> bool:
    n, e = _rsa_public_numbers()
    sig = base64.b64decode(sig_b64, validate=True)
    if len(sig) != (n.bit_length() + 7) // 8:
        return False
    em = pow(int.from_bytes(sig, "big"), e, n).to_bytes(len(sig), "big")
    digest = hashlib.sha256(data_text.encode("utf-8")).digest()
    # DigestInfo prefix for SHA-256
    prefix = bytes.fromhex("3031300d060960864801650304020105000420")
    expected_tail = prefix + digest
    if not em.startswith(b"\x00\x01") or not em.endswith(expected_tail):
        return False
    padding = em[2:-len(expected_tail) - 1]
    return em[-len(expected_tail) - 1] == 0 and all(b == 0xFF for b in padding)


def decrypt_ota_data(data_b64: str) -> dict:
    raw = base64.b64decode(data_b64, validate=True)
    if len(raw) < 28:
        raise UtLoopLiteError("ota blob too short")
    plain = _gcm_open(_ota_key(), raw[:12], raw[12:])
    return json.loads(plain.decode("utf-8"))


def clean_catalog(doc: dict) -> dict:
    """Result is data only: drop promo messages and update URLs."""
    return {k: v for k, v in doc.items()
            if k not in _DROP_KEYS and not k.startswith("Message")}


def decode(body_text: str) -> dict:
    envelope = json.loads(body_text)
    if not isinstance(envelope, dict) or "data" not in envelope or "sig" not in envelope:
        raise UtLoopLiteError("ota envelope invalid")
    if not verify_signature(envelope["data"], envelope["sig"]):
        raise UtLoopLiteError("ota signature invalid")
    return clean_catalog(decrypt_ota_data(envelope["data"]))


def self_test() -> dict:
    checks = []

    def check(name, ok):
        checks.append((name, bool(ok)))
        if not ok:
            raise AssertionError(name)

    # AES-256 FIPS-197 vector
    rk, nr = _aes256_round_keys(bytes.fromhex(
        "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"))
    check("aes256 fips197", _aes_encrypt_block(rk, nr, bytes.fromhex(
        "00112233445566778899aabbccddeeff")).hex()
        == "8ea2b7ca516745bfeafc49904b496089")
    # GCM round-trip + tamper detection with the real OTA key
    sample = {"Version": "77.5", "MinVersion": "61",
              "Servers": [{"Name": "Canada", "SSHHost": "host.example"}],
              "Tweaks": [{"Name": "Direct", "Payload": "GET / HTTP/1.1"}],
              "Message": "promo", "UpdateUrl": "https://example.invalid/dl",
              "PremiumRev": "x"}
    nonce = bytes(range(12))
    blob = nonce + _gcm_seal(_ota_key(), nonce,
                             json.dumps(sample).encode("utf-8"))
    opened = decrypt_ota_data(base64.b64encode(blob).decode("ascii"))
    check("ota gcm round-trip", opened == sample)
    bad = bytearray(blob)
    bad[-1] ^= 1
    try:
        decrypt_ota_data(base64.b64encode(bytes(bad)).decode("ascii"))
        check("ota gcm tamper rejected", False)
    except UtLoopLiteError:
        check("ota gcm tamper rejected", True)
    cleaned = clean_catalog(opened)
    check("clean drops promo/update",
          set(cleaned) == {"Version", "MinVersion", "Servers", "Tweaks"})
    # RSA: real public key parses; a forged signature is rejected
    n, e = _rsa_public_numbers()
    check("rsa pubkey 2048/e65537", n.bit_length() == 2048 and e == 65537)
    forged = base64.b64encode(b"\x01" * 256).decode("ascii")
    check("rsa forged rejected", not verify_signature("data", forged))
    return {"ok": True, "checks": len(checks)}


def main(argv=None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if "--self-test" in argv:
        print(json.dumps(self_test()))
        return 0
    if not argv:
        print("usage: UT_Loop_Lite_VPN.py <sobre-ota.json> [--out JSON]",
              file=sys.stderr)
        return 2
    with open(argv[0], "r", encoding="utf-8") as fh:
        result = decode(fh.read())
    text = json.dumps(result, ensure_ascii=False, indent=2)
    if "--out" in argv:
        with open(argv[argv.index("--out") + 1], "w", encoding="utf-8") as fh:
            fh.write(text + "\n")
    else:
        print(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
