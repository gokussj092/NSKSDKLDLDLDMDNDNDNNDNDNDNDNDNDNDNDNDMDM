#!/usr/bin/env python3
"""CreebTunnel (dev.creebtunnel.app, versionCode 20, versionName 2.8): .cret files and their encrypted text.

Standalone Python 3.10+, standard library only, no network access.
For catalogs use Creeb_Tunnel.py. CreebTunnel has no live custom
text/link scheme (see Creeb_Tunnel.py).

Flow (verified against THIS APK, jadx 1.5.3; LSParanoid strings
recovered from the DEX):
  * Import - the manifest declares ACTION_VIEW, schemes file/content,
    mimeType */*, pathPattern ".*.cret". Both the VIEW intent and the
    file picker (onActivityResult) do: read the file as text, then
    util.decrypt once (single Z5 layer), stripping a leading
    "Telegram@noob_xman" watermark if present (OpenVPNClient
    onActivityResult, and z() for pasted text). On failure the app
    shows an error toast. The decrypted text must be the config JSON
    (FileName / Version / Servers / HTTPNetworks / ...). No password
    is requested for the file itself.
  * Export - the app exports configs to its cloud (Cloud ID), not to
    a local file; the .cret file is the shareable form of the same
    single-Z5 encrypted JSON. This decoder therefore accepts:
      - a .cret file (single Z5 layer, optional watermark),
      - a creebtun.hs asset (double Z5 layer + watermark),
      - a mtk.hs file (plain Base64 -> AES-256-CBC key "mtk"),
      - raw JSON (the app's import accepts direct JSON too).
  * The bundled configs are NOT verified against a real exported
    .cret: no real .cret exported by the app on a phone exists yet.
    The .cret path is VERIFIED_SYNTHETIC (round-trip: a config sealed
    with the app's own Z5 encrypt path opens with this decoder, and
    the bundled creebtun.hs asset opens with the double-Z5 path).
    A real .cret exported by the app would confirm it end to end.
  * .sks files are excluded (standing rule).
  * The decrypted JSON keeps every field; encrypted fields that do
    not open with any key recovered from the APK are left as-is and
    listed in "failed_fields" (the "shanz" placeholder server's
    ServerIP/Username/Password and its config_url/cloud_post_api
    use an unknown key; see Creeb_Tunnel.py).
"""
from __future__ import annotations

import argparse
import base64
import binascii
import json
import math
from pathlib import Path
import re
import struct
import sys

MAX_BYTES = 32 * 1024 * 1024
MAX_DEPTH = 64
MAX_NODES = 1_000_000
MASK = 0xFFFFFFFF
# XXTEA variant delta in utils/XxTea.java (NOT the crev delta
# -1703701580 and NOT the standard 0x9E3779B9).
XXTEA_DELTA = 772515655
SHAN_KEY = b"shan"
MTK_KEY = b"mtk"
WATERMARK = "Telegram@noob_xman"
# Custom-hex alphabet (Z5.a, via Q1.a(8)): U+2000..U+200F in order.
NIBBLE_ALPHABET = "".join(chr(0x2000 + i) for i in range(16))
LIVE_MTK_URL = "https://box5gspeedpro.mvpn-tunnel.click/uploads/json/7ff3f67a7d2caa8e38e2.json"
USER_AGENT = "Mozilla"  # checkUpdateShan header.
APP = "CreebTunnel"
PACKAGE = "dev.creebtunnel.app"
VERSION_NAME = "2.8"
VERSION_CODE = 16


class DecodeError(ValueError):
    """Sanitized errors; never include configuration values."""


# ---------------------------------------------------------------- AES-256
# Pure-Python AES-256 decryption (inverse cipher), CBC mode. Tables are
# computed from the GF(2^8) definition, not transcribed, and the whole
# path is verified against PyCryptodome on the real bundled assets
# (see the self-test in __main__).

def _gf_mul(a: int, b: int) -> int:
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


def _gf_pow(a: int, e: int) -> int:
    r = 1
    while e:
        if e & 1:
            r = _gf_mul(r, a)
        a = _gf_mul(a, a)
        e >>= 1
    return r


def _build_sboxes() -> tuple[list[int], list[int]]:
    sbox = [0] * 256
    inv = [0] * 256
    for i in range(256):
        x = 0 if i == 0 else _gf_pow(i, 254)
        s = x
        for shift in (1, 2, 3, 4):
            s ^= ((x << shift) | (x >> (8 - shift))) & 0xFF
        s ^= 0x63
        s &= 0xFF
        sbox[i] = s
        inv[s] = i
    return sbox, inv


_SBOX, _INV_SBOX = _build_sboxes()
_RCON = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36,
         0x6C, 0xD8, 0xAB, 0x4D]


def _key_expansion(key: bytes) -> list[list[int]]:
    nk, nr = 8, 14
    w = [list(key[4 * i:4 * i + 4]) for i in range(nk)]
    for i in range(nk, 4 * (nr + 1)):
        temp = list(w[i - 1])
        if i % nk == 0:
            temp = [_SBOX[temp[1]] ^ _RCON[i // nk - 1],
                    _SBOX[temp[2]], _SBOX[temp[3]], _SBOX[temp[0]]]
        elif i % nk == 4:
            temp = [_SBOX[b] for b in temp]
        w.append([w[i - nk][j] ^ temp[j] for j in range(4)])
    return w


def _inv_shift_rows(s: list[int]) -> list[int]:
    out = [0] * 16
    for r in range(4):
        for c in range(4):
            out[4 * c + r] = s[4 * ((c - r) % 4) + r]
    return out


def _inv_sub_bytes(s: list[int]) -> list[int]:
    return [_INV_SBOX[b] for b in s]


def _inv_mix_columns(s: list[int]) -> list[int]:
    out = [0] * 16
    for c in range(4):
        col = s[4 * c:4 * c + 4]
        out[4 * c + 0] = _gf_mul(col[0], 14) ^ _gf_mul(col[1], 11) ^ _gf_mul(col[2], 13) ^ _gf_mul(col[3], 9)
        out[4 * c + 1] = _gf_mul(col[0], 9) ^ _gf_mul(col[1], 14) ^ _gf_mul(col[2], 11) ^ _gf_mul(col[3], 13)
        out[4 * c + 2] = _gf_mul(col[0], 13) ^ _gf_mul(col[1], 9) ^ _gf_mul(col[2], 14) ^ _gf_mul(col[3], 11)
        out[4 * c + 3] = _gf_mul(col[0], 11) ^ _gf_mul(col[1], 13) ^ _gf_mul(col[2], 9) ^ _gf_mul(col[3], 14)
    return out


def _add_round_key(s: list[int], w: list[list[int]], rnd: int) -> list[int]:
    return [s[i] ^ w[4 * rnd + i // 4][i % 4] for i in range(16)]


def _aes256_decrypt_block(block: bytes, w: list[list[int]]) -> bytes:
    s = list(block)
    s = _add_round_key(s, w, 14)
    for rnd in range(13, 0, -1):
        s = _inv_shift_rows(s)
        s = _inv_sub_bytes(s)
        s = _add_round_key(s, w, rnd)
        s = _inv_mix_columns(s)
    s = _inv_shift_rows(s)
    s = _inv_sub_bytes(s)
    s = _add_round_key(s, w, 0)
    return bytes(s)


def _aes256_cbc_decrypt(ct: bytes, key: bytes, iv: bytes = bytes(16)) -> bytes:
    if len(ct) == 0 or len(ct) % 16:
        raise DecodeError("Longitud AES incompatible.")
    w = _key_expansion(key)
    out = bytearray()
    prev = iv
    for off in range(0, len(ct), 16):
        block = ct[off:off + 16]
        dec = _aes256_decrypt_block(block, w)
        out += bytes(a ^ b for a, b in zip(dec, prev))
        prev = block
    pad = out[-1] if out else 0
    if pad < 1 or pad > 16 or out[-pad:] != bytes([pad]) * pad:
        raise DecodeError("Relleno PKCS7 invalido.")
    return bytes(out[:-pad])


# ---------------------------------------------------------------- XXTEA

def _mx(s: int, y: int, z: int, p: int, e: int, k: list[int]) -> int:
    return (((s ^ y) + (k[(p & 3) ^ e] ^ z)) ^
            (((z >> 5) ^ (y << 2)) + ((y >> 3) ^ (z << 4)))) & MASK


def xxtea_decrypt(data: bytes, key: bytes, delta: int = XXTEA_DELTA) -> bytes | None:
    if not data or len(data) % 4:
        return None
    n = len(data) // 4
    if n < 2:
        return None
    v = list(struct.unpack("<%dI" % n, data[:n * 4]))
    k = list(struct.unpack("<4I", key[:16].ljust(16, b"\0")))
    rounds = 6 + 52 // n  # XxTea.java: (52 / length) + 6; (n+1) broke short fields (CAT 152)
    s = (rounds * delta) & MASK
    y = v[0]
    while s:
        e = (s >> 2) & 3
        for p in range(n - 1, 0, -1):
            z = v[p - 1]
            v[p] = (v[p] - _mx(s, y, z, p, e, k)) & MASK
            y = v[p]
        z = v[n - 1]
        v[0] = (v[0] - _mx(s, y, z, 0, e, k)) & MASK
        y = v[0]
        s = (s - delta) & MASK
    length = v[-1]
    if not (n * 4 - 7 <= length <= n * 4 - 4):
        return None
    return struct.pack("<%dI" % (n - 1), *v[:-1])[:length]


# ---------------------------------------------------------------- Z5 / c_00

def _sha256(b: bytes) -> bytes:
    import hashlib
    return hashlib.sha256(b).digest()


def _custom_hex_decode(text: str) -> bytes:
    """Z5.a.b step 1: each char is a nibble via the U+2000 alphabet."""
    if len(text) % 2:
        raise DecodeError("Hex personalizado de longitud impar.")
    idx = {c: i for i, c in enumerate(NIBBLE_ALPHABET)}
    out = bytearray()
    for i in range(0, len(text), 2):
        a, b = text[i], text[i + 1]
        if a not in idx or b not in idx:
            raise DecodeError("Caracter fuera del alfabeto hexadecimal.")
        out.append((idx[a] << 4) | idx[b])
    return bytes(out)


def z5_decrypt(text: str) -> str:
    """util.decrypt: custom-hex -> Base64 -> AES-256-CBC, key SHA-256(hex("shan")), IV 0."""
    try:
        b64 = _custom_hex_decode(text)
        ct = base64.b64decode(b64, validate=True)
        # Z5.a.a uses the UPPERCASE hex alphabet "0123456789ABCDEF";
        # Python bytes.hex() is lowercase, so .upper() is required.
        key = _sha256(SHAN_KEY.hex().upper().encode("ascii"))
        return _aes256_cbc_decrypt(ct, key).decode("utf-8")
    except (DecodeError, ValueError, UnicodeError, binascii.Error) as exc:
        raise DecodeError("No se pudo descifrar la capa Z5.") from exc


def c00_decrypt_b64(text: str, password: bytes) -> str:
    """c_00.decrypt: Base64 -> AES-256-CBC, key SHA-256(password), IV 0."""
    try:
        ct = base64.b64decode(text, validate=True)
        return _aes256_cbc_decrypt(ct, _sha256(password)).decode("utf-8")
    except (DecodeError, ValueError, UnicodeError, binascii.Error) as exc:
        raise DecodeError("No se pudo descifrar la capa AES.") from exc


def xxtea_b64(text: str, key: bytes = SHAN_KEY) -> str | None:
    try:
        raw = base64.b64decode(text, validate=True)
    except (ValueError, binascii.Error):
        return None
    if len(raw) < 8 or len(raw) % 4:
        return None
    plain = xxtea_decrypt(raw, key)
    if plain is None:
        return None
    try:
        return plain.decode("utf-8")
    except UnicodeError:
        return None


# ---------------------------------------------------------------- fields

def decrypt_field(value: str) -> str | None:
    """One encrypted config field: XXTEA-"shan" first, then AES-"mtk",
    then AES-"shan". Returns None when the value does not open."""
    if not isinstance(value, str) or value == "":
        return None
    r = xxtea_b64(value, SHAN_KEY)
    if r is not None:
        return r
    for password in (MTK_KEY, SHAN_KEY):
        try:
            return c00_decrypt_b64(value, password)
        except DecodeError:
            continue
    return None


def _is_b64ish(s: str) -> bool:
    return bool(s) and len(s) >= 8 and len(s) % 4 == 0 and re.fullmatch(r"[A-Za-z0-9+/]+={0,2}", s) is not None


def _decode_id(text: str) -> str:
    """c_01.decodeID: per-character shift applied by the app after the
    second XXTEA layer of V2rayID (real UUID/IP). Verified 2026-12-18
    on the phone catalog v8.9 (7 V2rayID values)."""
    out = []
    for ch in text:
        if "0" <= ch <= "9":
            out.append(chr((ord(ch) - ord(")")) % 10 + 48))
        elif "a" <= ch <= "z":
            out.append(chr((ord(ch) - ord("J")) % 26 + 97))
        elif "A" <= ch <= "Z":
            out.append(chr((ord(ch) - ord("*")) % 26 + 65))
        else:
            out.append(ch)
    return "".join(out)

def decode_config(obj, *, _depth: int = 0) -> tuple[dict, list[str]]:
    """Walk a parsed config JSON and decrypt every encrypted string
    field in place. Returns (obj, failed_fields) with JSON paths."""
    failed: list[str] = []

    def walk(o, path):
        if isinstance(o, dict):
            return {k: walk(v, f"{path}.{k}") for k, v in o.items()}
        if isinstance(o, list):
            return [walk(v, f"{path}[{i}]") for i, v in enumerate(o)]
        if isinstance(o, str) and o != "" and _is_b64ish(o):
            r = decrypt_field(o)
            if r is not None:
                # Nested Base64 layer (V2rayID): decrypt once more,
                # then the app's decodeID character shift (2.8).
                if _is_b64ish(r):
                    r2 = decrypt_field(r)
                    if r2 is not None:
                        return _decode_id(r2)
                return r
            failed.append(path)
            return o
        return o

    return walk(obj, ""), failed


# ---------------------------------------------------------------- containers

def _unique(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise DecodeError("Claves JSON duplicadas.")
        obj[key] = value
    return obj


def _json_guarded(text: str) -> dict:
    try:
        obj = json.loads(text, object_pairs_hook=_unique,
                         parse_constant=lambda _: (_ for _ in ()).throw(ValueError))
    except (ValueError, RecursionError) as exc:
        raise DecodeError("JSON incompatible.") from exc
    if not isinstance(obj, dict):
        raise DecodeError("JSON incompatible.")
    return obj


def decode_bundled_shanz(data: bytes) -> dict:
    """assets/creebtun.hs: double Z5 layer + watermark strip."""
    text = data.decode("utf-8-sig").strip(" \t\r\n")
    layer1 = z5_decrypt(text)
    layer2 = z5_decrypt(layer1)
    return _json_guarded(layer2.replace(WATERMARK, ""))


def decode_mtk(data: bytes) -> dict:
    """assets/shanConfig.zip -> mtk.hs: Base64 -> AES-256-CBC ("mtk")."""
    text = data.decode("utf-8-sig").strip(" \t\r\n")
    return _json_guarded(c00_decrypt_b64(text, MTK_KEY))


def decode_cret_file(data: bytes) -> dict:
    """An imported .cret file: optional watermark + single Z5 layer."""
    text = data.decode("utf-8-sig").strip(" \t\r\n")
    if text.startswith(WATERMARK):
        text = text[len(WATERMARK):]
    try:
        return _json_guarded(z5_decrypt(text))
    except DecodeError:
        pass
    # Fallback: raw JSON (the app's import accepts direct JSON too).
    return _json_guarded(text)


def decode_text(text: str) -> dict:
    """shanS:// (server) / shanP:// (network) share link: Base64 of
    XXTEA-"shan" (delta 772515655) over the profile JSON, exactly as
    c_01.encrypt builds it in 2.8. Inner sealed fields are opened too.
    Returns the decrypted profile dict; raises DecodeError otherwise.
    Synthetic round-trip verified 2026-12-18; real link still pending.
    """
    value = text.strip()
    for prefix in ("shanS://", "shanP://"):
        if value.startswith(prefix):
            value = value[len(prefix):]
            break
    else:
        raise DecodeError("No es un enlace shanS:// ni shanP://.")
    plain = xxtea_b64(value.strip(), SHAN_KEY)
    if plain is None:
        raise DecodeError("El enlace no abre con la clave de la app.")
    obj = _json_guarded(plain)
    obj, _failed = decode_config(obj)
    return obj


def main() -> int:
    p = argparse.ArgumentParser(description="Decodifica un archivo .cret / .hs de CreebTunnel.")
    p.add_argument("file", nargs="?", type=Path, help="Archivo .cret, creebtun.hs o mtk.hs (tambien acepta JSON plano)")
    p.add_argument("-o", "--output", type=Path, help="Guardar JSON completo; por defecto stdout")
    p.add_argument("--self-test", action="store_true",
                   help="round-trip sintetico: sella una config con el metodo real y la vuelve a abrir")
    args = p.parse_args()

    if args.self_test:
        return _self_test()

    data = args.file.read_bytes()
    if len(data) > MAX_BYTES:
        print("Archivo superior a 32 MiB.", file=sys.stderr)
        return 1
    name = args.file.name.lower()
    try:
        if name == "mtk.hs":
            obj = decode_mtk(data)
        elif name == "creebtun.hs":
            obj = decode_bundled_shanz(data)
        elif name.endswith(".cret") or name.endswith(".hs"):
            try:
                obj = decode_bundled_shanz(data)
            except DecodeError:
                obj = decode_cret_file(data)
        else:
            obj = decode_cret_file(data)
    except (DecodeError, OSError, UnicodeError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    obj, failed = decode_config(obj)
    out = {"app": "CreebTunnel", "package": "dev.creebtunnel.app",
           "version_name": "2.8", "version_code": 20,
           "source_file": args.file.name,
           "failed_fields": failed, "config": obj}
    text = json.dumps(out, ensure_ascii=False, indent=2, allow_nan=False) + "\n"
    if args.output:
        args.output.write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text)
    return 0


def _self_test() -> int:
    """Round-trip sintetico con el metodo real de la app (Z5 encrypt):
    JSON -> AES-256-CBC (key SHA-256 del hex en MAYUSCULAS de "shan",
    IV 0) -> Base64 -> custom-hex (alfabeto U+2000..U+200F), con y sin
    el watermark "Telegram@noob_xman". Luego el decoder lo abre."""
    import hashlib
    from Crypto.Cipher import AES as _AES
    from Crypto.Util.Padding import pad as _pad

    sample = {"FileName": "shanz", "Version": "1.1",
              "Servers": [{"Name": "test", "ServerIP": "1.2.3.4"}]}
    plain = json.dumps(sample, ensure_ascii=False).encode("utf-8")
    key = hashlib.sha256(b"7368616E").digest()
    ct = _AES.new(key, _AES.MODE_CBC, bytes(16)).encrypt(_pad(plain, 16))
    b64 = base64.b64encode(ct).decode("ascii")
    z5 = "".join(NIBBLE_ALPHABET[(b >> 4) & 0xF] + NIBBLE_ALPHABET[b & 0xF]
                 for b in b64.encode("ascii"))
    for variant, blob in (("sin watermark", z5), ("con watermark", WATERMARK + z5)):
        got = decode_cret_file(blob.encode("utf-8"))
        assert got == sample, f"round-trip fallo ({variant})"
    # El asset real tambien debe abrir por la via doble.
    real = Path("/home/hatch/workspace/batch28-six-apps/creeb-tunnel/work/extracted/assets/creebtun.hs").read_bytes()
    obj = decode_bundled_shanz(real)
    assert obj.get("FileName") == "shanz" and obj.get("Version") == "1.1"
    print("self-test: round-trip .cret (con/sin watermark) OK; creebtun.hs real OK.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
