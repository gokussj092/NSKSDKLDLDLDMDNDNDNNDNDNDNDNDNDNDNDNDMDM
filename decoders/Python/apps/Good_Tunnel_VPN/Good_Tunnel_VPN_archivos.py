#!/usr/bin/env python3
"""
Good Tunnel VPN 1.0 (com.good.tunnel, versionCode 1): file decoder.

Export (ExportActivity.m(), also used verbatim for the QR code and
for the Firebase Storage cloud upload) writes
OmegaTunnel_<yyMMddhhmmss>.arewrssdfsd; the manifest VIEW intent
also imports .*[.]opdr into the same Main.M() handler, so both
suffixes carry the same envelope:

    Base64(nonce[12] || AES-256-GCM(key, nonce,
           "Good Tunnel VPN" || JSON) || tag[16])

with a random 12-byte nonce per export, Android Base64 NO_WRAP, the
app_name as plaintext prefix (no separator) and key = first 32 bytes
of UTF-8 of the 84-char space/star/apostrophe/dot literal in
classes.dex (SX.a), i.e. 32 space bytes. Import (Main.M()) checks
that prefix, then validates expiry/root/DeviceID/PSInstall and, if
isPassON, asks the export password -- which travels in clear inside
the JSON as MyPass: it is an app gate, not file encryption, so
decode() verifies a supplied password against it and raises
PASSWORD_REQUIRED / AUTH_FAILED instead of inventing access.

Inner profile fields sealed by ExportActivity.m() use the same
AES-256-GCM envelope (Base64(nonce[12] || ct || tag[16]), same key);
which fields are sealed depends on TunnelType. The optional embedded
Server JSON string carries Name/Flag/Info sealed with the catalog
CFB cipher. The generic recursive scan tries GCM (tag
authenticates), then the two catalog field ciphers (CBC padding,
then CFB printable), on every Base64-shaped string -- no whitelist,
nothing dropped. A field that stays sealed is left encoded and
reported in decryptionStatus (partial honest). The key below is a
public app format constant recovered from this APK, not an account
credential.

Verified 2026-12-22 against the recovered method with synthetic
round-trips (fixed nonce). A REAL .arewrssdfsd/.opdr exported by the
app on a phone is still missing. The seres:// cloud reference
(Firebase Storage object id, 20 lowercase alphanumerics, uploaded as
<seres://id>.arewrssdfsd and imported by pasting the key) is not an
offline text scheme and is intentionally not registered.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import math
import re
import sys
from pathlib import Path

MAX_BYTES = 8 * 1024 * 1024
MAX_DEPTH = 64
MAX_NODES = 1_000_000

_PREFIX = "Good Tunnel VPN"
# Y30 AES-GCM key: first 32 bytes of UTF-8(SX.a), 32 space bytes.
_GCM_KEY = b" " * 32
# Catalog field ciphers, for the embedded Server JSON string.
_KEY_E = hashlib.sha256((" " * 61 + "'" + " " * 12 + "." + " " * 8)
                        .encode("utf-8")).digest()
_IV_E = bytes([x & 0xFF for x in
               (78, 106, 44, -127, 83, -39, -76, -89,
                -112, 63, 104, 92, -95, -17, 36, 121)])
_KEY_F = hashlib.md5((" " * 29 + "." + " " * 33)
                     .encode("utf-8")).hexdigest().encode("ascii")
_IV_F = bytes([x & 0xFF for x in
               (60, 127, 26, -99, 85, -29, -64, -78,
                -114, 33, 109, 74, -105, -1, 19, 98)])

_B64_RE = re.compile(r"[A-Za-z0-9+/]+={0,2}\Z")


class DecodeError(ValueError):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code


def _text(data: bytes | str) -> str:
    if not isinstance(data, (bytes, str)):
        raise DecodeError("FORMAT_ERROR", "Se esperaba texto o bytes UTF-8.")
    if len(data) > MAX_BYTES:
        raise DecodeError("SIZE_LIMIT", "La entrada supera el límite de tamaño.")
    try:
        value = data.decode("utf-8-sig") if isinstance(data, bytes) \
            else data.removeprefix("\ufeff")
    except UnicodeError as exc:
        raise DecodeError("FORMAT_ERROR", "La entrada no es UTF-8 válido.") from exc
    return value.strip()


# ------------------------------------------------------------- AES (pure)
def _make_sbox():
    sbox = []
    for i in range(256):
        if i == 0:
            inv = 0
        else:
            inv = None
            for y in range(1, 256):
                p, aa, bb = 0, i, y
                while bb:
                    if bb & 1:
                        p ^= aa
                    aa = ((aa << 1) ^ (0x1B if aa & 0x80 else 0)) & 0xFF
                    bb >>= 1
                if p == 1:
                    inv = y
                    break
        s = inv ^ ((inv << 1) | (inv >> 7)) ^ ((inv << 2) | (inv >> 6)) \
            ^ ((inv << 3) | (inv >> 5)) ^ ((inv << 4) | (inv >> 4)) ^ 0x63
        sbox.append(s & 0xFF)
    return sbox


_SBOX = _make_sbox()
_INV_SBOX = [0] * 256
for _i, _v in enumerate(_SBOX):
    _INV_SBOX[_v] = _i
_RCON = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36]


def _xtime(x):
    return ((x << 1) ^ (0x1B if x & 0x80 else 0)) & 0xFF


def _mul(x, n):
    r = 0
    while n:
        if n & 1:
            r ^= x
        x = _xtime(x)
        n >>= 1
    return r


def _key_expand(key: bytes):
    nk = len(key) // 4
    nr = nk + 6
    w = [list(key[i:i + 4]) for i in range(0, len(key), 4)]
    for i in range(nk, 4 * (nr + 1)):
        temp = list(w[i - 1])
        if i % nk == 0:
            temp = [_SBOX[temp[1]] ^ _RCON[i // nk - 1], _SBOX[temp[2]],
                    _SBOX[temp[3]], _SBOX[temp[0]]]
        elif nk > 6 and i % nk == 4:
            temp = [_SBOX[b] for b in temp]
        w.append([a ^ b for a, b in zip(w[i - nk], temp)])
    return w, nr


def _shift_rows(s):
    return [s[0], s[5], s[10], s[15], s[4], s[9], s[14], s[3],
            s[8], s[13], s[2], s[7], s[12], s[1], s[6], s[11]]


def _inv_shift_rows(s):
    return [s[0], s[13], s[10], s[7], s[4], s[1], s[14], s[11],
            s[8], s[5], s[2], s[15], s[12], s[9], s[6], s[3]]


def _mix_columns(s):
    out = [0] * 16
    for c in range(4):
        a = s[4 * c:4 * c + 4]
        out[4 * c] = _mul(a[0], 2) ^ _mul(a[1], 3) ^ a[2] ^ a[3]
        out[4 * c + 1] = a[0] ^ _mul(a[1], 2) ^ _mul(a[2], 3) ^ a[3]
        out[4 * c + 2] = a[0] ^ a[1] ^ _mul(a[2], 2) ^ _mul(a[3], 3)
        out[4 * c + 3] = _mul(a[0], 3) ^ a[1] ^ a[2] ^ _mul(a[3], 2)
    return out


def _inv_mix_columns(s):
    out = [0] * 16
    for c in range(4):
        a = s[4 * c:4 * c + 4]
        out[4 * c] = _mul(a[0], 14) ^ _mul(a[1], 11) ^ _mul(a[2], 13) ^ _mul(a[3], 9)
        out[4 * c + 1] = _mul(a[0], 9) ^ _mul(a[1], 14) ^ _mul(a[2], 11) ^ _mul(a[3], 13)
        out[4 * c + 2] = _mul(a[0], 13) ^ _mul(a[1], 9) ^ _mul(a[2], 14) ^ _mul(a[3], 11)
        out[4 * c + 3] = _mul(a[0], 11) ^ _mul(a[1], 13) ^ _mul(a[2], 9) ^ _mul(a[3], 14)
    return out


def _add_round_key(s, w, rnd):
    return [s[i] ^ w[4 * rnd + i // 4][i % 4] for i in range(16)]


def _aes_encrypt_block(key: bytes, block: bytes) -> bytes:
    w, nr = _key_expand(key)
    s = _add_round_key(list(block), w, 0)
    for rnd in range(1, nr):
        s = _mix_columns(_shift_rows([_SBOX[b] for b in s]))
        s = _add_round_key(s, w, rnd)
    s = _shift_rows([_SBOX[b] for b in s])
    return bytes(_add_round_key(s, w, nr))


def _aes_decrypt_block(key: bytes, block: bytes) -> bytes:
    w, nr = _key_expand(key)
    s = _add_round_key(list(block), w, nr)
    for rnd in range(nr - 1, 0, -1):
        s = [_INV_SBOX[b] for b in _inv_shift_rows(s)]
        s = _inv_mix_columns(_add_round_key(s, w, rnd))
    s = [_INV_SBOX[b] for b in _inv_shift_rows(s)]
    return bytes(_add_round_key(s, w, 0))


def _aes_cbc_decrypt(key: bytes, iv: bytes, ciphertext: bytes) -> bytes:
    if len(ciphertext) % 16 or not ciphertext:
        raise ValueError("CBC length")
    out, prev = bytearray(), iv
    for i in range(0, len(ciphertext), 16):
        blk = ciphertext[i:i + 16]
        out += bytes(a ^ b for a, b in zip(_aes_decrypt_block(key, blk), prev))
        prev = blk
    pad = out[-1]
    if pad < 1 or pad > 16 or out[-pad:] != bytes([pad]) * pad:
        raise ValueError("PKCS#7 padding")
    return bytes(out[:-pad])


def _aes_cfb128_decrypt(key: bytes, iv: bytes, ciphertext: bytes) -> bytes:
    out, prev = bytearray(), iv
    for i in range(0, len(ciphertext), 16):
        blk = ciphertext[i:i + 16]
        keystream = _aes_encrypt_block(key, prev)
        out += bytes(a ^ b for a, b in zip(blk, keystream))
        prev = blk if len(blk) == 16 else prev
    return bytes(out)



# ------------------------------------------------------------- GCM
def _gf_mul(x: int, y: int) -> int:
    z = 0
    for i in range(128):
        if (y >> (127 - i)) & 1:
            z ^= x
        x = (x >> 1) ^ (0xE1000000000000000000000000000000 if x & 1 else 0)
    return z


def _ghash(h: int, data: bytes) -> int:
    y = 0
    for i in range(0, len(data), 16):
        y = _gf_mul(y ^ int.from_bytes(data[i:i + 16].ljust(16, b"\0"), "big"), h)
    return y


def _gcm_crypt(key: bytes, nonce: bytes, data: bytes) -> bytes:
    out = bytearray()
    counter = 2
    for i in range(0, len(data), 16):
        block = nonce + counter.to_bytes(4, "big")
        keystream = _aes_encrypt_block(key, block)
        chunk = data[i:i + 16]
        out += bytes(a ^ b for a, b in zip(chunk, keystream))
        counter += 1
    return bytes(out)


def _gcm_tag(key: bytes, nonce: bytes, ciphertext: bytes) -> bytes:
    h = int.from_bytes(_aes_encrypt_block(key, bytes(16)), "big")
    lengths = (0).to_bytes(8, "big") + (len(ciphertext) * 8).to_bytes(8, "big")
    s = _ghash(h, ciphertext + lengths)
    return bytes(a ^ b for a, b in zip(
        _aes_encrypt_block(key, nonce + (1).to_bytes(4, "big")),
        s.to_bytes(16, "big")))


def _aes_gcm_decrypt(key: bytes, nonce: bytes, ciphertext: bytes,
                     tag: bytes) -> bytes:
    if _gcm_tag(key, nonce, ciphertext) != tag:
        raise ValueError("GCM tag")
    return _gcm_crypt(key, nonce, ciphertext)


def _aes_gcm_encrypt(key: bytes, nonce: bytes, plaintext: bytes) -> bytes:
    ciphertext = _gcm_crypt(key, nonce, plaintext)
    return ciphertext + _gcm_tag(key, nonce, ciphertext)


def _aes_cbc_encrypt(key: bytes, iv: bytes, plaintext: bytes) -> bytes:
    pad = 16 - len(plaintext) % 16
    data = plaintext + bytes([pad]) * pad
    out, prev = bytearray(), iv
    for i in range(0, len(data), 16):
        prev = _aes_encrypt_block(
            key, bytes(a ^ b for a, b in zip(data[i:i + 16], prev)))
        out += prev
    return bytes(out)


# ------------------------------------------------------------- fields
def _printable(text: str) -> bool:
    return all(c.isprintable() or c in "\n\r\t" for c in text)


def _is_envelope(value) -> bool:
    return (isinstance(value, str) and len(value) >= 4
            and len(value) % 4 == 0 and bool(_B64_RE.match(value)))


def _open_field(value: str) -> str | None:
    """GCM mode 0 first (tag), then catalog CBC (padding), then CFB."""
    try:
        raw = base64.b64decode(value, validate=True)
    except Exception:
        return None
    if len(raw) >= 28:
        try:
            text = _aes_gcm_decrypt(_GCM_KEY, raw[:12], raw[12:-16],
                                    raw[-16:]).decode("utf-8")
            if _printable(text):
                return text
        except Exception:
            pass
    if len(raw) >= 16 and len(raw) % 16 == 0:
        try:
            text = _aes_cbc_decrypt(_KEY_F, _IV_F, raw).decode("utf-8")
            if _printable(text):
                return text
        except Exception:
            pass
    try:
        text = _aes_cfb128_decrypt(_KEY_E, _IV_E, raw).decode("utf-8")
        if _printable(text):
            return text
    except Exception:
        pass
    return None


def decode_fields(doc: dict, workers: int = 0,
                  strict: bool = True) -> tuple[dict, dict]:
    """Generic recursive scan over every Base64-shaped string.

    A decrypted (or plain) JSON object/array string is scanned inside
    and re-serialized only if something inside opened. Stats carry
    counts/locations only, never credential values.
    """
    stats = {"locations": 0, "unique": 0, "decoded": 0, "failed": 0,
             "failed_fields": []}
    cache: dict[str, str | None] = {}

    def open_cached(value: str):
        if value not in cache:
            cache[value] = _open_field(value)
            stats["unique"] += 1
        return cache[value]

    def walk(node, where, envelope=True):
        if isinstance(node, dict):
            return {name: walk(value, f"{where}.{name}" if where else str(name))
                    for name, value in node.items()}
        if isinstance(node, list):
            return [walk(value, f"{where}[{index}]")
                    for index, value in enumerate(node)]
        if isinstance(node, str) and node:
            if envelope and _is_envelope(node):
                stats["locations"] += 1
                opened = open_cached(node)
                if opened is None:
                    stats["failed_fields"].append(where)
                    return node
                stats["decoded"] += 1
                return walk(opened, where, envelope=False)
            stripped = node.strip()
            if stripped[:1] in ("{", "["):
                try:
                    inner = json.loads(stripped)
                except Exception:
                    return node
                if isinstance(inner, (dict, list)):
                    before = stats["decoded"]
                    scanned = walk(inner, where)
                    if stats["decoded"] != before:
                        return json.dumps(scanned, ensure_ascii=False)
            return node
        return node

    result = walk(doc, "")
    stats["failed_fields"] = sorted(set(stats["failed_fields"]))
    stats["failed"] = len(stats["failed_fields"])
    if stats["failed"] and strict:
        raise DecodeError(
            "FIELD_DECRYPT_FAILED",
            f"{stats['failed']} campos protegidos no abrieron "
            f"(ej. {stats['failed_fields'][0]}); no se devuelve parcial.")
    return result, stats


# ------------------------------------------------------------- JSON
def _unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate key")
        result[key] = value
    return result


def _validate(doc):
    pending, count = [(doc, 0)], 0
    while pending:
        value, depth = pending.pop()
        count += 1
        if depth > MAX_DEPTH or count > MAX_NODES:
            raise DecodeError("SIZE_LIMIT", "El JSON supera el límite de complejidad.")
        if isinstance(value, dict):
            pending.extend((v, depth + 1) for v in value.values())
            pending.extend((k, depth + 1) for k in value)
        elif isinstance(value, list):
            pending.extend((v, depth + 1) for v in value)
        elif isinstance(value, float) and not math.isfinite(value):
            raise DecodeError("INVALID_JSON", "Número JSON no finito.")
        elif isinstance(value, str):
            try:
                value.encode("utf-8")
            except UnicodeError as exc:
                raise DecodeError("INVALID_JSON", "Unicode JSON inválido.") from exc
    return doc


def _json(data: bytes) -> dict:
    try:
        doc = json.loads(data.decode("utf-8"), object_pairs_hook=_unique,
                         parse_constant=lambda c: (_ for _ in ()).throw(
                             ValueError("nonfinite")))
    except DecodeError:
        raise
    except Exception as exc:
        raise DecodeError("INVALID_JSON", "JSON inválido o con claves duplicadas.") from exc
    if not isinstance(doc, dict):
        raise DecodeError("WRONG_DOCUMENT", "El documento debe ser un objeto JSON.")
    return _validate(doc)


def _outer_document(text: str) -> dict:
    compact = "".join(text.split())
    if compact.startswith("{"):
        return _json(compact.encode("utf-8"))
    try:
        raw = base64.b64decode(compact, validate=True)
    except Exception as exc:
        raise DecodeError("DECRYPT_FAILED", "El archivo no es Base64 válido.") from exc
    if len(raw) < 12 + 16 + len(_PREFIX):
        raise DecodeError("DECRYPT_FAILED",
                          "Sobre AES-GCM con longitud inválida.")
    try:
        plain = _aes_gcm_decrypt(_GCM_KEY, raw[:12], raw[12:-16], raw[-16:])
    except Exception as exc:
        raise DecodeError("DECRYPT_FAILED",
                          "El archivo no verifica (tag AES-GCM).") from exc
    if not plain.startswith(_PREFIX.encode("utf-8")):
        raise DecodeError("WRONG_DOCUMENT",
                          "El prefijo no es el de Good Tunnel VPN.")
    return _json(plain[len(_PREFIX):])


def decode(data: bytes | str, password: str | None = None) -> dict:
    """Open a .arewrssdfsd/.opdr export, inner fields included.

    If the export is password-gated (isPassON), the password the
    exporter set must be supplied; it is checked against MyPass,
    exactly like the app import dialog.
    """
    doc = _outer_document(_text(data))
    if doc.get("isPassON"):
        if password is None:
            raise DecodeError("PASSWORD_REQUIRED",
                              "Este archivo pide la contraseña de exportación.")
        if str(password) != str(doc.get("MyPass", "")):
            raise DecodeError("AUTH_FAILED", "Contraseña de exportación incorrecta.")
    result, stats = decode_fields(doc, strict=False)
    if stats["failed"]:
        result["decryptionStatus"] = {
            "complete": False,
            "unresolvedFields": stats["failed"],
            "locations": stats["failed_fields"],
        }
    return result


def run(file_bytes: bytes | str, password: str | None = None) -> str | None:
    try:
        return json.dumps(decode(file_bytes, password=password),
                          ensure_ascii=False, indent=2, allow_nan=False) + "\n"
    except DecodeError:
        return None


def _synthetic() -> str:
    """Deterministic export sealed with the real method (self-test)."""
    def seal_gcm(value: str, nonce: bytes) -> str:
        return base64.b64encode(
            nonce + _aes_gcm_encrypt(_GCM_KEY, nonce,
                                     value.encode("utf-8"))).decode()

    def seal_cfb(value: str) -> str:
        data = value.encode("utf-8")
        out, prev = bytearray(), _IV_E
        for i in range(0, len(data), 16):
            chunk = data[i:i + 16]
            sealed = bytes(a ^ b for a, b in zip(
                chunk, _aes_encrypt_block(_KEY_E, prev)))
            out += sealed
            if len(chunk) == 16:
                prev = sealed
        return base64.b64encode(bytes(out)).decode()

    server = {"Name": seal_cfb("Synthetic"), "Flag": "NOOB_DEV",
              "isImportedServer": True}
    profile = {
        "TunnelType": 0, "Payload": seal_gcm("GET / HTTP/1.1", bytes(12)),
        "SNIHost": seal_gcm("example.invalid", bytes([1]) * 12),
        "isPassON": False, "MyPass": "", "NoobDev": 1,
        "Server": json.dumps(server),
    }
    plain = _PREFIX.encode("utf-8") + json.dumps(profile).encode("utf-8")
    nonce = bytes(range(12))
    return base64.b64encode(
        nonce + _aes_gcm_encrypt(_GCM_KEY, nonce, plain)).decode()


def _self_test() -> str:
    doc = decode(_synthetic())
    assert doc["Payload"] == "GET / HTTP/1.1"
    assert doc["SNIHost"] == "example.invalid"
    assert json.loads(doc["Server"])["Name"] == "Synthetic"
    assert "decryptionStatus" not in doc
    return ("self-test OK: export sintético (GCM externo + GCM interno + "
            "Server anidado) abre completo; falta muestra real")


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        description="Decodificador de archivos .arewrssdfsd/.opdr de "
                    "Good Tunnel VPN 1.0 (com.good.tunnel).")
    parser.add_argument("--file", default=None, help="Archivo .arewrssdfsd/.opdr a abrir.")
    parser.add_argument("--password", default=None,
                        help="Contraseña de exportación, si el archivo la pide.")
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("-o", "--output", default=None)
    args = parser.parse_args(argv)
    try:
        if args.self_test:
            print(_self_test())
            return 0
        if not args.file:
            parser.error("usa --file o --self-test")
            return 2
        out = json.dumps(decode(Path(args.file).read_bytes(),
                                password=args.password),
                         ensure_ascii=False, indent=2, allow_nan=False) + "\n"
    except DecodeError as exc:
        print(f"error [{exc.code}]: {exc}", file=sys.stderr)
        return 1
    except Exception as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    if args.output:
        Path(args.output).write_text(out, encoding="utf-8")
        print(f"guardado en {args.output}")
    else:
        sys.stdout.write(out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
