#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Nitro Vpn (com.nntrio.vpn) 7.0.0/code 7.

Metodo extraido del APK (util/ConfigUpdate, util/ConfigUtil,
util/AESCrypt, util/ServerActivity, adapter/ServerDialog):

Catalogo vivo: GET fijo al snippet publico de KDE invent
(-/snippets/3556/raw/master/fastcrypt), sin cabeceras propias ni
autenticacion. El cuerpo es Base64 de AES-256-CBC/PKCS7 con
clave SHA-256("Annor$999") e IV cero; el texto plano es
JSON {Version, IsTimer, ReleaseNotes, Servers[]}. El mismo
contenido cifrado va embebido en assets/config/config.json
(Version 1.1.3, 112 servidores) y es el que la app importa
desde archivo (requestCode 550 -> filesDir/Config.json, sin
extension propia registrada).

Cada servidor trae Name/FLAG/Info/TunnelType/ServerPort/
ProxyPort en claro y los campos ServerHost, Username, Password,
Payload, SNI, ProxyIP, ChaveKey, NameServer y DNS cifrados con
el mismo AES-256-CBC/PKCS7/IV cero pero clave
SHA-256("        ") (8 espacios, AESCrypt.f26567). TunnelType:
0 proxy+payload (ServerHost hace de proxy), 1 proxy+payload
(ProxyIP/ProxyPort, ServerHost presente pero no usado por la
app), 2 SSL/SNI, 3 SSL/SNI+payload, 4 DNS (ChaveKey/
NameServer/DNS), 5 UDP, 6 V2Ray (campo Json en claro, sin
ejemplos en el catalogo vivo ni en el embebido).

decode_catalog() abre el sobre y TODOS los campos cifrados;
si un campo no abre queda marcado en decryptionStatus como
sellado (parcial honesto), nunca inventado. Sin texto ni nube:
no hay esquema propio ni descarga por codigo.

Uso: python3 nitro_vpn.py <archivo> [-o salida.json]
"""
import argparse, base64, binascii, hashlib, json, sys

_OUTER_PASSWORD = b"godtech25"
_FIELD_PASSWORD = b"        "  # 8 espacios (AESCrypt.f26567)
_ENCRYPTED_FIELDS = ("ServerHost", "Username", "Password", "Payload",
                     "SNI", "ProxyIP", "ChaveKey", "NameServer", "DNS")
_TUNNEL_TYPES = {"0": "proxy_payload", "1": "proxy_payload",
                 "2": "ssl_sni", "3": "ssl_sni_payload",
                 "4": "dns", "5": "udp", "6": "v2ray"}


class NitroDecodeError(ValueError):
    code = "DECODE_FAILED"


# --- AES-256-CBC decrypt, pure Python (stdlib only) ---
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
    sbox = []
    for i in range(256):
        inv = 0 if i == 0 else _gf_pow(i, 254)
        s = inv
        for shift in (1, 2, 3, 4):
            s ^= ((inv << shift) | (inv >> (8 - shift))) & 0xFF
        sbox.append((s ^ 0x63) & 0xFF)
    inv_sbox = [0] * 256
    for i, v in enumerate(sbox):
        inv_sbox[v] = i
    return sbox, inv_sbox


_SBOX, _INV_SBOX = _build_sboxes()
_RCON = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40]
_MUL = {c: [_gf_mul(i, c) for i in range(256)] for c in (9, 11, 13, 14)}


def _expand_key(key):
    # AES-256: Nk=8, Nr=14, 60 words.
    words = [list(key[i:i + 4]) for i in range(0, 32, 4)]
    for i in range(8, 60):
        temp = list(words[i - 1])
        if i % 8 == 0:
            temp = [_SBOX[temp[1]] ^ _RCON[i // 8 - 1], _SBOX[temp[2]],
                    _SBOX[temp[3]], _SBOX[temp[0]]]
        elif i % 8 == 4:
            temp = [_SBOX[b] for b in temp]
        words.append([words[i - 8][j] ^ temp[j] for j in range(4)])
    return words


def _decrypt_block(words, block):
    # State is column-major: state[r + 4*c] = block[r + 4*c].
    state = list(block)

    def add_round_key(rnd):
        for c in range(4):
            w = words[rnd * 4 + c]
            for r in range(4):
                state[r + 4 * c] ^= w[r]

    def inv_shift_rows():
        old = list(state)
        for r in range(4):
            for c in range(4):
                state[r + 4 * c] = old[r + 4 * ((c - r) % 4)]

    def inv_sub_bytes():
        for i in range(16):
            state[i] = _INV_SBOX[state[i]]

    def inv_mix_columns():
        for c in range(4):
            i = 4 * c
            a = state[i:i + 4]
            state[i] = _MUL[14][a[0]] ^ _MUL[11][a[1]] ^ _MUL[13][a[2]] ^ _MUL[9][a[3]]
            state[i + 1] = _MUL[9][a[0]] ^ _MUL[14][a[1]] ^ _MUL[11][a[2]] ^ _MUL[13][a[3]]
            state[i + 2] = _MUL[13][a[0]] ^ _MUL[9][a[1]] ^ _MUL[14][a[2]] ^ _MUL[11][a[3]]
            state[i + 3] = _MUL[11][a[0]] ^ _MUL[13][a[1]] ^ _MUL[9][a[2]] ^ _MUL[14][a[3]]

    add_round_key(14)
    for rnd in range(13, 0, -1):
        inv_shift_rows()
        inv_sub_bytes()
        add_round_key(rnd)
        inv_mix_columns()
    inv_shift_rows()
    inv_sub_bytes()
    add_round_key(0)
    return bytes(state)


def _aes256_cbc_decrypt(key, data):
    if not data or len(data) % 16:
        raise NitroDecodeError("ciphertext not block aligned")
    try:
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    except ImportError:
        pass
    else:
        decryptor = Cipher(algorithms.AES(key), modes.CBC(b"\x00" * 16)).decryptor()
        out = decryptor.update(data) + decryptor.finalize()
        pad = out[-1]
        if pad < 1 or pad > 16 or out[-pad:] != bytes([pad]) * pad:
            raise NitroDecodeError("bad PKCS7 padding")
        return out[:-pad]
    words = _expand_key(key)
    out = bytearray()
    prev = b"\x00" * 16
    for off in range(0, len(data), 16):
        block = data[off:off + 16]
        plain = _decrypt_block(words, block)
        out.extend(p ^ q for p, q in zip(plain, prev))
        prev = block
    pad = out[-1]
    if pad < 1 or pad > 16 or out[-pad:] != bytes([pad]) * pad:
        raise NitroDecodeError("bad PKCS7 padding")
    return bytes(out[:-pad])


def _open(password, text):
    compact = "".join(str(text).split())
    try:
        raw = base64.b64decode(compact, validate=True)
    except (ValueError, binascii.Error) as exc:
        raise NitroDecodeError("bad base64") from exc
    plain = _aes256_cbc_decrypt(hashlib.sha256(password).digest(), raw)
    try:
        return plain.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise NitroDecodeError("plaintext not utf-8") from exc


def _leaves(value):
    if isinstance(value, dict):
        return sum(_leaves(v) for v in value.values())
    if isinstance(value, list):
        return sum(_leaves(v) for v in value)
    return 1


def decode_catalog(raw):
    """Abre el catalogo vivo/importado completo. Devuelve (doc, stats)."""
    if isinstance(raw, (bytes, bytearray)):
        try:
            text = bytes(raw).decode("utf-8-sig")
        except UnicodeDecodeError as exc:
            raise NitroDecodeError("catalog not utf-8 text") from exc
    else:
        text = str(raw)
    plain = _open(_OUTER_PASSWORD, text)
    try:
        doc = json.loads(plain)
    except ValueError as exc:
        raise NitroDecodeError("catalog plaintext not json") from exc
    if not isinstance(doc, dict) or not isinstance(doc.get("Servers"), list):
        raise NitroDecodeError("catalog without Servers list")
    sealed = 0
    opened = 0
    servers = []
    for entry in doc["Servers"]:
        if not isinstance(entry, dict):
            sealed += 1
            servers.append(entry)
            continue
        server = dict(entry)
        for field in _ENCRYPTED_FIELDS:
            value = server.get(field)
            if value is None:
                continue
            if not isinstance(value, str):
                sealed += 1
                continue
            try:
                server[field] = _open(_FIELD_PASSWORD, value)
                opened += 1
            except NitroDecodeError:
                sealed += 1  # queda el valor cifrado, marcado sellado
        tunnel = str(server.get("TunnelType", ""))
        if tunnel in _TUNNEL_TYPES:
            server["TunnelTypeName"] = _TUNNEL_TYPES[tunnel]
        servers.append(server)
    out = dict(doc)
    out["Servers"] = servers
    out["decryptionStatus"] = {"complete": sealed == 0,
                               "sealedFields": sealed}
    stats = {"servers": len(servers), "leaves": _leaves(doc),
             "encryptedFieldsOpened": opened, "sealed": sealed}
    return out, stats


def decode(raw):
    """Archivo importado: mismo contenido cifrado que el catalogo."""
    doc, _stats = decode_catalog(raw)
    return doc


def main(argv=None):
    parser = argparse.ArgumentParser()
    parser.add_argument("file")
    parser.add_argument("-o", "--output")
    args = parser.parse_args(argv)
    with open(args.file, "rb") as handle:
        doc = decode(handle.read())
    text = json.dumps(doc, ensure_ascii=False, indent=2)
    if args.output:
        with open(args.output, "w", encoding="utf-8") as handle:
            handle.write(text + "\n")
    else:
        print(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
