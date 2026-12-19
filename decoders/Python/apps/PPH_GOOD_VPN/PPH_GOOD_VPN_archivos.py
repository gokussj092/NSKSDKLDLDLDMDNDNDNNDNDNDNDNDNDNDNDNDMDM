#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
PPH GOOD VPN — decodificador de archivos (SP-DECODE)
====================================================
App: PPH GOOD VPN, com.skphvpn.mm, 1.7.4 / versionCode 77.

La app NO tiene un formato propio de archivo exportable con extension
(no hay intent-filter de archivo ni esquema URI propio en el manifest).
Lo que SI guarda/lee como archivo es su catalogo de servidores:

  1. Catalogo crudo (una linea Base64):
     - assets/pphdev.json (incluido en el APK; la app lo lee con
       c_01.readFromAsset y lo abre con c_01.decryptMain)
     - el catalogo descargado (misma forma; la app lo guarda en su
       SQLite, no como archivo, pero el cuerpo crudo es identico)
     - filesDir/Servers.js es solo el nombre que usa getConfigVersion
       para leer la "Version" del catalogo guardado.
     Sobre: Base64 -> XXTEA (clave principal, DELTA 0x2E0BA747) -> JSON.
  2. Catalogo ya descifrado (JSON): se abren los campos cifrados con la
     clave secundaria XXTEA (ServerIP, ServerCloudFront, ServerHTTP,
     ProxyHost, sUdpObfs, Username, Password, ovpnCertificate,
     NetworkPayload, SquidProxy, SSLSNI, Ovpn_Cert) y se ELIMINAN las
     APIs de descarga del catalogo (config_url, ghUsername, ghRepoName,
     ghFilename; regla 2026-11-15) y los IDs de anuncios, con escaneo
     generico y reporte de sellados (ver PPH_GOOD_VPN.py).
  3. Un valor de campo suelto (Base64) -> clave secundaria.
  4. Parser.encode/decode de c_01$Parser: variante Base64 en la que a
     cada byte se le restan 18 antes de codificar (y se suman 18 al
     decodificar aqui; el decode(byte[]) de la app solo hace Base64).
  5. Parser.parse/parseToString de c_01$Parser: AES-256-CBC/PKCS7 con
     clave SHA-256("tknetwork1987") e IV cero (c_00 AESCrypt), Base64
     NO_WRAP. Sin llamadas encontradas en el codigo decompilado 1.7.4
     (ruta muerta en la app); se incluye verificado sintetico.

La app tambien importa .ovpn estandar (ConfigParser, de ics-openvpn) y
enlaces v2ray genericos (vmess://, vless://, trojan://, ss://) por
pegar, como cualquier fork de v2rayNG; esos formatos ya los cubre
SP-DECODE de forma generica y no se reimplementan aqui.

Uso:
  PPH_GOOD_VPN_archivos.py --file CATALOGO      abre un catalogo crudo o JSON
  PPH_GOOD_VPN_archivos.py --value BASE64        descifra un campo suelto
  PPH_GOOD_VPN_archivos.py --parser-decode STR   decodifica Parser.encode
  PPH_GOOD_VPN_archivos.py --parser-encode STR   codifica con Parser.encode
  PPH_GOOD_VPN_archivos.py --parser-parse STR    Parser.parse (AES, cifra)
  PPH_GOOD_VPN_archivos.py --parser-to-string STR  Parser.parseToString
  PPH_GOOD_VPN_archivos.py --out JSON            escribe el resultado en JSON
  PPH_GOOD_VPN_archivos.py --self-test           pruebas offline

Python stdlib puro.
"""
import argparse
import base64
import hashlib
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from PPH_GOOD_VPN import (MAIN_KEY, FIELD_KEY, decrypt_envelope,
                          decrypt_field, decrypt_catalog_fields,
                          xxtea_decrypt, xxtea_encrypt)


def is_probably_json(data):
    text = data.strip()
    return text[:1] in (b"{", b"[")


def open_catalog_file(path):
    """Abre un catalogo crudo (base64) o ya descifrado (JSON).

    Devuelve (catalogo_con_campos_descifrados, formato_detectado).
    formato: 'raw-base64' | 'json'.
    """
    with open(path, "rb") as fh:
        data = fh.read()
    if is_probably_json(data):
        cat = json.loads(data.decode("utf-8"))
        return decrypt_catalog_fields(cat), "json"
    plain = decrypt_envelope(data)
    if plain is None:
        raise ValueError("DECRYPT_FAILED: %s no abre con la clave principal" % path)
    cat = json.loads(plain.decode("utf-8"))
    return decrypt_catalog_fields(cat), "raw-base64"


def parser_decode(text):
    """Inversa de c_01$Parser.encode: Base64 estandar y +18 por byte."""
    raw = base64.b64decode(text)
    return bytes((b + 18) & 0xFF for b in raw).decode("utf-8", "replace")


def parser_encode(text):
    """c_01$Parser.encode: -18 por byte y Base64 estandar."""
    raw = bytes((b - 18) & 0xFF for b in text.encode("utf-8"))
    return base64.b64encode(raw).decode("ascii")

# --- AES-256 puro (FIPS-197) para Parser.parse/parseToString (c_00) ---
def _gf_mul(a, b):
    r = 0
    while b:
        if b & 1:
            r ^= a
        a = ((a << 1) ^ (0x1B if a & 0x80 else 0)) & 0xFF
        b >>= 1
    return r


def _gf_pow(a, e):
    r = 1
    while e:
        if e & 1:
            r = _gf_mul(r, a)
        a = _gf_mul(a, a)
        e >>= 1
    return r


def _make_sboxes():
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


_SBOX, _INV_SBOX = _make_sboxes()
_RCON = [1, 2, 4, 8, 16, 32, 64]


def _aes256_round_keys(key):
    w = [list(key[i:i + 4]) for i in range(0, 32, 4)]
    for i in range(8, 60):
        temp = list(w[i - 1])
        if i % 8 == 0:
            temp = [_SBOX[temp[1]] ^ _RCON[i // 8 - 1],
                    _SBOX[temp[2]], _SBOX[temp[3]], _SBOX[temp[0]]]
        elif i % 8 == 4:
            temp = [_SBOX[b] for b in temp]
        w.append([w[i - 8][j] ^ temp[j] for j in range(4)])
    return [[b for word in w[r * 4:(r + 1) * 4] for b in word]
            for r in range(15)]


def _aes_block(block, round_keys, decrypt=False):
    # state index = r + 4*c (column-major, como FIPS-197)
    if decrypt:
        st = [block[i] ^ round_keys[14][i] for i in range(16)]
        for rnd in range(13, 0, -1):
            st = _shift_rows(st, decrypt=True)
            st = [_INV_SBOX[b] for b in st]
            st = [st[i] ^ round_keys[rnd][i] for i in range(16)]
            st = _mix_columns(st, decrypt=True)
        st = _shift_rows(st, decrypt=True)
        st = [_INV_SBOX[b] for b in st]
        return bytes(st[i] ^ round_keys[0][i] for i in range(16))
    st = [block[i] ^ round_keys[0][i] for i in range(16)]
    for rnd in range(1, 14):
        st = [_SBOX[b] for b in st]
        st = _shift_rows(st)
        st = _mix_columns(st)
        st = [st[i] ^ round_keys[rnd][i] for i in range(16)]
    st = [_SBOX[b] for b in st]
    st = _shift_rows(st)
    return bytes(st[i] ^ round_keys[14][i] for i in range(16))


def _shift_rows(st, decrypt=False):
    # st index = r + 4*c; row r rotates left by r (right when decrypt)
    out = [0] * 16
    for r in range(4):
        for c in range(4):
            src = (c - r) % 4 if decrypt else (c + r) % 4
            out[r + 4 * c] = st[r + 4 * src]
    return out


def _mix_columns(st, decrypt=False):
    out = [0] * 16
    for c in range(4):
        a = st[4 * c:4 * c + 4]
        if decrypt:
            out[4 * c + 0] = _gf_mul(a[0], 14) ^ _gf_mul(a[1], 11) ^ _gf_mul(a[2], 13) ^ _gf_mul(a[3], 9)
            out[4 * c + 1] = _gf_mul(a[0], 9) ^ _gf_mul(a[1], 14) ^ _gf_mul(a[2], 11) ^ _gf_mul(a[3], 13)
            out[4 * c + 2] = _gf_mul(a[0], 13) ^ _gf_mul(a[1], 9) ^ _gf_mul(a[2], 14) ^ _gf_mul(a[3], 11)
            out[4 * c + 3] = _gf_mul(a[0], 11) ^ _gf_mul(a[1], 13) ^ _gf_mul(a[2], 9) ^ _gf_mul(a[3], 14)
        else:
            out[4 * c + 0] = _gf_mul(a[0], 2) ^ _gf_mul(a[1], 3) ^ a[2] ^ a[3]
            out[4 * c + 1] = a[0] ^ _gf_mul(a[1], 2) ^ _gf_mul(a[2], 3) ^ a[3]
            out[4 * c + 2] = a[0] ^ a[1] ^ _gf_mul(a[2], 2) ^ _gf_mul(a[3], 3)
            out[4 * c + 3] = _gf_mul(a[0], 3) ^ a[1] ^ a[2] ^ _gf_mul(a[3], 2)
    return out


PARSER_AES_PASSWORD = b"tknetwork1987"


def _parser_aes_key():
    return hashlib.sha256(PARSER_AES_PASSWORD).digest()


def parser_parse(text):
    """c_01$Parser.parse: AES-256-CBC/PKCS7, IV cero, Base64 NO_WRAP."""
    data = text.encode("utf-8")
    pad = 16 - (len(data) % 16)
    data += bytes([pad]) * pad
    rk = _aes256_round_keys(_parser_aes_key())
    out, prev = b"", bytes(16)
    for i in range(0, len(data), 16):
        block = bytes(a ^ b for a, b in zip(data[i:i + 16], prev))
        prev = _aes_block(block, rk)
        out += prev
    return base64.b64encode(out).decode("ascii")


def parser_parse_to_string(text):
    """Inversa de parser_parse (c_01$Parser.parseToString)."""
    raw = base64.b64decode(text)
    if not raw or len(raw) % 16:
        raise ValueError("Parser AES: longitud invalida")
    rk = _aes256_round_keys(_parser_aes_key())
    out, prev = b"", bytes(16)
    for i in range(0, len(raw), 16):
        block = raw[i:i + 16]
        plain = _aes_block(block, rk, decrypt=True)
        out += bytes(a ^ b for a, b in zip(plain, prev))
        prev = block
    pad = out[-1]
    if pad < 1 or pad > 16 or out[-pad:] != bytes([pad]) * pad:
        raise ValueError("Parser AES: padding invalido")
    return out[:-pad].decode("utf-8")


def self_test():
    ok = True
    total = [0]
    passed = [0]

    def check(name, cond):
        nonlocal ok
        total[0] += 1
        passed[0] += bool(cond)
        print(("OK  " if cond else "FAIL") + " " + name)
        ok = ok and bool(cond)

    # 1. Round-trip Parser.encode/decode (-18).
    check("Parser round-trip",
          parser_decode(parser_encode("https://example.com/x.json")) ==
          "https://example.com/x.json")
    # 2. Parser.parse/parseToString (AES-256-CBC, c_00) sintetico.
    enc = parser_parse("hello pph 1.7.4")
    check("Parser AES vector", enc == "fzKbYM4tQz1j3GGRim1Euw==")
    check("Parser AES round-trip",
          parser_parse_to_string(enc) == "hello pph 1.7.4")
    try:
        parser_parse_to_string(base64.b64encode(bytes(16)).decode())
        check("Parser AES padding invalido rechazado", False)
    except ValueError:
        check("Parser AES padding invalido rechazado", True)
    # 3. Campo suelto sintetico 1.7.4 y respaldo 1.7.2.
    from PPH_GOOD_VPN import FIELD_KEY, FIELD_KEY_OLD
    for key, name in ((FIELD_KEY, "1.7.4"), (FIELD_KEY_OLD, "respaldo 1.7.2")):
        field = base64.b64encode(
            xxtea_encrypt(b"ssh.example.com", key)).decode()
        check("campo suelto %s" % name, decrypt_field(field) == "ssh.example.com")
    check("campo con clave incorrecta no abre",
          xxtea_decrypt(base64.b64decode(field), b"clave-falsa-0000") is None)
    # 4. Catalogo crudo y JSON sinteticos via open_catalog_file.
    import tempfile
    from PPH_GOOD_VPN import MAIN_KEY
    synth = {"Version": "1.0", "Servers": [{"ServerIP": base64.b64encode(
        xxtea_encrypt(b"ssh.example.com", FIELD_KEY)).decode()}],
        "HTTPNetworks": [], "config_url": "x", "BannerId": "y"}
    with tempfile.TemporaryDirectory() as tmp:
        raw_path = os.path.join(tmp, "pphdev.json")
        with open(raw_path, "wb") as fh:
            fh.write(base64.b64encode(
                xxtea_encrypt(json.dumps(synth).encode(), MAIN_KEY)))
        cat, fmt = open_catalog_file(raw_path)
        check("catalogo crudo abre", fmt == "raw-base64"
              and cat["Servers"][0]["ServerIP"] == "ssh.example.com")
        check("catalogo crudo limpio",
              "config_url" not in cat and "BannerId" not in cat)
        json_path = os.path.join(tmp, "Servers.js")
        with open(json_path, "w", encoding="utf-8") as fh:
            json.dump(synth, fh)
        cat, fmt = open_catalog_file(json_path)
        check("JSON descifrado abre", fmt == "json"
              and cat["Servers"][0]["ServerIP"] == "ssh.example.com")
    # 5. Muestras reales opcionales junto al script (no van al repo).
    here = os.path.dirname(os.path.abspath(__file__))
    for name in ("catalog_sample_bundled.json", "catalog_sample.b64"):
        path = os.path.join(here, name)
        if os.path.exists(path):
            cat, fmt = open_catalog_file(path)
            check("muestra %s abre 0 sellados" % name,
                  "decryptionStatus" not in cat)
        else:
            print("SKIP muestra %s (no presente)" % name)
    print("SELF-TEST: %s (%d/%d)" % ("OK" if ok else "FALLO",
                                      passed[0], total[0]))
    return 0 if ok else 1

def main():
    ap = argparse.ArgumentParser(description="Archivos de PPH GOOD VPN")
    ap.add_argument("--file", help="catalogo crudo (base64) o JSON descifrado")
    ap.add_argument("--value", help="un campo cifrado suelto (Base64)")
    ap.add_argument("--parser-decode", help="decodificar un valor Parser.encode")
    ap.add_argument("--parser-encode", help="codificar con Parser.encode")
    ap.add_argument("--parser-parse", help="Parser.parse (AES, cifra)")
    ap.add_argument("--parser-to-string", help="Parser.parseToString (AES)")
    ap.add_argument("--out", help="escribir el resultado en JSON")
    ap.add_argument("--self-test", action="store_true", help="pruebas offline")
    args = ap.parse_args()

    if args.self_test:
        return self_test()

    result = None
    if args.file:
        try:
            cat, fmt = open_catalog_file(args.file)
        except ValueError as exc:
            print(str(exc), file=sys.stderr)
            return 1
        print("archivo: %s (formato %s)" % (args.file, fmt))
        print("Version: %s | FileName: %s | servidores: %d | redes: %d" % (
            cat.get("Version"), cat.get("FileName"),
            len(cat.get("Servers", [])), len(cat.get("HTTPNetworks", []))))
        result = cat
    elif args.value:
        dec = decrypt_field(args.value)
        if dec is None:
            print("DECRYPT_FAILED: el valor no abre con la clave secundaria",
                  file=sys.stderr)
            return 1
        print(dec)
        result = {"value": args.value, "decrypted": dec}
    elif args.parser_decode:
        print(parser_decode(args.parser_decode))
        result = {"parser_decode": parser_decode(args.parser_decode)}
    elif args.parser_encode:
        print(parser_encode(args.parser_encode))
        result = {"parser_encode": parser_encode(args.parser_encode)}
    elif args.parser_parse:
        print(parser_parse(args.parser_parse))
        result = {"parser_parse": parser_parse(args.parser_parse)}
    elif args.parser_to_string:
        print(parser_parse_to_string(args.parser_to_string))
        result = {"parser_to_string": parser_parse_to_string(args.parser_to_string)}
    else:
        ap.print_help()
        return 2

    if args.out and result is not None:
        with open(args.out, "w", encoding="utf-8") as fh:
            json.dump(result, fh, indent=2, ensure_ascii=False)
        print("escrito en: %s" % args.out)
    elif args.out:
        print("nada que escribir", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
