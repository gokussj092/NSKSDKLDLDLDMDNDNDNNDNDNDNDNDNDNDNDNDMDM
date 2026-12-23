#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
ATR TUNNEL 1.3 — archivo/texto.
Texto: atrtunnel://<cifrado modo 0> (red compartida/exportada por
la app, con isSetExpiry/Expiry/isPinEnabled/NetworkPinCode/Lock).
Archivo: actualizacion .js/.rj de la app = mismo sobre modo 0 del
catalogo (Version/Servers/Networks); el export de una red es un
archivo con el texto atrtunnel://. .js/.rj son genericos y NO se
adivinan por extension; el portador .atrtunnel cubre el archivo
renombrado. JSON en claro tambien se escanea. Campos internos con
escaneo generico modo 0/1/2; sellado = decryptionStatus.
Cloud zam:// NO conectada: exige el token de GitHub incrustado en
el APK (no se usa ni se publica) y falta enlace real.
Sin muestra real .js/.rj ni enlace atrtunnel:// real: round-trip
sintetico verificado 2026-12-22.
"""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from ATR_TUNNEL import (decrypt_mode0, encrypt_mode0, encrypt_mode1,
                        encrypt_mode2, decode_fields)

PREFIX = "atrtunnel://"


def decode_text(text):
    if isinstance(text, bytes):
        text = text.decode("utf-8-sig")
    text = text.strip()
    if text.lower().startswith(PREFIX):
        text = text[len(PREFIX):].strip()
    if text.startswith("{"):
        doc = json.loads(text)
    else:
        plain = decrypt_mode0(text)
        if not plain:
            raise ValueError("no se pudo descifrar (modo 0)")
        doc = json.loads(plain.decode("utf-8"))
    if not isinstance(doc, dict):
        raise ValueError("documento no es objeto JSON")
    result, stats = decode_fields(doc)
    if stats["failed"]:
        result["decryptionStatus"] = {"complete": False,
                                      "unresolvedFields": stats["failed"],
                                      "locations": stats["failed_fields"]}
    return result


def decode(raw):
    """Contrato supplied_bridge: bytes -> dict solo-datos."""
    return decode_text(raw)


def decode_file(path):
    with open(path, "rb") as f:
        return decode(f.read())


def encode_atrtunnel(config_dict):
    return PREFIX + encrypt_mode0(json.dumps(config_dict, ensure_ascii=False).encode("utf-8"))


def self_test():
    ok = True
    def check(name, cond):
        nonlocal ok
        print(("OK  " if cond else "FAIL") + " " + name)
        if not cond:
            ok = False
    sample = {"Name": "Direct", "SNIHost": "www.google.com",
              "isSetExpiry": False, "isPinEnabled": False, "Lock": False}
    link = encode_atrtunnel(sample)
    check("texto round-trip", decode_text(link) == sample)
    check("prefijo", link.startswith(PREFIX))
    check("archivo .rj/.js contenido", decode(encrypt_mode0(json.dumps(sample).encode()).encode()) == sample)
    check("JSON claro", decode_text(json.dumps(sample)) == sample)
    sample2 = {"Name": "VIP", "ServerIPHost": encrypt_mode1(b"host.example"),
               "Username": encrypt_mode2(b"user1")}
    out = decode_text(encode_atrtunnel(sample2))
    check("campo modo1 interno", out["ServerIPHost"] == "host.example")
    check("campo modo2 interno", out["Username"] == "user1")
    print("SELF-TEST:", "TODO OK" if ok else "HAY FALLOS")
    return ok


def main(argv):
    import argparse
    ap = argparse.ArgumentParser(description="ATR TUNNEL 1.3 — archivo/texto")
    ap.add_argument("inputs", nargs="*")
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args(argv)
    if args.self_test:
        return 0 if self_test() else 1
    if not args.inputs:
        ap.error("indica archivo .rj/.js/.atrtunnel o enlace atrtunnel://")
    for item in args.inputs:
        try:
            data = decode_file(item) if os.path.isfile(item) else decode_text(item)
        except Exception as e:
            print(f"{item}: ERROR: {e}", file=sys.stderr)
            return 1
        print(json.dumps(data, indent=1, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
