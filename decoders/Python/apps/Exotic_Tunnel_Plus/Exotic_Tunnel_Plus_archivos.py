#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Exotic Tunnel Plus 1.8 — archivo/texto.
Texto: exotictunnelplus://<cifrado modo 0> (red compartida por la
app, con isSetExpiry/Expiry/isPinEnabled/NetworkPinCode/Lock).
Archivo: actualizacion .js/.rj de la app = mismo sobre modo 0 del
catalogo. .js es generico y NO se registra; .rj ya existe
(ExoticFast VIP) y el engine reintenta este lector solo si el de
ExoticFast falla; el portador .exotictunnelplus cubre el .js
renombrado. JSON en claro tambien se escanea. Campos internos con
escaneo generico modo 0/1; sellado = decryptionStatus. Solo stdlib.
Sin muestra real .js/.rj ni enlace real: round-trip sintetico.
"""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from Exotic_Tunnel_Plus import (decrypt_mode0, encrypt_mode0, encrypt_mode1,
                                decode_fields)

PREFIX = "exotictunnelplus://"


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


def encode_exotictunnelplus(config_dict):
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
    link = encode_exotictunnelplus(sample)
    check("texto round-trip", decode_text(link) == sample)
    check("prefijo", link.startswith(PREFIX))
    check("archivo .rj/.js contenido", decode(encrypt_mode0(json.dumps(sample).encode()).encode()) == sample)
    check("JSON claro", decode_text(json.dumps(sample)) == sample)
    sample2 = {"Name": "VIP", "ServerIPHost": encrypt_mode1(b"host.example")}
    check("campo modo1 interno", decode_text(encode_exotictunnelplus(sample2))["ServerIPHost"] == "host.example")
    print("SELF-TEST:", "TODO OK" if ok else "HAY FALLOS")
    return ok


def main(argv):
    import argparse
    ap = argparse.ArgumentParser(description="Exotic Tunnel Plus — archivo/texto")
    ap.add_argument("inputs", nargs="*")
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args(argv)
    if args.self_test:
        return 0 if self_test() else 1
    if not args.inputs:
        ap.error("indica archivo .rj/.js/.exotictunnelplus o enlace exotictunnelplus://")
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
