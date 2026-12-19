#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
V2Ray DNS — decodificador de archivos .vdns (VDN1/VDN2) para
SP-DECODE. App com.v2raydns.app 2.3.0/code 26, solo archivo: sin
texto propio, sin nube, sin catalogo de servidores.
Contrato supplied_bridge: decode(bytes) -> documento completo.
Muestra real VDN1 verificada 2026-12-19 (1 perfil, 24 campos,
0 sellados); VDN2 sintetico cruzado, falta muestra real VDN2.
Uso: python3 V2Ray_DNS_archivos.py archivo.vdns | --self-test
"""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from V2Ray_DNS import decode_blob_bytes, summarize


def decode(raw):
    doc, _stats = decode_blob_bytes(raw)
    return doc


def decode_file(path):
    with open(path, "rb") as fh:
        return decode_blob_bytes(fh.read())


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv or argv[0] in ("-h", "--help"):
        print(__doc__)
        return 0 if argv else 2
    if argv[0] == "--self-test":
        from V2Ray_DNS import _self_test
        return _self_test()
    doc, stats = decode_file(argv[0])
    print(json.dumps(doc, ensure_ascii=False, indent=2))
    print(summarize(doc, stats), file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
