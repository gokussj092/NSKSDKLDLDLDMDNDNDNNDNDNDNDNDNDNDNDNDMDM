#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
RH SECURE LITE — decodificador de archivos/texto para SP-DECODE.

App com.rhteam.rhsecurelite 2.0.1/code 3 (familia Sabrina):
  - Archivo: importacion GET_CONTENT */* del blob .hs
    (assets/sabconfig.hs; c_01.save guarda "<nombre>.hs"), doble
    AES-256-CBC chino + prefijo Telegram@noob_xman + JSON, campos
    XXTEA abiertos con escaneo generico recursivo. La ruta .hs ya
    existe (RH Tunnel Lite/JK por discriminador, mismo formato y
    clave): sin sufijo nuevo.
  - Texto: pegado del mismo blob y enlaces de la familia
    SabDev:// (servidor) / shanS:// (red) = XXTEA-Base64(JSON),
    ya registrados por RH Tunnel Lite: sin prefijo nuevo.
  - Nube: sin compartir por codigo (cloud_get_api = mismo
    rhtunnel.json del catalogo).
Falta muestra .hs real y enlace real de esta app; verificado con
seed incluido (Version 201.4, 11/222), catalogo vivo 201.7 como
archivo y round-trips sinteticos 2026-12-19. Solo stdlib.
Uso:
  python3 RH_Secure_Lite_archivos.py archivo.hs
  python3 RH_Secure_Lite_archivos.py --text 'SabDev://...'
  python3 RH_Secure_Lite_archivos.py --self-test
"""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from RH_Secure_Lite import decode_blob_bytes, decode_document_text, summarize


def decode_file(path: str):
    with open(path, "rb") as fh:
        return decode_blob_bytes(fh.read())


def decode_text(text: str):
    return decode_document_text(text)


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv or argv[0] in ("-h", "--help"):
        print(__doc__)
        return 0 if argv else 2
    if argv[0] == "--self-test":
        from RH_Secure_Lite import _self_test
        return _self_test()
    if argv[0] == "--text":
        doc, stats = decode_text(argv[1])
    else:
        doc, stats = decode_file(argv[0])
    if stats["sealed"] and isinstance(doc, dict):
        doc = dict(doc)
        doc["decryptionStatus"] = {"complete": False,
                                   "sealedFields": stats["sealed"]}
    print(json.dumps(doc, ensure_ascii=False, indent=2))
    print(summarize(doc, stats), file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
