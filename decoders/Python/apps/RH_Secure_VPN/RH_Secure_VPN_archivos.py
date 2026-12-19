#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
RH SECURE VPN — decodificador de archivos para SP-DECODE.

Formato propio de la app (com.rkbuild.rhsecurevpn Rk1 / code 1):
  Importacion offline ".rj o .js" (dialogo de actualizacion de
  OpenVPNClient); el documento es el mismo sobre del catalogo
  (utils/Utils.Parser + BAES: caracteres de bloque -> Base64 ->
  AES-256-CBC), con JSON en claro y legado utils/Util.Parser
  aceptados por el lector. ".rj"/".js" son genericos/compartidos
  (el motor no adivina por extension; ".rj" ya es de ExoticFast
  VIP Rk1 en file-formats): sin sufijo registrable nuevo.
  Sin texto propio (sin prefijo/esquema RH ni pegado de configs)
  y sin nube de configuraciones (auth_api es login).
Los campos internos XXTEA se abren con el escaneo generico
recursivo de RH_Secure_VPN.decode_fields; del resultado se quitan
APIs/panel/anuncios. Falta muestra real: Pedro enviara un archivo
RH real; verificado con seed incluido (Version 1.0), catalogo
vivo 1.30 como archivo y round-trips sinteticos 2026-12-19.

Solo stdlib. Uso:
  python3 RH_Secure_VPN_archivos.py archivo.rj
  python3 RH_Secure_VPN_archivos.py --self-test
"""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from RH_Secure_VPN import decode_document_text, summarize


def decode_text(text: str):
    return decode_document_text(text)


def decode_file(path: str):
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        return decode_document_text(fh.read())


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv or argv[0] in ("-h", "--help"):
        print(__doc__)
        return 0 if argv else 2
    if argv[0] == "--self-test":
        from RH_Secure_VPN import _self_test
        return _self_test()
    doc, stats = decode_file(argv[0])
    if stats["sealed"]:
        doc = dict(doc)
        doc["decryptionStatus"] = {"complete": False,
                                   "sealedFields": stats["sealed"]}
    print(json.dumps(doc, ensure_ascii=False, indent=2))
    print(summarize(doc, stats), file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
