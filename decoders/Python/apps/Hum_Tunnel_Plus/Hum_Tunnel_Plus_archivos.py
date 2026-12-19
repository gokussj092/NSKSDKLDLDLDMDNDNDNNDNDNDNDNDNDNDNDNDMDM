#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Hum Tunnel Plus — decodificador de archivos/texto para SP-DECODE.

Formatos propios de la app (com.humtunnel.plus 2.0 / code 11):
  Archivo exportado "<FileName>.json" en HGen/ con contenido AAK3:
  (FileUtils.hideJson(buildConfigJSON)); la app importa cualquier
  archivo (*/*) y pegar desde portapapeles (mPaste) con el mismo
  lector FileUtils.readConfigJson: AAK3: (AES-256-GCM+gzip),
  AAK2: (AES-256-CBC), legado XXTEA base64 o JSON en claro.
  ".json" es generico y ".ak" es solo el asset incluido: sin sufijo
  registrable (extensions=[]). Texto registrable: AAK3:, AAK2:.
  Sin esquema URI propio en el manifest.
Los campos internos AAK2:/AAK3: se abren con el escaneo generico
recursivo de Hum_Tunnel_Plus.decode_fields; del resultado se quitan
las APIs de descarga/codigo de editor/aviso. Falta muestra real
exportada y texto real; verificado con seed incluido (Version 1.0),
catalogo vivo 1.69 como archivo y round-trips sinteticos 2026-12-19.

Solo stdlib. Uso:
  python3 Hum_Tunnel_Plus_archivos.py archivo.json
  python3 Hum_Tunnel_Plus_archivos.py 'AAK3:...'
  python3 Hum_Tunnel_Plus_archivos.py --self-test
"""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from Hum_Tunnel_Plus import decode_document_text, summarize

PREFIXES = ("AAK3:", "AAK2:")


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
        from Hum_Tunnel_Plus import _self_test
        return _self_test()
    arg = argv[0]
    if arg.startswith(PREFIXES) or arg.startswith("{"):
        doc, stats = decode_text(arg)
    else:
        doc, stats = decode_file(arg)
    if stats["sealed"]:
        doc = dict(doc)
        doc["decryptionStatus"] = {"complete": False, "sealedFields": stats["sealed"]}
    print(json.dumps(doc, ensure_ascii=False, indent=2))
    print(summarize(doc, stats), file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
