#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
SiboVPN — decodificador de archivos/texto para SP-DECODE.

Archivo ".sv" (sufijo nuevo) y texto SIBOVPN_SV3::/SV2::/SV1::
(com.sibovpn.kestrel_vpn 2.0.7 / code 5009). SV3 AES-256-GCM
nativo ligado al certificado, SV2 AEAD HMAC+PBKDF2, SV1 AEAD
HMAC con clave embebida; plano JSON del perfil (gzip en SV1/SV2).
SIBO_KS1::/SIBO_DV1:: son bovedas locales del telefono: se
reconocen y se reportan sin abrir. Falta muestra real .sv/texto;
verificado sintetico ida y vuelta SV1/SV2/SV3 2026-12-19.

Solo stdlib. Uso:
  python3 Sibo_VPN_archivos.py config.sv
  python3 Sibo_VPN_archivos.py 'SIBOVPN_SV3::...'
  python3 Sibo_VPN_archivos.py --self-test
"""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from Sibo_VPN import decode_document_text, summarize

PREFIXES = ("SIBOVPN_SV3::", "SIBOVPN_SV2::", "SIBOVPN_SV1::",
            "SIBO_ENV2::", "SIBO_KS1::", "SIBO_DV1::")


def decode(data: bytes):
    """Contrato generico supplied: bytes -> (doc, stats)."""
    return decode_document_text(data.decode("utf-8", "strict"))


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
        from Sibo_VPN import _self_test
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
