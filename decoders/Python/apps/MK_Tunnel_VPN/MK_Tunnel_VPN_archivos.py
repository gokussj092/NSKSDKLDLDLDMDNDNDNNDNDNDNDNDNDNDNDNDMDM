#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
MK Tunnel VPN — decodificador de archivos/texto para SP-DECODE.
===============================================================
Formatos propios de la app (com.mktunnel.vpn 1.0.25 / build
25, Flutter; metodo en MK_Tunnel_VPN.py):

  MKCONFIG::<Base64 estandar del JSON de la config>
      Exportacion/compartido sin bloquear y QR: la app lo
      importa por pegado/escaneo ("Invalid configuration
      format. Make sure it starts with MKCONFIG::", ejemplo
      en la propia UI: MKCONFIG::eyJwcm90b2NvbCI... =
      {"protocol"...). Se abre completo en claro.
  .xtun / XTUN::<Base64 de {magic:"XTUN2026", iv, data, sig}>
      Exportacion bloqueada ("ENCRYPT & GENERATE .XTUN",
      "Paste .xtun or Encrypted Code"): el archivo .xtun
      contiene el string XTUN::. Lo genera el servidor
      (POST /api/v1/config/encrypt, locks lock_hwid /
      lock_server / lock_payload / target_hwid / expires_at
      en el meta) y la app lo importa llamando a
      POST /api/v1/config/decrypt; la clave vive solo en el
      servidor (backend compartido XJ Tunnel, iv 16 B +
      data multiplo de 16 + sig hex de 64). Sin red no se
      puede abrir: sellado honesto, se devuelve el sobre
      parseado con decryptionStatus.complete=false y el
      string original conservado, nunca inventado.
  JSON en claro tambien se acepta (importacion/pegado).

  Los campos internos se escanean con el escaneo generico
  de MK_Tunnel_VPN.decode_fields (sin whitelist: un campo
  *_encrypted futuro se reporta sellado; nada se quita
  salvo admob/update_url).
  Falta una muestra real .xtun / MKCONFIG:: exportada por
  la app: lo verificado es sintetico (round-trip MKCONFIG
  y sobre XTUN generado por el endpoint real de encrypt
  con una config sintetica, descifrado por el endpoint
  real de decrypt).
  Nube: /api/v1/user/custom-servers es backup por HWID del
  usuario; sin HWID real no se conecta.

Solo stdlib. Uso:
  python3 MK_Tunnel_VPN_archivos.py archivo.xtun [--out config.json]
  python3 MK_Tunnel_VPN_archivos.py "MKCONFIG::<...>"
  python3 MK_Tunnel_VPN_archivos.py --self-test
  Contrato worker: [python, MK_Tunnel_VPN_archivos.py, input.xtun]
  con credenciales JSON por stdin (sin credenciales propias).
"""
import base64
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from MK_Tunnel_VPN import DecodeError, decode_fields

MKCONFIG_PREFIX = "MKCONFIG::"
XTUN_PREFIX = "XTUN::"


def _finish(data):
    result, stats = decode_fields(data)
    if stats["failed"]:
        result["decryptionStatus"] = {
            "complete": False,
            "unresolvedFields": stats["failed"],
            "locations": stats["failed_fields"],
        }
    return result


def _decode_xtun(text):
    """Sobre XTUN:: -> sobre parseado, sellado honesto.

    La clave de descifrado vive solo en el servidor del
    operador; aqui no se inventa el contenido.
    """
    body = "".join(text[len(XTUN_PREFIX):].split())
    padded = body + "=" * (-len(body) % 4)
    try:
        envelope = json.loads(base64.b64decode(padded, validate=True)
                              .decode("utf-8"))
    except Exception as exc:
        raise DecodeError("FORMAT_ERROR",
                          "sobre XTUN:: no es Base64 JSON") from exc
    if not isinstance(envelope, dict) \
            or envelope.get("magic") != "XTUN2026":
        raise DecodeError("FORMAT_ERROR",
                          "sobre XTUN:: sin magic XTUN2026")
    return {
        "format": "XTUN",
        "magic": envelope.get("magic"),
        "iv": envelope.get("iv"),
        "data": envelope.get("data"),
        "sig": envelope.get("sig"),
        "encrypted_string": text,
        "decryptionStatus": {
            "complete": False,
            "unresolvedFields": 1,
            "locations": ["data"],
            "note": ("sobre bloqueado XTUN: la clave vive solo "
                     "en el servidor del operador "
                     "(/api/v1/config/decrypt); sin red no se "
                     "puede abrir"),
        },
    }


def decode(raw, password=None):
    """Abre un .xtun / XTUN:: / MKCONFIG:: / JSON en claro.

    raw: bytes o str. Devuelve el dict JSON solo-datos; un
    XTUN:: devuelve el sobre con decryptionStatus parcial.
    """
    if isinstance(raw, bytes):
        text = raw.decode("utf-8-sig", "ignore").strip()
    else:
        text = str(raw).strip()
    if not text:
        raise DecodeError("FORMAT_ERROR", "archivo vacio")
    if text.startswith(XTUN_PREFIX):
        return _decode_xtun(text)
    if text.startswith(MKCONFIG_PREFIX):
        body = "".join(text[len(MKCONFIG_PREFIX):].split())
        body += "=" * (-len(body) % 4)
        try:
            data = json.loads(base64.b64decode(body, validate=True)
                              .decode("utf-8"))
        except Exception as exc:
            raise DecodeError("FORMAT_ERROR",
                              "MKCONFIG:: no es Base64 JSON") from exc
        if not isinstance(data, dict):
            raise DecodeError("FORMAT_ERROR",
                              "MKCONFIG:: no contiene un objeto JSON")
        return _finish(data)
    if text.startswith("{"):
        return _finish(json.loads(text))
    raise DecodeError("FORMAT_ERROR",
                      "contenido no es .xtun (XTUN::), MKCONFIG:: "
                      "ni JSON")


def decode_text(text, password=None):
    """Texto MKCONFIG:: / XTUN:: pegado -> dict."""
    return decode(text, password=password)


def decode_file(path, password=None):
    with open(path, "rb") as f:
        return decode(f.read(), password=password)


def encode_mkconfig(config_dict):
    """Construye un MKCONFIG:: (para --self-test)."""
    raw = json.dumps(config_dict, ensure_ascii=False).encode("utf-8")
    return MKCONFIG_PREFIX + base64.b64encode(raw).decode("ascii")


def encode_xtun_synthetic():
    """Sobre XTUN:: sintetico con la forma real (self-test)."""
    envelope = {"magic": "XTUN2026",
                "iv": base64.b64encode(bytes(16)).decode("ascii"),
                "data": base64.b64encode(bytes(32)).decode("ascii"),
                "sig": "0" * 64}
    raw = json.dumps(envelope).encode("utf-8")
    return XTUN_PREFIX + base64.b64encode(raw).decode("ascii")


def self_test():
    ok = True

    def check(name, cond):
        nonlocal ok
        print(("OK  " if cond else "FAIL") + " " + name)
        if not cond:
            ok = False

    sample = {"protocol": "ssh_ws", "name": "Synthetic",
              "server": "host.example", "port": 443,
              "username": "user1", "password": "pass1",
              "payload": "GET / HTTP/1.1[crlf]Host: host.example"
                         "[crlf][crlf]",
              "sni_host": "sni.example"}
    link = encode_mkconfig(sample)
    check("MKCONFIG lleva prefijo", link.startswith(MKCONFIG_PREFIX))
    check("MKCONFIG round-trip", decode(link) == sample)
    check("MKCONFIG bytes round-trip", decode(link.encode()) == sample)
    check("MKCONFIG ejemplo UI decodifica protocol",
          base64.b64decode("eyJwcm90b2NvbCI=").decode()
          == '{"protocol"')
    # XTUN sellado honesto: sobre conservado, nada inventado
    xtun = encode_xtun_synthetic()
    out = decode(xtun)
    check("XTUN sobre parseado",
          out["magic"] == "XTUN2026" and out["encrypted_string"] == xtun)
    check("XTUN parcial honesto",
          out["decryptionStatus"]["complete"] is False
          and out["decryptionStatus"]["unresolvedFields"] == 1)
    check("XTUN bytes igual", decode(xtun.encode()) == out)
    # Campo *_encrypted interno reportado
    sealed = dict(sample, payload_encrypted="blob")
    out2 = decode(encode_mkconfig(sealed))
    check("campo sellado interno reportado",
          out2["decryptionStatus"]["locations"] == ["payload_encrypted"]
          and out2["payload_encrypted"] == "blob")
    # JSON en claro y errores
    check("JSON en claro", decode(json.dumps(sample)) == sample)
    for bad in ("", "hola", "MKCONFIG::!!!", "XTUN::AAAA"):
        try:
            decode(bad)
            check("rechaza %r" % bad, False)
        except DecodeError:
            check("rechaza %r" % bad, True)
    print("SELF-TEST:", "TODO OK" if ok else "HAY FALLOS")
    return ok


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv == ["--self-test"]:
        return 0 if self_test() else 1
    # Contrato worker / uso directo con un archivo: credenciales
    # JSON por stdin si hay algo; si stdin es una terminal, no se lee.
    if len(argv) == 1 and os.path.isfile(argv[0]):
        if not sys.stdin.isatty():
            sys.stdin.buffer.read(8193)
        try:
            data = decode_file(argv[0])
        except DecodeError as exc:
            print(json.dumps({"workerError": exc.code}))
            return 3 if exc.code in ("PASSWORD_REQUIRED",
                                     "AUTH_FAILED") else 1
        print(json.dumps(data, ensure_ascii=False, indent=2))
        return 0
    import argparse
    ap = argparse.ArgumentParser(
        description="MK Tunnel VPN — archivos .xtun y texto "
                    "MKCONFIG::/XTUN::")
    ap.add_argument("inputs", nargs="*",
                    help="archivos .xtun o textos MKCONFIG::/XTUN::")
    ap.add_argument("--out", help="guardar el JSON (una entrada)")
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args(argv)
    if args.self_test:
        return 0 if self_test() else 1
    if not args.inputs:
        ap.error("indica al menos un archivo .xtun o texto")
    for item in args.inputs:
        try:
            data = decode_file(item) if os.path.isfile(item) \
                else decode_text(item)
        except DecodeError as exc:
            print(json.dumps({"workerError": exc.code}))
            return 3 if exc.code in ("PASSWORD_REQUIRED",
                                     "AUTH_FAILED") else 1
        if args.out and len(args.inputs) == 1:
            with open(args.out, "w", encoding="utf-8") as f:
                json.dump(data, f, indent=1, ensure_ascii=False)
            print("Guardado en", args.out)
        else:
            print(json.dumps(data, indent=1, ensure_ascii=False)[:2000])
    return 0


if __name__ == "__main__":
    sys.exit(main())
