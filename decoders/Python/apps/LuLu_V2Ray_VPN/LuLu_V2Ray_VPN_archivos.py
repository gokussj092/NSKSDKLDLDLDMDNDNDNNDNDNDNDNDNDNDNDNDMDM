#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
LU LU V2RAY VPN — decodificador de archivos/texto para SP-DECODE.
=================================================================
Formatos propios de la app (com.luluv2ray.app 1.0.12 / build 12;
metodo en LuLu_V2Ray_VPN.py):

  .luluv2ray  Archivo de configuracion exportado
      (UserExport.build, intent-filter .*\\.luluv2ray +
      application/luluv2ray en ConfigImportActivity):
      contenido de texto
        "RBV2UX1:"  + BAES(clave de exportacion, JSON)
        "RBV2UX1P:" + BAES(clave + "|" + password, JSON)
      El JSON lleva fmt 2, app "rbv2", minAppVersion 12,
      protect/passworded/message/rules/expiry/blockRoot y
      Networks. Sin password, un RBV2UX1P: da
      PASSWORD_REQUIRED; con password mala, AUTH_FAILED
      (contrato del worker: exit 3 con {"workerError": codigo}
      y credenciales JSON por stdin).
      Las reglas de proteccion (expiry/HWID/carrier/root/Play)
      son de uso en la app: aqui se descifra y se devuelve el
      JSON completo, sin aplicarlas ni quitar nada.
  S1....  Sobre de catalogo firmado (actualizacion offline
      Servers_v3.js): se abre igual que el catalogo en vivo.
      El sufijo generico .js no se registra.
  luluv2raytweak://<Base64url>  Enlace de texto que la app
      comparte/importa por pegado en CustomSetupActivity:
      JSON en claro (proto/name/payload/sni/customSni/v2ray/
      useCfg/udpUp/udpDown/udpRecv/resolver/proxyHost/proxyPort/
      dnsMode). Sin intent-filter de esquema: importacion por
      pegado, no por abrir el enlace desde otra app.
  JSON en claro tambien se acepta (exportacion/pegado).

  Los campos internos se abren con el escaneo generico de
  LuLu_V2Ray_VPN.decode_fields (XXTEA, sin whitelist, nada se
  quita salvo IDs de anuncios/APIs; un sellado queda codificado
  y se reporta en decryptionStatus).
  Falta una muestra real exportada .luluv2ray y un enlace
  luluv2raytweak:// real: lo verificado es sintetico
  (round-trip) contra el metodo del build 12, mas el catalogo
  vivo completo 1.134 (53/72, 261/261, 0 sellados) y el asset
  1.190 (22/59, 177/177, 0 sellados).
  Sin ruta cloud de configs que conectar.

Solo stdlib. Uso:
  python3 LuLu_V2Ray_VPN_archivos.py archivo.luluv2ray [--out config.json]
  python3 LuLu_V2Ray_VPN_archivos.py "luluv2raytweak://<...>"
  python3 LuLu_V2Ray_VPN_archivos.py --self-test
  Contrato worker: [python, LuLu_V2Ray_VPN_archivos.py,
  input.luluv2ray] con credenciales JSON por stdin
  ({"password": ...}).
"""
import base64
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from LuLu_V2Ray_VPN import (DecodeError, EXPORT_KEY, baes_decrypt, baes_encrypt,
                      decode as decode_catalog, decode_fields)

EXPORT_PREFIX = "RBV2UX1:"
EXPORT_PASSWORD_PREFIX = "RBV2UX1P:"
TEXT_PREFIX = "luluv2raytweak://"


def _finish(data):
    result, stats = decode_fields(data)
    if stats["failed"]:
        result["decryptionStatus"] = {
            "complete": False,
            "unresolvedFields": stats["failed"],
            "locations": stats["failed_fields"],
        }
    return result


def decode(raw, password=None):
    """Abre un .luluv2ray / sobre S1. / luluv2raytweak:// / JSON en claro.

    raw: bytes o str. password: solo para RBV2UX1P:.
    Devuelve el dict JSON solo-datos con los campos descifrados.
    """
    if isinstance(raw, bytes):
        text = raw.decode("utf-8-sig", "ignore").strip()
    else:
        text = str(raw).strip()
    if not text:
        raise DecodeError("FORMAT_ERROR", "archivo vacio")
    if text.startswith(EXPORT_PASSWORD_PREFIX):
        if not password:
            raise DecodeError("PASSWORD_REQUIRED",
                              "configuracion protegida con password")
        plain = baes_decrypt(EXPORT_KEY + "|" + password.strip(),
                             text[len(EXPORT_PASSWORD_PREFIX):])
        return _finish(json.loads(plain.decode("utf-8")))
    if text.startswith(EXPORT_PREFIX):
        plain = baes_decrypt(EXPORT_KEY, text[len(EXPORT_PREFIX):])
        return _finish(json.loads(plain.decode("utf-8")))
    if text.lower().startswith(TEXT_PREFIX):
        body = text[len(TEXT_PREFIX):].strip()
        body += "=" * (-len(body) % 4)
        try:
            plain = base64.urlsafe_b64decode(body)
            data = json.loads(plain.decode("utf-8"))
        except Exception as exc:
            raise DecodeError("FORMAT_ERROR",
                              "enlace luluv2raytweak:// no es Base64url JSON") from exc
        return _finish(data)
    if text.startswith("S1."):
        return decode_catalog(text)
    if text.startswith("{"):
        return _finish(json.loads(text))
    raise DecodeError("FORMAT_ERROR",
                      "contenido no es .luluv2ray (RBV2UX1:/RBV2UX1P:), "
                      "sobre S1., luluv2raytweak:// ni JSON")


def decode_text(text, password=None):
    """Enlace luluv2raytweak:// (o .luluv2ray pegado como texto) -> dict."""
    return decode(text, password=password)


def decode_file(path, password=None):
    with open(path, "rb") as f:
        return decode(f.read(), password=password)


def encode_luluv2ray(config_dict, password=None):
    """Construye el contenido de un .luluv2ray (para --self-test)."""
    raw = json.dumps(config_dict, ensure_ascii=False).encode("utf-8")
    if password:
        return EXPORT_PASSWORD_PREFIX + baes_encrypt(
            EXPORT_KEY + "|" + password.strip(), raw)
    return EXPORT_PREFIX + baes_encrypt(EXPORT_KEY, raw)


def encode_luluv2raytweak(setup_dict):
    """Construye un enlace luluv2raytweak:// (para --self-test)."""
    raw = json.dumps(setup_dict, ensure_ascii=False).encode("utf-8")
    return TEXT_PREFIX + base64.urlsafe_b64encode(raw).decode("ascii") \
        .rstrip("=")


def self_test():
    ok = True

    def check(name, cond):
        nonlocal ok
        print(("OK  " if cond else "FAIL") + " " + name)
        if not cond:
            ok = False

    from LuLu_V2Ray_VPN import encrypt_field
    sample = {
        "fmt": 2, "app": "rbv2", "minAppVersion": 12,
        "exportedAt": 0, "protect": False, "passworded": False,
        "message": "", "rules": {}, "expiry": 0, "blockRoot": False,
        "Networks": [{"Name": "Direct TCP",
                      "Payload": encrypt_field("GET / HTTP/1.1"),
                      "ProxySettings": {"Squid": encrypt_field("proxy.example"),
                                        "Port": "8080"}}],
    }
    expected = json.loads(json.dumps(sample))
    expected["Networks"][0]["Payload"] = "GET / HTTP/1.1"
    expected["Networks"][0]["ProxySettings"]["Squid"] = "proxy.example"
    exported = encode_luluv2ray(sample)
    check(".luluv2ray lleva prefijo RBV2UX1:", exported.startswith(EXPORT_PREFIX))
    check(".luluv2ray round-trip", decode(exported) == expected)
    check(".luluv2ray bytes round-trip", decode(exported.encode()) == expected)
    # Con password: puerta + clave mala
    locked = encode_luluv2ray(sample, password="secreto")
    check(".luluv2ray password lleva RBV2UX1P:",
          locked.startswith(EXPORT_PASSWORD_PREFIX))
    try:
        decode(locked)
        check("PASSWORD_REQUIRED sin password", False)
    except DecodeError as exc:
        check("PASSWORD_REQUIRED sin password",
              exc.code == "PASSWORD_REQUIRED")
    check(".luluv2ray password round-trip",
          decode(locked, password="secreto") == expected)
    try:
        decode(locked, password="mala")
        check("AUTH_FAILED con password mala", False)
    except DecodeError as exc:
        check("AUTH_FAILED con password mala", exc.code == "AUTH_FAILED")
    # Texto luluv2raytweak://
    setup = {"proto": "ssh", "name": "Test", "payload": "GET / HTTP/1.1",
             "sni": "www.google.com", "proxyHost": "proxy.example",
             "proxyPort": "8080", "dnsMode": ""}
    link = encode_luluv2raytweak(setup)
    check("luluv2raytweak:// round-trip", decode_text(link) == setup)
    # JSON en claro
    check("JSON en claro", decode(json.dumps(sample)) == expected)
    print("SELF-TEST:", "TODO OK" if ok else "HAY FALLOS")
    return ok


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv == ["--self-test"]:
        return 0 if self_test() else 1
    # Contrato worker / uso directo con un archivo: credenciales
    # JSON por stdin si hay algo; si stdin es una terminal, no se lee.
    if len(argv) == 1 and os.path.isfile(argv[0]):
        credentials = {}
        if not sys.stdin.isatty():
            raw_credentials = sys.stdin.buffer.read(8193)
            if raw_credentials.strip():
                try:
                    credentials = json.loads(raw_credentials)
                except Exception:
                    credentials = {}
        password = credentials.get("password") if isinstance(
            credentials, dict) else None
        try:
            data = decode_file(argv[0], password=password)
        except DecodeError as exc:
            print(json.dumps({"workerError": exc.code}))
            return 3 if exc.code in ("PASSWORD_REQUIRED", "AUTH_FAILED") else 1
        print(json.dumps(data, ensure_ascii=False, indent=2))
        return 0
    import argparse
    ap = argparse.ArgumentParser(
        description="LU LU V2RAY VPN — archivos .luluv2ray y enlaces luluv2raytweak://")
    ap.add_argument("inputs", nargs="*",
                    help="archivos .luluv2ray o enlaces luluv2raytweak://")
    ap.add_argument("--out", help="guardar el JSON descifrado (una entrada)")
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args(argv)
    if args.self_test:
        return 0 if self_test() else 1
    if not args.inputs:
        ap.error("indica al menos un archivo .luluv2ray o enlace luluv2raytweak://")
    for item in args.inputs:
        try:
            data = decode_file(item) if os.path.isfile(item) \
                else decode_text(item)
        except DecodeError as exc:
            print(json.dumps({"workerError": exc.code}))
            return 3 if exc.code in ("PASSWORD_REQUIRED", "AUTH_FAILED") else 1
        if args.out and len(args.inputs) == 1:
            with open(args.out, "w", encoding="utf-8") as f:
                json.dump(data, f, indent=1, ensure_ascii=False)
            print("Guardado en", args.out)
        else:
            print(json.dumps(data, indent=1, ensure_ascii=False)[:2000])
    return 0


if __name__ == "__main__":
    sys.exit(main())
