#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Safe Tunnel Vpn — decodificador de archivos/texto para SP-DECODE.
================================================================
Formatos propios de la app (com.safetunnelvpn.app 1.5 / build 15,
familia RENZ; metodo en Safe_Tunnel_VPN.py):

  safetunnelvpn://<cifrado>  Enlace de texto que la app comparte
      e importa por pegado (la app lo valida: "Error! format
      must start safetunnelvpn://"; lee isSetExpiry / Expiry /
      isPinEnabled / NetworkPinCode). No hay intent-filter de
      esquema: la importacion es por pegado, no por abrir el
      enlace desde otra app. Alias aceptados: safetunnel://
      (perfil historico renz.py) y rlb:// (contenido del
      archivo .rlb importado).
  .safetunnel / .rlb / .mhr  Archivo de configuracion: texto
      con el cifrado modo 0 de un JSON, opcionalmente con
      prefijo safetunnelvpn:// / safetunnel:// / rlb://, el
      cifrado directo, o JSON en claro. .safetunnel ya estaba
      registrado (perfil renz.py); .rlb es la importacion
      verificada en codigo (SafeTunnelVpnMain.b0 exige nombre
      .rlb y contenido rlb://); .mhr es el intent-filter del
      manifest (pathPattern .*\\.mhr), aunque el codigo de
      importacion exige .rlb, asi que ese intent parece roto
      en la app. El archivo de actualizacion de catalogo
      .js/.rj (onActivityResult) lleva el mismo sobre; el
      sufijo generico no se registra.
  El cifrado es el modo 0 safetunnel (Base64 -> AES-128-CBC ->
      XXTEA, sin desplazamiento -2); si no abre se prueban el
      modo 1 (Threefish tweak (n, n*192)) y el modo 2
      (XXTEA + AES-256), incluido el portador invisible
      U+200B/U+200C/U+200D de Username/Password. Los campos
      internos se abren con el escaneo generico recursivo de
      Safe_Tunnel_VPN.decode_fields (sin whitelist, nada se
      quita; un sellado queda codificado y se reporta en
      decryptionStatus).
  Falta una muestra real exportada (.safetunnel/.rlb/.mhr) y un
      enlace safetunnelvpn:// real: lo verificado es sintetico
      (round-trip) contra el metodo del build 15, mas el
      catalogo vivo completo 1.3.54 (40/377, 2326/2326).

Solo stdlib. Uso:
  python3 Safe_Tunnel_VPN_archivos.py archivo.safetunnel [--out config.json]
  python3 Safe_Tunnel_VPN_archivos.py "safetunnelvpn://<cifrado>"
  python3 Safe_Tunnel_VPN_archivos.py --self-test
"""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from Safe_Tunnel_VPN import (decrypt_mode0, decrypt_mode1, decrypt_mode2,
                        encrypt_mode0, decode_fields)

PREFIXES = ("safetunnelvpn://", "safetunnel://", "rlb://")


def _decrypt_payload(payload):
    """Prueba los 3 modos sobre el cifrado y devuelve el JSON."""
    for fn in (decrypt_mode0, decrypt_mode1, decrypt_mode2):
        try:
            plain = fn(payload)
        except Exception:
            plain = None
        if plain:
            try:
                return json.loads(plain.decode("utf-8"))
            except (ValueError, UnicodeDecodeError):
                continue
    raise ValueError("no se pudo descifrar el archivo (ningun modo abre)")


def decode_text(text):
    """Descifra un .safetunnel/.rlb/.mhr o enlace safetunnelvpn://.
    Devuelve el dict JSON solo-datos con los campos ya descifrados;
    un campo sellado queda codificado y se reporta en
    decryptionStatus (parcial honesto, nada se quita)."""
    text = text.strip()
    if not text:
        raise ValueError("archivo vacio")
    lowered = text.lower()
    for prefix in PREFIXES:
        if lowered.startswith(prefix):
            text = text[len(prefix):].strip()
            break
    # JSON en claro (exportacion de la app)
    if text.startswith("{"):
        data = json.loads(text)
    else:
        data = _decrypt_payload(text)
    result, stats = decode_fields(data)
    if stats["failed"]:
        result["decryptionStatus"] = {
            "complete": False,
            "unresolvedFields": stats["failed"],
            "locations": stats["failed_fields"],
        }
    return result


def decode_file(path):
    """Lee un archivo .safetunnel/.rlb/.mhr/.txt/.json y lo descifra."""
    with open(path, "r", encoding="utf-8", errors="ignore") as f:
        return decode_text(f.read())


def encode_safetunnel(config_dict):
    """Construye el contenido de un .safetunnel a partir de un dict
    (para --self-test)."""
    raw = json.dumps(config_dict, ensure_ascii=False).encode("utf-8")
    return "safetunnelvpn://" + encrypt_mode0(raw)


def self_test():
    ok = True

    def check(name, cond):
        nonlocal ok
        print(("OK  " if cond else "FAIL") + " " + name)
        if not cond:
            ok = False

    sample = {
        "Version": "1.3.54",
        "isSetExpiry": False,
        "isPinEnabled": False,
        "Servers": [{"Name": "Test", "ServerIPHost": "example.com"}],
        "Networks": [{"Name": "Direct TCP", "SNIHost": "www.google.com"}],
    }
    # .osp con prefijo osptunnel://
    osp = encode_safetunnel(sample)
    check(".safetunnel round-trip", decode_text(osp) == sample)
    check("lleva prefijo safetunnelvpn://", osp.startswith("safetunnelvpn://"))
    # alias safetunnel:// y rlb://
    check("safetunnel:// round-trip",
          decode_text("safetunnel://" + osp[len("safetunnelvpn://"):]) == sample)
    check("rlb:// round-trip",
          decode_text("rlb://" + osp[len("safetunnelvpn://"):]) == sample)
    # cifrado directo, sin prefijo
    raw = encrypt_mode0(json.dumps(sample, ensure_ascii=False).encode("utf-8"))
    check("cifrado directo round-trip", decode_text(raw) == sample)
    # JSON en claro (exportacion)
    check("JSON en claro", decode_text(json.dumps(sample)) == sample)
    # enlace de texto con saltos de linea
    check("enlace con whitespace",
          decode_text("\n  " + osp + "\n") == sample)
    # campos cifrados dentro del JSON (modo 1 y modo 2)
    from Safe_Tunnel_VPN import encrypt_mode1, encrypt_mode2, encrypt_carrier
    sample2 = {
        "Version": "1.3.54",
        "Servers": [{"Name": "VIP 01",
                     "ServerIPHost": encrypt_mode1(b"dyyl4x18ayspo.cloudfront.net"),
                     "Username": encrypt_carrier(b"carrier-user")}],
    }
    check("campos modo 1 + portador dentro del archivo",
          decode_text(encode_safetunnel(sample2))["Servers"][0]["ServerIPHost"]
          == "dyyl4x18ayspo.cloudfront.net"
          and decode_text(encode_safetunnel(sample2))["Servers"][0]["Username"]
          == "carrier-user")
    # campo futuro + sellado reportado, nada se quita
    import base64 as _b64
    sealed = _b64.b64encode(bytes(range(48))).decode("ascii")
    sample3 = {"Servers": [{"FutureField": encrypt_mode1(b"future.example"),
                            "Payload": sealed, "PubKey": "a" * 64}]}
    out3 = decode_text(encode_safetunnel(sample3))
    check("generico + sellado en archivo",
          out3["Servers"][0]["FutureField"] == "future.example"
          and out3["Servers"][0]["Payload"] == sealed
          and out3["Servers"][0]["PubKey"] == "a" * 64
          and out3["decryptionStatus"]["unresolvedFields"] == 1
          and out3["decryptionStatus"]["locations"]
          == ["Servers[0].Payload"])
    print("SELF-TEST:", "TODO OK" if ok else "HAY FALLOS")
    return ok


def main(argv):
    import argparse
    ap = argparse.ArgumentParser(
        description="Safe Tunnel Vpn — archivos .safetunnel/.rlb/.mhr y safetunnelvpn://")
    ap.add_argument("inputs", nargs="*", help="archivos .safetunnel/.rlb/.mhr o enlaces safetunnelvpn://")
    ap.add_argument("--out", help="guardar el JSON descifrado (solo con una entrada)")
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args(argv)
    if args.self_test:
        return 0 if self_test() else 1
    if not args.inputs:
        ap.error("indica al menos un archivo o un enlace safetunnelvpn://")
    for item in args.inputs:
        try:
            if os.path.isfile(item):
                data = decode_file(item)
            else:
                data = decode_text(item)
        except Exception as e:
            print(f"{item}: ERROR: {e}")
            return 1
        print(f"== {item} ==")
        print("  Version:", data.get("Version"))
        if "Servers" in data:
            print("  Servidores:", len(data["Servers"]))
        if "Networks" in data:
            print("  Redes:", len(data["Networks"]))
        if "isSetExpiry" in data:
            print("  isSetExpiry:", data.get("isSetExpiry"),
                  "| Expiry:", data.get("Expiry"))
        if "isPinEnabled" in data:
            print("  isPinEnabled:", data.get("isPinEnabled"),
                  "| NetworkPinCode:", data.get("NetworkPinCode"))
        if args.out and len(args.inputs) == 1:
            with open(args.out, "w", encoding="utf-8") as f:
                json.dump(data, f, indent=1, ensure_ascii=False)
            print("  Guardado en", args.out)
        else:
            print(json.dumps(data, indent=1, ensure_ascii=False)[:2000])
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
