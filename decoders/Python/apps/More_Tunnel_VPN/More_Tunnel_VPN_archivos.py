#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
MORE TUNNEL VPN — decodificador de archivos/texto para SP-DECODE.
===============================================================
Formatos propios de la app (com.more.tunnel.vpn 2.1 / code 21):

  moretunnelvpn://<cifrado>  Perfil compartido ("Share Config"): la
        app copia al portapapeles "moretunnelvpn://" + cifrado modo 0
        de un JSON de perfil (con isSetExpiry / Expiry /
        isPinEnabled / NetworkPinCode si el exportador los activa)
        y lo importa pegando el texto. Sin intent-filter de
        esquema en el manifest.
  .js / .rj  Actualizacion de catalogo: la app importa por
        selector de archivos solo nombres .js/.rj ("File name must
        end with .js or .rj"); el contenido es el mismo sobre modo 0
        del catalogo (Version/Servers/Networks) o el cifrado de un
        perfil. Sufijos genericos: NO se registran como formato
        propio en SP-DECODE (sin sufijo registrable); este lector
        abre su contenido cuando llega como texto/catalogo.
  <cifrado> directo o JSON en claro tambien se aceptan.

El cifrado es el modo 0 de RenzUtils.decrypt (Base64 ->
AES-128-CBC -> XXTEA -> sin desplazamiento de bytes); si el modo 0 no abre, se
prueban el modo 1 y el modo 2. Los campos internos se abren con
el escaneo generico recursivo de More_Tunnel_VPN.decode_fields (sin
whitelist, nada se quita; un sellado queda codificado y se
reporta en decryptionStatus). Falta muestra real: enlace
moretunnelvpn:// real y archivo .js/.rj real; verificado con el
seed incluido res/ae/e.js, el catalogo vivo 16.70 y round-trips sinteticos
(2026-12-18).

Solo stdlib. Uso:
  python3 More_Tunnel_VPN_archivos.py archivo.js
  python3 More_Tunnel_VPN_archivos.py "moretunnelvpn://<cifrado>"
  python3 More_Tunnel_VPN_archivos.py --self-test
"""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from More_Tunnel_VPN import (decrypt_mode0, decrypt_mode1, decrypt_mode2,
                        encrypt_mode0, decode_fields)

PREFIXES = ("moretunnelvpn://",)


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
    """Descifra un .js/.rj o enlace moretunnelvpn://.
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
    """Lee un archivo .js/.rj/.txt/.json y lo descifra."""
    with open(path, "r", encoding="utf-8", errors="ignore") as f:
        return decode_text(f.read())


def encode_moretunnelvpn(config_dict):
    """Construye un enlace moretunnelvpn:// a partir de un dict
    (para --self-test)."""
    raw = json.dumps(config_dict, ensure_ascii=False).encode("utf-8")
    return "moretunnelvpn://" + encrypt_mode0(raw)



def decode(raw):
    """Bytes de un .js/.rj o enlace moretunnelvpn:// -> dict solo-datos.

    Entrada del supplied_bridge (file_decode/text_decode): el texto
    moretunnelvpn:// llega como bytes; un .js/.rj llega tal cual."""
    if isinstance(raw, bytes):
        raw = raw.decode("utf-8-sig")
    return decode_text(raw)


def run(raw):
    """Bytes -> JSON legible (str), mismo contrato que decode()."""
    return json.dumps(decode(raw), ensure_ascii=False, indent=2)


def self_test():
    ok = True

    def check(name, cond):
        nonlocal ok
        print(("OK  " if cond else "FAIL") + " " + name)
        if not cond:
            ok = False

    sample = {
        "Version": "23.85",
        "isSetExpiry": False,
        "isPinEnabled": False,
        "Servers": [{"Name": "Test", "ServerIPHost": "example.com"}],
        "Networks": [{"Name": "Direct TCP", "SNIHost": "www.google.com"}],
    }
    # enlace moretunnelvpn:// (perfil compartido)
    link = encode_moretunnelvpn(sample)
    check("moretunnelvpn:// round-trip", decode_text(link) == sample)
    check("moretunnelvpn:// lleva prefijo", link.startswith("moretunnelvpn://"))
    # cifrado directo, sin prefijo
    raw = encrypt_mode0(json.dumps(sample, ensure_ascii=False).encode("utf-8"))  # .js/.rj
    check(".js/.rj cifrado directo round-trip", decode_text(raw) == sample)
    check("decode() bytes .js/.rj", decode(raw.encode()) == sample)
    check("run() bytes enlace", json.loads(run(link.encode())) == sample)
    # JSON en claro (exportacion)
    check("JSON en claro", decode_text(json.dumps(sample)) == sample)
    # enlace de texto con saltos de linea
    check("enlace con whitespace",
          decode_text("\n  " + link + "\n") == sample)
    # campos cifrados dentro del JSON (modo 1 y modo 2)
    from More_Tunnel_VPN import encrypt_mode1, encrypt_mode2
    sample2 = {
        "Version": "23.85",
        "Servers": [{"Name": "VIP 01",
                     "ServerIPHost": encrypt_mode1(b"host.example"),
                     "Username": encrypt_mode2(b"ksksksk")}],
    }
    check("campos modo 1/2 dentro del perfil",
          decode_text(encode_moretunnelvpn(sample2))["Servers"][0]["ServerIPHost"]
          == "host.example"
          and decode_text(encode_moretunnelvpn(sample2))["Servers"][0]["Username"]
          == "ksksksk")
    # campo futuro + sellado reportado, nada se quita
    import base64 as _b64
    sealed = _b64.b64encode(bytes(range(48))).decode("ascii")
    sample3 = {"Servers": [{"FutureField": encrypt_mode1(b"future.example"),
                            "Payload": sealed, "PubKey": "a" * 64}]}
    out3 = decode_text(encode_moretunnelvpn(sample3))
    check("generico + sellado en perfil",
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
        description="MORE TUNNEL VPN — decodificador .js/.rj / moretunnelvpn://")
    ap.add_argument("inputs", nargs="*", help="archivos .js/.rj/.txt/.json o enlaces moretunnelvpn://")
    ap.add_argument("--out", help="guardar el JSON descifrado (solo con una entrada)")
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args(argv)
    if args.self_test:
        return 0 if self_test() else 1
    if not args.inputs:
        ap.error("indica al menos un archivo .js/.rj o un enlace moretunnelvpn://")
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
