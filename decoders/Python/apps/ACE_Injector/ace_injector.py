#!/usr/bin/env python3
"""ACE Injector - catalogo en vivo + decoder de archivos .acei (ACEI3).

App: ACE Injector, package vpn.aceinjector.by.toxicdeemodder,
version 20261203 (versionCode 20261203).
APK: ACE_Injector_v20261203_41_rwq5.apk

Catalogo en vivo (verificado 2026-12-09):
  GET https://oukmmlkobspzmkbjxect.supabase.co/rest/v1/servers
      ?select=*&active=eq.true&order=sort_order.asc,id.asc&limit=100
  Headers: apikey + Authorization Bearer <publishable key> (como la app,
  ServerList.fetchRows / AceApi). El catalogo viene EN CLARO (JSON):
  id, name, description, tunnel_type, host, port, username, password,
  payload, sni, proxy_host, proxy_port, locked, tag, status, operators.
  4 servidores libres activos el 2026-12-09, todos SSH (ssh_ssl, ws_ssl,
  ssh_direct). Sin filas V2Ray en el catalogo.
  Los configs V2Ray por servidor usan el RPC
  POST /rest/v1/rpc/get_server_v2ray_config {"p_server_id": "<id>"}
  y EXIGEN sesion iniciada: como invitado responde 401
  "permission denied for function get_server_v2ray_config".

Formato .acei (ConfigParser, classes3.dex):
  ACEI3: + base64(salt[16] + nonce[12] + AES-GCM(ciphertext+tag[16]))
  clave = PBKDF2-HMAC-SHA256(password, salt, 150000 iter, 256 bit)
  AES/GCM/NoPadding, tag 128 bit.
  El password lo elige el usuario al exportar (min. 8 caracteres) y se
  pide al importar; NO hay password fijo en la app. Sin el password
  el archivo no se puede abrir (verificado: 539 candidatos probados,
  ninguno abre sample.acei).
  El plaintext es un Properties XML con claves file.appVersionCode,
  file.validade, file.proteger, tunnelType ("v2ray") y
  v2ray_profile (JSON del perfil V2Ray).
  Formato legacy sin "ACEI3:": DES/ECB/PKCS5Padding con los primeros
  8 bytes de KEY_PASSWORD (fallback Cripto.decrypt en decodeInput).

Uso:
  python3 ace_injector.py --live [--out result.json]
  python3 ace_injector.py --file sample.acei --password <pass>
  python3 ace_injector.py --file sample.acei --password <pass> --json-out out.json

Sin creditos dentro del script ni de los resultados (regla SP-DECODE).
"""
import argparse
import base64
import json
import sys
import urllib.request
import xml.etree.ElementTree as ET
from datetime import datetime, timezone

try:
    from Crypto.Cipher import AES, DES
    from Crypto.Protocol.KDF import PBKDF2
    from Crypto.Hash import SHA256
except ImportError:
    sys.stderr.write("Falta PyCryptodome\n")
    raise

APP = "ACE Injector"
PACKAGE = "vpn.aceinjector.by.toxicdeemodder"
VERSION = "20261203"
SUPABASE_URL = "https://oukmmlkobspzmkbjxect.supabase.co"
# Publishable key tal como la app la envia en cada peticion (AceApi.key /
# ServerList.fetchRows). Es la clave publica de la app, no una credencial
# de usuario.
API_KEY = "sb_publishable_urIq5VDcwCsCPsJs33NzpQ_hf0nJT7x"
LIVE_URL = (SUPABASE_URL + "/rest/v1/servers"
           "?select=*&active=eq.true&order=sort_order.asc,id.asc&limit=100")
# Clave legacy del fallback DES (ConfigParser.KEY_PASSWORD).
KEY_PASSWORD = "cinbdf665$4"
PBKDF2_ITERATIONS = 150000


def fetch_live_catalog():
    req = urllib.request.Request(LIVE_URL, method="GET")
    req.add_header("apikey", API_KEY)
    req.add_header("Authorization", "Bearer " + API_KEY)
    req.add_header("Accept", "application/json")
    with urllib.request.urlopen(req, timeout=30) as resp:
        return json.loads(resp.read().decode("utf-8"))


def derive_key(password, salt):
    return PBKDF2(password.encode("utf-8"), salt, dkLen=32,
                  count=PBKDF2_ITERATIONS, hmac_hash_module=SHA256)


def decrypt_acei3(data, password):
    """data: bytes del .acei empezando por b'ACEI3:'. Devuelve plaintext."""
    if password is None or password == "":
        raise ValueError("Configuration password required")
    raw = base64.b64decode(data[6:].strip())
    if len(raw) < 44:
        raise ValueError("Invalid protected configuration")
    salt, nonce, blob = raw[:16], raw[16:28], raw[28:]
    key = derive_key(password, salt)
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    return cipher.decrypt_and_verify(blob[:-16], blob[-16:])


def decrypt_legacy(data):
    """Fallback Cripto.decrypt: DES/ECB/PKCS5Padding, clave = 8 primeros
    bytes de KEY_PASSWORD. Solo para .acei viejos sin prefijo ACEI3:."""
    key = KEY_PASSWORD.encode("utf-8")[:8]
    return DES.new(key, DES.MODE_ECB).decrypt(data)


def parse_properties_xml(xml_bytes):
    """El plaintext ACEI3 es un Properties XML de Java. Devuelve dict."""
    root = ET.fromstring(xml_bytes.decode("utf-8"))
    props = {}
    for entry in root.findall("entry"):
        props[entry.get("key")] = entry.text if entry.text is not None else ""
    return props


def decode_file(path, password=None):
    with open(path, "rb") as fh:
        data = fh.read()
    text = data.decode("utf-8", "replace")
    if text.startswith("ACEI3:"):
        plain = decrypt_acei3(data, password)
    else:
        # Sin prefijo: la app prueba primero su cifrado de prefs (ligado al
        # dispositivo, no replicable) y luego el fallback DES legacy.
        try:
            plain = decrypt_legacy(data)
            plain = plain[:-plain[-1]]  # quitar padding PKCS5
        except Exception as exc:
            raise ValueError(
                "No es ACEI3: ni legacy-DES; puede ser el cifrado de "
                "prefs ligado al dispositivo") from exc
    props = parse_properties_xml(plain)
    out = {"format": "acei", "properties": props}
    vp = props.get("v2ray_profile")
    if vp:
        try:
            out["v2ray_profile"] = json.loads(vp)
        except Exception:
            out["v2ray_profile_raw"] = vp
    return out


def build_result(rows):
    servers = []
    payloads = []
    for r in rows:
        servers.append({
            "id": r.get("id"),
            "name": r.get("name"),
            "description": r.get("description"),
            "tunnel_type": r.get("tunnel_type"),
            "host": r.get("host"),
            "port": r.get("port"),
            "username": r.get("username"),
            "password": r.get("password"),
            "payload": r.get("payload"),
            "sni": r.get("sni"),
            "proxy_host": r.get("proxy_host"),
            "proxy_port": r.get("proxy_port"),
            "locked": r.get("locked"),
            "tag": r.get("tag"),
            "status": r.get("status"),
            "operators": r.get("operators"),
        })
        if r.get("payload"):
            payloads.append({"server_id": r.get("id"),
                             "server": r.get("name"),
                             "payload": r.get("payload")})
    return {
        "app": APP,
        "package": PACKAGE,
        "version": VERSION,
        "catalog_url": LIVE_URL,
        "fetched_at": datetime.now(timezone.utc).isoformat(),
        "servers_free": len(servers),
        "servers": servers,
        "payloads": payloads,
        "notes": ("V2Ray per-server config requires a signed-in account "
                  "(RPC get_server_v2ray_config returns 401 for guests); "
                  "no V2Ray rows in the live catalog on this date."),
    }


def main():
    ap = argparse.ArgumentParser(description="ACE Injector decoder")
    ap.add_argument("--live", action="store_true",
                    help="descargar el catalogo en vivo")
    ap.add_argument("--file", help="archivo .acei a descifrar")
    ap.add_argument("--password", help="password del .acei (ACEI3)")
    ap.add_argument("--out", help="JSON de salida (catalogo en vivo)")
    ap.add_argument("--json-out",
                    help="JSON de salida (archivo .acei descifrado)")
    args = ap.parse_args()
    if args.live:
        result = build_result(fetch_live_catalog())
        text = json.dumps(result, indent=2, ensure_ascii=False)
        if args.out:
            with open(args.out, "w", encoding="utf-8") as fh:
                fh.write(text)
        print(text)
        return 0
    if args.file:
        try:
            result = decode_file(args.file, args.password)
        except Exception as exc:
            sys.stderr.write("Error: %s\n" % exc)
            return 1
        text = json.dumps(result, indent=2, ensure_ascii=False)
        if args.json_out:
            with open(args.json_out, "w", encoding="utf-8") as fh:
                fh.write(text)
        print(text)
        return 0
    ap.print_help()
    return 2


if __name__ == "__main__":
    sys.exit(main())
