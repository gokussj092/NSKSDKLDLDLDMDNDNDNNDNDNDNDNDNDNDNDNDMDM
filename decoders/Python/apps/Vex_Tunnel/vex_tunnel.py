#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
VEX TUNNEL (codes.juanscript.vextunnel) 0.0.25 (code 25) - decodificador.

Soportes propios de la app (verificado en el descompilado jadx del
base.apk y contrastado con una captura root de la misma version):

1) TEXTO / CODIGO DE PERFIL  "vextunnel://"
   Formato (defpackage/u32.java: f/g/i/q):
     vextunnel://<v>:<base64url-sin-padding>.<checksum>
     - v = 2, 3 o 4.
     - checksum = primeros 16 hex de SHA-256(cadena base64url ASCII).
     - binario decodificado:
         int32BE(16) || salt[16] || int32BE(12) || iv[12] ||
         AES-256-GCM(ciphertext+tag16) de GZIP(JSON UTF-8)
     - clave = PBKDF2-HmacSHA256(password, salt, 120000, 32 bytes).
     - password segun version del sobre:
         2: "rdxiNA3WXwfRAjdm@092898yue"               (fija de la app)
         3: "rdxiNA3WXwfRAjdm@092898yue|device-lock-v3" (fija de la app)
         4: "<password del usuario>|payload-password-v4"
            (sin la password de compartido no se puede abrir)
   El JSON interior lleva TODOS los campos en claro. Kinds vistos:
     - "payload"     (gk0.k/i): version 1-4, data{name,mode,sni_host,
                       proxy_host,proxy_port,payload} + politicas
                       lock_payload_fields / import_expires_at /
                       allowed_device_ids / allow_reshare.
     - "transport"   (mg1.a, SSH/OpenVPN): data{remarks,service_type,
                       username,password,mode,sni_host,proxy,port,
                       payload,ssh_host,ssh_port,ovpn_profile_name,
                       ovpn_profile_content, lock_*...}.
     - "xray"        (mg1.a): config_type CUSTOM/PREBUILT, config o
                       template{protocol,type,transport,remarks,address,
                       port,id(credencial/UUID),mode,sni,allow_insecure,
                       ws_host,ws_path,shadowsocks_method,
                       hy2_obfs_password,hy2_mport,...}.
     - "hysteria1"   (mg1.a): config{server,port,auth*,obfs,sni,...}.
     - "home_preset" (dl0.a/b): service, policy{...}, data{...}.
     - "dns_payload" (hl3.k): data{name,mode,dnstt_udp_resolver,
                       custom_host,transport}.
   No hay extension de archivo propia ni intent-filter de archivo:
   la importacion es pegar el codigo (pestana "Vex Tunnel code"),
   codigo cloud de 8 caracteres, o enlace/JSON V2Ray estandar.

2) CLOUD  codigo de 8 caracteres [A-Za-z0-9]{8}
   GET https://www.juanscript.codes/api/transport/load
       ?code=<codigo>&access_password=rdxiNA3WXwfRAjdm@092898yue
   Headers de identidad de dispositivo (defpackage/i20.java):
     X-App-Package / X-App-Version-Code / X-App-Version-Name,
     X-App-Variant: denjie, X-Report-Device-Id: <android_id hex>,
     X-Report-Installation-Id: <uuid persistido de instalacion>.
   Respuesta JSON en claro: {"ok":true,"data":{...perfil...}}.
   Sin Play Integrity: verificado en vivo con identidad sintetica
   (codigo inexistente -> {"ok":false,"message":"No saved config"}).
   El perfil cloud es el mismo objeto que guarda transport/save
   (mg1.b): para SSH/OpenVPN los campos directos; para Xray/Hysteria
   mode="__xray_cloud_v1__" y payload=<JSON kind xray/hysteria1>.

3) CATALOGO EN VIVO
   GET https://www.juanscript.codes/api/catalog?users=92&xray_payload_proxy=1
   Headers: los de identidad de arriba + X-Content-User-Id: 92 +
     X-Play-Integrity-Session: <session_token> (+ If-None-Match).
   La respuesta es JSON EN CLARO (sin cifrado propio):
     {"ok":true,"data":{"servers":[...],"prebuilt_configs":[...],
      "prebuilt_hysteria":[...],"prebuilt_xrays":[...],
      "third_party_configs":[...]}}
   PERO exige sesion de Play Integrity ligada al dispositivo:
     POST /api/integrity/challenge -> integrity_required=true,
       challenge_id, request_hash, cloud_project_number.
     La app pide un token Play Integrity real (warmUp + request con
       request_hash) y lo cambia en POST /api/integrity/verify por un
       session_token (expires_in por defecto 432000 s = 5 dias).
   Sin ese token el catalogo responde 403 device_identity_required /
   play_integrity_required, y un session_token de otro dispositivo
   responde 403 device_identity_mismatch (la sesion queda ligada al
   android_id + installation_id con los que se verifico). Por tanto
   NO se puede descargar el catalogo desde un servidor sin un
   dispositivo Android real que atestigue; este modulo solo lo
   descarga si se le pasa una sesion valida ya obtenida.
   Filtro de la app: solo owned_by == 92 (content user 92).

   Los prebuilt/xray del catalogo son PLANTILLAS: address/proxy_host
   traen el placeholder "[host]" y no traen username/password/UUID.
   Las credenciales de cuenta salen de otro endpoint ligado al
   dispositivo (POST /api/vpn-access/credentials, tambien con Play
   Integrity). Los third_party_configs si traen "configuration" con
   la cuenta provista en la respuesta en vivo, pero la app solo
   cachea los metadatos (configuration={}) y guarda la copia offline
   cifrada con AES-GCM y clave AndroidKeyStore
   ("third_party_offline_accounts"), no exportable de la captura.

Uso:
    python3 vex_tunnel.py 'vextunnel://2:...' [--password X]
    python3 vex_tunnel.py --cloud CODIGO8
    python3 vex_tunnel.py --catalog   (env VEX_SESSION_TOKEN,
                                       VEX_DEVICE_ID, VEX_INSTALLATION_ID)
Sin -o imprime el JSON descifrado en stdout; el resumen va a stderr.
Requiere: cryptography (AES-256-GCM). Python >= 3.10.
"""

import argparse
import base64
import gzip
import hashlib
import io
import json
import os
import re
import secrets
import struct
import sys
import urllib.parse
import urllib.request
import uuid

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

APP_PACKAGE = "codes.juanscript.vextunnel"
APP_VERSION_CODE = "25"
APP_VERSION_NAME = "0.0.25"
APP_VARIANT = "denjie"
CONTENT_USER_ID = "92"
API_BASE = "https://www.juanscript.codes/api"
FIXED_SECRET = "rdxiNA3WXwfRAjdm@092898yue"
PREFIX = "vextunnel://"
PBKDF2_ITERATIONS = 120000


class VexTunnelError(ValueError):
    pass


class PasswordRequired(VexTunnelError):
    code = "PASSWORD_REQUIRED"


def _password_for(version, user_password):
    if version == 2:
        return FIXED_SECRET
    if version == 3:
        return FIXED_SECRET + "|device-lock-v3"
    if version == 4:
        if not user_password:
            raise PasswordRequired(
                "codigo vextunnel://4: requiere la password de compartido")
        return user_password + "|payload-password-v4"
    raise VexTunnelError(f"version de sobre no soportada: {version}")


def decode_vextunnel_code(code, password=None):
    """Descifra un codigo vextunnel://2:|3:|4: y devuelve el JSON interior
    completo, con todos sus campos en claro."""
    text = code.strip()
    if not text.lower().startswith(PREFIX):
        raise VexTunnelError("el codigo debe empezar con vextunnel://")
    body = text[len(PREFIX):].strip()
    m = re.match(r"^([234]):(.+)$", body, re.DOTALL)
    if not m:
        raise VexTunnelError("formato vextunnel://<2|3|4>:<datos>.<checksum> esperado")
    version = int(m.group(1))
    payload = m.group(2).strip()
    if "." not in payload:
        raise VexTunnelError("falta el checksum tras '.'")
    b64, checksum = payload.rsplit(".", 1)
    b64 = "".join(b64.split())
    expected = hashlib.sha256(b64.encode("ascii")).hexdigest()[:16]
    if checksum.strip().lower() != expected:
        raise VexTunnelError("checksum no coincide")
    raw = base64.urlsafe_b64decode(b64 + "=" * (-len(b64) % 4))
    if len(raw) < 52:
        raise VexTunnelError("payload cifrado demasiado corto")
    salt_len, = struct.unpack(">i", raw[:4])
    if salt_len != 16 or len(raw) < 4 + salt_len + 4:
        raise VexTunnelError("salt invalido")
    salt = raw[4:4 + salt_len]
    off = 4 + salt_len
    iv_len, = struct.unpack(">i", raw[off:off + 4])
    if iv_len != 12 or len(raw) < off + 4 + iv_len + 16:
        raise VexTunnelError("iv invalido")
    iv = raw[off + 4:off + 4 + iv_len]
    ciphertext = raw[off + 4 + iv_len:]
    secret = _password_for(version, password)
    key = hashlib.pbkdf2_hmac(
        "sha256", secret.encode("utf-8"), salt, PBKDF2_ITERATIONS, dklen=32)
    try:
        plain_gz = AESGCM(key).decrypt(iv, ciphertext, None)
    except Exception as exc:
        raise VexTunnelError(
            "no se pudo descifrar (password incorrecta o codigo corrupto)") from exc
    plain = gzip.decompress(plain_gz).decode("utf-8")
    return json.loads(plain)


def encode_vextunnel_code(obj, password=None, device_lock=False):
    """Replica el encoder de la app (u32.i). Solo para verificacion
    sintetica round-trip; SP-DECODE no necesita generar codigos."""
    if password:
        version, secret = 4, password + "|payload-password-v4"
    elif device_lock:
        version, secret = 3, FIXED_SECRET + "|device-lock-v3"
    else:
        version, secret = 2, FIXED_SECRET
    buf = io.BytesIO()
    with gzip.GzipFile(fileobj=buf, mode="wb", mtime=0) as gz:
        gz.write(json.dumps(obj, ensure_ascii=False,
                            separators=(",", ":")).encode("utf-8"))
    salt = secrets.token_bytes(16)
    iv = secrets.token_bytes(12)
    key = hashlib.pbkdf2_hmac(
        "sha256", secret.encode("utf-8"), salt, PBKDF2_ITERATIONS, dklen=32)
    ciphertext = AESGCM(key).encrypt(iv, buf.getvalue(), None)
    raw = struct.pack(">i", 16) + salt + struct.pack(">i", 12) + iv + ciphertext
    b64 = base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")
    checksum = hashlib.sha256(b64.encode("ascii")).hexdigest()[:16]
    return f"{PREFIX}{version}:{b64}.{checksum}"


def _identity_headers(device_id=None, installation_id=None):
    headers = {
        "Accept": "application/json",
        "User-Agent": f"VexTunnel/{APP_VERSION_NAME}",
        "X-App-Package": APP_PACKAGE,
        "X-App-Version-Code": APP_VERSION_CODE,
        "X-App-Version-Name": APP_VERSION_NAME,
        "X-App-Variant": APP_VARIANT,
        "X-Report-Device-Id": device_id or secrets.token_hex(8),
        "X-Report-Installation-Id": installation_id or str(uuid.uuid4()),
    }
    return headers


def _get_json(url, headers):
    last_exc = None
    for _attempt in range(2):
        req = urllib.request.Request(url, headers=headers, method="GET")
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:
                return resp.status, json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            body = exc.read().decode("utf-8", "replace")
            try:
                return exc.code, json.loads(body)
            except json.JSONDecodeError:
                raise VexTunnelError(f"HTTP {exc.code}: {body[:200]}") from exc
        except (urllib.error.URLError, ConnectionError, OSError) as exc:
            last_exc = exc
    raise VexTunnelError(f"sin respuesta del servidor: {last_exc}")


def fetch_cloud_config(code, device_id=None, installation_id=None):
    """Descarga un perfil cloud por su codigo de 8 caracteres y devuelve
    el objeto 'data' completo en claro. Si el perfil es Xray/Hysteria
    (mode __xray_cloud_v1__), el JSON interior de 'payload' se devuelve
    tambien parseado en 'payload_json' sin quitar el original."""
    code = code.strip()
    if not re.fullmatch(r"[A-Za-z0-9]{8}", code):
        raise VexTunnelError("el codigo cloud son 8 caracteres alfanumericos")
    qs = urllib.parse.urlencode({"code": code, "access_password": FIXED_SECRET})
    status, body = _get_json(
        f"{API_BASE}/transport/load?{qs}",
        _identity_headers(device_id, installation_id))
    if not body.get("ok") or not isinstance(body.get("data"), dict):
        raise VexTunnelError(body.get("message") or f"cloud HTTP {status}")
    data = body["data"]
    if data.get("mode") == "__xray_cloud_v1__" and isinstance(
            data.get("payload"), str):
        try:
            data = dict(data, payload_json=json.loads(data["payload"]))
        except json.JSONDecodeError:
            pass
    return data


def fetch_catalog(session_token, device_id, installation_id, etag=None):
    """Descarga el catalogo en vivo con una sesion Play Integrity YA
    valida y ligada a ese device_id/installation_id. Sin ella el
    servidor responde 403 (ver docstring). Devuelve 'data' tal cual:
    servers / prebuilt_configs / prebuilt_hysteria / prebuilt_xrays /
    third_party_configs, todo en claro."""
    if not session_token or not device_id or not installation_id:
        raise VexTunnelError(
            "el catalogo exige session_token Play Integrity + device_id + "
            "installation_id del mismo dispositivo")
    headers = _identity_headers(device_id, installation_id)
    headers["X-Content-User-Id"] = CONTENT_USER_ID
    headers["X-Play-Integrity-Session"] = session_token
    if etag:
        headers["If-None-Match"] = etag
    url = f"{API_BASE}/catalog?users={CONTENT_USER_ID}&xray_payload_proxy=1"
    status, body = _get_json(url, headers)
    if status == 304:
        return None
    if not body.get("ok") or not isinstance(body.get("data"), dict):
        raise VexTunnelError(
            f"catalogo HTTP {status}: {body.get('error') or body.get('message')}")
    return body["data"]


def parse_catalog(data):
    """Normaliza la respuesta del catalogo como hace la app: filtra
    owned_by == 92 en prebuilt/xray/third-party y conserva TODOS los
    campos de cada entrada (sin recortar valores)."""
    def owned(items):
        return [x for x in (items or [])
                if isinstance(x, dict) and x.get("owned_by") == 92]

    return {
        "servers": [x for x in (data.get("servers") or [])
                    if isinstance(x, dict)],
        "prebuilt_configs": owned(data.get("prebuilt_configs")),
        "prebuilt_hysteria": owned(data.get("prebuilt_hysteria")),
        "prebuilt_xrays": owned(data.get("prebuilt_xrays")),
        "third_party_configs": owned(data.get("third_party_configs")),
    }


def main(argv=None):
    ap = argparse.ArgumentParser(description="Decodificador Vex Tunnel 0.0.25")
    ap.add_argument("code", nargs="?", help="codigo vextunnel://...")
    ap.add_argument("--password", help="password de compartido (sobre 4:)")
    ap.add_argument("--cloud", metavar="CODIGO8", help="codigo cloud de 8 caracteres")
    ap.add_argument("--catalog", action="store_true",
                    help="descargar catalogo (env VEX_SESSION_TOKEN, "
                         "VEX_DEVICE_ID, VEX_INSTALLATION_ID)")
    ap.add_argument("-o", "--output", help="archivo JSON de salida")
    args = ap.parse_args(argv)

    try:
        if args.cloud:
            result = fetch_cloud_config(args.cloud)
            summary = "perfil cloud descifrado"
        elif args.catalog:
            data = fetch_catalog(os.environ.get("VEX_SESSION_TOKEN"),
                                 os.environ.get("VEX_DEVICE_ID"),
                                 os.environ.get("VEX_INSTALLATION_ID"))
            result = parse_catalog(data) if data else {}
            summary = "catalogo en vivo: " + ", ".join(
                f"{k}={len(v)}" for k, v in result.items())
        elif args.code:
            result = decode_vextunnel_code(args.code, args.password)
            summary = f"codigo vextunnel descifrado, kind={result.get('kind')}"
        else:
            ap.error("pasa un codigo vextunnel://, --cloud o --catalog")
    except VexTunnelError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    text = json.dumps(result, ensure_ascii=False, indent=2)
    if args.output:
        with open(args.output, "w", encoding="utf-8") as fh:
            fh.write(text + "\n")
    else:
        print(text)
    print(summary, file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())


def decode(raw, password=None):
    """Supplied-bridge entry point: code/carrier bytes -> profile."""
    return decode_profile_bytes(raw, password)


def decode_profile_bytes(raw, password=None):
    """Bytes de un .vextunnel (carrier SP-DECODE) o del cuerpo cloud
    descargado por el broker -> perfil completo en claro.

    Acepta: texto vextunnel://2:|3:|4: (con password para el 4),
    el wrapper cloud {"ok": true, "data": {...}} tal cual lo devuelve
    /api/transport/load, o el objeto perfil ya pelado. Para perfiles
    Xray/Hysteria cloud (mode __xray_cloud_v1__) el JSON interior de
    'payload' se devuelve tambien parseado en 'payload_json' sin
    quitar el original. La app no exporta archivos propios: el sufijo
    .vextunnel es el carrier que usa el broker cloud para entregar el
    perfil al worker (precedente .tut/.stp) y sirve igual para guardar
    un codigo vextunnel:// en un archivo."""
    if isinstance(raw, (bytes, bytearray)):
        text = bytes(raw).decode("utf-8-sig").strip()
    else:
        text = str(raw).strip()
    if text.lower().startswith(PREFIX):
        return decode_vextunnel_code(text, password)
    doc = json.loads(text)
    if not isinstance(doc, dict) or not doc:
        raise VexTunnelError("perfil Vex Tunnel invalido")
    if "ok" in doc:  # cloud wrapper; bare profiles also carry "data"
        if not doc.get("ok") or not isinstance(doc.get("data"), dict):
            raise VexTunnelError(doc.get("message") or "cloud sin perfil")
        doc = doc["data"]
    if doc.get("mode") == "__xray_cloud_v1__" and isinstance(
            doc.get("payload"), str):
        try:
            doc = dict(doc, payload_json=json.loads(doc["payload"]))
        except json.JSONDecodeError:
            pass
    return doc
