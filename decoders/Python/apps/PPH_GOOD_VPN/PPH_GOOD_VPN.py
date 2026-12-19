#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
PPH GOOD VPN — catalogo de servidores (SP-DECODE)
==================================================
App: PPH GOOD VPN, com.skphvpn.mm, 1.7.4 / versionCode 77 (APKS de Play:
base + split_config.arm64_v8a + split_config.xhdpi). Actualiza la tarjeta
1.7.2/75: claves XXTEA y URL del catalogo ROTADAS; las claves 1.7.2 se
conservan como respaldo para catalogos/campos viejos.
Desarrollador: PPHDEV (Paing Paing Hein / pphdev).

Catalogo en vivo
----------------
GET https://raw.githubusercontent.com/PaingPainghein/freevip2027/refs/heads/main/updatedapi.json
(la URL 1.7.2, chitsuma/pvpn2022 pvpn_up.json, responde HTTP 404 verificado
dos veces el 2026-12-18). La app guarda la URL en la preferencia
_CONFIG_URL, sembrada desde el config_url descifrado del catalogo incluido
(LoadDefaultConfig); checkUpdate descarga sin cabeceras de integridad/
firma/auth y el GitHub raw responde 200 completo anonimo (verificado dos
veces, cuerpo identico). User-Agent: "okhttp/4.12.0".
PairIP (com.pairip.licensecheck) y AppSecurityCheck (firma/instalador)
protegen la app, pero NO compuerta del catalogo: no es solo-local.

La respuesta es una sola linea Base64. Es el sobre XXTEA de c_01.decryptMain
(clave principal, DELTA 0x2E0BA747, palabra de longitud al final, como en
XxTea.java de esta app y de la familia RoVPN/E-SAN/Siam/V2OVPN).
El JSON resultante tiene "FileName", "Version", "ReleaseNotes", "Servers"
(lista) y "HTTPNetworks" (lista). La app compara "Version" con la guardada
en la preferencia HRL_CONFIG_VERSION (defecto "0") y, si es mayor, muestra
el dialogo de actualizacion y guarda Servers/HTTPNetworks en su SQLite
(tabla Harlies_table / getServerData/getNetworkData); el catalogo NO se
guarda como archivo.

Campos cifrados dentro del JSON (clave secundaria XXTEA, la misma de
ConfigUtil/c_01.decrypt para los valores guardados):
  Servidores : ServerIP, ServerCloudFront, ServerHTTP, ProxyHost,
               sUdpObfs (contrasena obfs de Hysteria), Username, Password,
               ovpnCertificate (config OpenVPN del servidor)
  Redes      : NetworkPayload, SquidProxy, SSLSNI
  Nivel sup. : Ovpn_Cert (config OpenVPN, en el vivo; vacio en el incluido),
               ghUsername, ghRepoName, ghFilename, config_url.
  Ademas hay ESCANEO GENERICO recursivo: cualquier hoja string con forma
  Base64 canonica (>=16 caracteres) fuera de la lista se intenta abrir con
  ambas claves secundarias (1.7.4 y respaldo 1.7.2) y solo se sustituye si
  el resultado es UTF-8 imprimible estricto; un campo conocido o candidato
  que no abre se conserva tal cual y se reporta en decryptionStatus
  (parcial honesto), nunca se inventa su contenido.

Limpieza del JSON de resultado (regla 2026-11-15): el JSON que escribe
el script NO lleva las APIs de descarga del catalogo. config_url,
ghUsername, ghRepoName y ghFilename son la URL de descarga y sus
coordenadas descompuestas (usuario/repo/archivo de GitHub) y se
ELIMINAN de la salida de decrypt_catalog_fields, junto con los IDs de
anuncios (BannerId, InterstitialId, RewardedId, AppOpenId). Se quedan:
WebUrl (guia de la app, no es descarga), PremiumKey (verificacion
premium), Messenger/Facebook/Telegram, credenciales de servidores,
payloads, SNI, hosts, puertos y certificados: son datos del catalogo,
no APIs de descarga.

Tipos de servidor (campo "serverType"):
  0 = OpenVPN/SSL (SSLPort 443), 1 = SSH (TcpPort 22),
  3 = Carrier/Game (sin IP directa; el usuario activa antes un paquete
      de datos con el codigo USSD de "Server_msg"),
  4 = UDP Hysteria (sUdpObfs, Server_msg ".../udpserver/online_app").

Catalogo incluido (assets/pphdev.json): Version 1.0, 3 servidores
(1 OVPN/SSL + 1 Hysteria + 1 SSH), 3 redes, 29/29 campos cifrados
no vacios abiertos, 0 sellados.
Catalogo en vivo verificado 2026-12-18 (dos descargas identicas):
Version 7.6, 39 servidores (13 OVPN/SSL + 13 Hysteria + 8 SSH +
5 Carrier/Game), 18 redes (17 con payload), 262/262 campos cifrados
no vacios abiertos, 0 sellados, escaneo generico sin hojas extra.

Uso:
  PPH_GOOD_VPN.py --url            descarga y descifra el catalogo en vivo
  PPH_GOOD_VPN.py --file RAW       descifra un catalogo crudo (base64)
  PPH_GOOD_VPN.py --json DEC       lee un JSON ya descifrado
  PPH_GOOD_VPN.py --decrypted OUT  escribe el JSON con los campos descifrados
  PPH_GOOD_VPN.py --self-test      pruebas offline (sin red)

Python stdlib puro. Sin credenciales fuera de las constantes de formato
que la propia app incluye (claves XXTEA de c_01/XxTea).
"""
import argparse
import base64
import json
import struct
import sys
import urllib.request

LIVE_URL = "https://raw.githubusercontent.com/PaingPainghein/freevip2027/refs/heads/main/updatedapi.json"
USER_AGENT = "okhttp/4.12.0"
# Claves XXTEA de c_01.java (StringFog): decryptMain/encryptMain y decrypt/encrypt.
MAIN_KEY = b"pphdevfree20272000"
FIELD_KEY = b"cHBoZGV2MjAyNnBqc3JjMjAyNw=="
# Respaldo 1.7.2/75 (catalogos y campos anteriores a la rotacion).
MAIN_KEY_OLD = b"pvpnfreevimlbbpubg2026"
FIELD_KEY_OLD = b"9488362782103982762188"
DELTA = 0x2E0BA747
MASK = 0xFFFFFFFF

SERVER_TYPES = {
    "0": "OpenVPN/SSL",
    "1": "SSH",
    "3": "Carrier/Game",
    "4": "UDP Hysteria",
}

# Campos cifrados con la clave secundaria (ver docstring del modulo).
SERVER_FIELD_KEYS = ("ServerIP", "ServerCloudFront", "ServerHTTP",
                     "ProxyHost", "sUdpObfs", "Username", "Password",
                     "ovpnCertificate")
NETWORK_FIELD_KEYS = ("NetworkPayload", "SquidProxy", "SSLSNI")
TOP_FIELD_KEYS = ("Ovpn_Cert",)
# APIs de descarga del catalogo: se ELIMINAN del JSON de resultado
# (regla 2026-11-15). No se descifran para la salida, solo se quitan.
DOWNLOAD_API_KEYS = ("config_url", "ghUsername", "ghRepoName", "ghFilename")
AD_ID_KEYS = ("BannerId", "InterstitialId", "RewardedId", "AppOpenId")
# Compatibilidad: todos los campos descifrables con la clave secundaria.
FIELD_KEYS = (SERVER_FIELD_KEYS + NETWORK_FIELD_KEYS + TOP_FIELD_KEYS
              + DOWNLOAD_API_KEYS)


def _mx(z, y, s, p, e, k):
    return (((z >> 5) ^ (y << 2)) + ((y >> 3) ^ (z << 4))) ^ \
        ((s ^ y) + (k[(p & 3) ^ e] ^ z))


def _fix_key(key):
    if len(key) < 16:
        return key + b"\0" * (16 - len(key))
    return key[:16]


def xxtea_decrypt(data, key):
    """XXTEA como XxTea.java: toIntArray(data, false) + longitud al final."""
    if not data:
        return b""
    kk = struct.unpack("<4I", _fix_key(key))
    n = (len(data) + 3) // 4
    v = list(struct.unpack("<%dI" % n, data + b"\0" * (n * 4 - len(data))))
    if n < 2:
        return data
    rounds = (52 // n) + 6
    s = (rounds * DELTA) & MASK
    y = v[0]
    while s:
        e = (s >> 2) & 3
        for p in range(n - 1, 0, -1):
            z = v[p - 1]
            y = (v[p] - _mx(z, y, s, p, e, kk)) & MASK
            v[p] = y
        z = v[n - 1]
        y = (v[0] - _mx(z, y, s, 0, e, kk)) & MASK
        v[0] = y
        s = (s - DELTA) & MASK
    m = v[-1]
    if m < (n - 1) * 4 - 7 or m > (n - 1) * 4:
        return None
    return struct.pack("<%dI" % (n - 1), *v[:n - 1])[:m]


def xxtea_encrypt(data, key):
    """Inversa de xxtea_decrypt (XxTea.encrypt, toIntArray(data, true))."""
    kk = struct.unpack("<4I", _fix_key(key))
    n = (len(data) + 3) // 4
    v = list(struct.unpack("<%dI" % n, data + b"\0" * (n * 4 - len(data))))
    v.append(len(data))
    n = len(v)
    rounds = (52 // n) + 6
    s = 0
    z = v[n - 1]
    for _ in range(rounds):
        s = (s + DELTA) & MASK
        e = (s >> 2) & 3
        for p in range(n):
            y = v[(p + 1) % n]
            z = (v[p] + _mx(z, y, s, p, e, kk)) & MASK
            v[p] = z
    return struct.pack("<%dI" % n, *v)


def decrypt_envelope(raw_b64):
    """Base64 -> XXTEA (clave principal 1.7.4, respaldo 1.7.2) -> JSON.

    None si no abre con ninguna. La palabra de longitud XXTEA valida
    el resultado, asi que el respaldo no da falsos positivos.
    """
    try:
        raw = base64.b64decode(raw_b64.strip())
    except Exception:
        return None
    for key in (MAIN_KEY, MAIN_KEY_OLD):
        plain = xxtea_decrypt(raw, key)
        if plain is not None:
            return plain
    return None


def _open_field(value, key):
    try:
        out = xxtea_decrypt(base64.b64decode(value, validate=True), key)
    except Exception:
        return None
    if out is None:
        return None
    try:
        text = out.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if not text or any(ord(c) < 32 and c not in "\n\r\t" for c in text):
        return None
    return text


def decrypt_field(value):
    """Un campo cifrado con la clave secundaria (1.7.4 o respaldo 1.7.2).

    Devuelve str o None. Solo acepta UTF-8 imprimible estricto.
    """
    if value is None or value == "":
        return value
    if not isinstance(value, str):
        return None
    for key in (FIELD_KEY, FIELD_KEY_OLD):
        text = _open_field(value.strip(), key)
        if text is not None:
            return text
    return None


_B64_RE = None


def _is_b64_candidate(value):
    global _B64_RE
    if _B64_RE is None:
        import re
        _B64_RE = re.compile(r"[A-Za-z0-9+/]+={0,2}\Z")
    return (isinstance(value, str) and len(value) >= 16
            and len(value) % 4 == 0 and bool(_B64_RE.match(value.strip())))


def decrypt_catalog_fields(cat):
    """Copia del catalogo con TODOS los campos cifrados abiertos y LIMPIO.

    - Campos conocidos (FIELD_KEYS) y escaneo generico recursivo de
      cualquier hoja Base64 canonica >=16 caracteres, con la clave
      secundaria 1.7.4 y el respaldo 1.7.2.
    - ELIMINA las APIs de descarga (config_url, ghUsername, ghRepoName,
      ghFilename; regla 2026-11-15) y los IDs de anuncios.
    - Un campo conocido/candidato que no abre se conserva tal cual y se
      reporta en decryptionStatus (parcial honesto); si todo abre, no
      se anade decryptionStatus.
    """
    import copy
    cat = copy.deepcopy(cat)
    sealed = []

    def walk(node, path):
        if isinstance(node, dict):
            for key in list(node.keys()):
                if key in DOWNLOAD_API_KEYS or key in AD_ID_KEYS:
                    del node[key]
                    continue
                node[key] = walk(node[key], "%s.%s" % (path, key) if path else key)
            return node
        if isinstance(node, list):
            return [walk(item, "%s[%d]" % (path, i))
                    for i, item in enumerate(node)]
        if isinstance(node, str) and node:
            leaf = path.rsplit(".", 1)[-1].split("[")[0]
            if leaf in FIELD_KEYS or _is_b64_candidate(node):
                dec = decrypt_field(node)
                if dec is not None:
                    return dec
                if leaf in FIELD_KEYS or _is_b64_candidate(node):
                    sealed.append(path)
            return node
        return node

    cat = walk(cat, "")
    if sealed:
        cat["decryptionStatus"] = {"complete": False,
                                   "unresolvedFields": len(sealed),
                                   "locations": sealed}
    return cat


def fetch_live(url=LIVE_URL):
    """GET exactamente como la app: OkHttp 4.12.0, sin headers extra."""
    req = urllib.request.Request(url, method="GET",
                                 headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(req, timeout=30) as resp:
        return resp.status, resp.read()


def summarize(cat):
    servers = cat.get("Servers", [])
    nets = cat.get("HTTPNetworks", [])
    by_type = {}
    for srv in servers:
        t = SERVER_TYPES.get(str(srv.get("serverType", "?")),
                             "tipo %s" % srv.get("serverType"))
        by_type[t] = by_type.get(t, 0) + 1
    with_payload = sum(1 for n in nets if n.get("NetworkPayload"))
    return {
        "FileName": cat.get("FileName"),
        "Version": cat.get("Version"),
        "servers": len(servers),
        "servers_by_type": by_type,
        "networks": len(nets),
        "networks_with_payload": with_payload,
        "flags": sorted({str(s.get("FLAG", "")) for s in servers if s.get("FLAG")}),
        "network_flags": sorted({str(n.get("FLAG", "")) for n in nets if n.get("FLAG")}),
    }


def load_catalog(args):
    """Devuelve (catalogo_descifrado, origen)."""
    if args.url:
        status, body = fetch_live(args.url)
        if status != 200:
            print("HTTP %s al descargar %s" % (status, args.url), file=sys.stderr)
            return None, "live HTTP %s" % status
        plain = decrypt_envelope(body)
        if plain is None:
            print("LIVE_DECRYPT_FAILED: el cuerpo no abre con la clave principal",
                  file=sys.stderr)
            return None, "live decrypt failed"
        return json.loads(plain.decode("utf-8")), "live %s" % args.url
    if args.file:
        with open(args.file, "rb") as fh:
            data = fh.read()
        plain = decrypt_envelope(data)
        if plain is None:
            print("DECRYPT_FAILED: %s no abre con la clave principal" % args.file,
                  file=sys.stderr)
            return None, "file decrypt failed"
        return json.loads(plain.decode("utf-8")), "file %s" % args.file
    if args.json:
        with open(args.json, "r", encoding="utf-8") as fh:
            return json.load(fh), "json %s" % args.json
    return None, "sin entrada"


def self_test():
    ok = True
    total = [0]
    passed = [0]

    def check(name, cond):
        nonlocal ok
        total[0] += 1
        passed[0] += bool(cond)
        print(("OK  " if cond else "FAIL") + " " + name)
        ok = ok and bool(cond)

    def enc_field(text, key=FIELD_KEY):
        return base64.b64encode(xxtea_encrypt(text.encode(), key)).decode()

    # 1. Round-trip XXTEA con claves 1.7.4 y respaldo 1.7.2.
    for key, name in ((MAIN_KEY, "principal"), (FIELD_KEY, "secundaria"),
                      (MAIN_KEY_OLD, "principal vieja"),
                      (FIELD_KEY_OLD, "secundaria vieja")):
        msg = b"PPH GOOD VPN 1.7.4"
        check("xxtea round-trip (%s)" % name,
              xxtea_decrypt(xxtea_encrypt(msg, key), key) == msg)
    # 2. Catalogo sintetico 1.7.4: sobre + campos + generico + limpieza.
    synth = {
        "Version": "7.6", "FileName": "synth",
        "config_url": enc_field("https://example.invalid/x.json"),
        "ghUsername": enc_field("u"), "BannerId": "ca-app-pub-x",
        "Ovpn_Cert": enc_field("client\nremote 127.0.0.1 1194\n"),
        "Servers": [{"Name": "S1", "serverType": "1",
                     "ServerIP": enc_field("ssh.example.com"),
                     "Username": enc_field("user"),
                     "FutureField": enc_field("future-value")}],
        "HTTPNetworks": [{"Name": "N1",
                          "NetworkPayload": enc_field("GET / HTTP/1.1[crlf]"),
                          "SSLSNI": enc_field("www.example.com")}],
    }
    env = base64.b64encode(xxtea_encrypt(json.dumps(synth).encode(), MAIN_KEY))
    plain = decrypt_envelope(env)
    check("sobre sintetico abre", plain is not None)
    dec = decrypt_catalog_fields(json.loads(plain.decode("utf-8")))
    check("campo ServerIP abre", dec["Servers"][0]["ServerIP"] == "ssh.example.com")
    check("campo generico FutureField abre",
          dec["Servers"][0]["FutureField"] == "future-value")
    check("payload abre", dec["HTTPNetworks"][0]["NetworkPayload"].startswith("GET "))
    check("Ovpn_Cert abre", dec["Ovpn_Cert"].startswith("client\n"))
    check("sin APIs de descarga ni IDs de anuncios",
          not any(k in dec for k in DOWNLOAD_API_KEYS + AD_ID_KEYS))
    check("completo sin decryptionStatus", "decryptionStatus" not in dec)
    # 3. Respaldo 1.7.2: sobre y campo viejos siguen abriendo.
    old = {"Version": "6.6", "Servers": [
        {"ServerIP": enc_field("old.example.com", FIELD_KEY_OLD)}],
        "HTTPNetworks": []}
    env_old = base64.b64encode(
        xxtea_encrypt(json.dumps(old).encode(), MAIN_KEY_OLD))
    dec_old = decrypt_catalog_fields(
        json.loads(decrypt_envelope(env_old).decode("utf-8")))
    check("respaldo 1.7.2 abre",
          dec_old["Servers"][0]["ServerIP"] == "old.example.com")
    # 4. Sellado honesto: campo que no abre se conserva y se reporta.
    bad = {"Version": "9", "Servers": [
        {"ServerIP": "AAAAAAAAAAAAAAAAAAAAAA=="}], "HTTPNetworks": []}
    dec_bad = decrypt_catalog_fields(bad)
    check("sellado reportado",
          dec_bad.get("decryptionStatus", {}).get("unresolvedFields") == 1
          and dec_bad["Servers"][0]["ServerIP"] == "AAAAAAAAAAAAAAAAAAAAAA==")
    # 5. Muestras reales opcionales junto al script (no van al repo).
    import os
    here = os.path.dirname(os.path.abspath(__file__))
    for name in ("catalog_sample_bundled.json", "catalog_sample.b64"):
        path = os.path.join(here, name)
        if os.path.exists(path):
            with open(path, "rb") as fh:
                plain = decrypt_envelope(fh.read())
            check("muestra %s abre" % name, plain is not None)
            if plain is not None:
                dec = decrypt_catalog_fields(json.loads(plain.decode("utf-8")))
                check("muestra %s 0 sellados" % name,
                      "decryptionStatus" not in dec)
        else:
            print("SKIP muestra %s (no presente)" % name)
    # 6. Clave incorrecta no abre.
    check("clave incorrecta no abre",
          xxtea_decrypt(base64.b64decode(env), b"clave-falsa-0000") is None)
    print("SELF-TEST: %s (%d/%d)" % ("OK" if ok else "FALLO",
                                      passed[0], total[0]))
    return 0 if ok else 1

def main():
    ap = argparse.ArgumentParser(description="Catalogo de PPH GOOD VPN")
    ap.add_argument("--url", nargs="?", const=LIVE_URL,
                    help="descargar el catalogo en vivo (URL por defecto)")
    ap.add_argument("--file", help="catalogo crudo (base64) en disco")
    ap.add_argument("--json", help="catalogo ya descifrado (JSON)")
    ap.add_argument("--decrypted", help="escribir el JSON limpio con campos "
                    "descifrados (sin APIs de descarga)")
    ap.add_argument("--raw-json", action="store_true",
                    help="imprimir el JSON tal cual (sin descifrar campos)")
    ap.add_argument("--self-test", action="store_true", help="pruebas offline")
    args = ap.parse_args()

    if args.self_test:
        return self_test()
    if not (args.url or args.file or args.json):
        ap.print_help()
        return 2

    cat, origin = load_catalog(args)
    if cat is None:
        return 1
    print("origen: %s" % origin)
    print(json.dumps(summarize(cat), indent=2, ensure_ascii=False))
    if args.decrypted:
        dec = decrypt_catalog_fields(cat)
        with open(args.decrypted, "w", encoding="utf-8") as fh:
            json.dump(dec, fh, indent=2, ensure_ascii=False)
        print("JSON limpio (campos descifrados, sin APIs de descarga) en: %s"
              % args.decrypted)
    elif args.raw_json:
        print(json.dumps(cat, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
