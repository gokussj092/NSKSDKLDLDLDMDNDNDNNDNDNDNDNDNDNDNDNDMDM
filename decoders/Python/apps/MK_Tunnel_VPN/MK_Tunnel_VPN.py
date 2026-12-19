#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
MK Tunnel VPN — decodificador de catalogo para SP-DECODE.
=========================================================
App:        com.mktunnel.vpn 1.0.25 (build 25), Flutter
            (Dart 3.12.1, libapp.so) + PairIP de licencia.
            App NUEVA en SP-DECODE: sin tarjeta, supplied,
            icono, decoder ni ruta .xtun / MKCONFIG:: / XTUN::
            en CAT 147 (82ed393e, 188 apps / 334 formatos /
            112 supplied / 124 texto). MKK Hyper VPN es otra
            app distinta.
Catalogo:   dos GET JSON en claro a mktunnelvpn.xyz (la app
            manda X-API-KEY, pero el servidor responde 200
            completo tambien sin ninguna cabecera; verificado
            2026-12-18):
              GET /api/v1/config/sync
                config_version 1.2.93, servers all 1 / ovpn 0 /
                ssh_ws 0 / v2ray 1 / slowdns 0 (el mismo nodo
                en all y v2ray), preset_configs [] y
                dns_modes [] en vivo, 47 campos hoja tras
                retirar admob/update_url, 0 sellados.
              GET /api/v1/networks/local?country=BD
                total 2 redes dinamicas (dyn_BD_universal_*),
                28 campos hoja, 0 sellados. El parametro es
                country (no country_code) y el servidor genera
                2 redes por pais; sin parametro usa BD.
            Total vivo: 1 servidor / 2 redes, 75/75 campos
            abiertos, 0 sellados. El cuerpo sync cambia de
            hash entre lecturas por el campo load.
            Play Integrity: no hay SDK ni cabeceras de
            integridad en el APK y el servidor no las pide;
            PairIP es solo licencia. El catalogo vivo NO
            esta gateado ni es solo local: Pedro no tiene
            que descargar el catalogo vivo por el canal.
            Parcial honesto: la app trae presets locales en
            el snapshot Dart (73 ids bd_*/ksa_*/vip_*/ssh_*
            etc.) y preset_configs vivo viene vacio; esos
            presets son solo-locales y no se pudieron
            extraer del snapshot Dart 3.12 sin decompilador
            compatible. Si se quieren en claro, Pedro puede
            exportar/compartir esas configs desde la app
            (MKCONFIG:: / .xtun) y enviarlas por el canal.
            El resultado lo reporta en decryptionStatus.
            Resultado solo datos: se retiran el objeto admob
            completo y update_url (regla del dueno); todo lo
            demas se conserva tal cual.

Escaneo generico (sin whitelist): recorre todo el documento;
un campo *_encrypted / payload_encrypted / sni_host_encrypted
con valor no vacio, o un string XTUN:: / MKCONFIG:: embebido
que no abre en claro, queda tal cual y se reporta en
decryptionStatus (nunca se sustituye por None ni se
inventa). Un MKCONFIG:: embebido si se abre (Base64 JSON).
Los campos *_encrypted en null son datos planos, no
sellados. Un string que a su vez es JSON objeto/arreglo se
escanea por dentro y solo se re-serializa si algo abrio.

Archivo/texto propios (ver MK_Tunnel_VPN_archivos.py):
  .xtun / XTUN::  sobre bloqueado generado por el servidor
      (POST /api/v1/config/encrypt -> XTUN::<Base64 de
      {magic XTUN2026, iv 16 B, data, sig hex}>; la app lo
      importa con POST /api/v1/config/decrypt). La clave
      vive solo en el servidor (backend compartido XJ
      Tunnel): sin red no se puede abrir, sellado honesto.
  MKCONFIG::  exportacion sin bloquear: Base64 estandar
      del JSON de la config (la propia app muestra el
      ejemplo MKCONFIG::eyJwcm90b2NvbCI...).
  Nube: /api/v1/user/custom-servers es el backup cloud por
      HWID del usuario; sin un HWID real no hay nada que
      conectar (GET con HWID inventado devuelve []).

Solo stdlib. Uso:
  python3 MK_Tunnel_VPN.py [--out JSON]
  python3 MK_Tunnel_VPN.py --body cuerpo.json
  python3 MK_Tunnel_VPN.py --self-test
"""
import base64
import json
import sys
import urllib.request

SYNC_URL = "https://mktunnelvpn.xyz/api/v1/config/sync"
NETWORKS_URL = "https://mktunnelvpn.xyz/api/v1/networks/local?country=BD"
CATALOG_URL = SYNC_URL
USER_AGENT = "Dart/3.5 (dart:io)"
API_KEY = "mk_vpn_live_api_key_2026"

# Anuncios / URL de descarga: nunca en el JSON resultado.
_DROP_KEYS = frozenset({"admob", "update_url"})
_ENCRYPTED_SUFFIX = "_encrypted"


class DecodeError(ValueError):
    def __init__(self, code, message):
        super().__init__(message)
        self.code = code


def _open_mkconfig(value):
    """MKCONFIG::<Base64 JSON> -> dict, o None si no abre."""
    body = "".join(value[len("MKCONFIG::"):].split())
    body += "=" * (-len(body) % 4)
    try:
        data = json.loads(base64.b64decode(body, validate=True)
                          .decode("utf-8"))
    except Exception:
        return None
    return data if isinstance(data, (dict, list)) else None


def decode_fields(doc, strict=False):
    """Escaneo generico recursivo con conteos.

    Conserva todas las claves salvo _DROP_KEYS. Reporta como
    sellado todo campo *_encrypted con valor no vacio y todo
    string XTUN:: (clave solo en el servidor); abre todo
    MKCONFIG:: embebido. No muta la entrada.
    """
    stats = {"locations": 0, "decoded": 0, "failed": 0,
             "failed_fields": []}

    def walk(node, where, key=None):
        if isinstance(node, dict):
            return {name: walk(value, "%s.%s" % (where, name) if where
                               else str(name), name)
                    for name, value in node.items()
                    if name not in _DROP_KEYS}
        if isinstance(node, list):
            return [walk(value, "%s[%d]" % (where, index))
                    for index, value in enumerate(node)]
        if isinstance(node, str) and node:
            if key is not None and key.endswith(_ENCRYPTED_SUFFIX):
                stats["locations"] += 1
                stats["failed"] += 1
                stats["failed_fields"].append(where)
                return node
            if node.startswith("XTUN::"):
                stats["locations"] += 1
                stats["failed"] += 1
                stats["failed_fields"].append(where)
                return node
            if node.startswith("MKCONFIG::"):
                opened = _open_mkconfig(node)
                if opened is not None:
                    stats["locations"] += 1
                    stats["decoded"] += 1
                    return walk(opened, where)
                stats["locations"] += 1
                stats["failed"] += 1
                stats["failed_fields"].append(where)
                return node
            stripped = node.strip()
            if stripped[:1] in ("{", "["):
                try:
                    inner = json.loads(stripped)
                except ValueError:
                    inner = None
                if isinstance(inner, (dict, list)):
                    before = stats["decoded"] + stats["failed"]
                    scanned = walk(inner, where)
                    if stats["decoded"] + stats["failed"] > before:
                        return json.dumps(scanned, ensure_ascii=False)
            return node
        return node

    result = walk(doc, "")
    if strict and stats["failed"]:
        raise DecodeError("DECODE_FAILED",
                          "campos internos sin abrir: "
                          + ", ".join(stats["failed_fields"][:10]))
    return result, stats


def _leaf_count(node):
    if isinstance(node, dict):
        return sum(_leaf_count(v) for v in node.values())
    if isinstance(node, list):
        return sum(_leaf_count(v) for v in node)
    return 1


def decode(body_text):
    """Cuerpo crudo (sync o networks) -> dict solo-datos.

    JSON en claro; se retiran admob/update_url y el escaneo
    generico reporta cualquier sellado en decryptionStatus.
    En el cuerpo sync se anade el parcial honesto de los
    presets locales del snapshot (preset_configs vivo []).
    """
    if isinstance(body_text, bytes):
        body_text = body_text.decode("utf-8-sig")
    try:
        doc = json.loads(body_text)
    except ValueError as exc:
        raise DecodeError("FORMAT_ERROR",
                          "cuerpo de catalogo no es JSON") from exc
    if not isinstance(doc, dict):
        raise DecodeError("FORMAT_ERROR",
                          "cuerpo de catalogo no es un objeto JSON")
    result, stats = decode_fields(doc)
    reasons = []
    if stats["failed"]:
        reasons.append("campos sellados sin abrir")
    if "preset_configs" in doc and not doc.get("preset_configs"):
        reasons.append(
            "presets locales del snapshot Dart no incluidos "
            "(preset_configs vivo vacio; exportar desde la app)")
    if reasons:
        result["decryptionStatus"] = {
            "complete": False,
            "unresolvedFields": stats["failed"],
            "locations": stats["failed_fields"],
            "note": "; ".join(reasons),
        }
    return result


def fetch(url):
    req = urllib.request.Request(url, headers={
        "User-Agent": USER_AGENT,
        "Accept": "application/json",
        "X-API-KEY": API_KEY,
    })
    with urllib.request.urlopen(req, timeout=60) as resp:
        return resp.read().decode("utf-8", "ignore")


def run():
    sync = decode(fetch(SYNC_URL))
    networks = decode(fetch(NETWORKS_URL))
    servers = sync.get("servers", {})
    print("MK Tunnel VPN — catalogo en vivo")
    print("  Config version:", sync.get("config_version"))
    print("  Servidores:", {k: len(v) for k, v in servers.items()})
    print("  Redes (networks):", networks.get("total"))
    sync_leaves = _leaf_count(sync) - _leaf_count(
        sync.get("decryptionStatus", {}))
    print("  Campos hoja sync/networks:",
          sync_leaves, "/", _leaf_count(networks))
    status = sync.get("decryptionStatus")
    print("  Sellados:", status["unresolvedFields"] if status else 0)
    return {"sync": sync, "networks": networks}


def self_test():
    ok = True

    def check(name, cond):
        nonlocal ok
        print(("OK  " if cond else "FAIL") + " " + name)
        if not cond:
            ok = False

    sync = {
        "success": True, "config_version": "1.2.93",
        "update_url": "https://example.invalid/download",
        "servers": {"all": [{"id": "1", "host": "host.example"}],
                    "v2ray": [{"id": "1",
                               "ovpn_config_encrypted": None,
                               "payload_encrypted": "blob-sellado"}]},
        "preset_configs": [], "dns_modes": [],
        "admob": {"banner_id": "ca-app-pub-0000000000000000/0000"},
        "telegram": {"channel": "https://t.me/example"},
    }
    out = decode(json.dumps(sync))
    check("retira admob/update_url",
          "admob" not in out and "update_url" not in out)
    check("conserva telegram/servidores",
          out["telegram"]["channel"] == "https://t.me/example"
          and out["servers"]["all"][0]["host"] == "host.example")
    check("sellado *_encrypted reportado, null no",
          out["decryptionStatus"]["unresolvedFields"] == 1
          and out["decryptionStatus"]["locations"]
          == ["servers.v2ray[0].payload_encrypted"]
          and out["servers"]["v2ray"][0]["ovpn_config_encrypted"]
          is None)
    check("parcial presets locales reportado",
          "presets locales" in out["decryptionStatus"]["note"])
    # MKCONFIG:: embebido abre; XTUN:: queda sellado reportado
    cfg = {"protocol": "ssh_ws", "server": "host.example"}
    mk = "MKCONFIG::" + base64.b64encode(
        json.dumps(cfg).encode()).decode()
    out2, stats2 = decode_fields({"a": mk, "b": "XTUN::AAAA"})
    check("MKCONFIG embebido abre", out2["a"] == cfg)
    check("XTUN embebido sellado",
          out2["b"] == "XTUN::AAAA" and stats2["failed"] == 1)
    # Networks sin sellados ni parcial
    nets = {"success": True, "country_code": "BD", "total": 1,
            "networks": [{"id": "dyn_BD_x", "protocol": "OPEN"}]}
    out3 = decode(json.dumps(nets))
    check("networks completo sin decryptionStatus",
          "decryptionStatus" not in out3 and out3["total"] == 1)
    try:
        decode("no-json")
        check("cuerpo no JSON rechazado", False)
    except DecodeError as exc:
        check("cuerpo no JSON rechazado", exc.code == "FORMAT_ERROR")
    print("SELF-TEST:", "TODO OK" if ok else "HAY FALLOS")
    return ok


def main(argv):
    import argparse
    ap = argparse.ArgumentParser(
        description="MK Tunnel VPN — catalogo en vivo (JSON en claro)")
    ap.add_argument("--body", help="descifrar un cuerpo guardado")
    ap.add_argument("--out", help="guardar el JSON descifrado")
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args(argv)
    if args.self_test:
        return 0 if self_test() else 1
    if args.body:
        with open(args.body, "r", encoding="utf-8", errors="ignore") as f:
            data = decode(f.read())
        print("MK Tunnel VPN — cuerpo guardado")
        print("  Config version:", data.get("config_version"))
        status = data.get("decryptionStatus")
        print("  Sellados:", status["unresolvedFields"] if status else 0)
    else:
        data = run()
    if args.out:
        with open(args.out, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=1, ensure_ascii=False)
        print("  Guardado en", args.out)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
