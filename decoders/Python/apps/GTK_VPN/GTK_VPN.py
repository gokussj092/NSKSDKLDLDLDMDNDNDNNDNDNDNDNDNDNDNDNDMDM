#!/usr/bin/env python3
"""GTK VPN (com.getkvpn) — live catalog decoder.

Method (verified live 2026-12-18 against GTK VPN 1.0.1750,
versionCode 177735689; supersedes the 1.0.1708 plain route):

1. The app fetches a public GitHub Gist that carries the API base URL
   obfuscated: Base64 of the URL XORed with the repeating key
   "GTKPRO2026". The current Gist value still decodes to
   "https://gtkpro.xyz", but the 1.0.1750 binary defaults to
   https://gtkpro.xyz:9443 (gf.b/gf.c) and rejects the plain
   gtkpro.xyz base as dynamic config.
2. The plain list is DEAD server-side: GET /api/servers with only
   X-App-Version answers {"ok": false, "outdated": true,
   "minVersion": "1.0.1723", "count": 0, "servers": []} for every
   version tried (1.0.1708, 1.0.1723, 1.0.1750, 1.0.1800). The old
   broker route therefore returned DECODE_FAILED.
3. The app's real list request (hf.run) is
   GET {base}/api/servers?plan=<plan>[&device_id=<android_id>]
   with X-App-Version: 1.0.1750 plus ephemeral EC P-256 headers
   (X-Kx-Pub / X-Kx-Nonce, Base64 URL-safe, no padding) and
   "X-Lazy-Creds: 1"; the server answers a "GTKX" sealed box
   (ECDH + HKDF-SHA256 info "GTK/servers/v2" + AES-256-GCM).
   Verified live 2026-12-18 without any device_id, twice with an
   identical decrypted document: 70 servers (53 free, 17 premium;
   BHTTP 21, SSL/TLS 16, TCP 11, SlowDNS 8, HTTP 7, V2Ray 5,
   UDP 1, VayDNS 1), 702 leaf fields, 0 sealed envelopes.
   The list is LAZY only: id/name/description/category/proto/host/
   port/order/minPlan/sponsor — no credentials, no payloads.
4. Full per-server credentials come from
   GET {base}/api/servers/{id}/connect (GTKX headers), which is
   Play-Integrity gated: the app first runs
   /api/integrity/challenge + /api/integrity/verify with a Standard
   Integrity token (d13.n) and only then connects; anonymous live
   check answers 403 {"ok": false, "error": "integrity_required"}
   (400 without the GTKX handshake). No integrity token is ever
   fabricated here, so the catalog is PARTIAL honest:
   decryptionStatus.complete=false with one unresolved credential
   set per server. Pedro can send the full catalog from his phone
   via the channel (app data / exported .gtk) — do not discard.
5. GET {base}/api/app-config (X-App-Version) returns plans/ticker
   in plain JSON. Best-effort only; never included in the result.

No catalog version exists in the API (no "Version" field); the
fetch date is recorded in the report/manifest instead.

Dependencies: PyCryptodome only (ECC P-256 + AES-GCM). No account
credentials are used or stored anywhere in this script.
"""

import argparse
import base64
import hashlib
import hmac
import json
import os
import re
import struct
import sys
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import Request, build_opener

try:
    from Crypto.Cipher import AES
    from Crypto.PublicKey import ECC
    from Crypto.Random import get_random_bytes
except ImportError as exc:  # pragma: no cover
    raise SystemExit("PyCryptodome is required (pip install pycryptodome)") from exc

MAX_BYTES = 32 * 1024 * 1024
MAX_DEPTH = 64
MAX_NODES = 1_000_000
MASK = 0xFFFFFFFF

GIST_URL = ("https://gist.githubusercontent.com/getakgt1/"
            "bb0904cd4c03f92e1f52bddb13e02540/raw/gtkvpnpro_config.json")
XOR_KEY = b"GTKPRO2026"
HKDF_INFO = b"GTK/servers/v2"
GTKX_MAGIC = b"GTKX"
APP_VERSION = "1.0.1750"

SERVER_FIELDS = (
    "id", "name", "description", "category", "proto", "host", "port",
    "user", "pass", "payload", "sslHost", "sslPort", "proxyHost",
    "proxyPort", "v2rayUuid", "v2rayPath", "v2rayNetwork", "slowdnsNs",
    "slowdnsDomain", "slowdnsKey", "vaydnsPort", "vaydnsSshPort",
    "vaydnsKey", "vaydnsDns", "order", "minPlan", "sponsor", "ovpnConfig",
)


class DecodeError(ValueError):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code


def _text(data) -> str:
    if not isinstance(data, (bytes, str)):
        raise DecodeError("FORMAT_ERROR", "Se esperaba texto o bytes UTF-8.")
    if len(data) > MAX_BYTES:
        raise DecodeError("SIZE_LIMIT", "La entrada supera el límite de tamaño.")
    try:
        value = data.decode("utf-8-sig") if isinstance(data, bytes) else data.removeprefix("\ufeff")
        if len(value.encode("utf-8")) > MAX_BYTES:
            raise DecodeError("SIZE_LIMIT", "La entrada supera el límite de tamaño.")
    except UnicodeError as exc:
        raise DecodeError("FORMAT_ERROR", "La entrada no es UTF-8 válido.") from exc
    return value.strip()


def _unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate key")
        result[key] = value
    return result


def _nonfinite(_value):
    raise ValueError("nonfinite number")


def _validate(doc):
    pending, count = [(doc, 0)], 0
    while pending:
        value, depth = pending.pop()
        count += 1
        if depth > MAX_DEPTH or count > MAX_NODES:
            raise DecodeError("SIZE_LIMIT", "El JSON supera el límite de complejidad.")
        if isinstance(value, dict):
            pending.extend((v, depth + 1) for v in value.values())
            pending.extend((k, depth + 1) for k in value)
        elif isinstance(value, list):
            pending.extend((v, depth + 1) for v in value)
        elif isinstance(value, float) and not __import__("math").isfinite(value):
            raise DecodeError("INVALID_JSON", "Número JSON no finito.")
        elif isinstance(value, str):
            try:
                value.encode("utf-8")
            except UnicodeError as exc:
                raise DecodeError("INVALID_JSON", "Unicode JSON inválido.") from exc
    return doc


def _json(data):
    try:
        doc = json.loads(data, object_pairs_hook=_unique, parse_constant=_nonfinite)
    except (ValueError, UnicodeError, RecursionError) as exc:
        raise DecodeError("INVALID_JSON", "JSON inválido o con claves duplicadas.") from exc
    if not isinstance(doc, dict):
        raise DecodeError("WRONG_DOCUMENT", "El documento debe contener un objeto JSON.")
    return _validate(doc)


def decode_api_url(value: str) -> str:
    """kf.a: Base64 -> XOR "GTKPRO2026" -> URL; plain Base64 fallback."""
    if not isinstance(value, str) or not value:
        return value
    try:
        raw = base64.b64decode(value + "=" * (-len(value) % 4))
        plain = bytes(b ^ XOR_KEY[i % len(XOR_KEY)] for i, b in enumerate(raw))
        text = plain.decode("utf-8")
        if text.startswith("http"):
            return text
    except (ValueError, UnicodeError):
        pass
    try:
        text = base64.b64decode(value + "=" * (-len(value) % 4)).decode("utf-8")
        if text.startswith("http"):
            return text
    except (ValueError, UnicodeError):
        pass
    return value


def _hkdf_sha256(salt: bytes, ikm: bytes, info: bytes, length: int = 32) -> bytes:
    """HKDF-SHA256 exactly as gm1.c (extract with salt, expand info||ctr)."""
    if not salt:
        salt = bytes(32)
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    out, block, ctr = b"", b"", 1
    while len(out) < length:
        block = hmac.new(prk, block + info + bytes([ctr]), hashlib.sha256).digest()
        out += block
        ctr += 1
    return out[:length]


def _ec_pub_bytes(key) -> bytes:
    point = key.public_key().pointQ
    return b"\x04" + int(point.x).to_bytes(32, "big") + int(point.y).to_bytes(32, "big")


def _ec_pub_from_bytes(data: bytes):
    if len(data) != 65 or data[0] != 4:
        raise DecodeError("GTKX_BAD_KEY", "Punto EC no comprimido inválido.")
    x = int.from_bytes(data[1:33], "big")
    y = int.from_bytes(data[33:65], "big")
    return ECC.construct(curve="P-256", point_x=x, point_y=y)


def gtkx_open(priv_key, client_pub: bytes, client_nonce: bytes, blob: bytes) -> str:
    """gm1.f: open a GTKX sealed box (ECDH + HKDF + AES-256-GCM)."""
    if len(blob) <= 6 or blob[:4] != GTKX_MAGIC:
        raise DecodeError("GTKX_NO_MAGIC", "La respuesta no es un sobre GTKX.")
    if blob[4] != 2:
        raise DecodeError("GTKX_VERSION", "Versión de sobre no soportada: %d" % blob[4])
    if blob[5] != 65:
        raise DecodeError("GTKX_BAD_KEY", "Longitud de clave inválida: %d" % blob[5])
    server_pub = blob[6:71]
    gcm_nonce = blob[71:83]
    plen = struct.unpack(">I", blob[83:87])[0]
    if not 1 <= plen < 20971521:
        raise DecodeError("GTKX_LENGTH", "Longitud de payload absurda: %d" % plen)
    if len(blob) - 87 < plen:
        raise DecodeError("GTKX_TRUNCATED", "Sobre truncado.")
    ciphertext = blob[87:87 + plen]
    server_key = _ec_pub_from_bytes(server_pub)
    shared_point = server_key.pointQ * priv_key.d
    secret = int(shared_point.x).to_bytes(32, "big")
    info = HKDF_INFO + client_pub + server_pub
    key = _hkdf_sha256(client_nonce, secret, info, 32)
    aad = GTKX_MAGIC + bytes([2]) + server_pub + client_nonce
    try:
        cipher = AES.new(key, AES.MODE_GCM, nonce=gcm_nonce)
        cipher.update(aad)
        plain = cipher.decrypt_and_verify(ciphertext[:-16], ciphertext[-16:])
    except ValueError as exc:
        raise DecodeError("GTKX_DECRYPT_FAILED", "No se pudo abrir el sobre cifrado.") from exc
    return plain.decode("utf-8")


def gtkx_seal(server_priv_key, client_pub: bytes, client_nonce: bytes, text: str) -> bytes:
    """Seal side of the same box (self-test only; the server does this live)."""
    server_pub = _ec_pub_bytes(server_priv_key)
    client_key = _ec_pub_from_bytes(client_pub)
    shared_point = client_key.pointQ * server_priv_key.d
    secret = int(shared_point.x).to_bytes(32, "big")
    info = HKDF_INFO + client_pub + server_pub
    key = _hkdf_sha256(client_nonce, secret, info, 32)
    gcm_nonce = get_random_bytes(12)
    aad = GTKX_MAGIC + bytes([2]) + server_pub + client_nonce
    cipher = AES.new(key, AES.MODE_GCM, nonce=gcm_nonce)
    cipher.update(aad)
    ciphertext, tag = cipher.encrypt_and_digest(text.encode("utf-8"))
    body = ciphertext + tag
    return (GTKX_MAGIC + bytes([2, 65]) + server_pub + gcm_nonce
            + struct.pack(">I", len(body)) + body)


def _b64url_nopad(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _get(url: str, headers: dict, timeout: int = 25) -> bytes:
    req = Request(url, headers=headers, method="GET")
    try:
        with build_opener().open(req, timeout=timeout) as response:
            if response.status != 200:
                raise DecodeError("DOWNLOAD_FAILED", "El endpoint no devolvió 200.")
            data = response.read(MAX_BYTES + 1)
    except HTTPError as exc:
        raise DecodeError("DOWNLOAD_FAILED", "El endpoint devolvió HTTP %d." % exc.code) from exc
    except (URLError, OSError, ValueError) as exc:
        raise DecodeError("DOWNLOAD_FAILED", "No se pudo descargar el catálogo.") from exc
    if len(data) > MAX_BYTES:
        raise DecodeError("SIZE_LIMIT", "La respuesta supera el límite de tamaño.")
    return data


def fetch_base_url(gist_url: str = GIST_URL) -> str:
    """Gist -> {"apiUrl": "<xor-base64>"} -> base URL (kf.c)."""
    headers = {"Cache-Control": "no-cache", "Pragma": "no-cache"}
    raw = _get(gist_url, headers, timeout=8)
    doc = _json(_text(raw))
    value = doc.get("apiUrl")
    if not value:
        raise DecodeError("NO_API_URL", "El Gist no trae apiUrl.")
    base = decode_api_url(value)
    if not base.startswith("http"):
        raise DecodeError("NO_API_URL", "apiUrl no descifra a una URL.")
    return base.rstrip("/")


def fetch_app_config(base: str):
    """GET {base}/api/app-config; best-effort, UI text only (kf.f)."""
    try:
        raw = _get(base + "/api/app-config",
                   {"X-App-Version": APP_VERSION}, timeout=8)
        return _json(_text(raw))
    except DecodeError:
        return None


def fetch_servers(base: str, plan=None, kx: bool = False):
    """GET {base}/api/servers[?plan=...]; plain by default, GTKX with --kx."""
    url = base + "/api/servers"
    if plan:
        url += "?plan=" + plan
    headers = {"X-App-Version": APP_VERSION}
    priv_key = client_pub = client_nonce = None
    if kx:
        priv_key = ECC.generate(curve="P-256")
        client_pub = _ec_pub_bytes(priv_key)
        client_nonce = get_random_bytes(32)
        headers["X-Kx-Pub"] = _b64url_nopad(client_pub)
        headers["X-Kx-Nonce"] = _b64url_nopad(client_nonce)
        headers["X-Lazy-Creds"] = "1"
    raw = _get(url, headers)
    if kx and raw[:4] == GTKX_MAGIC:
        return _json(gtkx_open(priv_key, client_pub, client_nonce, raw))
    return _json(_text(raw))


def _scan_server(server: dict, problems: list) -> None:
    """Every v2rayUuid must parse as JSON; flag any still-encoded value."""
    value = server.get("v2rayUuid")
    if value:
        try:
            json.loads(value)
        except ValueError:
            problems.append("v2rayUuid no es JSON en %s" % server.get("name"))
    for key, val in server.items():
        if isinstance(val, str) and re.fullmatch(r"[A-Za-z0-9+/]{40,}={0,2}", val):
            # Hex keys (SlowDNS) and UUIDs are plain values, not envelopes.
            if re.fullmatch(r"[0-9a-fA-F]+", val):
                continue
            if re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", val):
                continue
            problems.append("valor Base64 sin abrir en %s.%s"
                            % (server.get("name"), key))


def decode(data) -> dict:
    """Offline API: validate a servers document; returns it unchanged.

    The catalog arrives in clear text. The only structured field is
    v2rayUuid (an Xray JSON document stored as a string); it is validated
    here, not rewritten, so the result matches the app's own record.
    """
    doc = data if isinstance(data, dict) else _json(data)
    if not isinstance(doc, dict):
        raise DecodeError("WRONG_DOCUMENT", "El documento debe contener un objeto JSON.")
    doc = _validate(doc)
    if not doc.get("ok", True):
        raise DecodeError("SERVER_ERROR", "El servidor devolvió ok=false.")
    servers = doc.get("servers")
    if not isinstance(servers, list):
        raise DecodeError("WRONG_DOCUMENT", "El documento no trae lista de servidores.")
    problems = []
    for server in servers:
        if not isinstance(server, dict):
            raise DecodeError("WRONG_DOCUMENT", "Un servidor no es un objeto.")
        _scan_server(server, problems)
    if problems:
        raise DecodeError("ENCODED_VALUES", "; ".join(problems[:5]))
    # Generic recursive leaf scan (no field-name whitelist): every
    # leaf is counted; a lazy list (no credential field on any
    # server) is PARTIAL honest because the full per-server record
    # is Play-Integrity gated on /connect.
    def _leaves(value):
        if isinstance(value, dict):
            return sum(_leaves(item) for item in value.values())
        if isinstance(value, list):
            return sum(_leaves(item) for item in value)
        return 1
    credential_fields = ("user", "pass", "payload", "sslHost",
                         "proxyHost", "v2rayUuid", "slowdnsKey",
                         "ovpnConfig")
    lazy = bool(servers) and all(
        not any(server.get(field) for field in credential_fields)
        for server in servers)
    doc["decryptionStatus"] = {
        "complete": not lazy,
        "leafFields": _leaves({k: v for k, v in doc.items()
                               if k != "decryptionStatus"}),
        "servers": len(servers),
        "unresolvedFields": len(servers) if lazy else 0,
        **({"reason": "lazy list only; per-server credentials are "
                      "Play-Integrity gated on /connect"}
           if lazy else {}),
    }
    return doc


def run_live(base=None, plan=None, kx: bool = True) -> dict:
    """Full live flow: Gist -> base URL -> servers (plain or GTKX)."""
    if base is None:
        base = fetch_base_url()
    return decode(fetch_servers(base, plan=plan, kx=kx))


def summary(doc: dict) -> dict:
    servers = doc.get("servers", [])
    free = sum(1 for s in servers if s.get("minPlan") == "free")
    protos = {}
    for server in servers:
        protos[server.get("proto", "?")] = protos.get(server.get("proto", "?"), 0) + 1
    return {"count": len(servers), "free": free,
            "premium": len(servers) - free, "protocols": protos}


def self_test() -> dict:
    """Offline checks: apiUrl decode, GTKX round-trip, sample parse."""
    checks = {}
    gist_value = "LyA/ICF1HR9VQiwkOT98N0tK"
    checks["api_url"] = decode_api_url(gist_value) == "https://gtkpro.xyz"
    server_key = ECC.generate(curve="P-256")
    client_key = ECC.generate(curve="P-256")
    client_pub = _ec_pub_bytes(client_key)
    client_nonce = get_random_bytes(32)
    sample = '{"ok": true, "count": 1, "servers": []}'
    box = gtkx_seal(server_key, client_pub, client_nonce, sample)
    checks["gtkx_roundtrip"] = gtkx_open(client_key, client_pub, client_nonce, box) == sample
    sample_doc = {
        "ok": True, "count": 2,
        "servers": [
            {"id": "00000000-0000-0000-0000-000000000001", "name": "T",
             "category": "General", "proto": "V2Ray", "host": "203.0.113.1",
             "port": 443, "user": "GTK", "pass": "GTK", "payload": "",
             "v2rayUuid": "{\"log\": {\"loglevel\": \"warning\"}}",
             "v2rayPath": "/v2ray", "v2rayNetwork": "ws", "minPlan": "free"},
            {"id": "00000000-0000-0000-0000-000000000002", "name": "S",
             "category": "General", "proto": "SlowDNS", "host": "203.0.113.2",
             "port": 53, "user": "", "pass": "", "payload": "",
             "slowdnsNs": "ns.example.com", "slowdnsDomain": "example.com",
             "slowdnsKey": "00" * 32, "minPlan": "free"},
        ],
    }
    decoded = decode(json.dumps(sample_doc))
    checks["sample_parse"] = (len(decoded["servers"]) == 2
                              and summary(decoded)["free"] == 2)
    checks["all"] = all(checks.values())
    return checks


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group()
    source.add_argument("file", nargs="?", help="Documento de servidores guardado")
    source.add_argument("--url", metavar="BASE",
                        help="URL base explícita (sin Gist)")
    source.add_argument("--live", action="store_true",
                        help="Descarga en vivo (Gist -> base -> servidores)")
    parser.add_argument("--gist", metavar="URL", default=GIST_URL,
                        help="URL del Gist de configuración")
    parser.add_argument("--plan", choices=["free", "premium", "pro"],
                        help="Filtrar por plan (?plan=...)")
    parser.add_argument("--kx", action="store_true",
                        help="Handshake GTKX de la app (lista perezosa, sin credenciales); "
                        "la ruta plana devuelve outdated")
    parser.add_argument("-o", "--output", help="Guardar JSON completo; no sobrescribe")
    parser.add_argument("--summary", action="store_true",
                        help="Solo recuentos, sin valores descifrados")
    parser.add_argument("--self-test", action="store_true",
                        help="Pruebas offline y salir")
    args = parser.parse_args(argv)
    if args.self_test:
        print(json.dumps(self_test(), ensure_ascii=False, indent=2))
        return 0
    try:
        if args.file:
            with open(args.file, "rb") as stream:
                doc = decode(stream.read(MAX_BYTES + 1))
        elif args.url is not None:
            doc = decode(fetch_servers(args.url.rstrip("/"), plan=args.plan, kx=args.kx))
        else:
            base = fetch_base_url(args.gist)
            doc = decode(fetch_servers(base, plan=args.plan, kx=args.kx))
        rendered = (json.dumps(summary(doc), ensure_ascii=False, indent=2, allow_nan=False)
                    if args.summary else
                    json.dumps(doc, ensure_ascii=False, indent=2, allow_nan=False)) + "\n"
        if args.output:
            fd = os.open(args.output, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            try:
                os.write(fd, rendered.encode("utf-8"))
            finally:
                os.close(fd)
        else:
            sys.stdout.write(rendered)
        return 0
    except DecodeError as exc:
        print(json.dumps({"error": exc.code, "message": str(exc)}, ensure_ascii=False),
              file=sys.stderr)
        return 1
    except OSError:
        print(json.dumps({"error": "IO_ERROR", "message": "No se pudo leer o escribir el archivo."}),
              file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
