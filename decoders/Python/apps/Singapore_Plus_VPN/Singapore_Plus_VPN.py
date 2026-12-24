#!/usr/bin/env python3
"""Singapore Plus VPN (com.redoy.myapplication, 65.8/4000112): live catalog.

v2rayNG fork (com.apppulse.vpn). Verified 2026-12-24 by decompiling the
APKS (jadx) and calling the live API exactly as the app does:

  * POST https://vpn.usermatrix.my.id/api/servers.php
    body action=app_list&device_id=<ANDROID_ID lowercase>, signed with
    HMAC-SHA256 (B4.f): headers X-App-Distribution=playstore,
    X-App-Package=com.redoy.myapplication, X-App-Timestamp=<unix s>,
    X-App-Signature=hex(HMAC(secret, "POST\\n<path>\\n<ts>\\n"
    "<sha256hex(body)>\\nx-app-distribution:playstore\\n"
    "x-app-package:com.redoy.myapplication")).
    The HMAC secret embedded in the APK is NOT stored here: it is read
    from env SPDECODE_SINGAPORE_PLUS_HMAC_SECRET (fail-closed), like the
    ATR/Exotic catalog tokens. Without a Dalvik User-Agent Cloudflare
    answers 403/1010; unsigned requests answer 401.
  * app_list returns every server's metadata but Vconfig/Username/
    Password/allowed_package always empty. The real config for one
    server comes from POST /api/remote_session.php
    action=create&device_id=..&server_id=.. (same signing), which
    returns data.encrypted_bundle {alg: AES-256-GCM-DEVICE-ID, iv, tag,
    ciphertext} (w4.r): AES-256-GCM, key = SHA-256(device_id +
    "error502!"), plaintext JSON {"<id>": {Vconfig, Username,
    Password, allowed_package}}.
  * Only servers with Access_Granted=1 (free) open a session; premium
    servers answer success=false, data.error=access_denied ("Premium
    access is required") unless the device holds premium/reward
    entitlement. Live 2026-12-24: 322 servers, 18 granted and opened
    complete (Vconfig non-empty for 18/18), 304 premium sealed by
    entitlement -> honest partial, never presented as complete.

File/text/cloud: no own file extension and no own text/cloud scheme.
It imports standard v2rayNG links (vless/vmess/ss/trojan/hy2/wg/ovpn,
QR/clipboard, v2rayng://install-config|install-sub intents); those are
generic formats, not a Singapore Plus format, so no file/text format is
registered for this app.

Output JSON carries catalog data only (servers + summary); the
telegram_link, tunneled_packages and device request counters from
app_list are stripped. Sealed premium entries keep their metadata and
empty config fields, and decode() reports them under "_sealed" so the
bridge can label the result isPartial/ENCRYPTED_FIELDS_PENDING.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import json
import os
import sys
import time
import urllib.parse
import urllib.request
from pathlib import Path

# CAT 169 integration: pycryptodome is only needed for the standalone
# --live CLI path; the server broker decrypts bundles in Node and the
# offline worker reads the packed bundle with decode_catalog() below,
# so the import is lazy and the worker stays stdlib-only.

BASE = "https://vpn.usermatrix.my.id"
PACKAGE = "com.redoy.myapplication"
AGENT = "Dalvik/2.1.0 (Linux; U; Android 14; Redmi 14C Build/UP1A.231005.007)"
SECRET_ENV = "SPDECODE_SINGAPORE_PLUS_HMAC_SECRET"
DEVICE_ENV = "SPDECODE_SINGAPORE_PLUS_DEVICE_ID"
DEFAULT_DEVICE_ID = "a1b2c3d4e5f60708"
MAX_BYTES = 8 * 1024 * 1024


class DecodeError(Exception):
    def __init__(self, code, message):
        super().__init__(message)
        self.code = code


def _post(path, params, secret, timeout=40):
    body = urllib.parse.urlencode(params).encode()
    ts = str(int(time.time()))
    canon = "\n".join([
        "POST", path, ts, hashlib.sha256(body).hexdigest(),
        "x-app-distribution:playstore",
        f"x-app-package:{PACKAGE}",
    ])
    sig = hmac.new(secret.encode(), canon.encode(), hashlib.sha256).hexdigest()
    headers = {
        "User-Agent": AGENT,
        "Content-Type": "application/x-www-form-urlencoded; charset=UTF-8",
        "X-App-Distribution": "playstore",
        "X-App-Package": PACKAGE,
        "X-App-Timestamp": ts,
        "X-App-Signature": sig,
    }
    try:
        try:
            import requests
            raw = requests.post(BASE + path, data=body, headers=headers,
                                timeout=timeout).content
        except ImportError:
            req = urllib.request.Request(BASE + path, data=body,
                                         headers=headers)
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                raw = resp.read(MAX_BYTES + 1)
    except Exception as exc:
        raise DecodeError("REMOTE_UNAVAILABLE", f"{path}: {exc}") from exc
    if len(raw) > MAX_BYTES:
        raise DecodeError("SIZE_LIMIT", "Respuesta demasiado grande.")
    try:
        return json.loads(raw)
    except Exception as exc:
        raise DecodeError("INVALID_RESPONSE", f"{path}: no es JSON") from exc


def decrypt_bundle(bundle, device_id):
    try:
        from Crypto.Cipher import AES
    except ImportError as exc:
        raise DecodeError("MISSING_DEPENDENCY",
                          "Falta pycryptodome (Crypto.Cipher.AES).") from exc
    if bundle.get("alg") != "AES-256-GCM-DEVICE-ID":
        raise DecodeError("UNSUPPORTED_ALG", str(bundle.get("alg")))
    key = hashlib.sha256((device_id + "error502!").encode()).digest()
    cipher = AES.new(key, AES.MODE_GCM, nonce=base64.b64decode(bundle["iv"]))
    plain = cipher.decrypt_and_verify(
        base64.b64decode(bundle["ciphertext"]),
        base64.b64decode(bundle["tag"]),
    )
    return json.loads(plain)


def decode_live(secret=None, device_id=None):
    secret = secret or os.environ.get(SECRET_ENV, "")
    if not secret:
        raise DecodeError("SECRET_NOT_CONFIGURED", f"Falta {SECRET_ENV}.")
    device_id = (device_id or os.environ.get(DEVICE_ENV)
                 or DEFAULT_DEVICE_ID).strip().lower()
    doc = _post("/api/servers.php",
                {"action": "app_list", "device_id": device_id}, secret)
    if not doc.get("success"):
        raise DecodeError("REMOTE_DENIED", str(doc.get("message") or doc))
    data = doc.get("data") or {}
    servers = data.get("servers") or []
    opened = 0
    sealed = []
    for server in servers:
        if server.get("Access_Granted") != 1:
            sealed.append(server.get("id"))
            continue
        reply = _post("/api/remote_session.php",
                      {"action": "create", "device_id": device_id,
                       "server_id": str(server.get("id"))}, secret)
        bundle = ((reply.get("data") or {}).get("encrypted_bundle")
                  if reply.get("success") else None)
        if not bundle:
            sealed.append(server.get("id"))
            continue
        config = decrypt_bundle(bundle, device_id).get(str(server.get("id")), {})
        for field in ("Vconfig", "Username", "Password", "allowed_package"):
            if config.get(field):
                server[field] = config[field]
        if server.get("Vconfig"):
            opened += 1
        else:
            sealed.append(server.get("id"))
    return {
        "servers": servers,
        "summary": data.get("summary"),
        "_opened": opened,
        "_sealed": sealed,
        "_isPartial": bool(sealed),
    }


def decode_catalog(raw):
    """Offline worker entry: broker bundle -> (doc, stats).

    The web broker (singapore-plus-protocol.mjs) signs app_list +
    remote_session, decrypts each granted bundle in Node and packs
    {kind, servers, summary, opened, sealedIds}; no secret or device
    id reaches this worker. Premium servers stay metadata-only with
    empty config fields: honest partial via decryptionStatus.
    """
    if isinstance(raw, (bytes, bytearray)):
        raw = bytes(raw).decode("utf-8-sig")
    bundle = json.loads(raw)
    if (not isinstance(bundle, dict)
            or bundle.get("kind") != "spdecode-singapore-plus-v1"
            or not isinstance(bundle.get("servers"), list)
            or not bundle["servers"]):
        raise DecodeError("INVALID_BUNDLE", "bundle Singapore Plus invalido")
    servers = bundle["servers"]
    sealed = bundle.get("sealedIds") or []
    opened = bundle.get("opened")
    if not isinstance(opened, int):
        opened = sum(1 for s in servers
                     if isinstance(s, dict) and s.get("Vconfig"))
    doc = {"servers": servers, "summary": bundle.get("summary")}
    if sealed:
        doc["decryptionStatus"] = {
            "complete": False, "sealedFields": len(sealed),
            "reason": "Premium servers require premium/reward "
                      "entitlement (access_denied); free granted "
                      "servers opened complete.",
            "locations": [f"servers[id={i}]" for i in sealed[:50]],
        }
    return doc, {"servers": len(servers), "opened": opened,
                 "sealed": len(sealed), "complete": not sealed}


def decode(raw):
    return decode_catalog(raw)[0]


def summary(doc):
    return {
        "servers": len(doc["servers"]),
        "opened": doc["_opened"],
        "sealed": len(doc["_sealed"]),
        "isPartial": doc["_isPartial"],
        "summary": doc.get("summary"),
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--live", action="store_true",
                        help="Descarga el catálogo vivo firmado")
    parser.add_argument("--summary", action="store_true",
                        help="Solo recuentos, sin valores descifrados")
    parser.add_argument("-o", "--output", type=Path)
    args = parser.parse_args(argv)
    if not args.live:
        parser.error("se requiere --live")
    try:
        doc = decode_live()
        rendered = json.dumps(summary(doc) if args.summary else doc,
                              ensure_ascii=False, indent=2) + "\n"
        if args.output:
            if args.output.exists():
                raise DecodeError("OUTPUT_EXISTS", str(args.output))
            args.output.write_text(rendered, encoding="utf-8")
        else:
            sys.stdout.write(rendered)
        return 0
    except DecodeError as exc:
        print(json.dumps({"error": exc.code, "message": str(exc)}),
              file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
