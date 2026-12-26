#!/usr/bin/env python3
"""
CHIDO TUNNEL VIP 18 (com.chido.tunnel, versionCode 18) decoder for
SP-DECODE CAT 175. Pure Python stdlib.

Route covered (verified against the APK + live server, 2026-12-25):
  * Live catalog (supplied CONNECTED, free/guest complete):
        GET http://chidito1-gc.com:81/chidotunel/api.php?hwid=spdecode
    Plain JSON, no secret needed. The `servidores` array carries
    nombre / tipo / payload_encriptado / puerto_defecto and, on some
    entries, cloudflare / ip_cf / ss_cf / audiencia / cuentas.
    Admin/update/evento/saldo noise fields are dropped; servidores
    are kept with every extra field opened. The result never carries
    `catalog_url` or the raw `payload_encriptado`: only the decoded
    `payload`. `ss_cf` uses the same cipher and is output decoded.
  * Payload cipher (app-identical): payload_encriptado is Base64 of
    bytes ((plain[i] ^ 90) + i) & 0xFF, so decoding is
    ((b - i) mod 256) ^ 90. Live 2026-12-25: 41 servidores,
    Payloads are output as UTF-8 exactly as the app reads them
    (some carry intentional unicode padding). Payloads that are not
    valid UTF-8 decode garbled upstream (the app decodes them
    identically). Garbled payloads are output
    exactly as decoded and flagged `payload_garbled_upstream`;
    no repair is invented.
  * Tunnel endpoints are hardcoded in the app: MX1
    neogamez.myftp.biz, MX2 chipmex.ddns.net. Each server entry
    carries the decoded payload plus extracted SNI / Host / port
    and both VPS endpoints.
  * VIP: SP-DECODE generates the user's own HWID for CHIDO (shown
    labelled in the CHIDO card); if they buy VIP for that HWID, the
    server fetches api.php with it and the VIP response (usuario /
    vence / servidores) is opened the same way and labelled VIP.
    Without VIP the guest response is labelled free/guest. The HWID
    itself is never echoed into the document.

No file format, no text scheme and no cloud-by-ID config route
exist in this app.

Bridge API:
  decode_catalog(raw) -> (doc, stats); stats counts servers,
  payloads_clean, payloads_garbled_upstream and sealed (always 0:
  every payload opens with the cipher above, garbled ones included).

Selftest: python3 chido_tunnel.py --selftest   (synthetic only)
Live check (counts only): python3 chido_tunnel.py --live-check
"""
import base64
import json
import re
import sys
import urllib.request

CATALOG_URL = "http://chidito1-gc.com:81/chidotunel/api.php?hwid=spdecode"
VPS_ENDPOINTS = [
    {"name": "MX1", "host": "neogamez.myftp.biz"},
    {"name": "MX2", "host": "chipmex.ddns.net"},
]
_APP = {"package": "com.chido.tunnel", "version_name": "18",
        "version_code": 18, "name": "CHIDO TUNNEL VIP"}

_HOST_RE = re.compile(r"Host:\s*([^\[\s]+)", re.IGNORECASE)
_WSS_RE = re.compile(r"wss?://([^/\s\[]+)", re.IGNORECASE)
_HOSTNAME_RE = re.compile(r"^[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")


def decode_payload(value):
    """payload_encriptado -> decoded bytes, exactly as the app does."""
    raw = base64.b64decode(value or "")
    return bytes((((b - i) % 256) ^ 90) for i, b in enumerate(raw))


def encode_payload(plain):
    """Inverse of decode_payload (selftest / synthetic fixtures)."""
    if isinstance(plain, str):
        plain = plain.encode()
    return base64.b64encode(
        bytes((((p ^ 90) + i) & 0xFF) for i, p in enumerate(plain))
    ).decode()


def _is_clean(data):
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return False
    return all(ord(c) >= 32 or c in "\t\r\n" for c in text)


def _extract_sni_host(text):
    """SNI = hostname prefix before '@' when present, else the wss
    host, else the Host header. Host = Host header when present."""
    sni = None
    host = None
    m = _HOST_RE.search(text)
    if m:
        host = m.group(1).strip()
    prefix = text.split("@", 1)[0] if "@" in text else ""
    if _HOSTNAME_RE.match(prefix):
        sni = prefix
    if sni is None:
        m = _WSS_RE.search(text)
        if m:
            sni = m.group(1).strip()
    if sni is None:
        sni = host
    return sni, host


def decode_server(server):
    """One servidores[] entry -> opened entry (extra fields as-is)."""
    out = dict(server)
    # Result carries decrypted data only: drop the raw cipher field.
    out.pop("payload_encriptado", None)
    if out.get("ss_cf"):
        try:
            out["ss_cf"] = decode_payload(out["ss_cf"]).decode("utf-8")
        except Exception:
            pass  # unknown shape: keep as-is rather than invent
    plain = decode_payload(server.get("payload_encriptado", ""))
    garbled = not _is_clean(plain)
    # UTF-8 exactly as the app; latin-1 keeps garbled bytes 1:1.
    text = plain.decode("latin-1" if garbled else "utf-8")
    sni, host = _extract_sni_host(text)
    out["payload"] = text
    out["payload_garbled_upstream"] = garbled
    if garbled:
        out["payload_note"] = (
            "Decodes garbled upstream; the app decodes it identically. "
            "Output exactly as decoded, no repair invented.")
    out["sni"] = sni
    out["host"] = host
    out["port"] = server.get("puerto_defecto")
    out["vps_endpoints"] = [dict(e) for e in VPS_ENDPOINTS]
    return out


def decode_catalog(raw):
    """Raw api.php JSON bytes/str -> (doc, stats).

    doc keeps only `servidores` (opened) plus app/catalog metadata;
    admin/update/evento/saldo noise is dropped.
    """
    if isinstance(raw, (bytes, bytearray)):
        raw = raw.decode("utf-8", errors="replace")
    data = json.loads(raw)
    servers = data.get("servidores") or []
    opened = [decode_server(s) for s in servers]
    # VIP state from the vendor response, kept as-is (never the HWID):
    # a VIP answer carries usuario + vence and no error; a guest or
    # expired answer carries error (VENCIDA/GRATIS) with the free list.
    vip = bool(data.get("vence")) and not data.get("error")
    garbled = sum(1 for s in opened if s["payload_garbled_upstream"])
    doc = {
        "app": _APP,
        "catalog": "VIP (user HWID)" if vip else "free/guest",
        "vip": vip,
        "usuario": data.get("usuario"),
        "vence": data.get("vence"),
        "saldo_seg": data.get("saldo_seg"),
        "vps_endpoints": [dict(e) for e in VPS_ENDPOINTS],
        "servidores": opened,
    }
    stats = {"servers": len(opened),
             "payloads_clean": len(opened) - garbled,
             "payloads_garbled_upstream": garbled,
             "sealed": 0}
    return doc, stats


def fetch_live_catalog():
    request = urllib.request.Request(CATALOG_URL)
    with urllib.request.urlopen(request, timeout=30) as resp:
        return decode_catalog(resp.read())


def selftest():
    plain = ("sni.example.com@GET wss://sni.example.com/ HTTP/1.1"
             "[crlf]Host: host.example.com[crlf]"
             "Upgrade: websocket[crlf][crlf]")
    assert decode_payload(encode_payload(plain)).decode() == plain
    catalog = {
        "error": "noise", "saldo_seg": -1, "update_url": "noise",
        "evento_modo": "auto",
        "servidores": [
            {"nombre": "Synthetic clean", "tipo": "normal",
             "payload_encriptado": encode_payload(plain),
             "puerto_defecto": 443},
            {"nombre": "Synthetic CF", "tipo": "normal",
             "payload_encriptado": encode_payload("CLOUDFLARE"),
             "puerto_defecto": 8443, "cloudflare": 1,
             "ip_cf": "192.0.2.1", "ss_cf": encode_payload("123"),
             "audiencia": "todos", "cuentas": ""},
            # Garbled upstream: bytes that are not clean ASCII.
            {"nombre": "Synthetic garbled",
             "payload_encriptado": encode_payload(
                 b"host.example.com@GET http://x HTTP/1.1[crlf] "
                 b"\xff\xfe[crlf][crlf]"),
             "puerto_defecto": 443},
        ],
    }
    doc, stats = decode_catalog(json.dumps(catalog).encode())
    assert stats == {"servers": 3, "payloads_clean": 2,
                     "payloads_garbled_upstream": 1, "sealed": 0}, stats
    assert "error" not in doc and doc["vip"] is False
    assert "catalog_url" not in doc
    assert all("payload_encriptado" not in s for s in doc["servidores"])
    clean, cf, garbled = doc["servidores"]
    assert clean["payload"] == plain and not clean["payload_garbled_upstream"]
    assert clean["sni"] == "sni.example.com"
    assert clean["host"] == "host.example.com" and clean["port"] == 443
    assert clean["vps_endpoints"][0]["host"] == "neogamez.myftp.biz"
    assert clean["vps_endpoints"][1]["host"] == "chipmex.ddns.net"
    assert cf["payload"] == "CLOUDFLARE" and cf["ip_cf"] == "192.0.2.1"
    assert cf["ss_cf"] == "123" and cf["port"] == 8443
    assert garbled["payload_garbled_upstream"] is True
    assert garbled["sni"] == "host.example.com"
    assert "\xff\xfe" in garbled["payload"]  # exact bytes, unrepaired
    print("selftest OK: payload cipher roundtrip + synthetic catalog "
          "(3 servers, 2 clean, 1 garbled upstream, 0 sealed)")


if __name__ == "__main__":
    if "--selftest" in sys.argv:
        selftest()
    elif "--live-check" in sys.argv:
        _doc, stats = fetch_live_catalog()
        print(f"servers={stats['servers']} "
              f"clean={stats['payloads_clean']} "
              f"garbled_upstream={stats['payloads_garbled_upstream']} "
              f"sealed={stats['sealed']}")
    else:
        print(__doc__)
