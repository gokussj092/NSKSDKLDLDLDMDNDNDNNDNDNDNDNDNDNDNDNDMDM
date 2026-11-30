#!/usr/bin/env python3
"""TSS Tunnel TS 1.2090 (com.tss.tunnel, versionCode 18) -- live catalog,
stored-catalog file (v2.json) and .ovpn profile decoders.

Method (verified against the APK, 2026-11-30):
  * Live catalog (OpenVPNClient.W(), Volley StringRequest, plain GET, no
    headers, no body, no auth):
        GET https://habibipro.xyz/api/app?json=3ec1d9e370d9e45a9748
    The server answers HTTP 200 (application/json) with a single-line
    Base64 blob. The app strips spaces and newlines from the response
    (Z7 case 2), then decrypts it with Rb.c() and parses the JSON. If the
    "Version" inside is newer than the stored one it saves the (still
    encrypted) blob to its private file "v2.json".
  * Outer layer: XXTEA (AbstractC0127Rb.b, delta 2656512433) with key
    "Princie!" (AbstractC0127Rb.a, from the string obfuscator
    AbstractC0321d5.p(-120484201459765L)), padded with zero bytes to 16.
    Base64-decoded blob -> XXTEA-decrypt -> JSON with keys
    Payloads / Free_servers / Premium_servers / Vip_servers /
    Private_servers / Version / Changelogs / Username / Password.
  * Inner layer: the top-level Username and Password are themselves
    Base64(XXTEA(...)) with the same key; they decrypt to the shared
    VPN credentials (live catalog: "tsstunnel1122" / "tsstunnel1122";
    the APK-bundled v2.json asset, Version 9.150, used "tss321").
    Every other field in the catalog is plain text. The literal value
    "Pulled" in payload host/port fields is NOT encrypted: it is the
    app's own placeholder meaning "take the host/port from the selected
    server at connect time" (ViewOnClickListenerC0433fn, custom-tweak
    builder). Payload text uses [host], [port], [host_port], [protocol],
    [method], [raw], [real_raw], [cf], [cr], [lf], [crlf], [lfcr],
    [split], [instant_split] / [split_instant] placeholders, replaced
    at connect time by the injector (InjectorService).
  * Stored catalog file: the app keeps the same encrypted blob in its
    private file "v2.json" (a.I() reads it, or falls back to the asset
    "v2.json"). This script decodes such a file too, and can re-encrypt
    (--encrypt). Round-trip encrypt(decrypt(blob)) is byte-identical.
  * .ovpn profiles: the app is an ics-openvpn fork; it imports standard
    OpenVPN .ovpn profiles (FileDialog, "Profile filename must have
    extension .ovpn") and writes one per catalog server from its asset
    template "prince.ovpn". This script parses a standard .ovpn file
    and can rebuild one from a catalog server entry (+ optional
    payload, placeholders substituted).
  * Text links: the app defines NO custom URI scheme (no deep link in
    AndroidManifest.xml) and handles no vmess/vless/trojan/ss link.
    Its only external link is the Telegram channel https://t.me/tsstunnel.

Usage:
    python3 tss_tunnel.py --catalog [--out result.json]
                          [--redacted result-redacted.json]
    python3 tss_tunnel.py --file v2.json [--out out.json]
    python3 tss_tunnel.py --encrypt catalog.json --out v2.json
    python3 tss_tunnel.py --check-catalog   (fetch + decrypt + verify no
                                             encoded value remains)
    python3 tss_tunnel.py --parse-ovpn profile.ovpn
    python3 tss_tunnel.py --build-ovpn --server-index 0
                          [--payload-index 0] [--out server.ovpn]

Python 3, standard library only.
Credits: SP-DECODE, Telegram channel @GhostDeve, developer @Gh0stDeveloper.
"""
import argparse
import base64
import copy
import json
import re
import sys
import urllib.request

CATALOG_URL = "https://habibipro.xyz/api/app?json=3ec1d9e370d9e45a9748"
KEY = b"Princie!"  # AbstractC0127Rb.a

_M = 0xFFFFFFFF
_DELTA = (-1638454863) & _M  # 2656512433; Java literal -1638454863

APP = {
    "name": "TSS TUNNEL",
    "package": "com.tss.tunnel",
    "version_name": "TS",
    "version_code": 18,
}

# Fields redacted in the redacted catalog (server IPs/hosts, credentials).
REDACT_SERVER_FIELDS = ("server_host", "squid_proxy", "dns_proxy",
                        "username", "password")
REDACT_TOP_FIELDS = ("Username", "Password")
REDACTED = "***REDACTED***"

# The app's per-server .ovpn template (asset prince.ovpn), verbatim.
PRINCE_OVPN_TEMPLATE = """client
dev tun
remote 0.0.0.0 1194
nobind
cipher none
auth none
auth-user-pass
ping-timer-rem
redirect-gateway def1
setenv CLIENT_CERT 0
verb 3
<ca>
-----BEGIN CERTIFICATE-----
MIICMTCCAZqgAwIBAgIUAaQBApMS2dYBqYPcA3Pa7cjjw7cwDQYJKoZIhvcNAQEL
BQAwDzENMAsGA1UEAwwES29iWjAeFw0yMDA3MjIyMjIzMzNaFw0zMDA3MjAyMjIz
MzNaMA8xDTALBgNVBAMMBEtvYlowgZ8wDQYJKoZIhvcNAQEBBQADgY0AMIGJAoGB
AMF46UVi2O5pZpddOPyzU2EyIrr8NrpXqs8BlYhUjxOcCrkMjFu2G9hk7QIZ4qO0
GWVZpPhYk5qWk+LxCsryrSoe0a5HaqIye8BFJmXV0k+O/3e6k06UGNii3gxBWQpF
7r/2CyQLus9OSpQPYszByBvtkwiBAo/V98jdpm+EVu6tAgMBAAGjgYkwgYYwHQYD
VR0OBBYEFGRJMm/+ZmLxV027kahdvSY+UaTSMEoGA1UdIwRDMEGAFGRJMm/+ZmLx
V027kahdvSY+UaTSoROkETAPMQ0wCwYDVQQDDARLb2JaghQBpAECkxLZ1gGpg9wD
c9rtyOPDtzAMBgNVHRMEBTADAQH/MAsGA1UdDwQEAwIBBjANBgkqhkiG9w0BAQsF
AAOBgQC0f8wb5hyEOEEX64l8QCNpyd/WLjoeE5bE+xnIcKE+XpEoDRZwugLoyQdc
HKa3aRHNqKpR7H696XJReo4+pocDeyj7rATbO5dZmSMNmMzbsjQeXux0XjwmZIHu
eDKMefDi0ZfiZmnU2njmTncyZKxv18Ikjws0Myc8PtAxy2qdcA==
-----END CERTIFICATE-----
</ca>
"""


# ------------------------------------------------------------------ XXTEA
def _mx(s, y, z, p, e, k):
    return (((((s ^ y) & _M) + (k[(p & 3) ^ e] ^ z)) & _M)
            ^ ((((z >> 5) ^ ((y << 2) & _M)) & _M)
               + (((y >> 3) ^ ((z << 4) & _M)) & _M))) & _M


def _to_ints(data, include_len):
    n = (len(data) + 3) // 4
    v = [0] * (n + (1 if include_len else 0))
    for i, b in enumerate(data):
        v[i >> 2] |= b << ((i & 3) << 3)
    if include_len:
        v[n] = len(data)
    return v


def _from_ints(v, include_len):
    length = len(v) << 2
    if include_len:
        m = v[-1]
        if m < length - 7 or m > length - 4:
            return None
        length = m
    out = bytearray(length)
    for i in range(length):
        out[i] = (v[i >> 2] >> ((i & 3) << 3)) & 0xFF
    return bytes(out)


def _key16(key):
    if len(key) != 16:
        k = bytearray(16)
        k[:min(len(key), 16)] = key[:16]
        return bytes(k)
    return key


def xxtea_decrypt(data, key):
    if len(data) == 0:
        return data
    v = _to_ints(data, False)
    k = _to_ints(_key16(key), False)
    n = len(v)
    if n - 1 < 1:
        return _from_ints(v, True)
    rounds = (52 // n) + 6
    s = (rounds * _DELTA) & _M
    y = v[0]
    for _ in range(rounds):
        e = (s >> 2) & 3
        for p in range(n - 1, 0, -1):
            z = v[p - 1]
            y = (v[p] - _mx(s, y, z, p, e, k)) & _M
            v[p] = y
        z = v[n - 1]
        y = (v[0] - _mx(s, y, z, 0, e, k)) & _M
        v[0] = y
        s = (s - _DELTA) & _M
    return _from_ints(v, True)


def xxtea_encrypt(data, key):
    if len(data) == 0:
        return data
    v = _to_ints(data, True)
    k = _to_ints(_key16(key), False)
    n = len(v)
    if n - 1 >= 1:
        rounds = (52 // n) + 6
        s = 0
        z = v[n - 1]
        for _ in range(rounds):
            s = (s + _DELTA) & _M
            e = (s >> 2) & 3
            for p in range(n - 1):
                y = v[p + 1]
                z = (v[p] + _mx(s, y, z, p, e, k)) & _M
                v[p] = z
            y = v[0]
            z = (v[n - 1] + _mx(s, y, z, n - 1, e, k)) & _M
            v[n - 1] = z
    return _from_ints(v, False)


# ------------------------------------------------------------- catalog I/O
def decrypt_blob_text(text):
    """One catalog blob (Base64 XXTEA) -> raw JSON bytes."""
    raw = base64.b64decode("".join(text.split()))
    out = xxtea_decrypt(raw, KEY)
    if out is None:
        raise ValueError("XXTEA decrypt failed (bad length word)")
    return out


def decrypt_credential(value):
    """Top-level Username/Password: Base64(XXTEA(plaintext))."""
    raw = base64.b64decode(value.strip())
    out = xxtea_decrypt(raw, KEY)
    if out is None:
        return value
    return out.decode("utf-8", "replace")


def decode_catalog_blob(text):
    """Blob text -> fully decrypted catalog dict (credentials in clear)."""
    data = json.loads(decrypt_blob_text(text).decode("utf-8"))
    for field in REDACT_TOP_FIELDS:
        if isinstance(data.get(field), str):
            data[field] = decrypt_credential(data[field])
    return data


def encrypt_blob(data_bytes):
    return base64.b64encode(xxtea_encrypt(data_bytes, KEY)).decode()


def fetch_catalog():
    """Replicate the app's request exactly: plain GET, no headers, no body.
    Volley/HurlStack sends the request through HttpURLConnection, whose
    default User-Agent is the Dalvik one; the server (Cloudflare) rejects
    the bare Python-urllib UA with 403, so the Dalvik UA is set here."""
    req = urllib.request.Request(CATALOG_URL, method="GET")
    req.add_header("User-Agent",
                   "Dalvik/2.1.0 (Linux; U; Android 14)")
    with urllib.request.urlopen(req, timeout=60) as resp:
        body = resp.read().decode("utf-8", "replace")
    # The app strips spaces and newlines before decrypting (Z7 case 2).
    return decode_catalog_blob(body.replace(" ", "").replace("\n", ""))


_B64_RE = re.compile(r"^[A-Za-z0-9+/]{16,}={0,2}$")
_IP_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")
_IP_ANY_RE = re.compile(r"\b\d{1,3}(\.\d{1,3}){3}\b")


def find_encoded_values(catalog):
    """Return [(path, value)] for any string that still looks encoded:
    a Base64 blob decoding to non-printable bytes, or an XXTEA blob."""
    hits = []

    def walk(o, path):
        if isinstance(o, dict):
            for k, v in o.items():
                walk(v, path + "/" + str(k))
        elif isinstance(o, list):
            for i, v in enumerate(o):
                walk(v, "%s[%d]" % (path, i))
        elif isinstance(o, str):
            if _B64_RE.match(o) and len(o) >= 20:
                try:
                    raw = base64.b64decode(o)
                except Exception:
                    return
                if not all(32 <= b < 127 or b in (10, 13, 9) for b in raw):
                    hits.append((path, o))

    walk(catalog, "")
    return hits


def redact_catalog(catalog):
    """Copy with server IPs/hosts and passwords removed (ZIP-safe)."""
    red = copy.deepcopy(catalog)
    for field in REDACT_TOP_FIELDS:
        if field in red:
            red[field] = REDACTED
    for key in ("Free_servers", "Premium_servers", "Vip_servers",
                "Private_servers"):
        for srv in red.get(key, []) or []:
            for field in REDACT_SERVER_FIELDS:
                if field in srv:
                    srv[field] = REDACTED
    # Any remaining IPv4 literal anywhere (payload host/sausage lists,
    # IPs embedded in payload text) is replaced inline.
    def scrub(o):
        if isinstance(o, dict):
            return {k: scrub(v) for k, v in o.items()}
        if isinstance(o, list):
            return [scrub(v) for v in o]
        if isinstance(o, str):
            return _IP_ANY_RE.sub(REDACTED, o)
        return o
    return scrub(red)


def with_app(catalog):
    out = {"app": dict(APP, catalog_version=catalog.get("Version"))}
    out.update(catalog)
    return out


# ------------------------------------------------------------------- .ovpn
_OVPN_INLINE = ("ca", "cert", "key", "tls-auth", "tls-crypt", "auth-user-pass")


def parse_ovpn(text):
    """Parse a standard .ovpn profile into directives + inline blocks."""
    directives = []
    inline = {}
    lines = text.splitlines()
    i = 0
    while i < len(lines):
        line = lines[i].strip()
        i += 1
        if not line or line.startswith("#") or line.startswith(";"):
            continue
        if line.startswith("<") and not line.startswith("</"):
            tag = line[1:-1].strip()
            body = []
            while i < len(lines):
                inner = lines[i].strip()
                i += 1
                if inner == "</%s>" % tag:
                    break
                body.append(inner)
            inline[tag] = "\n".join(body)
            directives.append({"directive": tag, "args": [],
                               "inline": True})
            continue
        parts = line.split(None, 1)
        directives.append({"directive": parts[0],
                           "args": parts[1] if len(parts) > 1 else ""})
    remotes = [(d["args"]) for d in directives if d["directive"] == "remote"]
    return {"directives": directives, "inline_blocks": inline,
            "remotes": remotes}


def substitute_payload(payload_text, server, payload):
    """Apply the injector's placeholder substitution (InjectorService)."""
    hosts = (server.get("server_host") or "").split(";")
    host = hosts[0] if hosts and hosts[0] else ""
    port = payload.get("port") or server.get("server_port") or ""
    if port == "Pulled":
        port = server.get("server_port") or ""
    phost = payload.get("host") or ""
    if phost == "Pulled":
        phost = host
    method = payload.get("method") or ""
    protocol = "https" if method == "ssl" else "http"
    subs = {
        "[host_port]": "%s:%s" % (phost, port),
        "[host]": phost,
        "[port]": port,
        "[protocol]": protocol,
        "[method]": method,
        "[raw]": payload.get("payload", ""),
        "[real_raw]": payload.get("payload", ""),
        "[cf]": host,
        "[crlf]": "\r\n",
        "[cr]": "\r",
        "[lf]": "\n",
        "[lfcr]": "\n\r",
        "[split]": "\r\n",
        "[instant_split]": "\r\n",
        "[split_instant]": "\r\n",
    }
    out = payload_text
    for k, v in subs.items():
        out = out.replace(k, v)
    return out


def build_ovpn(server, payload=None):
    """Rebuild a per-server .ovpn from the app's template (b0() writes the
    template verbatim per server; remote + payload are applied here so the
    file is usable standalone)."""
    hosts = [h for h in (server.get("server_host") or "").split(";") if h]
    port = server.get("server_port") or "1194"
    lines = []
    for line in PRINCE_OVPN_TEMPLATE.splitlines():
        if line.startswith("remote "):
            for h in hosts:
                lines.append("remote %s %s" % (h, port))
            continue
        lines.append(line)
    text = "\n".join(lines) + "\n"
    if payload:
        text += ("\n# TSS payload: %s\n# %s\n"
                 % (payload.get("friendly_name", ""),
                    substitute_payload(payload.get("payload", ""), server,
                                       payload).replace("\r", "\\r")
                    .replace("\n", "\\n")))
    return text


# ---------------------------------------------------------------------- CLI
def main():
    ap = argparse.ArgumentParser(description="TSS Tunnel catalog/.ovpn decoder")
    ap.add_argument("--catalog", action="store_true")
    ap.add_argument("--check-catalog", action="store_true")
    ap.add_argument("--file", dest="infile")
    ap.add_argument("--encrypt", dest="encrypt_in")
    ap.add_argument("--out", dest="out")
    ap.add_argument("--redacted", dest="redacted")
    ap.add_argument("--parse-ovpn", dest="parse_ovpn_path")
    ap.add_argument("--build-ovpn", action="store_true")
    ap.add_argument("--server-index", type=int, default=0)
    ap.add_argument("--payload-index", type=int, default=-1)
    args = ap.parse_args()

    if args.check_catalog:
        catalog = fetch_catalog()
        hits = find_encoded_values(catalog)
        print("Version:", catalog.get("Version"))
        print("Free_servers:", len(catalog.get("Free_servers", [])))
        print("Premium_servers:", len(catalog.get("Premium_servers", [])))
        print("Vip_servers:", len(catalog.get("Vip_servers", [])))
        print("Private_servers:", len(catalog.get("Private_servers", [])))
        print("Payloads:", len(catalog.get("Payloads", [])))
        print("Username:", catalog.get("Username"))
        print("Password:", catalog.get("Password"))
        if hits:
            print("ENCODED VALUES REMAIN:")
            for path, val in hits:
                print(" ", path, val[:80])
            return 1
        print("OK: no encoded value remains")
        return 0

    if args.catalog:
        catalog = fetch_catalog()
        hits = find_encoded_values(catalog)
        if hits:
            print("WARNING: encoded values remain:", hits, file=sys.stderr)
        if args.out:
            with open(args.out, "w", encoding="utf-8") as fh:
                json.dump(with_app(catalog), fh, ensure_ascii=False, indent=2)
            print("wrote", args.out)
        if args.redacted:
            with open(args.redacted, "w", encoding="utf-8") as fh:
                json.dump(with_app(redact_catalog(catalog)), fh,
                          ensure_ascii=False, indent=2)
            print("wrote", args.redacted)
        if not args.out and not args.redacted:
            print(json.dumps(with_app(catalog), ensure_ascii=False, indent=2))
        return 0

    if args.infile:
        text = open(args.infile, encoding="utf-8", errors="replace").read()
        catalog = decode_catalog_blob(text)
        if args.out:
            with open(args.out, "w", encoding="utf-8") as fh:
                json.dump(with_app(catalog), fh, ensure_ascii=False, indent=2)
            print("wrote", args.out)
        else:
            print(json.dumps(with_app(catalog), ensure_ascii=False, indent=2))
        return 0

    if args.encrypt_in:
        data = open(args.encrypt_in, "rb").read()
        blob = encrypt_blob(data)
        if args.out:
            open(args.out, "w", encoding="utf-8").write(blob)
            print("wrote", args.out)
        else:
            print(blob)
        return 0

    if args.parse_ovpn_path:
        text = open(args.parse_ovpn_path, encoding="utf-8",
                    errors="replace").read()
        print(json.dumps(parse_ovpn(text), ensure_ascii=False, indent=2))
        return 0

    if args.build_ovpn:
        catalog = fetch_catalog()
        servers = catalog.get("Free_servers", [])
        server = servers[args.server_index]
        payload = None
        if args.payload_index >= 0:
            payload = catalog["Payloads"][args.payload_index]
        text = build_ovpn(server, payload)
        if args.out:
            open(args.out, "w", encoding="utf-8").write(text)
            print("wrote", args.out)
        else:
            print(text)
        return 0

    ap.print_help()
    return 2


if __name__ == "__main__":
    sys.exit(main())
