#!/usr/bin/env python3
"""FNF VPN Pro text-link decoder: vmess://, vless://, trojan://, ss://.

The app is a v2rayNG fork (com.noobdev.v2ray): its import code
parses these four share-link schemes (EnumC3433pt, AbstractC2523iv0,
L6/L7; v2rayNShareItem / VmessQRCode DTOs) from a pasted link or a
QR scan. There is NO manifest intent-filter for them, so the OS
does not route the links to the app -- they are imported by paste
or QR inside the app.

These links are plain standard formats (no NoobCrypt involved):
  * vmess:// <base64url JSON>  (optionally with a second base64 layer)
  * vless:// uuid@host:port?params#name
  * trojan:// password@host:port?params#name
  * ss:// <base64url method:password@host:port>#name  (or the
    plain method:password@host:port form, or the ss://base64 form
    where the whole userinfo+host is base64)

This decoder only parses the link into its fields; it does not
connect anywhere.

Usage:
    FNFVPNPro_texto.py 'vmess://...' ['vless://...' ...]
    FNFVPNPro_texto.py --file links.txt
    FNFVPNPro_texto.py --json 'vmess://...'
"""
from __future__ import annotations

import argparse
import base64
import json
import sys
import urllib.parse


class LinkError(Exception):
    pass


def _b64d(s: str) -> bytes:
    s = s.strip().replace("-", "+").replace("_", "/")
    s += "=" * (-len(s) % 4)
    return base64.b64decode(s)


def _unpad_b64(s: str) -> bytes:
    return _b64d(s)


def parse_vmess(link: str) -> dict:
    body = link[len("vmess://"):]
    raw = _b64d(body)
    try:
        data = json.loads(raw.decode("utf-8"))
    except Exception:
        # Some clients double-encode: base64(base64(json)).
        data = json.loads(_b64d(raw.decode("utf-8")).decode("utf-8"))
    if not isinstance(data, dict):
        raise LinkError("vmess payload is not a JSON object")
    return {"scheme": "vmess", **data}


def _parse_url_link(link: str, scheme: str) -> dict:
    u = urllib.parse.urlparse(link)
    if u.scheme != scheme:
        raise LinkError("not a %s link" % scheme)
    name = urllib.parse.unquote(u.fragment or "")
    params = {k: v[0] for k, v in urllib.parse.parse_qs(u.query).items()}
    userinfo = urllib.parse.unquote(u.username or "")
    host = u.hostname or ""
    port = u.port
    return {"scheme": scheme, "name": name, "host": host, "port": port,
            "userinfo": userinfo, "params": params}


def parse_vless(link: str) -> dict:
    d = _parse_url_link(link, "vless")
    return {"scheme": "vless", "uuid": d["userinfo"], "host": d["host"],
            "port": d["port"], "name": d["name"], "params": d["params"]}


def parse_trojan(link: str) -> dict:
    d = _parse_url_link(link, "trojan")
    return {"scheme": "trojan", "password": d["userinfo"], "host": d["host"],
            "port": d["port"], "name": d["name"], "params": d["params"]}


def parse_ss(link: str) -> dict:
    body = link[len("ss://"):]
    frag = ""
    if "#" in body:
        body, frag = body.split("#", 1)
    name = urllib.parse.unquote(frag)
    # Plain form: method:password@host:port
    if "@" in body and ":" in body.split("@")[0]:
        method_pass, hostport = body.rsplit("@", 1)
        method, password = method_pass.split(":", 1)
        host, port = hostport.rsplit(":", 1)
        return {"scheme": "ss", "method": urllib.parse.unquote(method),
                "password": urllib.parse.unquote(password),
                "host": host, "port": int(port), "name": name}
    # Base64 form: base64(method:password@host:port) or
    # base64(method:password)@host:port
    if "@" in body:
        b64part, hostport = body.rsplit("@", 1)
        method, password = _b64d(b64part).decode("utf-8").split(":", 1)
        host, port = hostport.rsplit(":", 1)
    else:
        decoded = _b64d(body).decode("utf-8")
        method_pass, hostport = decoded.rsplit("@", 1)
        method, password = method_pass.split(":", 1)
        host, port = hostport.rsplit(":", 1)
    return {"scheme": "ss", "method": method, "password": password,
            "host": host, "port": int(port), "name": name}


PARSERS = {
    "vmess://": parse_vmess,
    "vless://": parse_vless,
    "trojan://": parse_trojan,
    "ss://": parse_ss,
}


def parse_link(link: str) -> dict:
    link = link.strip()
    for prefix, fn in PARSERS.items():
        if link.startswith(prefix):
            return fn(link)
    raise LinkError("unsupported link scheme: %r" % link[:20])


def main(argv=None):
    ap = argparse.ArgumentParser(
        description="FNF VPN Pro text-link decoder "
                    "(vmess/vless/trojan/ss).")
    ap.add_argument("links", nargs="*", help="share links to decode")
    ap.add_argument("--file", metavar="FILE",
                    help="read one link per line from FILE")
    ap.add_argument("--json", action="store_true",
                    help="print compact JSON per link")
    args = ap.parse_args(argv)

    links = list(args.links)
    if args.file:
        with open(args.file, "r", encoding="utf-8") as f:
            links += [ln.strip() for ln in f if ln.strip()]
    if not links:
        ap.error("nothing to do: give links or --file")

    rc = 0
    for link in links:
        try:
            data = parse_link(link)
        except (LinkError, ValueError, UnicodeDecodeError,
                json.JSONDecodeError, base64.binascii.Error) as e:
            print("%s: ERROR: %s" % (link[:60], e), file=sys.stderr)
            rc = 1
            continue
        if args.json:
            print(json.dumps(data, ensure_ascii=False))
        else:
            print(json.dumps(data, ensure_ascii=False, indent=2))
    return rc


if __name__ == "__main__":
    sys.exit(main())
