#!/usr/bin/env python3
"""Geny (net.payool.geny2) 1.4.0 - live catalogue fetcher.

What Geny calls its "catalogue" is the Dramenia video catalogue
(short dramas / anime), NOT a VPN server list. Geny has no remote
VPN server catalogue: its VPN is the phone itself sharing its own
connection as a local WireGuard server (10.231.0.1/24) and handing
guest devices a .conf file (see geny_wireguard_conf.py).

Endpoints found in the APK (jadx, o3/u0.java, o3/t.java):
  - https://dramenia.com/fr/serie            (page 1)
  - https://dramenia.com/fr/serie/page/<n>
  - https://dramenia.com/fr/genre/<slug>[/page/<n>]
  - https://dramenia.com/fr/search?q=<q>[&page=<n>]
  - https://dramenia.com/api/episode-source/<id>/<ep>
  - https://dramenia.com/api/lien.php?j=...
  - https://dramenia.com/engine/ajax/film_api.php?id=...

The old /catalogue/ routes in the app now 404 on the live site
(the site was rebuilt as Next.js; routes are /fr/serie, /categories,
/genre/...). The live pages embed the catalogue as JSON-LD
(CollectionPage > ItemList, 30 items per page), plain HTML, no
encryption and no key: nothing to decrypt.

Usage:
  python3 geny_catalogue.py [--pages N] [--out geny_result.json]
"""
import argparse
import json
import re
import sys
import urllib.request
from datetime import datetime, timezone

BASE = "https://dramenia.com"
UA = ("Mozilla/5.0 (Linux; Android 14; Redmi 14C) "
      "AppleWebKit/537.36 Chrome/120 Mobile Safari/537.36")

LD_RE = re.compile(
    r'<script type="application/ld\+json">(.*?)</script>', re.S)


def fetch(url):
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    with urllib.request.urlopen(req, timeout=30) as r:
        return r.status, r.read().decode("utf-8", "replace")


def parse_catalogue_page(html, url):
    """Return (items, total_reported) from a /fr/serie* page."""
    items = []
    total = None
    for m in LD_RE.finditer(html):
        try:
            data = json.loads(m.group(1))
        except json.JSONDecodeError:
            continue
        graphs = data.get("@graph", [data]) if isinstance(data, dict) else []
        for node in graphs:
            if node.get("@type") != "CollectionPage":
                continue
            main = node.get("mainEntity") or {}
            total = main.get("numberOfItems", total)
            for el in main.get("itemListElement") or []:
                items.append({
                    "position": el.get("position"),
                    "name": el.get("name"),
                    "url": el.get("url"),
                    "image": el.get("image"),
                })
    return items, total


def fetch_catalogue(pages=2):
    out_items, seen, total = [], set(), None
    fetched = []
    for n in range(1, pages + 1):
        url = f"{BASE}/fr/serie" if n == 1 else f"{BASE}/fr/serie/page/{n}"
        status, html = fetch(url)
        items, total = parse_catalogue_page(html, url)
        fetched.append({"url": url, "http_status": status,
                        "bytes": len(html), "items": len(items)})
        for it in items:
            if it["url"] not in seen:
                seen.add(it["url"])
                out_items.append(it)
    return {
        "provider": "Geny",
        "package": "net.payool.geny2",
        "app_version": "1.4.0",
        "version_code": 58,
        "catalogue_kind": "video catalogue (Dramenia short dramas/anime) - "
                          "NOT a VPN server list; Geny has no remote VPN servers",
        "catalogue_source": "https://dramenia.com/fr/serie",
        "fetched_at_utc": datetime.now(timezone.utc).isoformat(),
        "pages_fetched": fetched,
        "items_per_page_reported": total,
        "total_series": len(out_items),
        "series": out_items,
        "vpn_note": "VPN = phone shares its own connection: local WireGuard "
                    "server 10.231.0.1/24, guests get a Geny-<name>-<n>.conf "
                    "from the phone's local HTTP server; optional relay via "
                    "https://genyinter.net/api/v1/Geny/relay/v1 with a "
                    "per-device ECDSA-signed request (needs an activated "
                    "device, cannot be replicated offline).",
        "text_scheme": "https://genyinter.net/activate#code=GENY-... "
                       "(activation deep link, VIEW/BROWSABLE, "
                       "pathPrefix /serie for series links). No geny:// scheme.",
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--pages", type=int, default=2)
    ap.add_argument("--out", default="geny_result.json")
    args = ap.parse_args()
    result = fetch_catalogue(args.pages)
    with open(args.out, "w", encoding="utf-8") as f:
        json.dump(result, f, ensure_ascii=False, indent=2)
    print(f"pages: {len(result['pages_fetched'])} "
          f"total_series: {result['total_series']}")
    for p in result["pages_fetched"]:
        print(f"  {p['url']} -> {p['http_status']} "
              f"{p['bytes']} bytes, {p['items']} items")


if __name__ == "__main__":
    sys.exit(main())
