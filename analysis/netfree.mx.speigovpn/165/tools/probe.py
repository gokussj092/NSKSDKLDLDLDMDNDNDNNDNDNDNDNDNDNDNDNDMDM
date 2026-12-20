#!/usr/bin/env python3
"""Probe SpeiGo live sources: counts/hashes only, never prints catalog data."""
import hashlib, json, sys, urllib.request
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[4]))
from decoders.Python.apps.SpeiGo_VPN.codec import decode_catalog, render

SOURCES = {
    1: "https://gen.spei.click/updates/speigo/servr_speigosx_sv5c",
    2: "https://raw.githubusercontent.com/apksdemons/apks2/refs/heads/main/speigo/user_speigo_sv5c",
}
NEW_USERS = "https://gen.spei.click/updates/speigo/user_speigo_sv5c"

def leaves(o):
    if isinstance(o, dict): return sum(leaves(v) for v in o.values())
    if isinstance(o, list): return sum(leaves(v) for v in o)
    return 1

def fetch(url):
    req = urllib.request.Request(url, headers={"User-Agent": "SP-DECODE/1.0", "Accept": "application/octet-stream"})
    with urllib.request.urlopen(req, timeout=25) as r:
        return r.status, r.read(8 * 1024 * 1024 + 1)

if __name__ == "__main__":
    for purpose, url in SOURCES.items():
        status, data = fetch(url)
        doc = decode_catalog(data, purpose)
        section = doc.get("Servers") or doc.get("Usuarios")
        print(json.dumps({"purpose": purpose, "http": status, "bytes": len(data),
                          "sha256": hashlib.sha256(data).hexdigest(),
                          "version": doc.get("Version"), "records": len(section),
                          "leafFields": leaves(doc),
                          "renderSha256": hashlib.sha256(render(doc).encode()).hexdigest()}))
    try:
        status, _ = fetch(NEW_USERS)
        print(json.dumps({"newUsersHttp": status}))
    except urllib.error.HTTPError as e:
        print(json.dumps({"newUsersHttp": e.code}))
